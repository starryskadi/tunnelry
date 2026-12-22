//! App state: saved tunnels, what is connected, and the actions on them. The window and the menu bar both watch it.

use crate::apps::{self, AppInfo};
use crate::client::{self, Helper, Reply};
use crate::install;
use crate::proxy::{Proxy, Route};
use gpui::{AppContext as _, Context, EventEmitter};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tunnel_core::store::{Extra, Store, Tunnel};
use tunnel_core::{parse_route, split_list, Mode, Request, Response, TunnelStatus};

const POLL: Duration = Duration::from_secs(2);

/// A message for the user.
pub enum Notice {
    Info(String),
    Error(String),
    /// Something the user asked for worked: earlier errors are out of date.
    Done,
}

/// A VPN that was on is tried again every 5th poll (10 s) for 5 minutes: at login the network is often not there yet.
const EVERY: u32 = 5;
const TRIES: u32 = 30;

const NO_HELPER: &str = "Install the helper first, with the button at the top.";

/// How requests reach the helper (tests use a stand-in).
pub type Backend = Arc<dyn Fn(&Request) -> Reply + Send + Sync>;

/// How an app is opened (tests use a stand-in).
pub type Launcher = fn(&AppInfo, u16, &Path) -> anyhow::Result<()>;

pub struct Model {
    store: Store,
    backend: Backend,
    pub tunnels: Vec<Tunnel>,
    pub status: Vec<TunnelStatus>,
    pub helper: Helper,
    /// tunnels being connected or disconnected right now
    pub busy: HashSet<String>,
    pub installing: bool,
    pub exit_ip: HashMap<String, String>,
    pub extras: BTreeMap<String, Extra>,
    /// apps on this Mac that can use a proxy
    pub installed: Vec<AppInfo>,
    pub launcher: Launcher,
    /// by port
    proxies: HashMap<u16, Proxy>,
    /// ports already reported as taken
    taken: HashSet<u16>,
    /// were on before the Mac restarted, and are not connected yet
    waiting: HashSet<String>,
    /// polls since then; None = has not looked yet
    waited: Option<u32>,
    /// being disconnected: their interface may belong to another tunnel a moment later
    closing: HashSet<String>,
    /// Counts requests: an older status answer must not overwrite a newer one.
    seq: u64,
}

impl EventEmitter<Notice> for Model {}

/// How a tunnel is doing, as shown by its dot and by the menu bar icon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    Off,
    Connecting,
    On,
    /// connected on this side, but no server has answered for a while
    Silent,
}

/// Seconds a server gets for its first answer.
const PATIENCE: u64 = 20;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Model {
    pub fn new(store: Store, backend: Backend, cx: &mut Context<Self>) -> Self {
        let mut m = Model { store, backend, tunnels: vec![], status: vec![], helper: Helper::Checking, busy: HashSet::new(),
                            installing: false, exit_ip: HashMap::new(), extras: BTreeMap::new(), installed: vec![],
                            launcher: apps::launch, proxies: HashMap::new(), taken: HashSet::new(), waiting: HashSet::new(), waited: None, closing: HashSet::new(), seq: 0 };
        m.reload(cx);
        cx.spawn(async move |this, cx| {
            loop {
                let Ok((seq, send)) = this.update(cx, |m, _| (m.next_seq(), m.backend.clone())) else { return };
                let r = cx.background_executor().spawn(async move { send(&Request::Status) }).await;
                let done = this.update(cx, |m, cx| {
                    m.take(seq, r, false, cx);
                    m.resume(cx);
                });
                if done.is_err() {
                    return;
                }
                cx.background_executor().timer(POLL).await;
            }
        }).detach();
        m
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    pub fn reload(&mut self, cx: &mut Context<Self>) {
        match self.store.list() {
            Ok((t, bad)) => {
                self.tunnels = t;
                for b in bad {
                    cx.emit(Notice::Error(format!("Cannot read {b}")));
                }
            }
            Err(e) => cx.emit(Notice::Error(e.to_string())),
        }
        match self.store.extras() {
            Ok(e) => self.extras = e,
            Err(e) => cx.emit(Notice::Error(format!("{e:#}"))),
        }
        self.sync_proxies(cx);
        cx.notify();
    }

    pub fn link(&self, name: &str) -> Link {
        match self.status_of(name) {
            _ if self.busy.contains(name) || self.waiting.contains(name) => Link::Connecting,
            None => Link::Off,
            // WireGuard forgets an idle session after some minutes: having received something is enough
            Some(s) if s.peers.iter().any(|p| p.latest_handshake > 0 || p.rx > 0) => Link::On,
            Some(s) if now().saturating_sub(s.since) < PATIENCE => Link::Connecting,
            Some(_) => Link::Silent,
        }
    }

    /// Switched on by the user, connected or not yet.
    pub fn is_on(&self, name: &str) -> bool {
        self.status_of(name).is_some() || self.waiting.contains(name)
    }

    pub fn is_waiting(&self, name: &str) -> bool {
        self.waiting.contains(name)
    }

    /// Keeps in the file which VPNs are on.
    fn remember(&mut self, name: &str, on: bool, cx: &mut Context<Self>) {
        if self.extras.get(name).is_some_and(|e| e.on) == on {
            return;
        }
        self.extras.entry(name.into()).or_default().on = on;
        if let Err(e) = self.store.change_extra(name, |e| e.on = on) {
            cx.emit(Notice::Error(e.to_string()));
        }
    }

    /// Connects what was on before the Mac restarted. Quiet until it gives up.
    fn resume(&mut self, cx: &mut Context<Self>) {
        if self.helper != Helper::Ready {
            return;
        }
        if self.waited.is_none() {
            self.waiting = self.tunnels.iter().map(|t| t.name.clone())
                .filter(|n| self.extras.get(n).is_some_and(|e| e.on) && self.status_of(n).is_none() && !self.busy.contains(n)).collect();
        }
        let n = self.waited.map_or(0, |n| n + 1);
        self.waited = Some(n);
        let up: Vec<_> = self.status.iter().map(|s| s.name.clone()).collect();
        self.waiting.retain(|w| !up.contains(w));
        if n % EVERY != 0 {
            return;
        }
        let last = n / EVERY + 1 >= TRIES;
        for name in self.waiting.clone() {
            if self.busy.contains(&name) {
                continue;
            }
            let Some(req) = self.up_request(&name, cx) else {
                self.waiting.remove(&name);
                continue;
            };
            self.busy.insert(name.clone());
            let (seq, send) = (self.next_seq(), self.backend.clone());
            cx.spawn(async move |this, cx| {
                let r = cx.background_executor().spawn(async move { send(&req) }).await;
                let _ = this.update(cx, |m, cx| {
                    let why = match &r {
                        Reply::Ok(r) => r.error.clone(),
                        Reply::NoHelper(_) => Some(NO_HELPER.into()),
                        Reply::Failed(e) => Some(e.clone()),
                    };
                    m.take(seq, r, true, cx);
                    m.busy.remove(&name);
                    if why.is_none() || last {
                        m.waiting.remove(&name);
                    }
                    if let Some(e) = why.filter(|_| last) {
                        cx.emit(Notice::Error(format!("Could not reconnect “{name}”: {e}")));
                    }
                    cx.notify();
                });
            }).detach();
        }
        cx.notify();
    }

    /// WireGuard says nothing until there is something to send, so a new tunnel would look dead until it is used.
    /// One without an answer is asked again too: the network may have come back.
    fn nudge(&self) {
        if cfg!(any(test, feature = "walkthrough")) {
            return;
        }
        for s in self.status.iter().filter(|s| matches!(self.link(&s.name), Link::Connecting | Link::Silent)) {
            if let Some(r) = self.tunnel(&s.name).and_then(|t| Route::of(&s.interface, t).ok()) {
                r.nudge();
            }
        }
    }

    /// One proxy per tunnel that has a port, each pointing at its tunnel's interface or at nothing.
    fn sync_proxies(&mut self, cx: &mut Context<Self>) {
        let want: Vec<(u16, String)> = self.tunnels.iter()
            .filter_map(|t| Some((self.extras.get(&t.name)?.port?, t.name.clone()))).collect();
        self.proxies.retain(|p, _| want.iter().any(|w| w.0 == *p));
        for (port, name) in want {
            if !self.proxies.contains_key(&port) {
                match Proxy::start(port) {
                    Ok(p) => {
                        self.proxies.insert(port, p);
                        self.taken.remove(&port);
                    }
                    Err(e) => {
                        if self.taken.insert(port) {
                            cx.emit(Notice::Error(format!("The proxy of “{name}” is not running: {e:#}")));
                        }
                        continue;
                    }
                }
            }
            let route = self.status_of(&name).filter(|_| !self.closing.contains(&name)).and_then(|s| Route::of(&s.interface, self.tunnel(&name)?).ok());
            self.proxies[&port].set_route(route);
        }
    }

    pub fn find_apps(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let l = cx.background_executor().spawn(async { apps::installed() }).await;
            let _ = this.update(cx, |m, cx| {
                m.installed = l;
                cx.notify();
            });
        }).detach();
    }

    fn change_extra(&mut self, name: &str, f: impl FnOnce(&mut Extra), cx: &mut Context<Self>) {
        if let Err(e) = self.store.change_extra(name, f) {
            cx.emit(Notice::Error(e.to_string()));
        }
        self.reload(cx);
    }

    pub fn proxy_port(&self, name: &str) -> Option<u16> {
        self.extras.get(name).and_then(|e| e.port)
    }

    /// Gives the tunnel its proxy address if it has none yet.
    pub fn enable_proxy(&mut self, name: &str, cx: &mut Context<Self>) {
        if self.proxy_port(name).is_some() {
            return;
        }
        let used: Vec<u16> = self.extras.values().filter_map(|e| e.port).collect();
        match Proxy::start_new(&used) {
            Ok(p) => {
                let port = p.port;
                self.proxies.insert(port, p);
                self.change_extra(name, |e| e.port = Some(port), cx);
            }
            Err(e) => cx.emit(Notice::Error(e.to_string())),
        }
    }

    pub fn add_app(&mut self, name: &str, app: PathBuf, cx: &mut Context<Self>) {
        self.enable_proxy(name, cx);
        self.change_extra(name, |e| if !e.apps.contains(&app) { e.apps.push(app) }, cx);
    }

    pub fn remove_app(&mut self, name: &str, app: &Path, cx: &mut Context<Self>) {
        self.change_extra(name, |e| e.apps.retain(|a| a != app), cx);
    }

    /// Connects the tunnel first when it is off.
    pub fn open_app(&mut self, name: &str, app: &Path, cx: &mut Context<Self>) {
        if self.status_of(name).is_some() {
            return self.launch(name, app, cx);
        }
        if matches!(self.helper, Helper::Missing | Helper::Outdated) {
            cx.emit(Notice::Error(NO_HELPER.into()));
        } else if let Some(r) = self.up_request(name, cx) {
            self.run(name.into(), vec![r], Some(app.into()), cx);
        }
    }

    fn launch(&mut self, name: &str, app: &Path, cx: &mut Context<Self>) {
        let Some(port) = self.proxy_port(name).filter(|p| self.proxies.contains_key(p)) else {
            cx.emit(Notice::Error("The proxy of this tunnel is not running, so nothing was opened.".into()));
            return;
        };
        let Some(info) = self.installed.iter().find(|a| a.path == app).cloned() else {
            cx.emit(Notice::Error(format!("{} is not installed any more, or cannot use a proxy.", apps::name(app))));
            return;
        };
        let (go, profiles) = (self.launcher, self.store.profiles(name));
        cx.spawn(async move |this, cx| {
            let r = cx.background_executor().spawn(async move { go(&info, port, &profiles) }).await;
            let _ = this.update(cx, |_, cx| if let Err(e) = r { cx.emit(Notice::Error(e.to_string())) });
        }).detach();
    }

    pub fn tunnel(&self, name: &str) -> Option<&Tunnel> {
        self.tunnels.iter().find(|t| t.name == name)
    }

    pub fn status_of(&self, name: &str) -> Option<&TunnelStatus> {
        self.status.iter().find(|s| s.name == name)
    }

    /// `quiet`: errors are not shown.
    fn take(&mut self, seq: u64, r: Reply, quiet: bool, cx: &mut Context<Self>) -> bool {
        let mut ok = false;
        let state = |m: &Self| (m.helper, m.status.clone(), m.tunnels.iter().map(|t| m.link(&t.name)).collect::<Vec<_>>());
        let before = state(self);
        match r {
            Reply::Ok(Response { tunnels: status, error, .. }) => {
                ok = error.is_none();
                if let Some(e) = error.filter(|_| !quiet) {
                    cx.emit(Notice::Error(e));
                }
                if seq == self.seq {
                    self.helper = Helper::Ready;
                    self.status = status;
                    let up: HashSet<_> = self.status.iter().map(|s| s.name.clone()).collect();
                    self.exit_ip.retain(|n, _| up.contains(n));
                    for n in up.iter().filter(|n| self.tunnel(n).is_some() && !self.busy.contains(*n)).cloned().collect::<Vec<_>>() {
                        self.remember(&n, true, cx);
                    }
                    self.sync_proxies(cx);
                    self.nudge();
                }
            }
            Reply::NoHelper(h) => {
                if self.helper != h && !self.busy.is_empty() && !quiet {
                    cx.emit(Notice::Error(NO_HELPER.into()));
                }
                self.helper = h;
                self.status.clear();
                self.sync_proxies(cx);
            }
            Reply::Failed(e) => {
                if !self.busy.is_empty() && !quiet {
                    cx.emit(Notice::Error(e));
                }
            }
        }
        if before != state(self) {
            cx.notify();
        }
        ok
    }

    /// Sends requests one after another; stops at the first that fails. `then`: an app to open when all worked.
    fn run(&mut self, name: String, reqs: Vec<Request>, then: Option<PathBuf>, cx: &mut Context<Self>) {
        if !self.busy.insert(name.clone()) {
            return;
        }
        cx.notify();
        cx.spawn(async move |this, cx| {
            let mut ok = true;
            for req in reqs {
                let down = if let Request::Down { name } = &req { Some(name.clone()) } else { None };
                let go = this.update(cx, |m, cx| {
                    if let Some(n) = &down {
                        m.closing.insert(n.clone());
                        m.sync_proxies(cx);
                    }
                    (m.next_seq(), m.backend.clone())
                });
                let Ok((seq, send)) = go else { return };
                let r = cx.background_executor().spawn(async move { send(&req) }).await;
                ok = this.update(cx, |m, cx| {
                    let ok = m.take(seq, r, false, cx);
                    if let Some(n) = &down {
                        if ok {
                            // also when a newer request made this answer too old to be used
                            m.status.retain(|s| s.name != *n);
                        }
                        m.closing.remove(n);
                        m.sync_proxies(cx);
                    }
                    ok
                }).unwrap_or(false);
                if !ok {
                    break;
                }
            }
            let _ = this.update(cx, |m, cx| {
                m.busy.remove(&name);
                if ok {
                    cx.emit(Notice::Done);
                    if let Some(a) = then {
                        m.launch(&name, &a, cx);
                    }
                }
                cx.notify();
            });
        }).detach();
    }

    fn up_request(&self, name: &str, cx: &mut Context<Self>) -> Option<Request> {
        let t = self.tunnel(name)?;
        match t.effective() {
            Ok(config) => Some(Request::Up { name: t.name.clone(), mode: t.mode, config }),
            Err(e) => {
                cx.emit(Notice::Error(e.to_string()));
                None
            }
        }
    }

    pub fn set_connected(&mut self, name: &str, on: bool, cx: &mut Context<Self>) {
        // right after launch the helper has not answered yet: then just try
        if matches!(self.helper, Helper::Missing | Helper::Outdated) {
            cx.emit(Notice::Error(NO_HELPER.into()));
            return;
        }
        let waiting = self.waiting.remove(name);
        if !on {
            self.remember(name, false, cx);
            if waiting && self.status_of(name).is_none() && !self.busy.contains(name) {
                return cx.notify();
            }
        }
        let req = if on { self.up_request(name, cx) } else { Some(Request::Down { name: name.into() }) };
        if let Some(r) = req {
            self.run(name.into(), vec![r], None, cx);
        }
    }

    /// Saves a new or changed tunnel; a connected one reconnects with the new settings.
    pub fn save(&mut self, old: Option<&str>, t: Tunnel, cx: &mut Context<Self>) -> Result<(), String> {
        if old.is_some_and(|o| self.busy.contains(o)) {
            return Err("Wait until the tunnel has finished connecting.".into());
        }
        let name = t.name.clone();
        self.store.save(old, &t).map_err(|e| e.to_string())?;
        self.reload(cx);
        if let Some(o) = old.filter(|o| self.status_of(o).is_some()) {
            let mut reqs = vec![Request::Down { name: o.into() }];
            reqs.extend(self.up_request(&name, cx));
            self.run(name, reqs, None, cx);
        }
        Ok(())
    }

    /// "All traffic", or only what the user lists. Applies at once; a connected tunnel reconnects.
    pub fn use_for_all(&mut self, name: &str, all: bool, cx: &mut Context<Self>) {
        let Some(t) = self.tunnel(name).filter(|t| (t.mode == Mode::Full) != all).cloned() else { return };
        let mode = match all {
            true => Mode::Full,
            false if t.split.is_empty() && t.config.split_nets().is_empty() => Mode::AppsOnly,
            false => Mode::Split,
        };
        if let Err(e) = self.save(Some(name), Tunnel { mode, ..t }, cx) {
            cx.emit(Notice::Error(e));
        }
    }

    /// The addresses that use this VPN: the user's own list, or what the config says.
    pub fn split_list(&self, name: &str) -> Vec<String> {
        match self.tunnel(name) {
            Some(t) if t.mode != Mode::Split => vec![],
            Some(t) if t.split.is_empty() => t.config.split_nets().iter().map(|n| n.to_string()).collect(),
            Some(t) => t.split.clone(),
            None => vec![],
        }
    }

    pub fn add_split(&mut self, name: &str, text: &str, cx: &mut Context<Self>) -> Result<(), String> {
        let t = self.tunnel(name).cloned().ok_or("Choose a VPN.")?;
        let mut split = self.split_list(name);
        let new = split_list(&text.split_whitespace().collect::<Vec<_>>().join(","));
        if new.is_empty() {
            return Err("Type an address, such as 192.168.1.40.".into());
        }
        for a in new {
            let n = parse_route(&a).map_err(|e| e.to_string())?.to_string();
            if !split.contains(&n) {
                split.push(n);
            }
        }
        self.save(Some(name), Tunnel { split, mode: Mode::Split, ..t }, cx)
    }

    pub fn remove_split(&mut self, name: &str, net: &str, cx: &mut Context<Self>) {
        let Some(t) = self.tunnel(name).cloned() else { return };
        let mut split = self.split_list(name);
        split.retain(|n| n != net);
        // an empty list in `Split` means "what the config says", which would bring the addresses back
        let mode = if split.is_empty() { Mode::AppsOnly } else { Mode::Split };
        if let Err(e) = self.save(Some(name), Tunnel { split, mode, ..t }, cx) {
            cx.emit(Notice::Error(e));
        }
    }

    pub fn delete(&mut self, name: &str, cx: &mut Context<Self>) {
        if self.status_of(name).is_some() || self.busy.contains(name) {
            cx.emit(Notice::Error("Disconnect the tunnel before deleting it.".into()));
            return;
        }
        self.waiting.remove(name);
        if let Err(e) = self.store.delete(name) {
            cx.emit(Notice::Error(e.to_string()));
        }
        self.reload(cx);
    }

    /// Returns the first tunnel added.
    pub fn import(&mut self, paths: &[PathBuf], cx: &mut Context<Self>) -> Option<String> {
        let (added, bad) = self.store.import(paths);
        self.reload(cx);
        match added.len() {
            0 => {}
            1 => cx.emit(Notice::Info(format!("Added “{}”", added[0]))),
            n => cx.emit(Notice::Info(format!("Added {n} tunnels"))),
        }
        for b in bad {
            cx.emit(Notice::Error(format!("Not imported — {b}")));
        }
        added.into_iter().next()
    }

    pub fn check_exit_ip(&mut self, name: &str, cx: &mut Context<Self>) {
        let Some(iface) = self.status_of(name).map(|s| s.interface.clone()) else { return };
        let name = name.to_string();
        self.exit_ip.insert(name.clone(), "Checking…".into());
        cx.notify();
        cx.spawn(async move |this, cx| {
            let r = cx.background_executor().spawn(async move { client::exit_ip(&iface) }).await;
            let _ = this.update(cx, |m, cx| {
                if m.status_of(&name).is_some() {
                    m.exit_ip.insert(name, r.unwrap_or_else(|e| format!("Failed: {e}")));
                    cx.notify();
                }
            });
        }).detach();
    }

    pub fn install_helper(&mut self, cx: &mut Context<Self>) {
        self.admin(install::install, "Helper installed", cx);
    }

    pub fn remove_helper(&mut self, cx: &mut Context<Self>) {
        if !self.status.is_empty() || !self.busy.is_empty() {
            cx.emit(Notice::Error("Disconnect all tunnels before removing the helper.".into()));
            return;
        }
        self.admin(install::uninstall, "Helper removed", cx);
    }

    fn admin(&mut self, f: fn() -> anyhow::Result<bool>, done: &'static str, cx: &mut Context<Self>) {
        if std::mem::replace(&mut self.installing, true) {
            return;
        }
        cx.notify();
        cx.spawn(async move |this, cx| {
            let r = cx.background_spawn(async move { f() }).await;
            let _ = this.update(cx, |m, cx| {
                m.installing = false;
                match r {
                    Ok(true) => cx.emit(Notice::Info(done.into())),
                    Ok(false) => {}
                    Err(e) => cx.emit(Notice::Error(e.to_string())),
                }
                cx.notify();
            });
        }).detach();
    }
}
