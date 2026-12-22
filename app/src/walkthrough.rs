//! Uses the whole window the way a person does, against a stand-in for the root helper.
//! Tests click and type; `--features walkthrough` draws pictures of the screens instead.

use crate::client::{Helper, Reply};
use crate::model::Backend;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tunnel_core::store::{Store, Tunnel};
use tunnel_core::{generate_private_key, public_key, Config, Mode, Peer, PeerStatus, Request, Response, TunnelStatus, PROTOCOL};

#[derive(Default)]
struct Fake {
    installed: bool,
    up: Vec<TunnelStatus>,
    /// "up Office", "down Office" ... in the order they arrived
    log: Vec<String>,
    /// what the last tunnel was told to carry in Split
    nets: Vec<String>,
    fail_next: Option<String>,
    silent_server: bool,
    /// no network: connecting fails
    offline: bool,
}

fn fake(installed: bool) -> (Arc<Mutex<Fake>>, Backend) {
    let f = Arc::new(Mutex::new(Fake { installed, ..Default::default() }));
    let g = f.clone();
    let backend: Backend = Arc::new(move |r: &Request| {
        let mut f = g.lock().unwrap();
        if !f.installed {
            return Reply::NoHelper(Helper::Missing);
        }
        let mut error = None;
        match r {
            Request::Status => {}
            Request::Up { name, mode, config } => {
                f.log.push(format!("up {name} {mode:?}"));
                f.nets = config.split_nets().iter().map(|n| n.to_string()).collect();
                error = f.fail_next.take().or(f.offline.then(|| "no network".into()));
                if error.is_none() {
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                    let since = if f.silent_server { now } else { now - 4000 };
                    let peer = PeerStatus { latest_handshake: if f.silent_server { 0 } else { now - 12 }, rx: if f.silent_server { 0 } else { 48_200_000 }, tx: if f.silent_server { 0 } else { 3_100_000 }, ..Default::default() };
                    f.up.push(TunnelStatus { name: name.clone(), interface: "utun9".into(), mode: *mode, since, peers: vec![peer] });
                }
            }
            Request::Down { name } => {
                f.log.push(format!("down {name}"));
                f.up.retain(|t| t.name != *name);
            }
        }
        Reply::Ok(Response { protocol: PROTOCOL, error, tunnels: f.up.clone() })
    });
    (f, backend)
}

fn sample(name: &str, mode: Mode) -> Tunnel {
    Tunnel { name: name.into(), mode, config: Config {
        private_key: generate_private_key(), addresses: vec!["10.8.0.2/24".into()], dns: vec!["1.1.1.1".into()],
        peers: vec![Peer { public_key: public_key(&generate_private_key()).unwrap(), endpoint: Some("192.0.2.1:51820".into()),
                           allowed_ips: vec!["10.8.0.0/16".into()], keepalive: Some(25), ..Default::default() }],
        ..Default::default()
    }, split: vec![] }
}

fn some_apps() -> Vec<crate::apps::AppInfo> {
    use crate::apps::{AppInfo, Kind};
    let app = |p: &str, kind| AppInfo { path: p.into(), kind, icon: crate::apps::icon(std::path::Path::new(p)) };
    vec![app("/Applications/Google Chrome.app", Kind::Browser), app("/System/Applications/Notes.app", Kind::Electron)]
}

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        let d = std::env::temp_dir().join(format!("tunnel-app-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        Folder(d)
    }
    fn store(&self, tunnels: &[Tunnel]) -> Store {
        let s = Store::open(self.0.join("store")).unwrap();
        for t in tunnels {
            s.save(None, t).unwrap();
        }
        s
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    // no `gpui::*` here: it holds a macro called `test` that would replace Rust's own
    use super::{fake, sample, some_apps, Fake, Folder};
    use crate::{model::Model, window::{MainView, Page}};
    use gpui::{point, px, size, AppContext as _, Bounds, Entity, Modifiers, Pixels, TestAppContext, VisualTestContext};
    use gpui_component::{Root, WindowExt as _};
    use std::sync::{Arc, Mutex};
    use tunnel_core::store::{Store, Tunnel};
    use tunnel_core::{generate_private_key, public_key, Mode};
    use std::io::Write as _;

    struct App<'a> {
        cx: &'a mut VisualTestContext,
        model: Entity<Model>,
        view: Entity<MainView>,
        helper: Arc<Mutex<Fake>>,
        dir: Folder,
    }

    fn open<'a>(cx: &'a mut TestAppContext, name: &str, installed: bool, tunnels: &[Tunnel]) -> App<'a> {
        let dir = Folder::new(name);
        let store = dir.store(tunnels);
        let (helper, backend) = fake(installed);
        cx.update(|cx| {
            gpui_component::init(cx);
            // things stand still where they are clicked
            cx.set_reduce_motion(true);
        });
        let model = cx.new(|cx| Model::new(store, backend, cx));
        let (m, slot) = (model.clone(), std::rc::Rc::new(std::cell::RefCell::new(None)));
        let s = slot.clone();
        let (_, cx) = cx.add_window_view(move |window, cx| {
            let v = cx.new(|cx| MainView::new(m, window, cx));
            *s.borrow_mut() = Some(v.clone());
            Root::new(v, window, cx)
        });
        // tall enough that nothing has to be scrolled to
        cx.simulate_resize(size(px(1000.), px(2400.)));
        cx.run_until_parked();
        let view = slot.borrow_mut().take().unwrap();
        App { cx, model, view, helper, dir }
    }

    impl App<'_> {
        fn bounds(&mut self, what: &str) -> Option<Bounds<Pixels>> {
            self.cx.update(|window, cx| window.draw(cx).clear(cx));
            self.cx.debug_bounds(Box::leak(what.to_string().into_boxed_str()))
        }
        #[track_caller]
        fn click(&mut self, what: &str) {
            let b = self.bounds(what).unwrap_or_else(|| panic!("{what} is not on screen"));
            self.cx.simulate_click(b.center(), Modifiers::default());
            self.cx.run_until_parked();
        }
        #[track_caller]
        fn fill(&mut self, field: &str, text: &str) {
            self.click(&format!("field-{field}"));
            self.cx.simulate_keystrokes(if cfg!(target_os = "macos") { "cmd-a backspace" } else { "ctrl-a backspace" });
            self.cx.simulate_input(text);
            self.cx.run_until_parked();
        }
        fn shows(&mut self, what: &str) -> bool {
            self.bounds(what).is_some()
        }
        fn log(&self) -> Vec<String> {
            std::mem::take(&mut self.helper.lock().unwrap().log)
        }
        fn notices(&mut self) -> usize {
            self.cx.update(|w, cx| w.notifications(cx).len())
        }
        fn error(&self) -> Option<String> {
            self.view.read_with(self.cx, |v, _| v.error.clone())
        }
        fn selected(&self) -> Option<String> {
            self.view.read_with(self.cx, |v, _| if let Page::Vpn(n) = &v.page { Some(n.clone()) } else { None })
        }
        fn settings(&mut self) {
            let b = self.bounds("tabs").unwrap();
            self.cx.simulate_click(point(b.right() - px(20.), b.center().y), Modifiers::default());
            self.cx.run_until_parked();
            assert!(self.view.read_with(self.cx, |v, _| v.settings));
        }
        fn saved(&self) -> Vec<Tunnel> {
            Store::open(self.dir.0.join("store")).unwrap().list().unwrap().0
        }
        fn connected(&self) -> Vec<String> {
            self.model.read_with(self.cx, |m, _| m.status.iter().map(|s| s.name.clone()).collect())
        }
    }

    #[gpui::test]
    fn create_a_tunnel_by_hand(cx: &mut TestAppContext) {
        let mut a = open(cx, "create", false, &[]);
        assert!(a.shows("install"), "asks for the helper");
        a.click("new");
        a.click("save");
        assert!(a.error().is_some(), "an empty form is refused");
        assert!(a.saved().is_empty());
        a.fill("Name", "Home lab");
        a.fill("Address", "10.9.0.2/32");
        a.fill("Server address", "vpn.example.com:51820");
        assert!(!a.shows("field-MTU"), "rare fields are folded away");
        a.click("advanced");
        a.fill("MTU", "abc");
        a.click("save");
        assert_eq!(a.error().as_deref(), Some("MTU must be a number up to 65535"));
        a.fill("MTU", "1380");
        a.click("save");
        assert!(a.error().unwrap().contains("Server key"));
        let key = public_key(&generate_private_key()).unwrap();
        a.fill("Server key", &key);
        a.click("save");
        assert_eq!(a.error(), None);
        let t = &a.saved()[0];
        assert_eq!((t.name.as_str(), t.mode, t.config.mtu), ("Home lab", Mode::AppsOnly, Some(1380)));
        assert_eq!(t.config.peers[0].public_key, key);
        assert_eq!(a.selected().as_deref(), Some("Home lab"));
        assert!(!a.shows("save") && !a.shows("row-draft"), "nothing left to save");
    }

    #[gpui::test]
    fn connect_and_disconnect(cx: &mut TestAppContext) {
        let mut a = open(cx, "connect", false, &[sample("Office", Mode::Split), sample("Travel", Mode::Full)]);
        a.click("side-Office");
        assert_eq!(a.notices(), 1, "says that the helper is missing");
        assert!(a.connected().is_empty());
        a.helper.lock().unwrap().installed = true;
        a.cx.executor().advance_clock(std::time::Duration::from_secs(3));
        a.cx.run_until_parked();
        assert!(!a.shows("install"), "notices the new helper by itself");
        a.click("side-Travel");
        a.click("side-Office");
        assert_eq!(a.log(), ["up Travel Full", "up Office Split"]);
        assert_eq!(a.connected(), ["Travel", "Office"]);
        a.click("row-Travel");
        a.click("main-switch");
        assert_eq!(a.log(), ["down Travel"]);
        assert_eq!(a.connected(), ["Office"]);
        let before = a.notices();
        a.helper.lock().unwrap().fail_next = Some("cannot find the server".into());
        a.click("main-switch");
        assert_eq!(a.notices(), before + 1, "a failure is shown");
        assert_eq!(a.connected(), ["Office"]);
        a.click("main-switch");
        assert_eq!(a.connected(), ["Office", "Travel"], "and can be tried again");
        a.cx.executor().advance_clock(std::time::Duration::from_secs(1));
        a.cx.run_until_parked();
        assert_eq!(a.notices(), 0, "the old error is gone once it works");
    }

    #[gpui::test]
    fn states_of_a_connection(cx: &mut TestAppContext) {
        use crate::model::Link;
        let mut a = open(cx, "states", true, &[sample("Office", Mode::AppsOnly)]);
        let link = |a: &App| a.model.read_with(a.cx, |m, _| m.link("Office"));
        assert_eq!(link(&a), Link::Off);
        a.helper.lock().unwrap().silent_server = true;
        a.click("main-switch");
        assert_eq!(link(&a), Link::Connecting, "up, but nobody has answered");
        a.helper.lock().unwrap().up[0].since -= 60;
        a.cx.executor().advance_clock(std::time::Duration::from_secs(3));
        a.cx.run_until_parked();
        assert_eq!(link(&a), Link::Silent, "says so instead of connecting forever");
        a.helper.lock().unwrap().up[0].peers[0].rx = 92;
        a.cx.executor().advance_clock(std::time::Duration::from_secs(3));
        a.cx.run_until_parked();
        assert_eq!(link(&a), Link::On, "a late answer counts");
        a.click("main-switch");
        assert_eq!(link(&a), Link::Off);
    }

    /// The app after a restart of the Mac: same folder, nothing connected.
    fn restart(cx: &mut TestAppContext, dir: &Folder, offline: bool) -> (Entity<Model>, Arc<Mutex<Fake>>, std::rc::Rc<std::cell::Cell<usize>>) {
        let (helper, backend) = fake(true);
        helper.lock().unwrap().offline = offline;
        let store = Store::open(dir.0.join("store")).unwrap();
        let model = cx.new(|cx| Model::new(store, backend, cx));
        let errors = std::rc::Rc::new(std::cell::Cell::new(0));
        let n = errors.clone();
        cx.update(|cx| cx.subscribe(&model, move |_, e: &crate::model::Notice, _| {
            if matches!(e, crate::model::Notice::Error(_)) {
                n.set(n.get() + 1);
            }
        }).detach());
        cx.run_until_parked();
        (model, helper, errors)
    }

    fn wait(cx: &mut TestAppContext, seconds: u64) {
        for _ in 0..seconds {
            cx.executor().advance_clock(std::time::Duration::from_secs(1));
            cx.run_until_parked();
        }
    }

    #[gpui::test]
    fn reconnects_after_a_restart(cx: &mut TestAppContext) {
        let dir = Folder::new("restart");
        dir.store(&[sample("Office", Mode::Split), sample("Travel", Mode::AppsOnly)]);
        let names = |h: &Arc<Mutex<Fake>>| h.lock().unwrap().up.iter().map(|t| t.name.clone()).collect::<Vec<_>>();
        let (m, h, _) = restart(cx, &dir, false);
        assert!(names(&h).is_empty(), "nothing was on");
        for n in ["Office", "Travel"] {
            m.update(cx, |m, cx| m.set_connected(n, true, cx));
            wait(cx, 3);
        }
        m.update(cx, |m, cx| m.set_connected("Travel", false, cx));
        wait(cx, 6);

        // the network comes up a while after the login
        let (m, h, errors) = restart(cx, &dir, true);
        wait(cx, 25);
        assert!(m.read_with(cx, |m, _| m.is_waiting("Office") && m.is_on("Office") && !m.is_on("Travel")));
        let tries = h.lock().unwrap().log.len();
        assert!((2..=4).contains(&tries), "patient, not hammering: {tries}");
        h.lock().unwrap().offline = false;
        wait(cx, 12);
        assert_eq!((names(&h), errors.get()), (vec!["Office".to_string()], 0), "only what was on, without complaints");
        assert!(m.read_with(cx, |m, _| !m.is_waiting("Office")));

        // switched off while it waits: stays off, also next time
        let (m, h, _) = restart(cx, &dir, true);
        m.update(cx, |m, cx| m.set_connected("Office", false, cx));
        h.lock().unwrap().offline = false;
        wait(cx, 30);
        assert!(names(&h).is_empty());
        let (_, h, _) = restart(cx, &dir, false);
        wait(cx, 30);
        assert!(names(&h).is_empty());
    }

    #[gpui::test]
    fn gives_up_reconnecting_in_the_end(cx: &mut TestAppContext) {
        let dir = Folder::new("give-up");
        dir.store(&[sample("Office", Mode::Split)]).change_extra("Office", |e| e.on = true).unwrap();
        let (m, h, errors) = restart(cx, &dir, true);
        wait(cx, 400);
        assert_eq!((errors.get(), h.lock().unwrap().log.len()), (1, 30), "says so once");
        assert!(m.read_with(cx, |m, _| !m.is_on("Office")));
        let (_, h, _) = restart(cx, &dir, false);
        assert_eq!(h.lock().unwrap().up.len(), 1, "but tries again at the next start");
    }

    #[gpui::test]
    fn switch_right_after_launch(cx: &mut TestAppContext) {
        for (installed, connected) in [(true, 1), (false, 0)] {
            let dir = Folder::new(if installed { "early-1" } else { "early-0" });
            let (_, backend) = fake(installed);
            let store = dir.store(&[sample("Office", Mode::Split)]);
            let model = cx.new(|cx| Model::new(store, backend, cx));
            let errors = std::rc::Rc::new(std::cell::Cell::new(0));
            let n = errors.clone();
            let _sub = cx.update(|cx| cx.subscribe(&model, move |_, e: &crate::model::Notice, _| {
                if matches!(e, crate::model::Notice::Error(_)) {
                    n.set(n.get() + 1);
                }
            }));
            // before the helper has answered for the first time
            model.update(cx, |m, cx| m.set_connected("Office", true, cx));
            cx.run_until_parked();
            assert_eq!(model.read_with(cx, |m, _| m.status.len()), connected);
            assert_eq!(errors.get(), 1 - connected);
        }
    }

    #[gpui::test]
    fn edit_rename_discard(cx: &mut TestAppContext) {
        let mut a = open(cx, "edit", true, &[sample("Office", Mode::Split), sample("Travel", Mode::Full)]);
        assert!(!a.shows("save"), "nothing changed yet");
        a.settings();
        a.fill("DNS servers", "9.9.9.9");
        assert!(a.shows("save"));
        a.click("row-Travel");
        assert!(!a.shows("save"));
        a.click("row-Office");
        assert!(a.shows("save"), "the edit is still there");
        a.click("discard");
        assert!(!a.shows("save"));
        assert_eq!(a.saved()[0].config.dns, ["1.1.1.1"]);

        a.click("side-Office");
        a.log();
        a.settings();
        a.fill("Name", "Travel");
        a.click("save");
        assert!(a.error().unwrap().contains("already exists"));
        a.fill("Name", "HQ");
        a.click("save");
        assert_eq!(a.error(), None);
        assert_eq!(a.log(), ["down Office", "up HQ Split"], "a connected tunnel reconnects under its new name");
        assert_eq!(a.connected(), ["HQ"]);
        assert_eq!(a.selected().as_deref(), Some("HQ"));

        a.click("advanced");
        a.click("add-peer");
        assert!(a.shows("remove-peer-1"));
        a.click("remove-peer-1");
        assert!(!a.shows("save"), "back to what is saved");
        let old = a.saved()[0].config.private_key.clone();
        a.click("generate");
        a.click("save");
        assert_ne!(a.saved()[0].config.private_key, old);
    }

    #[gpui::test]
    fn split_networks(cx: &mut TestAppContext) {
        let mut warp = sample("Warp", Mode::Full);
        warp.config.peers[0].allowed_ips = vec!["0.0.0.0/0".into()];
        let mut a = open(cx, "split", true, &[warp]);
        let error = |a: &App| a.view.read_with(a.cx, |v, _| v.net_error.clone());
        assert!(!a.shows("add-address") && !a.shows("add-app"), "nothing to list with All traffic");
        a.click("mode-1");
        assert_eq!(a.saved()[0].mode, Mode::AppsOnly, "a choice applies at once");
        assert!(a.shows("list-empty"), "says that nothing uses it");
        a.click("add-address");
        a.fill("net", "example.com");
        a.click("add-net");
        assert!(error(&a).unwrap().contains("not an address"));
        a.fill("net", "10.0.0.0/8 192.168.1.40");
        a.click("add-net");
        assert_eq!(error(&a), None);
        assert!(!a.shows("list-empty") && !a.shows("field-net"));
        assert_eq!(a.saved()[0].mode, Mode::Split);
        assert_eq!(a.saved()[0].split, ["10.0.0.0/8", "192.168.1.40/32"]);
        assert_eq!(a.saved()[0].config.peers[0].allowed_ips, ["0.0.0.0/0"], "the imported config stays as it was");
        a.click("side-Warp");
        assert_eq!(a.helper.lock().unwrap().nets, ["10.0.0.0/8", "192.168.1.40/32"]);
        a.log();
        a.click("remove-net-0");
        assert_eq!(a.log(), ["down Warp", "up Warp Split"]);
        assert_eq!(a.helper.lock().unwrap().nets, ["192.168.1.40/32"]);
        a.click("mode-0");
        a.click("mode-1");
        assert_eq!(a.log(), ["down Warp", "up Warp Full", "down Warp", "up Warp Split"], "the list is kept meanwhile");
        a.click("remove-net-0");
        assert_eq!(a.log(), ["down Warp", "up Warp AppsOnly"]);
        assert!(a.shows("list-empty"));
    }

    #[gpui::test]
    fn removed_addresses_stay_away(cx: &mut TestAppContext) {
        let mut a = open(cx, "last", true, &[sample("Office", Mode::Split)]);
        a.click("remove-net-0");
        assert!(a.shows("list-empty") && !a.shows("remove-net-0"), "the config's own network does not come back");
        a.click("add-address");
        a.fill("net", "10.8.1.1");
        a.click("add-net");
        assert_eq!((a.saved()[0].mode, a.saved()[0].split.clone()), (Mode::Split, vec!["10.8.1.1/32".to_string()]));
    }

    static OPENED: Mutex<Vec<(String, u16)>> = Mutex::new(vec![]);

    #[gpui::test]
    fn apps_and_proxy(cx: &mut TestAppContext) {
        let mut a = open(cx, "apps", true, &[sample("Office", Mode::AppsOnly), sample("Travel", Mode::AppsOnly)]);
        a.model.update(a.cx, |m, cx| {
            m.installed = some_apps();
            m.launcher = |app, port, _| {
                if app.kind == crate::apps::Kind::Electron {
                    anyhow::bail!("already open");
                }
                OPENED.lock().unwrap().push((crate::apps::name(&app.path), port));
                Ok(())
            };
            cx.notify();
        });
        a.click("proxy-on");
        let port = |a: &App, n: &str| a.model.read_with(a.cx, |m, _| m.proxy_port(n));
        let p = port(&a, "Office").unwrap();
        assert!(std::net::TcpStream::connect(("127.0.0.1", p)).is_ok(), "listening");
        a.click("add-app");
        a.click("pick-0");
        assert!(!a.shows("pick-0"));
        a.log();
        a.click("open-app-0");
        assert_eq!(a.log(), ["up Office AppsOnly"], "connects first");
        assert_eq!(*OPENED.lock().unwrap(), [("Google Chrome".to_string(), p)]);
        a.click("add-app");
        a.click("pick-0");
        a.click("open-app-1");
        assert_eq!(a.notices(), 1, "says why it was not opened");
        a.click("remove-app-1");
        assert!(!a.shows("open-app-1"));
        a.settings();
        a.fill("Name", "HQ");
        a.click("save");
        assert_eq!(port(&a, "HQ"), Some(p), "the address survives a rename");
        a.click("row-Travel");
        a.click("proxy-on");
        assert_ne!(port(&a, "Travel"), Some(p));
    }

    #[gpui::test]
    fn delete(cx: &mut TestAppContext) {
        let mut a = open(cx, "delete", true, &[sample("Office", Mode::Split), sample("Travel", Mode::Full)]);
        a.settings();
        a.click("side-Office");
        a.click("delete");
        a.cx.simulate_prompt_answer("Delete");
        a.cx.run_until_parked();
        assert_eq!(a.saved().len(), 2, "not while it is connected");
        a.click("side-Office");
        a.click("delete");
        a.cx.simulate_prompt_answer("Cancel");
        a.cx.run_until_parked();
        assert_eq!(a.saved().len(), 2);
        a.click("delete");
        a.cx.simulate_prompt_answer("Delete");
        a.cx.run_until_parked();
        assert_eq!(a.saved().len(), 1);
        assert_eq!(a.selected().as_deref(), Some("Travel"));
        a.settings();
        a.click("delete");
        a.cx.simulate_prompt_answer("Delete");
        a.cx.run_until_parked();
        assert!(a.saved().is_empty() && !a.shows("main-switch"));
    }

    #[gpui::test]
    fn import(cx: &mut TestAppContext) {
        let mut a = open(cx, "import", true, &[sample("Office", Mode::Split)]);
        let file = a.dir.0.join("export.zip");
        let mut z = zip::ZipWriter::new(std::fs::File::create(&file).unwrap());
        for (n, t) in [("Office.conf", sample("x", Mode::Split).config.to_text()), ("bad.conf", "nonsense".into())] {
            z.start_file(n, zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(t.as_bytes()).unwrap();
        }
        z.finish().unwrap();
        a.click("add-vpn");
        a.click("import");
        a.cx.simulate_path_prompt_response(|_| None);
        a.cx.run_until_parked();
        assert_eq!((a.saved().len(), a.notices()), (1, 0), "cancelled");
        a.click("import");
        a.cx.simulate_path_prompt_response(|_| Some(vec![file]));
        a.cx.run_until_parked();
        assert_eq!(a.saved().iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["Office", "Office 2"]);
        assert_eq!(a.selected().as_deref(), Some("Office 2"));
        assert_eq!(a.notices(), 2, "one added, one refused");
    }
}

/// Real rendering, in windows outside the visible screen.
#[cfg(feature = "walkthrough")]
pub fn pictures() {
    use crate::{model::Model, window::{MainView, Page}};
    use gpui::{px, size, AppContext as _, VisualTestAppContext};
    use gpui_component::Root;
    let out = PathBuf::from(std::env::args().nth(1).expect("usage: tunnel-app <folder for the pictures>"));
    std::fs::create_dir_all(&out).unwrap();
    // the menu bar icon, one state after another, enlarged on white
    let film = crate::tray::film();
    let mut strip = image::RgbaImage::from_pixel(film.len() as u32 * 40, 40, image::Rgba([255; 4]));
    for (i, f) in film.iter().enumerate() {
        for (n, p) in f.chunks(4).enumerate() {
            let v = 255 - p[3];
            strip.put_pixel(i as u32 * 40 + 2 + n as u32 % 36, 2 + n as u32 / 36, image::Rgba([v, v, v, 255]));
        }
    }
    strip.save(out.join("tray.png")).unwrap();
    for (i, dark) in [(1, true), (2, false)] {
        let dir = Folder::new(&format!("pictures-{i}"));
        let store = dir.store(&[sample("Office", Mode::Split), sample("Travel", Mode::Full), sample("Streaming box in the living room", Mode::AppsOnly)]);
        let (helper, backend) = fake(true);
        let mut cx = VisualTestAppContext::with_asset_source(gpui_platform::current_platform(false), Arc::new(crate::look::Icons));
        cx.update(|cx| {
            gpui_component::init(cx);
            gpui_component::Theme::change(if dark { gpui_component::ThemeMode::Dark } else { gpui_component::ThemeMode::Light }, None, cx);
            crate::look::colors(cx);
        });
        let model = cx.update(|cx| cx.new(|cx| Model::new(store, backend, cx)));
        let mut view = None;
        let window = cx.open_offscreen_window(size(px(920.), px(if dark { 1000. } else { 720. })), |window, cx| {
            let v = cx.new(|cx| MainView::new(model.clone(), window, cx));
            view = Some(v.clone());
            cx.new(|cx| Root::new(v, window, cx))
        }).unwrap();
        let view = view.unwrap();
        // opening a window follows the Mac's own setting; both looks are wanted here
        cx.run_until_parked();
        cx.update(|cx| {
            gpui_component::Theme::change(if dark { gpui_component::ThemeMode::Dark } else { gpui_component::ThemeMode::Light }, None, cx);
            crate::look::colors(cx);
        });
        let shot = |cx: &mut VisualTestAppContext, name: &str| {
            cx.run_until_parked();
            cx.advance_clock(std::time::Duration::from_millis(600));
            cx.run_until_parked();
            // animations run on the real clock: start them, wait, then draw their end
            let _ = cx.capture_screenshot(window.into());
            std::thread::sleep(std::time::Duration::from_millis(400));
            let _ = cx.update_window(window.into(), |_, w, _| w.refresh());
            cx.run_until_parked();
            let img = cx.capture_screenshot(window.into()).unwrap();
            img.save(out.join(format!("{name}-{}.png", if dark { "dark" } else { "light" }))).unwrap();
        };
        cx.update(|cx| model.update(cx, |m, cx| {
            // more than are added, so that the picker has something to show
            m.installed = some_apps();
            for n in ["Mail", "Clock", "Maps", "Image Capture", "Font Book"] {
                let path = PathBuf::from(format!("/System/Applications/{n}.app"));
                m.installed.push(crate::apps::AppInfo { icon: crate::apps::icon(&path), path, kind: crate::apps::Kind::Electron });
            }
            m.add_app("Office", some_apps()[0].path.clone(), cx);
            m.add_app("Office", some_apps()[1].path.clone(), cx);
            m.set_connected("Office", true, cx)
        }));
        shot(&mut cx, "1-connected");
        cx.update(|cx| view.update(cx, |v, cx| {
            v.picking = true;
            cx.notify();
        }));
        shot(&mut cx, "4-picker");
        cx.update(|cx| view.update(cx, |v, cx| {
            v.picking = false;
            v.settings = true;
            cx.notify();
        }));
        shot(&mut cx, "6-settings");
        cx.update(|cx| view.update(cx, |v, cx| v.go(Page::Add, cx)));
        shot(&mut cx, "7-add");
        helper.lock().unwrap().silent_server = true;
        cx.update(|cx| {
            model.update(cx, |m, cx| m.set_connected("Travel", true, cx));
            view.update(cx, |v, cx| v.go(Page::Vpn("Travel".into()), cx));
        });
        shot(&mut cx, "2-connecting");
        cx.update_window(window.into(), |_, w, cx| view.update(cx, |v, cx| {
            v.new_tunnel(w, cx);
            v.save(cx);
        })).unwrap();
        helper.lock().unwrap().fail_next = Some("cannot find the server vpn.example.com".into());
        cx.update(|cx| model.update(cx, |m, cx| m.set_connected("Streaming box in the living room", true, cx)));
        shot(&mut cx, "3-new-with-errors");
    }
}
