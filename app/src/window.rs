//! Main window: the list of VPNs on the left, one page on the right (`pages.rs`).

use crate::client::Helper;
use crate::form::{tag, Form};
use crate::look::{self, icon, note};
use crate::model::{Link, Model, Notice};
use gpui::{prelude::*, *};
use gpui_component::{
    button::{Button, ButtonVariants as _}, input::InputState, notification::Notification, scroll::ScrollableElement as _,
    switch::Switch, ActiveTheme as _, Disableable as _, Sizable as _, WindowExt as _,
};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use tunnel_core::{generate_private_key, store::Tunnel, Config, Mode, Peer, TunnelStatus};

#[derive(Clone, Debug, PartialEq)]
pub enum Page {
    Vpn(String),
    /// how to add one: a file, or by hand
    Add,
    /// a new VPN that is not saved yet
    Draft,
}

pub struct MainView {
    pub(crate) model: Entity<Model>,
    pub(crate) page: Page,
    /// the Settings tab of a VPN, instead of its overview
    pub(crate) settings: bool,
    pub(crate) draft: Option<Entity<Form>>,
    /// Unsaved edits stay while another page is looked at.
    pub(crate) editors: HashMap<String, Entity<Form>>,
    pub(crate) error: Option<String>,
    /// the list of apps to add is open
    pub(crate) picking: bool,
    /// the field for an address to add is open
    pub(crate) typing: bool,
    /// text fields of the overview
    pub(crate) net: Entity<InputState>,
    pub(crate) net_error: Option<String>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn ago(t: u64) -> String {
    match now().saturating_sub(t) {
        s @ 0..60 => format!("{s} s"),
        s @ 60..3600 => format!("{} min", s / 60),
        s @ 3600..86400 => format!("{} h {} min", s / 3600, s % 3600 / 60),
        s => format!("{} days", s / 86400),
    }
}

pub fn bytes(n: u64) -> String {
    let (mut v, mut u) = (n as f64, 0);
    while v >= 1000. && u < 4 {
        v /= 1000.;
        u += 1;
    }
    let unit = ["B", "kB", "MB", "GB", "TB"][u];
    if u == 0 { format!("{n} B") } else { format!("{v:.1} {unit}") }
}

/// The latest handshake with any server; None = none, or the engine dropped it after 3 minutes without use.
pub fn state_text(s: &TunnelStatus, l: Link) -> String {
    match l {
        Link::Silent => "No answer from the server. Check your internet connection, or try again later.".into(),
        Link::Connecting | Link::Off => "Connecting…".into(),
        Link::On if s.peers.iter().all(|p| p.latest_handshake == 0) => "Connected, idle. Wakes up when used.".into(),
        Link::On => format!("Connected for {}", ago(s.since)),
    }
}

impl MainView {
    pub fn new(model: Entity<Model>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        cx.observe(&model, |_, _, cx| cx.notify()).detach();
        cx.subscribe_in(&model, window, |_, _, n: &Notice, window, cx| {
            let n = match n {
                Notice::Done => return window.clear_notifications(cx),
                Notice::Info(m) => Notification::success(m.clone()),
                Notice::Error(m) => Notification::error(m.clone()).autohide(false),
            };
            window.push_notification(n, cx);
        }).detach();
        cx.observe_window_appearance(window, |_, window, cx| look::apply(window, cx)).detach();
        let hint = |t: &'static str, window: &mut Window, cx: &mut Context<Self>| cx.new(|cx| InputState::new(window, cx).placeholder(t));
        let mut v = MainView {
            page: Page::Add, settings: false, draft: None, editors: HashMap::new(), error: None, picking: false, typing: false,
            net: hint("192.168.1.40 or 10.0.0.0/8", window, cx), net_error: None,
            model,
        };
        v.first(cx);
        v
    }

    /// The first VPN, or how to add one.
    fn first(&mut self, cx: &mut Context<Self>) {
        let p = self.model.read(cx).tunnels.first().map_or(Page::Add, |t| Page::Vpn(t.name.clone()));
        self.go(p, cx);
    }

    pub(crate) fn go(&mut self, page: Page, cx: &mut Context<Self>) {
        if page != self.page {
            self.settings = false;
        }
        self.page = page;
        self.error = None;
        self.net_error = None;
        self.picking = false;
        self.typing = false;
        cx.notify();
    }

    pub(crate) fn new_tunnel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.draft.is_none() {
            let peer = Peer { allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()], keepalive: Some(25), ..Default::default() };
            let c = Config { private_key: generate_private_key(), peers: vec![peer], ..Default::default() };
            self.draft = Some(self.editor("", &c, window, cx));
        }
        self.go(Page::Draft, cx);
    }

    fn editor(&self, name: &str, c: &Config, window: &mut Window, cx: &mut Context<Self>) -> Entity<Form> {
        let form = cx.new(|cx| Form::new(name, c, window, cx));
        cx.observe(&form, |_, _, cx| cx.notify()).detach();
        form
    }

    pub(crate) fn import(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions { files: true, directories: false, multiple: true, prompt: Some("Import".into()) });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                let _ = this.update(cx, |v, cx| {
                    if let Some(first) = v.model.update(cx, |m, cx| m.import(&paths, cx)) {
                        v.go(Page::Vpn(first), cx);
                    }
                });
            }
        }).detach();
    }

    pub(crate) fn save(&mut self, cx: &mut Context<Self>) {
        let old = match &self.page {
            Page::Vpn(n) => self.model.read(cx).tunnel(n).cloned(),
            _ => None,
        };
        let Some(form) = old.as_ref().map_or(self.draft.as_ref(), |t| self.editors.get(&t.name)) else { return };
        let r = form.read(cx).read(cx).and_then(|(name, config)| {
            // a new VPN never takes all traffic by itself
            let (mode, split) = old.as_ref().map_or((if config.split_nets().is_empty() { Mode::AppsOnly } else { Mode::Split }, vec![]), |t| (t.mode, t.split.clone()));
            let (n, t) = (name.clone(), Tunnel { name, mode, config, split });
            self.model.update(cx, |m, cx| m.save(old.as_ref().map(|t| t.name.as_str()), t, cx)).map(|()| n)
        });
        match r {
            Ok(name) => {
                match &old {
                    Some(o) => drop(self.editors.remove(&o.name)),
                    None => self.draft = None,
                }
                let settings = self.settings;
                self.go(Page::Vpn(name), cx);
                self.settings = settings;
            }
            Err(e) => {
                self.error = Some(e);
                cx.notify();
            }
        }
    }

    pub(crate) fn discard(&mut self, cx: &mut Context<Self>) {
        self.error = None;
        match &self.page {
            Page::Vpn(n) => {
                self.editors.remove(n);
                cx.notify();
            }
            _ => {
                self.draft = None;
                self.first(cx);
            }
        }
    }

    pub(crate) fn delete(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        let rx = window.prompt(PromptLevel::Warning, &format!("Delete “{name}”?"),
            Some("Its private key and its separate browser profiles are deleted too. This cannot be undone."), &["Delete", "Cancel"], cx);
        cx.spawn_in(window, async move |this, cx| {
            if rx.await == Ok(0) {
                let _ = this.update(cx, |v, cx| {
                    v.model.update(cx, |m, cx| m.delete(&name, cx));
                    if v.model.read(cx).tunnel(&name).is_none() {
                        v.editors.remove(&name);
                        v.first(cx);
                    }
                });
            }
        }).detach();
    }

    pub(crate) fn dirty(&self, t: &Tunnel, cx: &App) -> bool {
        self.editors.get(&t.name).is_some_and(|f| !matches!(f.read(cx).read(cx), Ok((n, c)) if n == t.name && c == t.config))
    }

    fn toggle(&self, name: &str, cx: &mut Context<Self>) -> Switch {
        let m = self.model.read(cx);
        let (on, busy, n) = (m.is_on(name), m.busy.contains(name), name.to_string());
        Switch::new(SharedString::from(format!("side-{name}"))).checked(on).disabled(busy).small()
            .accessibility_label(format!("Connect {name}"))
            .on_change(cx.listener(move |v, on: &bool, _, cx| {
                v.model.update(cx, |m, cx| m.set_connected(&n, *on, cx));
                cx.notify();
            }))
    }

    fn side_item(&self, id: String, on: bool, cx: &App) -> Stateful<Div> {
        let t = cx.theme();
        div().id(SharedString::from(id.clone())).debug_selector(move || id).tab_index(0).flex().items_center().gap_3().px_2().py(px(5.))
            .rounded(px(5.)).cursor_pointer().text_sm().when(on, |d| d.bg(t.sidebar_accent)).hover(|d| d.bg(t.sidebar_accent))
            .border_1().border_color(transparent_black()).focus_visible(|d| d.border_color(t.ring))
    }

    fn sidebar(&self, cx: &mut Context<Self>) -> Div {
        let tunnels = self.model.read(cx).tunnels.clone();
        let mut rows: Vec<AnyElement> = vec![];
        for t in &tunnels {
            let name = t.name.clone();
            let m = self.model.read(cx);
            let text = if self.dirty(t, cx) {
                "Unsaved changes"
            } else if m.link(&name) == Link::Connecting {
                "Connecting…"
            } else if m.link(&name) == Link::Silent {
                "No answer"
            } else if m.status_of(&name).is_some() {
                t.mode.title()
            } else {
                "Off"
            };
            rows.push(self.side_item(format!("row-{name}"), self.page == Page::Vpn(name.clone()), cx)
                .child(div().flex_1().min_w_0().child(div().truncate().font_weight(FontWeight::MEDIUM).child(name.clone())).child(note(text, cx)))
                // the switch only switches: it must not also open the page
                .child(tag(format!("side-{name}"), self.toggle(&name, cx)).id("switch").on_click(|_, _, cx| cx.stop_propagation()))
                .on_click(cx.listener(move |v, _, _, cx| v.go(Page::Vpn(name.clone()), cx))).into_any_element());
        }
        if self.draft.is_some() {
            rows.push(self.side_item("row-draft".into(), self.page == Page::Draft, cx).child(icon("pencil-line").size(px(14.)).text_color(cx.theme().muted_foreground))
                .child("New VPN").on_click(cx.listener(|v, _, _, cx| v.go(Page::Draft, cx))).into_any_element());
        }
        let muted = cx.theme().muted_foreground;
        div().w(px(240.)).flex_none().h_full().flex().flex_col().bg(cx.theme().sidebar).border_r_1().border_color(cx.theme().sidebar_border)
            .child(div().px_4().pt_4().pb_1().child(note("Your VPNs", cx)))
            .child(div().flex_1().min_h_0().child(div().size_full().px_2().flex().flex_col().gap_1().children(rows)
                .child(self.side_item("add-vpn".into(), self.page == Page::Add, cx).text_color(muted).child(icon("plus").size(px(14.))).child("Add VPN")
                    .on_click(cx.listener(|v, _, _, cx| v.go(Page::Add, cx))))
                .overflow_y_scrollbar()))
    }

    fn helper_bar(&self, cx: &mut Context<Self>) -> Option<Div> {
        let m = self.model.read(cx);
        let (text, button) = match m.helper {
            Helper::Missing => ("One step left: install the helper that lets Tunnelry connect. You are asked for your password once.", "Install helper"),
            Helper::Outdated => ("The helper is from another version of Tunnelry.", "Update helper"),
            _ => return None,
        };
        let busy = m.installing;
        Some(div().flex().items_center().gap_4().px_5().py_3().border_b_1().border_color(cx.theme().border).bg(cx.theme().muted)
            .child(icon("shield-check").size(px(18.)).flex_none().text_color(cx.theme().primary))
            .child(div().flex_1().min_w_0().text_sm().child(text))
            .child(tag("install", Button::new("install").label(button).primary().loading(busy)
                .on_click(cx.listener(|v, _, _, cx| v.model.update(cx, |m, cx| m.install_helper(cx)))))))
    }

    fn content(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        match self.page.clone() {
            Page::Vpn(n) => {
                let Some(t) = self.model.read(cx).tunnel(&n).cloned() else { return self.add_page(cx) };
                if !self.editors.contains_key(&n) {
                    let e = self.editor(&n, &t.config, window, cx);
                    self.editors.insert(n, e);
                }
                self.vpn_page(&t, cx)
            }
            Page::Draft => match self.draft.clone() {
                Some(f) => self.draft_page(f, cx),
                None => self.add_page(cx),
            },
            Page::Add => self.add_page(cx),
        }
    }
}

impl Render for MainView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div().size_full().flex().flex_col().bg(cx.theme().background).text_color(cx.theme().foreground)
            .children(self.helper_bar(cx))
            .child(div().flex_1().min_h_0().flex()
                .child(self.sidebar(cx))
                .child(div().flex_1().min_w_0().h_full().child(self.content(window, cx).size_full().flex().flex_col())))
    }
}

#[cfg(test)]
mod tests {
    use super::{ago, bytes, state_text, now, Link};
    use tunnel_core::{Mode, PeerStatus, TunnelStatus};

    #[test]
    fn texts() {
        assert_eq!(bytes(999), "999 B");
        assert_eq!(bytes(1_500_000), "1.5 MB");
        assert_eq!(ago(now() - 3700), "1 h 1 min");
        let text = |latest_handshake, l| state_text(&TunnelStatus { name: "x".into(), interface: "utun9".into(), mode: Mode::Split, since: 1,
            peers: vec![PeerStatus { latest_handshake, ..Default::default() }] }, l);
        assert!(text(0, Link::Silent).contains("No answer"));
        assert!(text(0, Link::On).contains("idle"), "it did answer earlier");
        assert!(text(now(), Link::On).starts_with("Connected for"));
    }
}
