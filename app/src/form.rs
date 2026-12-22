//! Settings form of one tunnel.

use crate::look::{card, icon, note, title};
use gpui::{prelude::*, *};
use gpui_component::{
    button::{Button, ButtonVariants as _}, clipboard::Clipboard, input::{Input, InputState}, ActiveTheme as _, Sizable as _,
};
use tunnel_core::{generate_private_key, public_key, split_list, Config, Peer, COMPUTER};

type Field = Entity<InputState>;

struct PeerForm {
    public_key: Field,
    preshared_key: Field,
    endpoint: Field,
    allowed_ips: Field,
    keepalive: Field,
}

pub struct Form {
    name: Field,
    private_key: Field,
    addresses: Field,
    dns: Field,
    listen_port: Field,
    mtu: Field,
    peers: Vec<PeerForm>,
    /// the fields hardly anyone changes are shown
    advanced: bool,
}

fn field(value: &str, hint: &'static str, secret: bool, window: &mut Window, cx: &mut Context<Form>) -> Field {
    let value = value.to_string();
    let f = cx.new(|cx| InputState::new(window, cx).placeholder(hint).masked(secret).default_value(value));
    // typing must refresh the Save button and the public key
    cx.observe(&f, |_, _, cx| cx.notify()).detach();
    f
}

fn number(what: &str, v: &str) -> Result<Option<u16>, String> {
    match v.trim() {
        "" => Ok(None),
        v => v.parse().map(Some).map_err(|_| format!("{what} must be a number up to 65535")),
    }
}

fn text(v: Option<u16>) -> String {
    v.map(|n| n.to_string()).unwrap_or_default()
}

impl PeerForm {
    fn new(p: &Peer, window: &mut Window, cx: &mut Context<Form>) -> Self {
        PeerForm {
            public_key: field(&p.public_key, "The server's public key", false, window, cx),
            preshared_key: field(p.preshared_key.as_deref().unwrap_or(""), "Optional", true, window, cx),
            endpoint: field(p.endpoint.as_deref().unwrap_or(""), "vpn.example.com:51820", false, window, cx),
            allowed_ips: field(&p.allowed_ips.join(", "), "0.0.0.0/0, ::/0", false, window, cx),
            keepalive: field(&text(p.keepalive), "Off", false, window, cx),
        }
    }
}

impl Form {
    pub fn new(name: &str, c: &Config, window: &mut Window, cx: &mut Context<Self>) -> Self {
        Form {
            name: field(name, "For example: Office", false, window, cx),
            private_key: field(&c.private_key, "", true, window, cx),
            addresses: field(&c.addresses.join(", "), "10.0.0.2/32", false, window, cx),
            dns: field(&c.dns.join(", "), "1.1.1.1", false, window, cx),
            listen_port: field(&text(c.listen_port), "Automatic", false, window, cx),
            mtu: field(&text(c.mtu), "1420", false, window, cx),
            advanced: false,
            peers: c.peers.iter().map(|p| PeerForm::new(p, window, cx)).collect(),
        }
    }

    pub fn read(&self, cx: &App) -> Result<(String, Config), String> {
        let v = |f: &Field| f.read(cx).value().trim().to_string();
        let opt = |f: &Field| Some(v(f)).filter(|s| !s.is_empty());
        let mut peers = vec![];
        for p in &self.peers {
            peers.push(Peer {
                public_key: v(&p.public_key),
                preshared_key: opt(&p.preshared_key),
                endpoint: opt(&p.endpoint),
                allowed_ips: split_list(&v(&p.allowed_ips)),
                keepalive: number("Keepalive", &v(&p.keepalive))?,
            });
        }
        let config = Config {
            private_key: v(&self.private_key),
            addresses: split_list(&v(&self.addresses)),
            dns: split_list(&v(&self.dns)),
            listen_port: number("Listen port", &v(&self.listen_port))?,
            mtu: number("MTU", &v(&self.mtu))?,
            peers,
        };
        Ok((v(&self.name), config))
    }
}

/// Names an element for tests; does nothing in a release build.
pub fn tag(name: impl Into<String>, e: impl IntoElement) -> Div {
    let name = name.into();
    div().debug_selector(move || name).child(e)
}

fn row(label: &'static str, control: impl IntoElement, hint: Option<&'static str>, cx: &App) -> Div {
    div().flex().gap_3().items_start()
        .child(div().w(px(120.)).flex_none().pt(px(6.)).text_sm().text_color(cx.theme().muted_foreground).child(label))
        .child(div().flex_1().min_w_0().flex().flex_col().gap_1().child(tag(format!("field-{label}"), control))
            .children(hint.map(|h| note(h, cx))))
}

impl Render for Form {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let own = public_key(&self.private_key.read(cx).value()).unwrap_or_default();
        let more = self.advanced;
        let mut peers = vec![];
        for (i, p) in self.peers.iter().enumerate() {
            let head = div().flex().justify_between().items_center()
                .child(title(if self.peers.len() > 1 { format!("Server {}", i + 1) } else { "Server".into() }))
                .when(self.peers.len() > 1, |d| d.child(tag(format!("remove-peer-{i}"), Button::new(("remove-peer", i)).label("Remove").small().ghost()
                    .on_click(cx.listener(move |f, _, _, cx| {
                        f.peers.remove(i);
                        cx.notify();
                    })))));
            peers.push(card(cx).debug_selector(move || format!("peer-{i}")).child(head)
                .child(row("Server address", Input::new(&p.endpoint), None, cx))
                .child(row("Server key", Input::new(&p.public_key), None, cx))
                .child(row("Allowed IPs", Input::new(&p.allowed_ips), Some("What this server may carry. 0.0.0.0/0, ::/0 means everything."), cx))
                .when(more, |d| d
                    .child(row("Preshared key", Input::new(&p.preshared_key).mask_toggle(), None, cx))
                    .child(row("Keepalive", Input::new(&p.keepalive), Some("Seconds. 25 keeps the VPN open behind most routers."), cx))));
        }
        div().flex().flex_col().gap_5()
            .child(card(cx).border_t_0().pt_0().child(title(format!("This {COMPUTER}")))
                .child(row("Name", Input::new(&self.name), None, cx))
                .child(row("Private key", div().flex().gap_2()
                    .child(div().flex_1().min_w_0().child(Input::new(&self.private_key).mask_toggle()))
                    .child(tag("generate", Button::new("generate").label("New key").on_click(cx.listener(|f, _, window, cx| {
                        f.private_key.update(cx, |s, cx| s.set_value(generate_private_key(), window, cx));
                        cx.notify();
                    })))), None, cx))
                .child(row("Public key", div().flex().gap_2().items_center().min_h(px(32.))
                    .child(div().min_w_0().truncate().text_sm().child(if own.is_empty() { "—".to_string() } else { own.clone() }))
                    .when(!own.is_empty(), |d| d.child(Clipboard::new("copy-public").value(own))), Some("Give this one to whoever runs the server."), cx))
                .child(row("Address", Input::new(&self.addresses), None, cx))
                .child(row("DNS servers", Input::new(&self.dns), Some("Used with “All traffic”."), cx))
                .when(more, |d| d
                    .child(row("Listen port", Input::new(&self.listen_port), None, cx))
                    .child(row("MTU", Input::new(&self.mtu), None, cx))))
            .children(peers)
            .child(div().flex().gap_2()
                .child(tag("advanced", Button::new("advanced").icon(icon(if more { "chevron-down" } else { "chevron-right" })).label("Advanced").small().ghost()
                    .on_click(cx.listener(|f, _, _, cx| {
                        f.advanced = !f.advanced;
                        cx.notify();
                    }))))
                .when(more, |d| d.child(tag("add-peer", Button::new("add-peer").label("Add server").small().ghost().on_click(cx.listener(|f, _, window, cx| {
                    let p = PeerForm::new(&Peer::default(), window, cx);
                    f.peers.push(p);
                    cx.notify();
                }))))))
    }
}
