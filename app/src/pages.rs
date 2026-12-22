//! The pages on the right side of the window.

use crate::apps::{self, Kind};
use crate::form::{tag, Form};
use crate::look::{self, card, choice, heading, icon, note, page, property, title, warning};
use crate::window::{bytes, state_text, MainView};
use gpui::{prelude::*, *};
use gpui_component::{
    button::{Button, ButtonVariants as _}, clipboard::Clipboard, input::Input, tab::{Tab, TabBar}, ActiveTheme as _, Disableable as _, Sizable as _,
};
use std::sync::Arc;
use tunnel_core::store::Tunnel;
use tunnel_core::{Mode, COMPUTER};

fn picture(i: Option<Arc<Image>>, size: Pixels) -> Div {
    div().size(size).flex_none().children(i.map(|i| img(i).size_full()))
}

fn error(e: &Option<String>, cx: &App) -> Option<Div> {
    e.clone().map(|e| div().text_sm().text_color(cx.theme().danger).child(e))
}

impl MainView {
    pub(crate) fn add_page(&self, cx: &mut Context<Self>) -> Div {
        let first = self.model.read(cx).tunnels.is_empty();
        div().child(page(vec![
            div().flex().flex_col().gap_1()
                .child(heading(if first { "Welcome to Tunnelry" } else { "Add a VPN" }))
                .child(div().text_sm().text_color(cx.theme().muted_foreground).child("Do you have a file from your VPN provider or from the WireGuard app?"))
                .into_any_element(),
            div().flex().flex_col().gap_1().mx(px(-9.))
                .child(choice("import", "file-down", "Import a file", "A .conf file, or the .zip that the WireGuard app exports.", false, cx)
                    .on_click(cx.listener(|v, _, w, cx| v.import(w, cx))))
                .child(choice("new", "pencil-line", "Enter by hand", "Type the server's details yourself.", false, cx)
                    .on_click(cx.listener(|v, _, w, cx| v.new_tunnel(w, cx))))
                .into_any_element(),
        ]))
    }

    /// Shown while there is something to save.
    fn save_bar(&self, save: &'static str, cx: &mut Context<Self>) -> Div {
        div().flex_none().flex().items_center().gap_2().px_6().py_3().border_t_1().border_color(cx.theme().border)
            .child(div().flex_1().min_w_0().children(error(&self.error, cx)))
            .child(tag("discard", Button::new("discard").label("Discard").ghost().on_click(cx.listener(|v, _, _, cx| v.discard(cx)))))
            .child(tag("save", Button::new("save").label(save).primary().on_click(cx.listener(|v, _, _, cx| v.save(cx)))))
    }

    pub(crate) fn draft_page(&self, form: Entity<Form>, cx: &mut Context<Self>) -> Div {
        div().child(page(vec![heading("New VPN").into_any_element(), form.into_any_element()]))
            .child(self.save_bar("Save", cx))
    }

    pub(crate) fn vpn_page(&self, t: &Tunnel, cx: &mut Context<Self>) -> Div {
        let tabs = tag("tabs", TabBar::new("tabs").underline().selected_index(self.settings as usize)
            .on_click(cx.listener(|v, i: &usize, _, cx| {
                v.settings = *i == 1;
                cx.notify();
            }))
            .child(Tab::new().label("Overview")).child(Tab::new().label("Settings")));
        let mut all = vec![self.connect_card(t, cx).into_any_element(), div().flex().child(tabs).into_any_element()];
        if self.settings {
            let n = t.name.clone();
            all.extend(self.editors.get(&t.name).cloned().map(|f| f.into_any_element()));
            all.push(div().flex().child(tag("delete", Button::new("delete").icon(icon("trash")).label("Delete this VPN…").small().ghost()
                .text_color(cx.theme().danger).on_click(cx.listener(move |v, _, w, cx| v.delete(n.clone(), w, cx))))).into_any_element());
        } else {
            all.push(self.who_card(t, cx).into_any_element());
            // with "All traffic" everything uses it anyway
            if t.mode != Mode::Full {
                all.push(self.list_card(&t.name, cx).into_any_element());
            }
        }
        let up = self.model.read(cx).status_of(&t.name).is_some();
        div().child(page(all)).when(self.dirty(t, cx), |d| d.child(self.save_bar(if up { "Save and reconnect" } else { "Save" }, cx)))
    }

    fn connect_card(&self, t: &Tunnel, cx: &mut Context<Self>) -> Div {
        let m = self.model.read(cx);
        let (s, busy, ip) = (m.status_of(&t.name).cloned(), m.busy.contains(&t.name), m.exit_ip.get(&t.name).cloned());
        let link = m.link(&t.name);
        let text = match &s {
            _ if m.is_waiting(&t.name) => "Reconnecting…".to_string(),
            _ if busy => "One moment…".to_string(),
            Some(s) => state_text(s, link),
            None => "Not connected".into(),
        };
        let (on, n) = (m.is_on(&t.name), t.name.clone());
        let b = Button::new("main-switch").label(if on { "Disconnect" } else { "Connect" }).loading(busy).disabled(busy)
            .on_click(cx.listener(move |v, _, _, cx| v.model.update(cx, |m, cx| m.set_connected(&n, !on, cx))));
        let mut facts = div().flex().flex_col()
            .child(property("activity", "Status", div().text_color(look::link_color(link, cx)).child(text), cx));
        if let Some(s) = s {
            let (rx, tx) = s.peers.iter().fold((0, 0), |a, p| (a.0 + p.rx, a.1 + p.tx));
            let n = t.name.clone();
            let checking = ip.as_deref() == Some("Checking…");
            let has_ip = ip.is_some();
            let show = Button::new("exit-ip").label(if has_ip { "Check again" } else { "Show" }).xsmall().ghost().disabled(checking)
                .tooltip("Asks Cloudflare (1.1.1.1) through this VPN")
                .on_click(cx.listener(move |v, _, _, cx| v.model.update(cx, |m, cx| m.check_exit_ip(&n, cx))));
            facts = facts.child(property("arrow-down", "Received", bytes(rx), cx)).child(property("arrow-up", "Sent", bytes(tx), cx))
                .child(property("map-pin", "Address websites see",
                    div().flex().items_center().gap_1().children(ip).child(div().when(!has_ip, |d| d.ml(px(-4.))).child(show)), cx));
        }
        div().flex().flex_col().gap_3()
            .child(div().flex().items_center().gap_4().child(heading(t.name.clone()).flex_1().min_w_0().truncate())
                .child(tag("main-switch", if on { b.outline() } else { b.primary() })))
            .child(facts)
    }

    fn who_card(&self, t: &Tunnel, cx: &mut Context<Self>) -> Div {
        let (name, on) = (t.name.clone(), self.model.read(cx).status_of(&t.name).is_some());
        let mut row = div().flex().flex_col().gap_1().mx(px(-9.));
        let full = t.mode == Mode::Full;
        for (i, all, sign, text, help) in [
            (0, true, "globe", Mode::Full.title(), &format!("The whole {COMPUTER} uses this VPN.")),
            (1, false, "list-checks", Mode::Split.title(), &"Only the addresses and apps you add. The rest stays direct.".to_string()),
        ] {
            let n = name.clone();
            row = row.child(choice(format!("mode-{i}"), sign, text, help, all == full, cx)
                .on_click(cx.listener(move |v, _, _, cx| v.model.update(cx, |m, cx| m.use_for_all(&n, all, cx)))));
        }
        let mut c = card(cx).border_t_0().pt_0().child(div().flex().items_center().justify_between().child(title("What should use this VPN?"))
            .when(on, |d| d.child(note("A change reconnects for a moment", cx)))).child(row);
        if full && !t.config.has_ipv6() {
            c = c.child(warning("This VPN has no IPv6 address, so IPv6 connections still go out directly.", cx));
        }
        c
    }

    /// Everything that uses the VPN when not all traffic does: addresses and apps in one list.
    fn list_card(&self, name: &str, cx: &mut Context<Self>) -> Div {
        let m = self.model.read(cx);
        let (extra, port, nets) = (m.extras.get(name).cloned().unwrap_or_default(), m.proxy_port(name), m.split_list(name));
        let (busy, installed) = (m.busy.contains(name), m.installed.clone());
        let line = cx.theme().border;
        let mut c = card(cx).child(div().flex().items_center().gap_2().child(title("Uses this VPN").flex_1())
            .child(tag("add-address", Button::new("add-address").icon(icon("plus")).label("Address").small().on_click(cx.listener(|v, _, w, cx| {
                (v.typing, v.picking, v.net_error) = (!v.typing, false, None);
                if v.typing {
                    v.net.update(cx, |s, cx| s.focus(w, cx));
                }
                cx.notify();
            }))))
            .child(tag("add-app", Button::new("add-app").icon(icon("plus")).label("App").small().on_click(cx.listener(|v, _, _, cx| {
                (v.typing, v.picking) = (false, !v.picking);
                cx.notify();
            })))));
        if self.typing {
            let n = name.to_string();
            c = c.child(div().w_full().child(div().p_3().rounded(px(6.)).bg(cx.theme().muted).flex().flex_col().gap_2()
                .child(div().flex().gap_2().child(tag("field-net", Input::new(&self.net)).flex_1().min_w_0())
                    .child(tag("add-net", Button::new("add-net").label("Add").primary().on_click(cx.listener(move |v, _, w, cx| {
                        let text = v.net.read(cx).value().to_string();
                        let r = v.model.update(cx, |m, cx| m.add_split(&n, &text, cx));
                        if r.is_ok() {
                            v.net.update(cx, |s, cx| s.set_value("", w, cx));
                            v.typing = false;
                        }
                        v.net_error = r.err();
                        cx.notify();
                    })))))
                .children(error(&self.net_error, cx))
                .child(note("One address or a network, also in your own Wi-Fi. For a website, add a browser with “App” instead.", cx))));
        }
        if self.picking {
            let mut list = div().flex().flex_wrap().gap_1();
            for (i, a) in installed.iter().filter(|a| !extra.apps.contains(&a.path)).enumerate() {
                let (n, p) = (name.to_string(), a.path.clone());
                list = list.child(div().id(("pick", i)).debug_selector(move || format!("pick-{i}")).tab_index(0).w(px(188.)).p_2().rounded(px(5.))
                    .flex().items_center().gap_2().cursor_pointer().hover(|d| d.bg(line)).focus_visible(|d| d.bg(line))
                    .child(picture(a.icon.clone(), px(28.)))
                    .child(div().flex_1().min_w_0().truncate().text_sm().child(apps::name(&a.path)))
                    .on_click(cx.listener(move |v, _, _, cx| {
                        v.picking = false;
                        v.model.update(cx, |m, cx| m.add_app(&n, p.clone(), cx));
                    })));
            }
            c = c.child(div().w_full().child(div().p_3().rounded(px(6.)).bg(cx.theme().muted).flex().flex_col().gap_2().child(list)
                .child(note("Safari, CapCut and other apps that cannot use a proxy are not listed.", cx))));
        }
        if nets.is_empty() && extra.apps.is_empty() && !self.typing && !self.picking {
            c = c.child(div().debug_selector(|| "list-empty".into()).py_2().text_sm().text_color(cx.theme().muted_foreground)
                .child("Nothing yet. Add an address or an app."));
        }
        for (i, net) in nets.into_iter().enumerate() {
            let (n, short) = (name.to_string(), net.trim_end_matches("/32").to_string());
            let one = short.len() != net.len();
            c = c.child(div().w_full().child(div().flex().items_center().gap_3()
                .child(div().size(px(28.)).flex_none().rounded(px(5.)).bg(cx.theme().muted).flex().items_center().justify_center()
                    .child(icon("network").size(px(16.)).text_color(cx.theme().muted_foreground)))
                .child(div().flex_1().min_w_0().child(div().text_sm().font_weight(FontWeight::MEDIUM).truncate().child(short.clone()))
                    .child(note(if one { "Address" } else { "Network" }, cx)))
                .child(tag(format!("remove-net-{i}"), Button::new(("remove-net", i)).icon(icon("x")).small().ghost().tooltip("Remove from this list")
                    .accessibility_label(format!("Remove {short}"))
                    .on_click(cx.listener(move |v, _, _, cx| v.model.update(cx, |m, cx| m.remove_split(&n, &net, cx))))))));
        }
        for (i, a) in extra.apps.iter().enumerate() {
            let found = installed.iter().find(|x| x.path == *a);
            let text = match found.map(|x| x.kind) {
                Some(Kind::Browser) => "Opens a separate window with its own logins",
                Some(Kind::Electron) => "Quit it first if it is open. Some parts may not use the VPN.",
                None => "Not found on this computer",
            };
            let (n, p, n2, p2) = (name.to_string(), a.clone(), name.to_string(), a.clone());
            c = c.child(div().w_full().child(div().flex().items_center().gap_3().child(picture(found.and_then(|x| x.icon.clone()), px(28.)))
                .child(div().flex_1().min_w_0().child(div().text_sm().font_weight(FontWeight::MEDIUM).truncate().child(apps::name(a))).child(note(text, cx)))
                .child(tag(format!("open-app-{i}"), Button::new(("open-app", i)).label("Open").small().disabled(busy)
                    .on_click(cx.listener(move |v, _, _, cx| v.model.update(cx, |m, cx| m.open_app(&n, &p, cx))))))
                .child(tag(format!("remove-app-{i}"), Button::new(("remove-app", i)).icon(icon("x")).small().ghost().tooltip("Remove from this list")
                    .accessibility_label(format!("Remove {}", apps::name(a)))
                    .on_click(cx.listener(move |v, _, _, cx| v.model.update(cx, |m, cx| m.remove_app(&n2, &p2, cx))))))));
        }
        let n = name.to_string();
        let right = match port {
            None => div().child(tag("proxy-on", Button::new("proxy-on").label("Get address").small()
                .on_click(cx.listener(move |v, _, _, cx| v.model.update(cx, |m, cx| m.enable_proxy(&n, cx)))))),
            Some(p) => {
                let address = format!("127.0.0.1:{p}");
                let shell = apps::variables(p).iter().map(|(k, v)| format!("export {k}={v}")).collect::<Vec<_>>().join("\n");
                div().flex().items_center().gap_1().text_sm().child(address.clone()).child(Clipboard::new("copy-proxy").value(address))
                    .child(div().pl_2().text_color(cx.theme().muted_foreground).child("Terminal")).child(Clipboard::new("copy-shell").value(shell))
            }
        };
        c.child(div().pt_3().border_t_1().border_color(cx.theme().border).flex().items_center().gap_3()
            .child(div().flex_1().min_w_0().child(div().text_sm().font_weight(FontWeight::MEDIUM).child("Set up a browser yourself"))
                .child(note("Enter this once as its SOCKS5 or HTTP proxy. Keep Tunnelry open.", cx)))
            .child(right.flex_none()))
    }
}
