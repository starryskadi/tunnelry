//! Menu bar icon: shows the state (an open arch = off, riding through a tunnel = connecting, a solid arch =
//! connected, an exclamation mark in the arch = no answer)
//! and switches tunnels without opening the window.

use crate::model::{Link, Model};
use futures::{channel::mpsc, StreamExt};
use gpui::{App, Entity};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;
use tunnel_core::APP_NAME;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

const OPEN: &str = "app:open";
const LOGIN: &str = "app:login";
const QUIT: &str = "app:quit";
const REINSTALL: &str = "app:reinstall";
const REMOVE: &str = "app:remove";
const TUNNEL: &str = "tunnel:";

/// What the menu shows; it is rebuilt only when this changes.
#[derive(PartialEq, Clone)]
struct View {
    items: Vec<(String, bool, bool)>, // name, connected, busy
    link: Link,
    text: String,
}

fn view(m: &Model) -> View {
    let with = |l: Link| m.tunnels.iter().filter(|t| m.link(&t.name) == l).map(|t| t.name.as_str()).collect::<Vec<_>>().join(", ");
    // what is happening now comes before what is there already
    let (link, text) = [(Link::Connecting, "Connecting"), (Link::On, "Connected"), (Link::Silent, "No answer")].into_iter()
        .map(|(l, t)| (l, t, with(l))).find(|x| !x.2.is_empty())
        .map_or((Link::Off, "Not connected".to_string()), |(l, t, names)| (l, format!("{t}: {names}")));
    View {
        items: m.tunnels.iter()
            .map(|t| (t.name.clone(), m.is_on(&t.name), m.busy.contains(&t.name))).collect(),
        link,
        text,
    }
}

fn menu(v: &View) -> tray_icon::menu::Result<Menu> {
    let menu = Menu::new();
    menu.append(&MenuItem::new(&v.text, false, None))?;
    menu.append(&PredefinedMenuItem::separator())?;
    for (name, on, busy) in &v.items {
        menu.append(&CheckMenuItem::with_id(format!("{TUNNEL}{name}"), name, !busy, *on, None))?;
    }
    if v.items.is_empty() {
        menu.append(&MenuItem::new("No tunnels yet", false, None))?;
    }
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&MenuItem::with_id(OPEN, format!("Open {APP_NAME}"), true, None))?;
    menu.append(&CheckMenuItem::with_id(LOGIN, "Open at Login", true, crate::login::is_on(), None))?;
    // on the Mac these are in the menu of the app
    if cfg!(not(target_os = "macos")) {
        menu.append(&MenuItem::with_id(REINSTALL, "Reinstall Background Helper…", true, None))?;
        menu.append(&MenuItem::with_id(REMOVE, "Remove Background Helper…", true, None))?;
    }
    menu.append(&MenuItem::with_id(QUIT, "Quit (tunnels stay connected, app proxies stop)", true, None))?;
    Ok(menu)
}

/// The opening of the arch, as a radius: wide when off, narrow (a solid arch) when connected.
const OPEN_R: f32 = 10.5;
const SHUT_R: f32 = 6.0;
const FRAME: Duration = Duration::from_millis(70);
/// Seconds from one arch of the tunnel to the next.
const ROUND: f32 = 0.9;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Inside {
    Nothing,
    /// arches further down the tunnel; 0..1 = how far they have come nearer
    Arches(f32),
    Alert,
}

/// One picture of the icon.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Frame {
    hole: f32,
    inside: Inside,
}

impl Frame {
    fn rest(l: Link) -> Frame {
        match l {
            Link::On => Frame { hole: SHUT_R, inside: Inside::Nothing },
            Link::Off => Frame { hole: OPEN_R, inside: Inside::Nothing },
            // this one also stands for the whole ride with "Reduce motion"
            Link::Connecting => Frame { hole: OPEN_R, inside: Inside::Arches(0.4) },
            Link::Silent => Frame { hole: OPEN_R, inside: Inside::Alert },
        }
    }

    /// The picture after this one on the way to `l`. The same one again = arrived.
    fn next(self, l: Link) -> Frame {
        let goal = Frame::rest(l);
        let step = 0.9;
        let hole = if (goal.hole - self.hole).abs() <= step { goal.hole } else { self.hole + step * (goal.hole - self.hole).signum() };
        let inside = match (l, self.inside) {
            (Link::Connecting, Inside::Arches(t)) => Inside::Arches((t + FRAME.as_secs_f32() / ROUND) % 1.0),
            (Link::Connecting, _) => Inside::Arches(0.0),
            _ => goal.inside,
        };
        Frame { hole, inside }
    }
}

/// A tunnel mouth. Only alpha matters (template image: macOS colors it for a light or dark menu bar).
fn pixels(f: Frame) -> Vec<u8> {
    // distance from the arch outline, inside is negative
    let arch = |x: f32, y: f32, r: f32| if y < 18.0 { (x - 18.0).hypot(y - 18.0) - r } else { (x - 18.0).abs() - r };
    let cover = |d: f32| (0.5 - d).clamp(0.0, 1.0);
    // an arch further away is the same arch, smaller, around the point where the tunnel ends
    let far = |x: f32, y: f32, scale: f32| {
        let (fx, fy) = (18.0 + (x - 18.0) / scale, 23.0 + (y - 23.0) / scale);
        if fy > 32.0 { 0.0 } else { cover((arch(fx, fy, 12.0) * scale).abs() - 1.1) }
    };
    let mut px = Vec::with_capacity((N * N * 4) as usize);
    for y in 0..N {
        for x in 0..N {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let outer = (0.5 - arch(fx, fy, 14.0)).clamp(0.0, 1.0);
            let hole = (0.5 - arch(fx, fy, f.hole)).clamp(0.0, 1.0);
            let wall = if fy > 32.0 { 0.0 } else { outer * (1.0 - hole) };
            let inner = match f.inside {
                Inside::Nothing => 0.0,
                // two of them, each on its way to the place of the next; new ones appear faintly
                Inside::Arches(t) => (0..2).map(|i| {
                    let near = (i as f32 + t) / 2.0;
                    far(fx, fy, 0.15 + 0.72 * near) * (near * 3.0).min(1.0) * hole
                }).fold(0.0, f32::max),
                Inside::Alert => cover((fx - 18.0).abs().max((fy - 18.0).abs() - 4.5) - 1.6).max(cover((fx - 18.0).hypot(fy - 28.0) - 2.0)),
            };
            let [r, g, b] = COLOR;
            px.extend([r, g, b, (wall.max(inner) * 255.0) as u8]);
        }
    }
    px
}

const N: i32 = 36;

/// macOS gives the icon its color; elsewhere a blue that shows on light and dark bars.
const COLOR: [u8; 3] = if cfg!(target_os = "macos") { [0, 0, 0] } else { [82, 156, 232] };

fn icon(f: Frame) -> Option<Icon> {
    Icon::from_rgba(pixels(f), N as u32, N as u32).ok()
}

fn build(v: &View) -> Option<TrayIcon> {
    let b = TrayIconBuilder::new().with_tooltip(format!("{APP_NAME}: {}", v.text)).with_menu(Box::new(menu(v).ok()?));
    let i = icon(Frame::rest(v.link))?;
    #[cfg(target_os = "macos")]
    let b = b.with_icon_templated(i);
    #[cfg(not(target_os = "macos"))]
    let b = b.with_icon(i);
    match b.build() {
        Ok(t) => Some(t),
        Err(e) => {
            eprintln!("tray icon: {e}");
            None
        }
    }
}

/// Moves the icon towards the newest state. Runs only while something moves; at rest it costs nothing.
struct Player {
    tray: TrayIcon,
    goal: Cell<Link>,
    frame: Cell<Frame>,
    playing: Cell<bool>,
}

impl Player {
    fn show(&self, f: Frame) {
        self.frame.set(f);
        #[cfg(target_os = "macos")]
        let _ = self.tray.set_icon_templated(icon(f));
        #[cfg(not(target_os = "macos"))]
        let _ = self.tray.set_icon(icon(f));
    }

    fn play(self: &Rc<Self>, l: Link, cx: &mut App) {
        self.goal.set(l);
        if cx.reduce_motion() {
            return self.show(Frame::rest(l));
        }
        if self.playing.replace(true) {
            return;
        }
        let p = self.clone();
        cx.spawn(async move |cx| {
            loop {
                let f = p.frame.get().next(p.goal.get());
                if f == p.frame.get() {
                    break;
                }
                p.show(f);
                cx.background_executor().timer(FRAME).await;
            }
            p.playing.set(false);
        }).detach();
    }
}

pub fn start(model: Entity<Model>, open: impl Fn(&mut App) + 'static, cx: &mut App) {
    let first = view(model.read(cx));
    let Some(tray) = build(&first) else {
        eprintln!("no menu bar icon");
        // nothing would bring back a closed window
        cx.set_quit_mode(gpui::QuitMode::LastWindowClosed);
        return;
    };
    let player = Rc::new(Player { tray, goal: Cell::new(first.link), frame: Cell::new(Frame::rest(first.link)), playing: Cell::new(false) });
    let shown = RefCell::new(first);
    cx.observe(&model, move |m, cx| {
        let v = view(m.read(cx));
        if v == *shown.borrow() {
            return;
        }
        if let Ok(menu) = menu(&v) {
            player.tray.set_menu(Some(Box::new(menu)));
        }
        let _ = player.tray.set_tooltip(Some(format!("{APP_NAME}: {}", v.text)));
        player.play(v.link, cx);
        *shown.borrow_mut() = v;
    }).detach();

    let (tx, mut rx) = mpsc::unbounded::<String>();
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
        let _ = tx.unbounded_send(e.id.0);
    })));
    cx.spawn(async move |cx| {
        while let Some(id) = rx.next().await {
            cx.update(|cx| match id.as_str() {
                OPEN => open(cx),
                QUIT => cx.quit(),
                REINSTALL => model.update(cx, |m, cx| m.install_helper(cx)),
                REMOVE => model.update(cx, |m, cx| m.remove_helper(cx)),
                LOGIN => {
                    if let Err(e) = crate::login::set(!crate::login::is_on()) {
                        model.update(cx, |_, cx| cx.emit(crate::model::Notice::Error(format!("{e:#}"))));
                    }
                }
                id => {
                    if let Some(name) = id.strip_prefix(TUNNEL) {
                        model.update(cx, |m, cx| {
                            let on = m.is_on(name);
                            m.set_connected(name, !on, cx);
                        });
                    }
                }
            });
        }
    }).detach();
}

/// The pictures of the icon, for the walkthrough (36 x 36 pixels each).
#[cfg(feature = "walkthrough")]
pub fn film() -> Vec<Vec<u8>> {
    let mut f = Frame::rest(Link::Off);
    let mut out = vec![];
    for (l, n) in [(Link::Off, 1), (Link::Connecting, 20), (Link::On, 6), (Link::Silent, 6)] {
        for _ in 0..n {
            f = f.next(l);
            out.push(pixels(f));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_reaches_every_state() {
        for l in [Link::On, Link::Silent, Link::Off] {
            for from in [Link::Off, Link::Connecting, Link::On, Link::Silent] {
                let mut f = Frame::rest(from);
                for _ in 0..10 {
                    f = f.next(l);
                }
                assert_eq!((f, f.next(l)), (Frame::rest(l), f), "{from:?} -> {l:?} comes to rest");
            }
        }
        let f = Frame::rest(Link::Connecting);
        assert_ne!(f.next(Link::Connecting), f, "keeps moving");
        // the states also look different without movement
        let all = [Link::Off, Link::Connecting, Link::On, Link::Silent].map(|l| pixels(Frame::rest(l)));
        for (i, a) in all.iter().enumerate() {
            assert!(all[i + 1..].iter().all(|b| a != b));
        }
    }
}
