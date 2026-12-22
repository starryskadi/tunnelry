mod apps;
mod client;
mod form;
mod install;
mod login;
mod look;
mod model;
mod pages;
mod proxy;
mod tray;
mod window;
#[cfg(any(test, feature = "walkthrough"))]
mod walkthrough;

use gpui::{actions, prelude::*, px, size, App, Bounds, Entity, KeyBinding, Menu, MenuItem, TitlebarOptions, WindowBounds, WindowOptions};
use gpui_component::Root;
use model::Model;
use std::path::PathBuf;
use tunnel_core::{store::Store, APP_NAME};

actions!(tunnel_app, [Quit, CloseWindow, RemoveHelper, ReinstallHelper]);

/// Brings the window to the front, or opens it again after it was closed.
fn show(model: &Entity<Model>, cx: &mut App) {
    cx.activate(true);
    if let Some(w) = cx.windows().first().copied() {
        let _ = w.update(cx, |_, window, _| window.activate_window());
        return;
    }
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(None, size(px(920.), px(720.)), cx))),
        window_min_size: Some(size(px(760.), px(480.))),
        titlebar: Some(TitlebarOptions { title: Some(APP_NAME.into()), ..Default::default() }),
        ..Default::default()
    };
    let model = model.clone();
    cx.open_window(options, move |window, cx| {
        look::apply(window, cx);
        let view = cx.new(|cx| window::MainView::new(model, window, cx));
        cx.new(|cx| Root::new(view, window, cx))
    }).detach();
}

fn main() {
    #[cfg(feature = "walkthrough")]
    return walkthrough::pictures();
    #[cfg(not(feature = "walkthrough"))]
    start();
}

#[cfg_attr(feature = "walkthrough", allow(dead_code))]
fn start() {
    proxy::more_files();
    // TUNNEL_APP_DIR: another folder for the saved tunnels (development and tests)
    let dir = std::env::var_os("TUNNEL_APP_DIR").map(PathBuf::from).map_or_else(Store::default_dir, Ok);
    let store = match dir.and_then(Store::open) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e:#}");
            std::process::exit(1);
        }
    };
    let app = gpui_platform::application().with_assets(look::Icons);
    let slot: std::rc::Rc<std::cell::RefCell<Option<Entity<Model>>>> = Default::default();
    let reopen = slot.clone();
    app.on_reopen(move |cx| {
        let m = reopen.borrow().clone();
        if let Some(m) = m {
            show(&m, cx);
        }
    });
    app.run(move |cx: &mut App| {
        gpui_component::init(cx);
        let model = cx.new(|cx| Model::new(store, std::sync::Arc::new(client::send), cx));
        model.update(cx, |m, cx| m.find_apps(cx));
        *slot.borrow_mut() = Some(model.clone());

        cx.on_action(|_: &Quit, cx| cx.quit());
        cx.on_action(|_: &CloseWindow, cx| {
            if let Some(w) = cx.active_window() {
                let _ = w.update(cx, |_, window, _| window.remove_window());
            }
        });
        let m = model.clone();
        cx.on_action(move |_: &ReinstallHelper, cx| m.update(cx, |m, cx| m.install_helper(cx)));
        let m = model.clone();
        cx.on_action(move |_: &RemoveHelper, cx| m.update(cx, |m, cx| m.remove_helper(cx)));
        cx.bind_keys([KeyBinding::new("cmd-q", Quit, None), KeyBinding::new("cmd-w", CloseWindow, None)]);
        cx.set_menus([Menu::new(APP_NAME).items([
            MenuItem::action("Reinstall Background Helper…", ReinstallHelper),
            MenuItem::action("Remove Background Helper…", RemoveHelper),
            MenuItem::separator(),
            MenuItem::action("Close Window", CloseWindow),
            MenuItem::action(format!("Quit {APP_NAME}"), Quit),
        ])]);

        login::refresh();
        let m = model.clone();
        tray::start(model.clone(), move |cx| show(&m, cx), cx);
        show(&model, cx);
    });
}
