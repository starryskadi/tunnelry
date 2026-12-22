// no console window beside the app
#![cfg_attr(all(windows, not(test), not(debug_assertions)), windows_subsystem = "windows")]

mod apps;
mod client;
mod form;
mod install;
mod login;
mod look;
mod model;
mod pages;
mod proxy;
#[cfg(not(target_os = "macos"))]
mod single;
mod tray;
#[cfg(windows)]
mod win;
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
    // small screens: the title bar must stay visible, and the taskbar free
    let bounds = match cx.primary_display().map(|d| d.visible_bounds()) {
        Some(v) => Bounds::centered_at(v.center(), size(px(920.).min(v.size.width - px(16.)), px(720.).min(v.size.height - px(48.)))),
        None => Bounds::centered(None, size(px(920.), px(720.)), cx),
    };
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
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
    #[cfg(not(target_os = "macos"))]
    let (dir, again) = match dir.and_then(|d| Ok((single::first(&d)?, d))) {
        Ok((Some(again), d)) => (Ok(d), again),
        Ok((None, _)) => return, // the one that runs already shows its window
        Err(e) => {
            eprintln!("{e:#}");
            std::process::exit(1);
        }
    };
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
        let (quit, close) = if cfg!(target_os = "macos") { ("cmd-q", "cmd-w") } else { ("ctrl-q", "ctrl-w") };
        cx.bind_keys([KeyBinding::new(quit, Quit, None), KeyBinding::new(close, CloseWindow, None)]);
        cx.set_menus([Menu::new(APP_NAME).items([
            MenuItem::action("Reinstall Background Helper…", ReinstallHelper),
            MenuItem::action("Remove Background Helper…", RemoveHelper),
            MenuItem::separator(),
            MenuItem::action("Close Window", CloseWindow),
            MenuItem::action(format!("Quit {APP_NAME}"), Quit),
        ])]);

        // closing the window leaves the icon and the proxies
        cx.set_quit_mode(gpui::QuitMode::Explicit);
        login::refresh();
        let m = model.clone();
        #[cfg(not(target_os = "macos"))]
        {
            let (m, mut again) = (model.clone(), again);
            cx.spawn(async move |cx| {
                while futures::StreamExt::next(&mut again).await.is_some() {
                    cx.update(|cx| show(&m, cx));
                }
            }).detach();
        }
        tray::start(model.clone(), move |cx| show(&m, cx), cx);
        show(&model, cx);
    });
}
