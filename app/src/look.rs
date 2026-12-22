//! Colors and the small building blocks every page uses. Quiet like a document: warm greys, one blue, thin lines, no boxes.

use crate::model::Link;
use gpui::{prelude::*, *};
use gpui_component::{ActiveTheme as _, Icon, Theme};

/// Follows the Mac's light or dark setting, in our colors.
pub fn apply(window: &mut Window, cx: &mut App) {
    Theme::sync_system_appearance(Some(window), cx);
    colors(cx);
    // the menu bar icon is the only thing that moves
    cx.set_reduce_motion(crate::apps::reduce_motion());
}

/// Our colors on top of the current mode. Call again after every change of mode, which resets them.
pub fn colors(cx: &mut App) {
    let dark = cx.theme().is_dark();
    let c = |light: u32, night: u32| -> Hsla { rgb(if dark { night } else { light }).into() };
    Theme::update(cx, |t| {
        t.background = c(0xFFFFFF, 0x191919);
        t.foreground = c(0x37352F, 0xE3E2E0);
        t.muted_foreground = c(0x73726E, 0x9B9A97);
        t.muted = c(0xF1F1EF, 0x2A2A2A);
        t.border = c(0xE9E9E7, 0x2F2F2F);
        t.input = c(0xDCDBD8, 0x3D3D3D);
        t.sidebar = c(0xF7F7F5, 0x202020);
        t.sidebar_border = c(0xEEEEEC, 0x272727);
        t.sidebar_accent = c(0xEBEBE9, 0x2D2D2D);
        t.primary = c(0x1F74C9, 0x5E9FE0);
        t.button_primary = c(0x1F74C9, 0x2470BD);
        t.button_primary_hover = c(0x1A65B0, 0x2C7DCF);
        t.button_primary_active = c(0x16579A, 0x1F63A8);
        t.button_primary_foreground = c(0xFFFFFF, 0xFFFFFF);
        t.switch_thumb = c(0xFFFFFF, 0xFFFFFF);
        t.ring = t.primary;
        t.success = c(0x3B7A57, 0x5BAA7F);
        t.warning = c(0xA8590A, 0xD9A04E);
        t.danger = c(0xC4413C, 0xE5716C);
        t.radius = px(5.);
        t.radius_lg = px(8.);
        t.shadow = false;
        // clear of the connect button (top right) and the save bar (bottom)
        t.notification.placement = Anchor::TopCenter;
    });
}

// the icons we use that the library does not bundle by itself
gpui_kit_assets::icon_assets!(Extra, [Activity, ArrowRight, Check, FileDown, Globe, ListChecks, MapPin, Network, PencilLine, ShieldCheck, Trash, TriangleAlert, X]);

pub struct Icons;

impl AssetSource for Icons {
    fn load(&self, path: &str) -> Result<Option<std::borrow::Cow<'static, [u8]>>> {
        match Extra.load(path)? {
            Some(b) => Ok(Some(b)),
            None => gpui_kit_assets::Assets.load(path),
        }
    }
    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut all = gpui_kit_assets::Assets.list(path)?;
        all.extend(Extra.list(path)?);
        Ok(all)
    }
}

pub fn icon(name: &str) -> Icon {
    // a missing one would only be an empty space
    debug_assert!(matches!(Icons.load(&format!("icons/{name}.svg")), Ok(Some(_))), "add the icon {name} to `Extra`");
    Icon::default().path(format!("icons/{name}.svg"))
}

/// A part of a page, set off from the one above by a thin line.
pub fn card(cx: &App) -> Div {
    div().flex().flex_col().gap_3().pt_5().border_t_1().border_color(cx.theme().border)
}

pub fn title(t: impl Into<SharedString>) -> Div {
    div().text_sm().font_weight(FontWeight::SEMIBOLD).child(t.into())
}

/// Small explaining text.
pub fn note(t: impl Into<SharedString>, cx: &App) -> Div {
    div().text_xs().text_color(cx.theme().muted_foreground).child(t.into())
}

pub fn warning(t: impl Into<SharedString>, cx: &App) -> Div {
    div().flex().gap_2().items_start().text_xs().text_color(cx.theme().warning)
        .child(icon("triangle-alert").size(px(14.)).flex_none()).child(div().flex_1().min_w_0().child(t.into()))
}

/// A page: scrolls, and stays readable in a wide window.
pub fn page(parts: Vec<AnyElement>) -> Div {
    use gpui_component::scroll::ScrollableElement as _;
    div().flex_1().min_h_0().child(div().size_full()
        .child(div().w_full().flex().flex_col().items_center().px_10().py_8()
            .child(div().w_full().max_w(px(640.)).flex().flex_col().gap_6().children(parts.into_iter().map(|p| div().w_full().child(p)))))
        .overflow_y_scrollbar())
}

pub fn link_color(l: Link, cx: &App) -> Hsla {
    let t = cx.theme();
    match l {
        Link::Off => t.muted_foreground,
        Link::Connecting => t.primary,
        Link::On => t.success,
        Link::Silent => t.warning,
    }
}

/// The name of a page.
pub fn heading(t: impl Into<SharedString>) -> Div {
    div().text_2xl().font_weight(FontWeight::BOLD).child(t.into())
}

/// One of several choices, as a row.
pub fn choice(id: impl Into<String>, icon_name: &str, name: &str, text: &str, on: bool, cx: &App) -> Stateful<Div> {
    let t = cx.theme();
    let id = id.into();
    div().id(SharedString::from(id.clone())).debug_selector(move || id).tab_index(0).w_full().flex().items_center().gap_3().px_2().py_2()
        .rounded(px(5.)).border_1().border_color(transparent_black()).cursor_pointer()
        .when(on, |d| d.bg(t.muted)).hover(|d| d.bg(t.muted)).focus_visible(|d| d.border_color(t.ring))
        .child(icon(icon_name).size(px(18.)).flex_none().text_color(if on { t.foreground } else { t.muted_foreground }))
        .child(div().flex_1().min_w_0().child(div().text_sm().font_weight(FontWeight::MEDIUM).child(name.to_string())).child(note(text.to_string(), cx)))
        .when(on, |d| d.child(icon("check").size(px(16.)).flex_none().text_color(t.primary)))
}

/// A fact about the page: what it is on the left, its value next to it.
pub fn property(icon_name: &str, name: &'static str, value: impl IntoElement, cx: &App) -> Div {
    let muted = cx.theme().muted_foreground;
    div().flex().items_center().min_h(px(30.)).text_sm()
        .child(div().w(px(190.)).flex_none().flex().items_center().gap_2().text_color(muted).child(icon(icon_name).size(px(15.))).child(name))
        .child(div().flex_1().min_w_0().child(value))
}
