//! Which installed apps can be sent through a tunnel's proxy, and how each kind is opened so that it really uses it.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg_attr(target_os = "macos", path = "apps/macos.rs")]
#[cfg_attr(target_os = "linux", path = "apps/linux.rs")]
#[cfg_attr(windows, path = "apps/windows.rs")]
mod sys;
pub use sys::{installed, name, reduce_motion};
#[cfg(any(test, feature = "walkthrough"))]
pub use sys::icon;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    /// Runs beside the normal one, with a profile of its own.
    Browser,
    /// Only one copy can run, and it reads the proxy only when it starts.
    Electron,
}

#[derive(Clone, Debug)]
pub struct AppInfo {
    pub path: PathBuf,
    pub kind: Kind,
    pub icon: Option<Arc<gpui::Image>>,
}

/// Variables that command-line tools and many apps read.
pub fn variables(port: u16) -> Vec<(&'static str, String)> {
    let (http, socks) = (format!("http://127.0.0.1:{port}"), format!("socks5h://127.0.0.1:{port}"));
    let none = "localhost,127.0.0.1,::1".to_string();
    vec![("HTTP_PROXY", http.clone()), ("HTTPS_PROXY", http.clone()), ("ALL_PROXY", socks.clone()), ("NO_PROXY", none.clone()),
         ("http_proxy", http.clone()), ("https_proxy", http), ("all_proxy", socks), ("no_proxy", none)]
}

/// What makes a program built on Chromium use the proxy.
fn flags(kind: Kind, port: u16, profile: &Path) -> Vec<String> {
    let mut a = vec![format!("--proxy-server=socks5://127.0.0.1:{port}"),
                     // calls (WebRTC) must not go around the proxy
                     "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
                     "--webrtc-ip-handling-policy=disable_non_proxied_udp".into()];
    if kind == Kind::Browser {
        // --host-resolver-rules is not needed against name lookups outside the tunnel: with a SOCKS5 proxy Chrome makes none
        // (checked in its network log), and the flag shows a warning in every window
        a.extend([format!("--user-data-dir={}", profile.display()), "--no-first-run".into(), "--no-default-browser-check".into()]);
    }
    a
}

/// Opens `app` so that it uses the proxy on `port`. `profiles`: the folder for this tunnel's browser profiles.
pub fn launch(app: &AppInfo, port: u16, profiles: &Path) -> Result<()> {
    let n = name(&app.path);
    if !app.path.exists() {
        bail!("{n} is no longer at {}", app.path.display());
    }
    if app.kind == Kind::Electron && sys::is_running(&app.path)? {
        bail!("{n} is already open, and not necessarily through this tunnel. Quit it, then open it from here.");
    }
    let profile = profiles.join(n.replace(['/', '\\', ':'], "-"));
    if app.kind == Kind::Browser {
        tunnel_core::store::private_dir(&profile).context("cannot create the browser profile")?;
    }
    sys::start(&app.path, variables(port), flags(app.kind, port, &profile)).with_context(|| format!("Cannot open {n}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments() {
        let a = flags(Kind::Browser, 17080, Path::new("/tmp/p q"));
        assert!(a.contains(&"--proxy-server=socks5://127.0.0.1:17080".to_string()));
        assert!(a.contains(&"--user-data-dir=/tmp/p q".to_string()));
        assert!(!a.iter().any(|x| x.contains("host-resolver-rules")), "Chrome warns about it");
        assert!(!flags(Kind::Electron, 1, Path::new("/x")).iter().any(|x| x.contains("user-data-dir")), "keeps its own data");
        assert!(variables(17080).contains(&("HTTPS_PROXY", "http://127.0.0.1:17080".into())));
    }

    /// `cargo test -p app on_this_computer -- --ignored --nocapture`
    #[test]
    #[ignore = "depends on the installed apps"]
    fn on_this_computer() {
        let l = installed();
        for a in &l {
            println!("{:?} icon={} {} ({})", a.kind, a.icon.as_ref().map_or(0, |i| i.bytes().len()), name(&a.path), a.path.display());
        }
        assert!((1..l.len()).all(|i| !l[..i].iter().any(|b| b.path == l[i].path)), "each app once");
    }

    #[test]
    fn refuses_what_cannot_work() {
        let gone = AppInfo { path: "/nowhere/X.app".into(), kind: Kind::Electron, icon: None };
        assert!(launch(&gone, 1, Path::new("/nowhere")).is_err());
    }
}
