//! Which installed apps can be sent through a tunnel's proxy, and how each kind is opened so that it really uses it.

use anyhow::{bail, Context, Result};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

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

/// Chromium browsers that take a separate profile folder and a proxy on the command line.
const BROWSERS: [&str; 6] = ["com.google.Chrome", "org.chromium.Chromium", "com.microsoft.edgemac", "com.brave.Browser",
                             "com.vivaldi.Vivaldi", "com.operasoftware.Opera"];

pub fn name(p: &Path) -> String {
    p.file_stem().unwrap_or_default().to_string_lossy().to_string()
}

fn bundle_id(app: &Path) -> String {
    let o = Command::new("/usr/bin/plutil").args(["-extract", "CFBundleIdentifier", "raw", "-o", "-"])
        .arg(app.join("Contents/Info.plist")).output();
    o.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

/// The icon Finder shows, as a small picture.
pub fn icon(app: &Path) -> Option<Arc<gpui::Image>> {
    use objc2::{rc::autoreleasepool, AnyThread as _};
    use objc2_app_kit::{NSBitmapImageFileType, NSBitmapImageRep, NSDeviceRGBColorSpace, NSGraphicsContext, NSWorkspace};
    use objc2_foundation::{NSDictionary, NSPoint, NSRect, NSSize, NSString};
    const N: isize = 64; // 32 points on a Retina screen
    autoreleasepool(|_| {
        let image = NSWorkspace::sharedWorkspace().iconForFile(&NSString::from_str(&app.to_string_lossy()));
        // Safety: no planes are passed, so the bitmap owns its memory; the color space name is AppKit's constant
        let rep = unsafe {
            NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bytesPerRow_bitsPerPixel(
                NSBitmapImageRep::alloc(), std::ptr::null_mut(), N, N, 8, 4, true, false, NSDeviceRGBColorSpace, 0, 0)
        }?;
        let context = NSGraphicsContext::graphicsContextWithBitmapImageRep(&rep)?;
        // the current context belongs to this thread only
        NSGraphicsContext::saveGraphicsState_class();
        NSGraphicsContext::setCurrentContext(Some(&context));
        image.drawInRect(NSRect::new(NSPoint::new(0., 0.), NSSize::new(N as f64, N as f64)));
        NSGraphicsContext::restoreGraphicsState_class();
        // Safety: an empty dictionary has no value of a wrong type
        let png = unsafe { rep.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new()) }?;
        Some(Arc::new(gpui::Image::from_bytes(gpui::ImageFormat::Png, png.to_vec())))
    })
}

/// None = it would ignore the proxy, so it is not offered.
pub fn kind(app: &Path) -> Option<Kind> {
    if app.join("Contents/Frameworks/Electron Framework.framework").exists() {
        return Some(Kind::Electron);
    }
    // cheap test first: only a browser has a framework named after itself
    let own = app.join(format!("Contents/Frameworks/{} Framework.framework", name(app)));
    (own.exists() && BROWSERS.contains(&bundle_id(app).as_str())).then_some(Kind::Browser)
}

/// Installed apps that can use a proxy: browsers first, then by name.
pub fn installed() -> Vec<AppInfo> {
    let mut roots = vec![PathBuf::from("/Applications")];
    roots.extend(std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Applications")));
    let list = |d: &Path| std::fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path()).collect::<Vec<_>>();
    let mut out: Vec<AppInfo> = vec![];
    for p in roots.iter().flat_map(|r| list(r)) {
        let is_app = |p: &Path| p.extension().is_some_and(|x| x == "app");
        let found = if is_app(&p) { vec![p] } else if p.is_dir() { list(&p).into_iter().filter(|p| is_app(p)).collect() } else { vec![] };
        for p in found {
            // some installers add a link to the same app
            let path = p.canonicalize().unwrap_or(p);
            if out.iter().any(|a| a.path == path) {
                continue;
            }
            if let Some(kind) = kind(&path) {
                out.push(AppInfo { icon: icon(&path), path, kind });
            }
        }
    }
    out.sort_by_key(|a| (a.kind != Kind::Browser, name(&a.path).to_lowercase()));
    out
}

fn is_running(app: &Path) -> Result<bool> {
    let o = Command::new("/bin/ps").args(["-axo", "comm="]).output()?;
    let inside = app.join("Contents/MacOS");
    Ok(String::from_utf8_lossy(&o.stdout).lines().any(|l| Path::new(l).starts_with(&inside)))
}

/// Variables that command-line tools and many apps read.
pub fn variables(port: u16) -> Vec<(&'static str, String)> {
    let (http, socks) = (format!("http://127.0.0.1:{port}"), format!("socks5h://127.0.0.1:{port}"));
    let none = "localhost,127.0.0.1,::1".to_string();
    vec![("HTTP_PROXY", http.clone()), ("HTTPS_PROXY", http.clone()), ("ALL_PROXY", socks.clone()), ("NO_PROXY", none.clone()),
         ("http_proxy", http.clone()), ("https_proxy", http), ("all_proxy", socks), ("no_proxy", none)]
}

/// Arguments for /usr/bin/open.
fn open_args(app: &AppInfo, port: u16, profile: &Path) -> Vec<String> {
    let mut a: Vec<String> = vec!["-n".into(), "-a".into(), app.path.to_string_lossy().into()];
    for (k, v) in variables(port) {
        a.extend(["--env".into(), format!("{k}={v}")]);
    }
    a.extend(["--args".into(), format!("--proxy-server=socks5://127.0.0.1:{port}"),
              // calls (WebRTC) must not go around the proxy
              "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
              "--webrtc-ip-handling-policy=disable_non_proxied_udp".into()]);
    if app.kind == Kind::Browser {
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
    if app.kind == Kind::Electron && is_running(&app.path)? {
        bail!("{n} is already open, and not necessarily through this tunnel. Quit it, then open it from here.");
    }
    let profile = profiles.join(&n);
    if app.kind == Kind::Browser {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&profile).context("cannot create the browser profile")?;
    }
    let o = Command::new("/usr/bin/open").args(open_args(app, port, &profile)).output()?;
    if !o.status.success() {
        bail!("Cannot open {n}: {}", String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(())
}

/// System Settings > Accessibility > Motion > Reduce motion.
pub fn reduce_motion() -> bool {
    objc2_app_kit::NSWorkspace::sharedWorkspace().accessibilityDisplayShouldReduceMotion()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments() {
        let mut app = AppInfo { path: "/Applications/Google Chrome.app".into(), kind: Kind::Browser, icon: None };
        let a = open_args(&app, 17080, Path::new("/tmp/p q"));
        let split = a.iter().position(|x| x == "--args").unwrap();
        assert!(a[split..].contains(&"--proxy-server=socks5://127.0.0.1:17080".to_string()));
        assert!(a[split..].contains(&"--user-data-dir=/tmp/p q".to_string()));
        assert!(a[..split].contains(&"HTTPS_PROXY=http://127.0.0.1:17080".to_string()));
        assert!(!a.iter().any(|x| x.contains("host-resolver-rules")), "Chrome warns about it");
        app.kind = Kind::Electron;
        assert!(!open_args(&app, 1, Path::new("/x")).iter().any(|x| x.contains("user-data-dir")), "keeps its own data");
    }

    #[test]
    fn icons() {
        let get = |p: &str| icon(Path::new(p)).unwrap().bytes().to_vec();
        let (mail, clock) = (get("/System/Applications/Mail.app"), get("/System/Applications/Clock.app"));
        assert!(mail.starts_with(b"\x89PNG") && mail.len() > 500);
        assert_ne!(mail, clock);
    }

    /// `cargo test -p app on_this_mac -- --ignored --nocapture`
    #[test]
    #[ignore = "depends on the installed apps"]
    fn on_this_mac() {
        let l = installed();
        for a in &l {
            println!("{:?} icon={} {}", a.kind, a.icon.as_ref().map_or(0, |i| i.bytes().len()), a.path.display());
        }
        assert!(l.iter().all(|a| a.icon.is_some()));
        assert!((1..l.len()).all(|i| !l[..i].iter().any(|b| b.path == l[i].path)), "each app once");
    }

    #[test]
    fn refuses_what_cannot_work() {
        assert_eq!(kind(Path::new("/System/Applications/Mail.app")), None);
        let gone = AppInfo { path: "/nowhere/X.app".into(), kind: Kind::Electron, icon: None };
        assert!(launch(&gone, 1, Path::new("/nowhere")).is_err());
    }
}
