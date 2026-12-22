//! macOS: .app bundles, opened with /usr/bin/open.

use super::{AppInfo, Kind};
use anyhow::{bail, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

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

pub fn is_running(app: &Path) -> Result<bool> {
    let o = Command::new("/bin/ps").args(["-axo", "comm="]).output()?;
    let inside = app.join("Contents/MacOS");
    Ok(String::from_utf8_lossy(&o.stdout).lines().any(|l| Path::new(l).starts_with(&inside)))
}

/// Arguments for /usr/bin/open.
fn open_args(app: &Path, variables: Vec<(&str, String)>, flags: Vec<String>) -> Vec<String> {
    let mut a: Vec<String> = vec!["-n".into(), "-a".into(), app.to_string_lossy().into()];
    for (k, v) in variables {
        a.extend(["--env".into(), format!("{k}={v}")]);
    }
    a.push("--args".into());
    a.extend(flags);
    a
}

pub fn start(app: &Path, variables: Vec<(&str, String)>, flags: Vec<String>) -> Result<()> {
    let o = Command::new("/usr/bin/open").args(open_args(app, variables, flags)).output()?;
    if !o.status.success() {
        bail!("{}", String::from_utf8_lossy(&o.stderr).trim());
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
        let a = open_args(Path::new("/Applications/Google Chrome.app"), vec![("K", "v w".into())], vec!["--flag=a b".into()]);
        assert_eq!(a, ["-n", "-a", "/Applications/Google Chrome.app", "--env", "K=v w", "--args", "--flag=a b"]);
    }

    #[test]
    fn icons() {
        let get = |p: &str| icon(Path::new(p)).unwrap().bytes().to_vec();
        let (mail, clock) = (get("/System/Applications/Mail.app"), get("/System/Applications/Clock.app"));
        assert!(mail.starts_with(b"\x89PNG") && mail.len() > 500);
        assert_ne!(mail, clock);
        assert_eq!(kind(Path::new("/System/Applications/Mail.app")), None);
    }
}
