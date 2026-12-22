//! Opens Tunnelry when the user logs in: a file in ~/Library/LaunchAgents. On from the first start; when switched off the
//! file stays and says so, which keeps it off.

use anyhow::{anyhow, Context, Result};
use std::path::{Path, PathBuf};

const ID: &str = "com.starry.tunnelapp.login";
const ON: &str = "<key>RunAtLoad</key><true/>";

fn file() -> Result<PathBuf> {
    Ok(PathBuf::from(std::env::var_os("HOME").ok_or_else(|| anyhow!("no home folder"))?).join("Library/LaunchAgents").join(format!("{ID}.plist")))
}

/// The .app this program runs from; None for a plain binary (development), which must never start at login.
fn bundle(exe: &Path) -> Option<&Path> {
    // a disk image, or the temporary place macOS runs a fresh download from: gone after a restart
    let passing = |p: &Path| p.starts_with("/Volumes") || p.components().any(|c| c.as_os_str() == "AppTranslocation");
    exe.parent()?.parent()?.parent().filter(|p| p.extension().is_some_and(|e| e == "app") && !passing(p))
}

fn text(app: &Path, on: bool) -> Result<String> {
    let app = app.to_str().context("the folder of the app has a strange name")?.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let run = if on { ON } else { "<key>RunAtLoad</key><false/>" };
    Ok(format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{ID}</string>
<key>AssociatedBundleIdentifiers</key><string>com.starry.tunnelapp</string>
<key>ProgramArguments</key><array><string>/usr/bin/open</string><string>{app}</string></array>
{run}
</dict></plist>
"#))
}

pub fn is_on() -> bool {
    file().ok().and_then(|f| std::fs::read_to_string(f).ok()).is_some_and(|t| t.contains(ON))
}

fn write(file: &Path, exe: &Path, on: bool) -> Result<()> {
    let app = bundle(exe).ok_or_else(|| anyhow!("Move {} to the Applications folder first, then open it from there.", tunnel_core::APP_NAME))?;
    let new = text(app, on)?;
    if std::fs::read_to_string(file).is_ok_and(|old| old == new) {
        return Ok(());
    }
    std::fs::create_dir_all(file.parent().context("no folder")?)?;
    std::fs::write(file, new).with_context(|| format!("cannot write {}", file.display()))
}

pub fn set(on: bool) -> Result<()> {
    write(&file()?, &std::env::current_exe()?, on)
}

/// At every start: on unless it was switched off, and follows the app when it was moved.
pub fn refresh() {
    let Ok(f) = file() else { return };
    if std::env::var_os("TUNNEL_APP_DIR").is_none() && std::env::current_exe().is_ok_and(|e| bundle(&e).is_some()) && (!f.exists() || is_on()) {
        if let Err(e) = set(true) {
            eprintln!("open at login: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_for_login() {
        let dir = std::env::temp_dir().join(format!("tunnelry-login-{}", std::process::id()));
        let f = dir.join("LaunchAgents/x.plist");
        let exe = Path::new("/Apps & more/Tunnelry.app/Contents/MacOS/tunnel-app");
        write(&f, exe, true).unwrap();
        let ok = std::process::Command::new("/usr/bin/plutil").args(["-extract", "ProgramArguments.1", "raw"]).arg(&f).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "/Apps & more/Tunnelry.app");
        assert!(std::fs::read_to_string(&f).unwrap().contains(ON));
        write(&f, exe, false).unwrap();
        assert!(!std::fs::read_to_string(&f).unwrap().contains(ON));
        for bad in ["/x/target/debug/tunnel-app", "/Volumes/Tunnelry/Tunnelry.app/Contents/MacOS/tunnel-app",
                    "/private/var/folders/a/T/AppTranslocation/B/d/Tunnelry.app/Contents/MacOS/tunnel-app"] {
            assert!(write(&f, Path::new(bad), true).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
