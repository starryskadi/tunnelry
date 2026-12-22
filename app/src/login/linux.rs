//! Linux: a file in ~/.config/autostart. When switched off the file stays and says so, which keeps it off.

use anyhow::{anyhow, bail, Context, Result};
use std::path::{Path, PathBuf};
use tunnel_core::APP_NAME;

const OFF: &str = "Hidden=true";

fn file() -> Result<PathBuf> {
    let config = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(std::env::var_os("HOME").ok_or_else(|| anyhow!("no home folder"))?).join(".config"),
    };
    Ok(config.join("autostart/tunnelry.desktop"))
}

/// A program in a build folder must never start at login.
fn fixed(exe: &Path) -> bool {
    !exe.components().any(|c| c.as_os_str() == "target")
}

fn text(exe: &Path, on: bool) -> Result<String> {
    let exe = exe.to_str().filter(|e| !e.contains(['\n', '%'])).context("the folder of the app has a strange name")?;
    // quoted for the Exec line, then once more for the file
    let quoted = exe.chars().flat_map(|c| if "\"`$\\".contains(c) { vec!['\\', '\\', c] } else { vec![c] }).collect::<String>();
    Ok(format!("[Desktop Entry]\nType=Application\nName={APP_NAME}\nExec=\"{quoted}\"\nX-GNOME-Autostart-enabled={on}\n{}", if on { String::new() } else { format!("{OFF}\n") }))
}

pub fn is_on() -> bool {
    file().ok().and_then(|f| std::fs::read_to_string(f).ok()).is_some_and(|t| !t.contains(OFF))
}

fn write(file: &Path, exe: &Path, on: bool) -> Result<()> {
    if !fixed(exe) {
        bail!("Install {APP_NAME} first, then open it from the menu.");
    }
    let new = text(exe, on)?;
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
    if std::env::var_os("TUNNEL_APP_DIR").is_none() && std::env::current_exe().is_ok_and(|e| fixed(&e)) && (!f.exists() || is_on()) {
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
        let on = text(Path::new("/opt/My $App/tunnelry"), true).unwrap();
        assert!(on.contains("Exec=\"/opt/My \\\\$App/tunnelry\"\n") && !on.contains(OFF), "{on}");
        assert!(text(Path::new("/opt/x"), false).unwrap().contains(OFF));
        assert!(write(Path::new("/nowhere/x"), Path::new("/x/target/debug/tunnel-app"), true).is_err());
    }
}
