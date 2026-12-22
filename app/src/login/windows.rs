//! Windows: an entry in the "Run" key of the user. When switched off, a note of our own keeps it off.

use crate::win::{read, write};
use anyhow::{bail, Context, Result};
use std::path::Path;
use tunnel_core::APP_NAME;
use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const OURS: &str = r"Software\Tunnelry";
const OFF: &str = "NotAtLogin";

/// A program in a build folder, or opened inside a .zip, must never start at login.
fn fixed(exe: &Path) -> bool {
    !exe.components().any(|c| c.as_os_str().eq_ignore_ascii_case("target")) && !exe.starts_with(std::env::temp_dir())
}

pub fn is_on() -> bool {
    read(HKEY_CURRENT_USER, RUN, APP_NAME).is_some()
}

pub fn set(on: bool) -> Result<()> {
    let exe = std::env::current_exe()?;
    if !fixed(&exe) {
        bail!("Move {APP_NAME} to a folder of its own first, then open it from there.");
    }
    let command = format!("\"{}\"", exe.to_str().context("the folder of the app has a strange name")?);
    write(RUN, APP_NAME, on.then_some(&command))?;
    write(OURS, OFF, (!on).then_some("1"))
}

/// At every start: on unless it was switched off, and follows the app when it was moved.
pub fn refresh() {
    let off = read(HKEY_CURRENT_USER, OURS, OFF).is_some();
    if std::env::var_os("TUNNEL_APP_DIR").is_none() && std::env::current_exe().is_ok_and(|e| fixed(&e)) && !off {
        if let Err(e) = set(true) {
            eprintln!("open at login: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_from_a_folder_that_stays() {
        assert!(fixed(Path::new(r"C:\Users\x\Apps\Tunnelry\tunnelry.exe")));
        assert!(!fixed(Path::new(r"C:\src\target\release\tunnel-app.exe")));
        assert!(!fixed(&std::env::temp_dir().join("x.zip").join("tunnelry.exe")));
        assert!(set(true).is_err(), "a test runs from a build folder");
    }
}
