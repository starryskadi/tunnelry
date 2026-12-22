//! Installs / removes the root helper; the system asks for the password (or permission) once.

use anyhow::{bail, Result};
use std::path::PathBuf;

#[cfg_attr(target_os = "macos", path = "install/macos.rs")]
#[cfg_attr(target_os = "linux", path = "install/linux.rs")]
#[cfg_attr(windows, path = "install/windows.rs")]
mod sys;
pub use sys::{install, uninstall};

/// The helper is shipped next to the app's own program.
fn bundled() -> Result<PathBuf> {
    let me = std::env::current_exe()?;
    let name = format!("tunnel-helper{}", std::env::consts::EXE_SUFFIX);
    let mut p = me.with_file_name(&name);
    if cfg!(test) {
        // a test program is some folders further down
        p = me.ancestors().skip(1).map(|d| d.join(&name)).find(|f| f.is_file()).unwrap_or(p);
    }
    if !p.is_file() {
        bail!("tunnel-helper is missing next to the app ({})", p.display());
    }
    Ok(p)
}

/// For a shell.
#[cfg(unix)]
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(all(test, not(target_os = "macos")))]
mod tests {
    use crate::client::{send, Helper, Reply};

    /// Really installs the service, and removes it again. As root or administrator nobody is asked:
    /// `cargo test -p app installs_and_removes -- --ignored`
    #[test]
    #[ignore = "changes this computer"]
    fn installs_and_removes() {
        let answers = || (0..50).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(100));
            matches!(send(&tunnel_core::Request::Status), Reply::Ok(_))
        });
        assert!(super::install().unwrap());
        assert!(answers(), "installed");
        assert!(super::install().unwrap());
        assert!(answers(), "installed over the first one");
        assert!(super::uninstall().unwrap());
        assert!(matches!(send(&tunnel_core::Request::Status), Reply::NoHelper(Helper::Missing)), "removed");
    }
}
