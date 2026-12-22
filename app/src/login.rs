//! Opens Tunnelry when the user logs in. On from the first start; when switched off, that is remembered too.

#[cfg_attr(target_os = "macos", path = "login/macos.rs")]
#[cfg_attr(target_os = "linux", path = "login/linux.rs")]
#[cfg_attr(windows, path = "login/windows.rs")]
mod sys;
pub use sys::{is_on, refresh, set};
