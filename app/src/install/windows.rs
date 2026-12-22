//! Windows: the helper installs itself as a service; Windows asks for permission first.

use super::bundled;
use crate::win::wide;
use anyhow::{anyhow, bail, Result};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, ERROR_CANCELLED};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

/// Of the person using the app, who is not always the one whose password allows the installation.
fn my_sid() -> Result<String> {
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // aligned for the structure at its start
        let (mut buf, mut len) = ([0u64; 32], 0);
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut len) != 0;
        CloseHandle(token);
        let mut text = null_mut();
        if !ok || ConvertSidToStringSidW((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text) == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let n = (0..).take_while(|i| *text.add(*i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text.cast());
        Ok(s)
    }
}

/// `Ok(false)` = the user pressed No.
fn as_admin(args: &str) -> Result<bool> {
    let helper = bundled()?;
    if !helper.with_file_name("wireguard.dll").is_file() {
        bail!("wireguard.dll is missing next to the app");
    }
    let why = std::env::temp_dir().join(format!("tunnelry-{:08x}{:08x}.txt", tunnel_core::random_u32(), tunnel_core::random_u32()));
    let (verb, file) = (wide("runas"), wide(helper.to_str().ok_or_else(|| anyhow!("the folder of the app has a strange name"))?));
    let args = wide(&format!("{args} \"{}\"", why.display()));
    let code = unsafe {
        let mut i: SHELLEXECUTEINFOW = std::mem::zeroed();
        i.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        i.fMask = SEE_MASK_NOCLOSEPROCESS;
        (i.lpVerb, i.lpFile, i.lpParameters, i.nShow) = (verb.as_ptr(), file.as_ptr(), args.as_ptr(), SW_HIDE);
        if ShellExecuteExW(&mut i) == 0 {
            if GetLastError() == ERROR_CANCELLED {
                return Ok(false);
            }
            return Err(std::io::Error::last_os_error().into());
        }
        let mut code = 1;
        WaitForSingleObject(i.hProcess, INFINITE);
        GetExitCodeProcess(i.hProcess, &mut code);
        CloseHandle(i.hProcess);
        code
    };
    let text = std::fs::read_to_string(&why).unwrap_or_default();
    let _ = std::fs::remove_file(&why);
    if code != 0 {
        bail!("{}", if text.is_empty() { format!("the helper stopped with code {code}") } else { text });
    }
    Ok(true)
}

pub fn install() -> Result<bool> {
    as_admin(&format!("--install {}", my_sid()?))
}

pub fn uninstall() -> Result<bool> {
    as_admin("--uninstall")
}

#[cfg(test)]
mod tests {
    #[test]
    fn knows_who_runs_it() {
        assert!(super::my_sid().unwrap().starts_with("S-1-5-"));
    }
}
