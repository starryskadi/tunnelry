//! Installs / removes the root helper with one macOS password prompt.

use anyhow::{anyhow, bail, Result};
use std::path::PathBuf;
use std::process::Command;
use tunnel_core::{APP_NAME, HELPER_LABEL, HELPER_PATH, SOCKET};

/// The helper is shipped next to the app's own binary (`Tunnelry.app/Contents/MacOS`, or `target/<profile>`).
fn bundled() -> Result<PathBuf> {
    let p = std::env::current_exe()?.with_file_name("tunnel-helper");
    if !p.is_file() {
        bail!("tunnel-helper is missing next to the app ({})", p.display());
    }
    Ok(p)
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn plist(uid: u32) -> String {
    // AbandonProcessGroup: tunnels stay connected while the helper is restarted or updated
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{HELPER_LABEL}</string>
<key>ProgramArguments</key><array><string>{HELPER_PATH}</string><string>--uid</string><string>{uid}</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>AbandonProcessGroup</key><true/>
<key>StandardErrorPath</key><string>/var/log/tunnelapp-helper.log</string>
</dict></plist>
"#
    )
}

fn install_script(helper: &str, uid: u32) -> String {
    let (src, dst, xml) = (quote(helper), quote(HELPER_PATH), quote(&plist(uid)));
    let pl = quote(&format!("/Library/LaunchDaemons/{HELPER_LABEL}.plist"));
    // copied to a new file first: a running program must not be written over
    format!(
        "set -e; umask 022; mkdir -p /Library/PrivilegedHelperTools; \
         /usr/bin/install -o root -g wheel -m 755 {src} {dst}.new; \
         /usr/bin/codesign --verify {dst}.new; \
         launchctl bootout system/{HELPER_LABEL} 2>/dev/null || true; \
         mv -f {dst}.new {dst}; \
         printf %s {xml} > {pl}; chown root:wheel {pl}; chmod 644 {pl}; \
         n=0; until launchctl bootstrap system {pl}; do n=$((n+1)); [ $n -lt 10 ] || exit 1; sleep 0.5; done"
    )
}

fn uninstall_script() -> String {
    format!(
        "launchctl bootout system/{HELPER_LABEL} 2>/dev/null; \
         rm -f {} {} {SOCKET}",
        quote(HELPER_PATH), quote(&format!("/Library/LaunchDaemons/{HELPER_LABEL}.plist"))
    )
}

/// `Ok(false)` = the user pressed Cancel.
fn as_admin(script: &str, why: &str) -> Result<bool> {
    // the script and text are arguments, never pasted into AppleScript source
    let out = Command::new("/usr/bin/osascript")
        .args(["-e", "on run argv", "-e",
               "do shell script (item 1 of argv) with prompt (item 2 of argv) with administrator privileges",
               "-e", "end run", script, why])
        .output()?;
    if out.status.success() {
        return Ok(true);
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if err.contains("-128") {
        return Ok(false);
    }
    Err(anyhow!("{err}"))
}

pub fn install() -> Result<bool> {
    let uid = unsafe { libc::getuid() };
    as_admin(&install_script(&bundled()?.to_string_lossy(), uid),
             &format!("{APP_NAME} installs a small background helper that connects your VPN tunnels."))
}

pub fn uninstall() -> Result<bool> {
    as_admin(&uninstall_script(), &format!("{APP_NAME} removes its background helper."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::Stdio;

    /// Only checked, never run: `sh -n` parses, `plutil -lint` validates.
    #[test]
    fn scripts_and_plist_are_well_formed() {
        for s in [install_script("/Users/x/It's here/tunnel-helper", 501), uninstall_script()] {
            assert!(Command::new("/bin/sh").args(["-n", "-c", &s]).status().unwrap().success(), "{s}");
        }
        let mut c = Command::new("/usr/bin/plutil").args(["-lint", "-"]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
        c.stdin.take().unwrap().write_all(plist(501).as_bytes()).unwrap();
        assert!(c.wait().unwrap().success());
        let echoed = Command::new("/bin/sh").args(["-c", &format!("printf %s {}", quote("a'b $(id)"))]).output().unwrap();
        assert_eq!(echoed.stdout, b"a'b $(id)");
    }
}
