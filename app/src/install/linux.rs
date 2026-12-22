//! Linux: a systemd service, installed through polkit's password window (pkexec).

use super::{bundled, quote};
use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::Command;
use tunnel_core::{HELPER_PATH, SOCKET};

const SERVICE: &str = "tunnelry-helper.service";

fn unit(uid: u32) -> String {
    // KillMode: tunnels stay connected while the helper is restarted or updated
    format!("[Unit]\nDescription=Tunnelry VPN helper\nAfter=network.target\n\n[Service]\nExecStart={HELPER_PATH} --uid {uid}\nRestart=always\n\
             RestartSec=1\nKillMode=process\n\n[Install]\nWantedBy=multi-user.target\n")
}

fn install_script(helper: &str, uid: u32) -> String {
    let (src, dst, text, file) = (quote(helper), quote(HELPER_PATH), quote(&unit(uid)), quote(&format!("/etc/systemd/system/{SERVICE}")));
    // copied to a new file first: a running program must not be written over
    format!("set -e; umask 022; mkdir -p /usr/local/libexec; install -o root -g root -m 755 {src} {dst}.new; mv -f {dst}.new {dst}; \
             printf %s {text} > {file}; chmod 644 {file}; systemctl daemon-reload; systemctl enable {SERVICE}; systemctl restart {SERVICE}")
}

fn uninstall_script() -> String {
    format!("systemctl disable --now {SERVICE} 2>/dev/null; rm -f {} /etc/systemd/system/{SERVICE} {SOCKET}; systemctl daemon-reload", quote(HELPER_PATH))
}

/// `Ok(false)` = the user pressed Cancel.
fn as_admin(script: &str) -> Result<bool> {
    if !Path::new("/run/systemd/system").exists() {
        bail!("Tunnelry needs a Linux with systemd to run its helper.");
    }
    let out = Command::new("pkexec").args(["/bin/sh", "-c", script]).output().context("cannot ask for your password: pkexec (polkit) is missing")?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(126) => Ok(false),
        _ => bail!("{}", String::from_utf8_lossy(&out.stderr).trim()),
    }
}

pub fn install() -> Result<bool> {
    as_admin(&install_script(&bundled()?.to_string_lossy(), unsafe { libc::getuid() }))
}

pub fn uninstall() -> Result<bool> {
    as_admin(&uninstall_script())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only checked, never run.
    #[test]
    fn scripts_are_well_formed() {
        for s in [install_script("/home/x/It's here/tunnel-helper", 1000), uninstall_script()] {
            assert!(Command::new("/bin/sh").args(["-n", "-c", &s]).status().unwrap().success(), "{s}");
        }
        assert!(unit(1000).contains("--uid 1000\n") && unit(1).contains("KillMode=process"));
    }
}
