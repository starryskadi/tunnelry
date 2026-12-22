//! Talks to the root helper (blocking: call from a background task).

use anyhow::{anyhow, Context, Result};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream as Stream;
use std::process::Command;
use std::time::Duration;
use tunnel_core::{Request, Response, PROTOCOL, SOCKET};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Helper {
    Checking,
    Missing,
    Outdated,
    Ready,
}

pub enum Reply {
    /// The state now, and why the request itself failed (if it did).
    Ok(Response),
    NoHelper(Helper),
    Failed(String),
}

pub fn send(req: &Request) -> Reply {
    let s = match connect() {
        Ok(s) => s,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            return Reply::NoHelper(Helper::Missing);
        }
        Err(e) => return Reply::Failed(format!("Cannot reach the helper: {e}")),
    };
    match talk(s, req) {
        Ok(r) if r.protocol != PROTOCOL => Reply::NoHelper(Helper::Outdated),
        Ok(r) => Reply::Ok(r),
        Err(e) => Reply::Failed(format!("The helper did not answer: {e}")),
    }
}

/// Connecting a VPN can wait for a slow DNS lookup of its server.
const PATIENCE: Duration = Duration::from_secs(45);

#[cfg(unix)]
fn connect() -> std::io::Result<Stream> {
    let s = Stream::connect(SOCKET)?;
    s.set_read_timeout(Some(PATIENCE))?;
    Ok(s)
}

#[cfg(windows)]
type Stream = std::fs::File;

#[cfg(windows)]
fn connect() -> std::io::Result<Stream> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
    let mut tries = 0;
    let s = loop {
        // read and write only; whoever is at the other end must not act in our name
        match std::fs::OpenOptions::new().access_mode(0x12019b).security_qos_flags(SECURITY_IDENTIFICATION).open(SOCKET) {
            // just taken by another request: there is a new one in a moment
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tries < 100 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            r => break r?,
        }
    };
    if !is_system(&s)? {
        return Err(std::io::Error::other("another program answers in its place"));
    }
    Ok(s)
}

/// The settings hold private keys: only the service may get them. No other user can make a pipe that LocalSystem owns.
#[cfg(windows)]
fn is_system(s: &Stream) -> std::io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{IsWellKnownSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION};
    let (mut owner, mut sd, none) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
    unsafe {
        let r = GetSecurityInfo(s.as_raw_handle(), SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, std::ptr::null_mut(), none, std::ptr::null_mut(), &mut sd);
        if r != 0 {
            return Err(std::io::Error::from_raw_os_error(r as i32));
        }
        let ok = IsWellKnownSid(owner, WinLocalSystemSid) != 0;
        windows_sys::Win32::Foundation::LocalFree(sd);
        Ok(ok)
    }
}

/// A file has no time limit for reading, so somebody else waits.
#[cfg(windows)]
fn talk(s: Stream, req: &Request) -> Result<Response> {
    let line = serde_json::to_vec(req)?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(exchange(s, line)));
    rx.recv_timeout(PATIENCE).map_err(|_| anyhow!("it takes too long"))?
}

#[cfg(unix)]
fn talk(s: Stream, req: &Request) -> Result<Response> {
    exchange(s, serde_json::to_vec(req)?)
}

fn exchange(mut s: Stream, mut line: Vec<u8>) -> Result<Response> {
    line.push(b'\n');
    s.write_all(&line)?;
    let mut out = String::new();
    BufReader::new(s.take(1 << 22)).read_line(&mut out)?;
    serde_json::from_str(&out).context("unexpected answer")
}

/// The curl that comes with the system.
#[cfg(unix)]
pub fn curl() -> Command {
    Command::new("/usr/bin/curl")
}

#[cfg(windows)]
pub fn curl() -> Command {
    use std::os::windows::process::CommandExt;
    let system = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let mut c = Command::new(std::path::Path::new(&system).join(r"System32\curl.exe"));
    c.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    c
}

/// How curl is told to use an interface: there is no name for it on Windows, but an address of it does the same.
fn way_out(iface: &str) -> Result<String> {
    #[cfg(unix)]
    return Ok(iface.into());
    #[cfg(windows)]
    crate::win::addresses(iface).first().map(|a| a.to_string()).ok_or_else(|| anyhow!("{iface} has no address"))
}

/// Public address and country as seen from the internet through `iface`.
pub fn exit_ip(iface: &str) -> Result<String> {
    let out = curl().args(["-q", "-s", "-m", "8", "--noproxy", "*", "--interface", &way_out(iface)?, "https://1.1.1.1/cdn-cgi/trace"]).output()?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)).map(str::to_string);
    let ip = get("ip=").ok_or_else(|| anyhow!("no answer through this tunnel"))?;
    Ok(match get("loc=") {
        Some(c) => format!("{ip} ({c})"),
        None => ip,
    })
}
