//! Talks to the root helper (blocking: call from a background task).

use anyhow::{anyhow, Context, Result};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::net::UnixStream;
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
    let s = match UnixStream::connect(SOCKET) {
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

fn talk(mut s: UnixStream, req: &Request) -> Result<Response> {
    // connecting can wait for a slow DNS lookup of the server
    s.set_read_timeout(Some(Duration::from_secs(45)))?;
    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    s.write_all(&line)?;
    let mut out = String::new();
    BufReader::new(s).read_line(&mut out)?;
    serde_json::from_str(&out).context("unexpected answer")
}

/// Public address and country as seen from the internet through `iface`.
pub fn exit_ip(iface: &str) -> Result<String> {
    let out = Command::new("/usr/bin/curl")
        .args(["-q", "-s", "-m", "8", "--noproxy", "*", "--interface", iface, "https://1.1.1.1/cdn-cgi/trace"]).output()?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)).map(str::to_string);
    let ip = get("ip=").ok_or_else(|| anyhow!("no answer through this tunnel"))?;
    Ok(match get("loc=") {
        Some(c) => format!("{ip} ({c})"),
        None => ip,
    })
}
