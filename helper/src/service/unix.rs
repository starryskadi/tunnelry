//! macOS and Linux: started by launchd or systemd as `tunnel-helper --uid <user id>`, listens on a unix socket.

use crate::{answer, begin, engine, log, sys, State};
use anyhow::{anyhow, Result};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Mutex;
use std::time::Duration;
use sys::{RUN_DIR, STATE_DIR};
use tunnel_core::{PROTOCOL, SOCKET};

fn serve(state: &Mutex<State>, s: UnixStream, allowed: u32) -> Result<()> {
    let uid = sys::peer_uid(&s).ok_or_else(|| anyhow!("no peer uid"))?;
    if uid != allowed && uid != 0 {
        return Ok(()); // not logged: any user could fill the disk with it
    }
    let mut w = s.try_clone()?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut line = String::new();
    BufReader::new(s.take(1 << 20)).read_line(&mut line)?;
    Ok(w.write_all(answer(state, &line)?.as_bytes())?)
}

pub fn main(args: Vec<String>) -> Result<()> {
    if args.get(1).is_some_and(|a| a == engine::FLAG) {
        return engine::run(args.get(2).map_or("utun", |s| s.as_str()));
    }
    let allowed: u32 = args.iter().position(|a| a == "--uid").and_then(|i| args.get(i + 1)).and_then(|v| v.parse().ok())
        .ok_or_else(|| anyhow!("usage: tunnel-helper --uid <user id>"))?;
    for d in [RUN_DIR, STATE_DIR] {
        std::fs::create_dir_all(d)?;
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
    }
    let _ = std::fs::remove_file(SOCKET);
    let listener = UnixListener::bind(SOCKET)?;
    std::fs::set_permissions(SOCKET, std::fs::Permissions::from_mode(0o666))?; // checked per connection (uid)
    let state = begin();
    log(&format!("helper up, protocol {PROTOCOL}, user {allowed}"));
    for conn in listener.incoming() {
        match conn {
            Ok(s) => {
                if let Err(e) = serve(&state, s, allowed) {
                    log(&format!("request failed: {e}"));
                }
            }
            Err(e) => log(&format!("accept: {e}")),
        }
    }
    Ok(())
}
