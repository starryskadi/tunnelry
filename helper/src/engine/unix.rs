//! The WireGuard engine (boringtun), built into this binary: no Homebrew, `wg` or `wireguard-go` needed.
//!
//! Each tunnel is its own process, `tunnel-helper --engine`, so one tunnel can never take down another and tunnels
//! stay up while the helper is restarted or updated. It is driven over its control socket with WireGuard's standard
//! text protocol (https://www.wireguard.com/xplatform/); deleting that socket ends it.

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tunnel_core::{Config, PeerStatus};

const SOCKETS: &str = "/var/run/wireguard";
pub const FLAG: &str = "--engine";

fn control_socket(iface: &str) -> String {
    format!("{SOCKETS}/{iface}.sock")
}

/// Body of the `--engine` process: creates the interface and runs until its control socket is removed.
/// `name`: the interface; on macOS always "utun", and the system adds a number.
pub fn run(name: &str) -> Result<()> {
    use boringtun::device::{DeviceConfig, DeviceHandle};
    // the control socket hands out keys: root only
    unsafe { libc::umask(0o077) };
    // connected sockets stick to the network they were opened on and would not survive a Wi-Fi change
    let config = DeviceConfig {
        n_threads: 4,
        use_connected_socket: false,
        #[cfg(target_os = "linux")]
        use_multi_queue: false,
        #[cfg(target_os = "linux")]
        uapi_fd: -1,
    };
    let mut dev = DeviceHandle::new(name, config).map_err(|e| anyhow!("cannot create the interface: {e}"))?;
    dev.wait();
    Ok(())
}

#[cfg(target_os = "macos")]
fn new_name() -> Result<String> {
    Ok("utun".into())
}

#[cfg(target_os = "macos")]
fn ready(_name: &str, name_file: &Path) -> Option<String> {
    std::fs::read_to_string(name_file).ok().filter(|s| s.starts_with("utun")).map(|s| s.trim().to_string())
}

#[cfg(target_os = "linux")]
fn new_name() -> Result<String> {
    (0..100).map(|n| format!("{}{n}", crate::sys::PREFIX)).find(|n| !crate::sys::iface_exists(n))
        .ok_or_else(|| anyhow!("too many VPNs are connected"))
}

#[cfg(target_os = "linux")]
fn ready(name: &str, _name_file: &Path) -> Option<String> {
    (crate::sys::iface_exists(name) && UnixStream::connect(control_socket(name)).is_ok()).then(|| name.to_string())
}

/// Tells this engine from a later one with the same interface name.
pub fn id(iface: &str) -> Option<u64> {
    std::fs::metadata(control_socket(iface)).ok().map(|m| m.ino())
}

/// Removing the control socket makes the engine exit, which destroys the interface.
pub fn stop(iface: &str) {
    let _ = std::fs::remove_file(control_socket(iface));
}

/// Starts an engine process and returns the name of its interface. `tag`: always the same for a VPN.
pub fn start(tag: &str) -> Result<String> {
    let name_file = &Path::new(crate::sys::RUN_DIR).join(format!("{tag}.name"));
    // the folder must exist with normal rights before the engine (umask 077) would create it
    std::fs::create_dir_all(SOCKETS)?;
    // whoever owns it could put a socket of their own in place and be given the private key
    let m = std::fs::symlink_metadata(SOCKETS)?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        bail!("{SOCKETS} belongs to another program. Restart the computer and try again.");
    }
    let _ = std::fs::remove_file(name_file);
    let name = new_name()?;
    let mut child = Command::new(std::env::current_exe()?).args([FLAG, &name])
        // boringtun gives the socket folder to $USER: an empty environment keeps it root's
        .env_clear().env("WG_TUN_NAME_FILE", name_file)
        .current_dir("/").stdin(Stdio::null()).stdout(Stdio::null())
        .process_group(0).spawn().context("cannot start the WireGuard engine")?;
    let t0 = Instant::now();
    let iface = loop {
        if let Some(i) = ready(&name, name_file) {
            break Ok(i);
        }
        if let Some(st) = child.try_wait()? {
            break Err(anyhow!("the WireGuard engine stopped ({st})"));
        }
        if t0.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            break Err(anyhow!("the WireGuard engine did not create an interface"));
        }
        std::thread::sleep(Duration::from_millis(30));
    };
    let _ = std::fs::remove_file(name_file);
    // collect its exit status whenever it ends, so it does not stay behind as a zombie
    std::thread::spawn(move || child.wait());
    iface
}

fn hex(key_b64: &str) -> Result<String> {
    let b = B64.decode(key_b64.trim()).map_err(|_| anyhow!("key is not base64"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

fn set_text(cfg: &Config) -> Result<String> {
    let mut s = format!("set=1\nprivate_key={}\n", hex(&cfg.private_key)?);
    if let Some(p) = cfg.listen_port {
        s += &format!("listen_port={p}\n");
    }
    s += "replace_peers=true\n";
    for p in &cfg.peers {
        s += &format!("public_key={}\n", hex(&p.public_key)?);
        if let Some(k) = &p.preshared_key {
            s += &format!("preshared_key={}\n", hex(k)?);
        }
        if let Some(e) = &p.endpoint {
            s += &format!("endpoint={e}\n");
        }
        if let Some(k) = p.keepalive.filter(|k| *k > 0) {
            s += &format!("persistent_keepalive_interval={k}\n");
        }
        s += "replace_allowed_ips=true\n";
        for a in &p.allowed_ips {
            s += &format!("allowed_ip={}\n", a.parse::<ipnet::IpNet>()?.trunc());
        }
    }
    Ok(s + "\n")
}

/// `now` turns boringtun's "seconds since the last handshake" into a time.
fn parse_status(text: &str, now: u64) -> Vec<PeerStatus> {
    let mut peers: Vec<PeerStatus> = vec![];
    for (k, v) in text.lines().filter_map(|l| l.split_once('=')) {
        if k == "public_key" {
            let bytes: Vec<u8> = (0..v.len() / 2)
                .filter_map(|i| v.get(2 * i..2 * i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect();
            peers.push(PeerStatus { public_key: B64.encode(bytes), ..Default::default() });
            continue;
        }
        let Some(p) = peers.last_mut() else { continue };
        match k {
            "endpoint" => p.endpoint = Some(v.to_string()),
            "last_handshake_time_sec" => p.latest_handshake = v.parse().map_or(0, |age: u64| now.saturating_sub(age)),
            "rx_bytes" => p.rx = v.parse().unwrap_or(0),
            "tx_bytes" => p.tx = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    peers
}

fn talk(iface: &str, request: &str) -> Result<String> {
    let mut s = UnixStream::connect(control_socket(iface)).context("the WireGuard engine is not running")?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(request.as_bytes())?;
    let mut out = String::new();
    s.take(1 << 20).read_to_string(&mut out)?;
    match out.lines().find_map(|l| l.strip_prefix("errno=")) {
        Some("0") => Ok(out),
        // never include the request here: it holds the keys
        Some(e) => bail!("the WireGuard engine refused the settings (error {e})"),
        None => bail!("no answer from the WireGuard engine"),
    }
}

pub fn configure(iface: &str, cfg: &Config) -> Result<()> {
    talk(iface, &set_text(cfg)?).map(|_| ())
}

pub fn status(iface: &str, now: u64) -> Result<Vec<PeerStatus>> {
    Ok(parse_status(&talk(iface, "get=1\n\n")?, now))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_text() {
        let key = B64.encode([1u8; 32]);
        let cfg = Config::parse(&format!("[Interface]\nPrivateKey={key}\nAddress=10.0.0.2/32\n[Peer]\nPublicKey={key}\nPresharedKey={key}\nAllowedIPs=10.1.2.3/16\nEndpoint=192.0.2.1:51820\nPersistentKeepalive=0\n")).unwrap();
        let h = "01".repeat(32);
        assert_eq!(set_text(&cfg).unwrap(), format!("set=1\nprivate_key={h}\nreplace_peers=true\npublic_key={h}\npreshared_key={h}\nendpoint=192.0.2.1:51820\nreplace_allowed_ips=true\nallowed_ip=10.1.0.0/16\n\n"));
    }

    #[test]
    fn status_text() {
        let t = format!("own_public_key={0}\nlisten_port=5\npublic_key={0}\nendpoint=192.0.2.1:1\nallowed_ip=0.0.0.0/0\nlast_handshake_time_sec=30\nlast_handshake_time_nsec=5\nrx_bytes=7\ntx_bytes=9\npublic_key={0}\nrx_bytes=0\ntx_bytes=0\nerrno=0\n\n", "01".repeat(32));
        let p = parse_status(&t, 1000);
        assert_eq!(p.len(), 2);
        assert_eq!((p[0].latest_handshake, p[0].rx, p[0].tx), (970, 7, 9));
        assert_eq!(p[0].public_key, B64.encode([1u8; 32]));
        assert_eq!((p[1].latest_handshake, p[1].endpoint.is_none()), (0, true));
    }
}
