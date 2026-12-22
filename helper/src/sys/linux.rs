//! Linux: iproute2, and systemd-resolved or /etc/resolv.conf.

use crate::{log, run};
use anyhow::{bail, Result};
use std::net::IpAddr;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use tunnel_core::Config;

pub const RUN_DIR: &str = "/run/tunnelry";
/// Survives a reboot: a changed /etc/resolv.conf does too, so it must be restorable.
pub const STATE_DIR: &str = "/var/lib/tunnelry";
/// Interfaces are called tunnelry0, tunnelry1 ...
pub const PREFIX: &str = "tunnelry";
/// Routing tables of the interfaces: this plus their number.
const TABLES: u32 = 51900;
const RESOLV: &str = "/etc/resolv.conf";

pub fn state_dir() -> &'static Path {
    Path::new(STATE_DIR)
}

/// The system keeps what a service prints.
pub fn log_line(line: &str) {
    eprintln!("{line}");
}

/// DHCP clients and NetworkManager write /etc/resolv.conf anew.
pub const DNS_IS_OVERWRITTEN: bool = true;

pub fn follow(_: &str) {}

pub fn iface_exists(i: &str) -> bool {
    Path::new("/sys/class/net").join(i).exists()
}

pub fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map(|s| s.trim().to_string()).unwrap_or_default()
}

fn family(v6: bool) -> &'static str {
    if v6 { "-6" } else { "-4" }
}

/// `via 192.0.2.1 dev eth0` (or `dev ppp0`) from a line of `ip route`.
fn way(line: &str) -> Option<String> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let after = |k: &str| f.iter().position(|x| *x == k).and_then(|i| f.get(i + 1)).copied();
    let dev = after("dev").filter(|d| !d.starts_with(PREFIX))?;
    Some(after("via").map_or(format!("dev {dev}"), |g| format!("via {g} dev {dev}")))
}

/// The way of the real network: the first default route (they are listed best first) that is not a tunnel's.
fn parse_gateway(routes: &str) -> Option<String> {
    routes.lines().filter(|l| l.starts_with("default ")).find_map(way)
}

pub fn default_gateway(v6: bool) -> Option<String> {
    parse_gateway(&run("ip", &[family(v6), "route", "show", "default"]).ok()?)
}

/// The way the system uses now to reach `ip`.
pub fn gateway_of(ip: &IpAddr) -> Option<String> {
    way(run("ip", &[family(ip.is_ipv6()), "-o", "route", "get", &ip.to_string()]).ok()?.lines().next()?)
}

pub fn add_host(ip: &IpAddr, gw: &str) -> Result<()> {
    let host = ip.to_string();
    let mut a = vec![family(ip.is_ipv6()), "route", "replace", &host];
    a.extend(gw.split(' '));
    run("ip", &a).map(|_| ())
}

pub fn delete_host(ip: &IpAddr) {
    let _ = run("ip", &[family(ip.is_ipv6()), "route", "del", &ip.to_string()]);
}

/// systemd-resolved is what programs really ask.
fn resolved() -> bool {
    std::fs::canonicalize(RESOLV).is_ok_and(|p| p.starts_with("/run/systemd/resolve"))
}

/// With systemd-resolved the servers belong to the interface: nothing to put back later.
pub fn interface_dns(iface: &str, servers: &[String]) -> Result<bool> {
    if !resolved() {
        return Ok(false);
    }
    let mut a = vec!["dns", iface];
    a.extend(servers.iter().map(|s| s.as_str()));
    run("resolvectl", &a)?;
    // "~." = every name is looked up here
    run("resolvectl", &["domain", iface, "~."])?;
    run("resolvectl", &["default-route", iface, "yes"])?;
    Ok(true)
}

pub fn network_services() -> Vec<String> {
    vec![RESOLV.into()]
}

/// The lines of the file, so that putting it back loses nothing.
pub fn dns_servers(file: &str) -> Result<Vec<String>> {
    Ok(std::fs::read_to_string(file)?.lines().map(String::from).collect())
}

pub fn dns_form(servers: Vec<String>) -> Vec<String> {
    servers.iter().map(|s| format!("nameserver {s}")).collect()
}

pub fn set_dns(file: &str, lines: &[String]) -> bool {
    // written in place: it can be a link, or (in a container) a mount that cannot be replaced
    let r = std::fs::write(file, lines.iter().map(|l| format!("{l}\n")).collect::<String>());
    if let Err(e) = &r {
        log(&format!("{file}: {e}"));
    }
    r.is_ok()
}

pub fn set_up(iface: &str, cfg: &Config) -> Result<()> {
    for net in crate::addresses(cfg)? {
        // only the address: its prefix would become a route that no list shows
        let (ip, v6) = (net.addr(), net.addr().is_ipv6());
        run("ip", &[family(v6), "address", "add", &format!("{ip}/{}", if v6 { 128 } else { 32 }), "dev", iface])?;
    }
    // answers to programs bound to this interface come from addresses that the main table sends elsewhere
    if let Err(e) = std::fs::write(format!("/proc/sys/net/ipv4/conf/{iface}/rp_filter"), "2") {
        log(&format!("{iface}: rp_filter: {e}"));
    }
    run("ip", &["link", "set", "dev", iface, "mtu", &cfg.mtu.unwrap_or(1420).to_string(), "up"]).map(|_| ())
}

fn table(iface: &str) -> Result<String> {
    match iface.strip_prefix(PREFIX).and_then(|n| n.parse::<u32>().ok()) {
        Some(n) => Ok((TABLES + n).to_string()),
        None => bail!("not our interface: {iface}"),
    }
}

/// A default route only for programs that bind to this interface: a table of its own, used for nothing else.
pub fn bound_default(iface: &str, v6: bool) -> Result<Vec<String>> {
    let (f, t) = (family(v6), table(iface)?);
    run("ip", &[f, "route", "replace", "default", "dev", iface, "table", &t])?;
    let rule = [f, "rule", "del", "oif", iface, "lookup", &t].map(String::from).to_vec();
    // one left by a crash
    undo(&rule);
    run("ip", &[f, "rule", "add", "oif", iface, "lookup", &t])?;
    Ok(rule)
}

pub fn add_net(iface: &str, net: &ipnet::IpNet) -> Result<Vec<String>> {
    let (f, n) = (family(net.addr().is_ipv6()), net.to_string());
    run("ip", &[f, "route", "add", &n, "dev", iface])?;
    Ok([f, "route", "del", &n, "dev", iface].map(String::from).to_vec())
}

pub fn undo(args: &[String]) {
    let _ = run("ip", &args.iter().map(|s| s.as_str()).collect::<Vec<_>>());
}

/// The interface is gone and its routes with it, but rules stay.
pub fn gone(iface: &str) {
    if let Ok(t) = table(iface) {
        for f in ["-4", "-6"] {
            undo(&[f, "rule", "del", "oif", iface, "lookup", &t].map(String::from));
        }
    }
}

pub fn peer_uid(s: &UnixStream) -> Option<u32> {
    let mut c = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut c as *mut libc::ucred).cast(), &mut len)
    };
    (r == 0 && len as usize == std::mem::size_of::<libc::ucred>()).then_some(c.uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_ignores_tunnels() {
        let t = "default dev tunnelry0 scope link \ndefault via 192.0.2.1 dev wlan0 proto dhcp src 192.0.2.9 metric 600 \n";
        assert_eq!(parse_gateway(t).as_deref(), Some("via 192.0.2.1 dev wlan0"));
        assert_eq!(parse_gateway("default dev ppp0 scope link").as_deref(), Some("dev ppp0"));
        assert_eq!(parse_gateway("default dev tunnelry3 scope link"), None);
        assert_eq!(way("198.51.100.7 via 192.0.2.1 dev eth0 src 192.0.2.9 uid 0 \\    cache").as_deref(), Some("via 192.0.2.1 dev eth0"));
        assert_eq!(table("tunnelry2").unwrap(), "51902");
        assert!(table("eth0").is_err());
    }
}
