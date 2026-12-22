//! macOS: ifconfig, route and networksetup.

use crate::run;
use anyhow::Result;
use std::net::IpAddr;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use tunnel_core::Config;

pub const RUN_DIR: &str = "/var/run/tunnel-app";
/// Survives a reboot (unlike /var/run): the DNS servers changed by a Full tunnel do too, so they must be restorable.
pub const STATE_DIR: &str = "/Library/Application Support/TunnelApp";

pub fn state_dir() -> &'static Path {
    Path::new(STATE_DIR)
}

/// The system keeps what a service prints.
pub fn log_line(line: &str) {
    eprintln!("{line}");
}

/// Changed by the user in System Settings: theirs to keep.
pub const DNS_IS_OVERWRITTEN: bool = false;

pub fn follow(_: &str) {}

pub fn iface_exists(i: &str) -> bool {
    Command::new("/sbin/ifconfig").arg(i).output().map(|o| o.status.success()).unwrap_or(false)
}

pub fn boot_id() -> String {
    run("/usr/sbin/sysctl", &["-n", "kern.bootsessionuuid"]).map(|s| s.trim().to_string()).unwrap_or_default()
}

/// The gateway of the real network from `netstat -nr`: skips tunnels' default routes (scoped, or on a utun).
fn parse_gateway(netstat: &str) -> Option<String> {
    netstat.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let ok = f.len() >= 4 && f[0] == "default" && !f[2].contains('I') && !f[3].starts_with("utun")
            && f[1].split('%').next().is_some_and(|g| g.parse::<IpAddr>().is_ok());
        ok.then(|| f[1].to_string())
    })
}

pub fn default_gateway(v6: bool) -> Option<String> {
    parse_gateway(&run("/usr/sbin/netstat", &["-nr", "-f", if v6 { "inet6" } else { "inet" }]).ok()?)
}

fn family(v6: bool) -> &'static str {
    if v6 { "-inet6" } else { "-inet" }
}

/// The gateway the system uses now to reach `ip`.
pub fn gateway_of(ip: &IpAddr) -> Option<String> {
    let out = run("/sbin/route", &["-n", "get", family(ip.is_ipv6()), &ip.to_string()]).ok()?;
    out.lines().find_map(|l| l.trim().strip_prefix("gateway:").map(|g| g.trim().to_string()))
}

pub fn add_host(ip: &IpAddr, gw: &str) -> Result<()> {
    run("/sbin/route", &["-q", "-n", "add", family(ip.is_ipv6()), "-host", &ip.to_string(), gw]).map(|_| ())
}

pub fn delete_host(ip: &IpAddr) {
    let _ = run("/sbin/route", &["-q", "-n", "delete", family(ip.is_ipv6()), "-host", &ip.to_string()]);
}

pub fn dns_servers(svc: &str) -> Result<Vec<String>> {
    Ok(run("/usr/sbin/networksetup", &["-getdnsservers", svc])?
        .lines().map(str::trim).filter(|l| l.parse::<IpAddr>().is_ok()).map(String::from).collect())
}

pub fn network_services() -> Vec<String> {
    run("/usr/sbin/networksetup", &["-listallnetworkservices"])
        .map(|o| o.lines().skip(1).filter(|l| !l.starts_with('*')).map(String::from).collect())
        .unwrap_or_default()
}

fn route(args: &[String]) -> Result<String> {
    run("/sbin/route", &args.iter().map(|s| s.as_str()).collect::<Vec<_>>())
}

pub fn set_dns(svc: &str, servers: &[String]) -> bool {
    let mut args = vec!["-setdnsservers", svc];
    if servers.is_empty() {
        args.push("empty"); // back to automatic
    }
    args.extend(servers.iter().map(|s| s.as_str()));
    run("/usr/sbin/networksetup", &args).is_ok()
}

/// How `dns_servers` will report these servers once they are set.
pub fn dns_form(servers: Vec<String>) -> Vec<String> {
    servers
}

/// DNS servers that belong to the interface and go away with it. False = this system has no such thing.
pub fn interface_dns(_iface: &str, _servers: &[String]) -> Result<bool> {
    Ok(false)
}

pub fn set_up(iface: &str, cfg: &Config) -> Result<()> {
    for net in crate::addresses(cfg)? {
        match net.addr() {
            IpAddr::V4(ip) => run("/sbin/ifconfig", &[iface, "inet", &net.to_string(), &ip.to_string(), "alias"])?,
            // only the address: its prefix would become a route that no list shows
            IpAddr::V6(ip) => run("/sbin/ifconfig", &[iface, "inet6", &format!("{ip}/128"), "alias"])?,
        };
    }
    run("/sbin/ifconfig", &[iface, "mtu", &cfg.mtu.unwrap_or(1420).to_string()])?;
    run("/sbin/ifconfig", &[iface, "up"]).map(|_| ())
}

/// Adds a route; returns what `undo` needs to take it away.
fn add_route(v6: bool, args: Vec<String>) -> Result<Vec<String>> {
    let mut full = vec!["-q".to_string(), "-n".into(), "add".into(), family(v6).to_string()];
    full.extend(args.iter().cloned());
    route(&full)?;
    let mut del = vec![family(v6).to_string()];
    del.extend(args);
    Ok(del)
}

/// A default route only for programs that bind to this interface.
pub fn bound_default(iface: &str, v6: bool) -> Result<Vec<String>> {
    add_route(v6, ["-ifscope", iface, "default", "-interface", iface].map(String::from).to_vec())
}

pub fn add_net(iface: &str, net: &ipnet::IpNet) -> Result<Vec<String>> {
    add_route(net.addr().is_ipv6(), vec![net.to_string(), "-interface".into(), iface.to_string()])
}

pub fn undo(args: &[String]) {
    let mut a = vec!["-q".to_string(), "-n".into(), "delete".into()];
    a.extend(args.iter().cloned());
    let _ = route(&a);
}

/// The interface is gone; what does not go with it.
pub fn gone(_iface: &str) {}

pub fn peer_uid(s: &UnixStream) -> Option<u32> {
    let (mut uid, mut gid) = (0 as libc::uid_t, 0 as libc::gid_t);
    (unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } == 0).then_some(uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_ignores_tunnels() {
        let t = "Destination        Gateway            Flags               Netif Expire\n\
                 default            link#30            UCSIg               utun9\n\
                 default            10.8.0.1           UGSc                utun5\n\
                 default            192.168.1.1        UGScg                 en0\n\
                 default            utun4              UScIg               utun4\n";
        assert_eq!(parse_gateway(t).as_deref(), Some("192.168.1.1"));
        assert_eq!(parse_gateway("default utun4 UScIg utun4\n"), None);
        assert_eq!(parse_gateway("default fe80::1%en0 UGcg en0\n").as_deref(), Some("fe80::1%en0"));
    }
}
