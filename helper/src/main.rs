//! Root helper (launchd daemon). Owns everything that needs root: WireGuard interfaces, addresses, routes, DNS.
//! Talks to the app over a unix socket (one JSON request per connection); only the installing user (or root) may
//! connect. Never runs a shell: every command is argv, every value from a config is validated first.
//!
//!   tunnel-helper --uid 501        (normally started by launchd)

mod engine;

use anyhow::{anyhow, bail, Context, Result};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tunnel_core::{parse_addr, split_endpoint, Config, Mode, Request, Response, TunnelStatus, PROTOCOL, SOCKET};

const RUN_DIR: &str = "/var/run/tunnel-app";
/// Survives a reboot (unlike /var/run): the DNS servers changed by a Full tunnel do too, so they must be restorable.
const STATE_DIR: &str = "/Library/Application Support/TunnelApp";
/// How often dead tunnels are cleaned up and a Full tunnel follows a network change.
const TICK: Duration = Duration::from_secs(5);

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
struct Up {
    name: String,
    interface: String,
    mode: Mode,
    since: u64,
    private_key_hash: String,
    /// `route` arguments to delete on Down (each list follows `route -q -n delete`).
    routes: Vec<Vec<String>>,
    /// network service -> previous DNS servers (empty = automatic), restored on Down.
    dns_saved: Vec<(String, Vec<String>)>,
    dns_set: Vec<String>,
    /// VPN server addresses kept outside the tunnel, and the gateway each host route uses now.
    pins: Vec<(IpAddr, Option<String>)>,
    /// Tell our interface from a later one with the same name: this boot, and the engine's control socket.
    boot: String,
    socket_id: u64,
}

impl Up {
    fn alive(&self) -> bool {
        self.boot == boot_id() && socket_id(&self.interface) == Some(self.socket_id) && iface_exists(&self.interface)
    }
}

/// DNS servers of a network service that a tunnel changed and that could not be put back yet.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
struct Restore {
    service: String,
    previous: Vec<String>,
    /// what the tunnel had set
    ours: Vec<String>,
}

struct State {
    up: BTreeMap<String, Up>,
    restore: Vec<Restore>,
    ticks: u32,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn run(prog: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(prog).args(args).env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin").output()
        .with_context(|| format!("cannot start {prog}"))?;
    if !out.status.success() {
        bail!("{} {}: {}", prog, args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn log(msg: &str) {
    eprintln!("{} {msg}", now());
}

/// Not for security: only to notice the same key twice without keeping it in the state file.
fn hash(s: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    format!("{:016x}", h.finish())
}

fn iface_exists(i: &str) -> bool {
    Command::new("/sbin/ifconfig").arg(i).output().map(|o| o.status.success()).unwrap_or(false)
}

fn boot_id() -> String {
    run("/usr/sbin/sysctl", &["-n", "kern.bootsessionuuid"]).map(|s| s.trim().to_string()).unwrap_or_default()
}

fn socket_id(iface: &str) -> Option<u64> {
    std::fs::metadata(engine::control_socket(iface)).ok().map(|m| m.ino())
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

fn default_gateway(v6: bool) -> Option<String> {
    parse_gateway(&run("/usr/sbin/netstat", &["-nr", "-f", if v6 { "inet6" } else { "inet" }]).ok()?)
}

fn family(v6: bool) -> &'static str {
    if v6 { "-inet6" } else { "-inet" }
}

/// The gateway the system uses now to reach `ip`.
fn gateway_of(ip: &IpAddr) -> Option<String> {
    let out = run("/sbin/route", &["-n", "get", family(ip.is_ipv6()), &ip.to_string()]).ok()?;
    out.lines().find_map(|l| l.trim().strip_prefix("gateway:").map(|g| g.trim().to_string()))
}

/// Keeps the VPN servers reachable outside their own tunnel, through whatever network the Mac is on now.
fn pin_servers(u: &mut Up) -> Result<()> {
    for (ip, current) in &mut u.pins {
        let Some(gw) = default_gateway(ip.is_ipv6()) else {
            if current.is_none() {
                bail!("no default gateway — is the Mac online?");
            }
            continue; // offline for now: the next tick looks again
        };
        if current.as_ref() == Some(&gw) && gateway_of(ip).as_ref() == Some(&gw) {
            continue;
        }
        let (fam, host) = (family(ip.is_ipv6()), ip.to_string());
        if current.is_some() {
            let _ = run("/sbin/route", &["-q", "-n", "delete", fam, "-host", &host]);
        }
        run("/sbin/route", &["-q", "-n", "add", fam, "-host", &host, &gw])?;
        *current = Some(gw);
    }
    Ok(())
}

fn dns_servers(svc: &str) -> Result<Vec<String>> {
    Ok(run("/usr/sbin/networksetup", &["-getdnsservers", svc])?
        .lines().map(str::trim).filter(|l| l.parse::<IpAddr>().is_ok()).map(String::from).collect())
}

/// Puts one service back. False = did not work, try again later.
fn restore_dns(r: &Restore, get: impl Fn(&str) -> Result<Vec<String>>, set: impl Fn(&str, &[String]) -> bool) -> bool {
    match get(&r.service) {
        Ok(now) if now != r.ours => true, // changed by someone else since: theirs to keep
        Ok(_) => set(&r.service, &r.previous),
        Err(_) => false,
    }
}

fn network_services() -> Vec<String> {
    run("/usr/sbin/networksetup", &["-listallnetworkservices"])
        .map(|o| o.lines().skip(1).filter(|l| !l.starts_with('*')).map(String::from).collect())
        .unwrap_or_default()
}

fn route(args: &[String]) -> Result<String> {
    run("/sbin/route", &args.iter().map(|s| s.as_str()).collect::<Vec<_>>())
}

impl State {
    fn save(&self) {
        // replaced in one step: a crash half way must not lose the DNS servers to restore
        let write = |name: &str, data: serde_json::Result<Vec<u8>>| -> Result<()> {
            let (tmp, dst) = (Path::new(STATE_DIR).join("state.tmp"), Path::new(STATE_DIR).join(name));
            std::fs::write(&tmp, data?)?;
            Ok(std::fs::rename(&tmp, &dst)?)
        };
        let r = write("dns.json", serde_json::to_vec(&self.restore)).and_then(|()| write("state.json", serde_json::to_vec(&self.up)));
        if let Err(e) = r {
            log(&format!("cannot save state: {e}"));
        }
    }

    fn load() -> State {
        let read = |name: &str| std::fs::read(Path::new(STATE_DIR).join(name)).ok();
        let up = read("state.json").and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let restore = read("dns.json").and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        // tunnels survive a helper restart; after a reboot or crash their leftovers (DNS!) are undone here
        let mut s = State { up, restore, ticks: 0 };
        s.reap();
        s
    }

    /// Cleans up after tunnels whose engine is gone (crash, reboot, stopped by hand).
    fn reap(&mut self) {
        let dead: Vec<String> = self.up.iter().filter(|(_, u)| !u.alive()).map(|(n, _)| n.clone()).collect();
        for n in &dead {
            if let Some(u) = self.up.remove(n) {
                log(&format!("{n} is gone, cleaning up"));
                self.restore.extend(teardown(&u, false));
            }
        }
        if !dead.is_empty() {
            self.save();
        }
    }

    fn tick(&mut self) {
        self.reap();
        let mut changed = false;
        self.ticks = self.ticks.wrapping_add(1);
        // every tick would start many programs for a service that is not there at the moment
        if !self.restore.is_empty() && self.ticks % 6 == 1 {
            let before = self.restore.len();
            self.restore.retain(|r| !restore_dns(r, dns_servers, set_dns));
            changed = before != self.restore.len();
        }
        for u in self.up.values_mut() {
            let before = u.pins.clone();
            if let Err(e) = pin_servers(u) {
                log(&format!("{}: {e}", u.name));
            }
            changed |= before != u.pins;
        }
        if changed {
            self.save();
        }
    }

    fn up(&mut self, name: String, mode: Mode, cfg: Config) -> Result<()> {
        tunnel_core::check_name(&name)?;
        cfg.validate()?;
        self.reap();
        if self.up.contains_key(&name) {
            bail!("{name} is already connected");
        }
        let kh = hash(&cfg.private_key);
        if let Some(o) = self.up.values().find(|u| u.private_key_hash == kh) {
            bail!("“{}” uses the same key and is connected — the server would see one device. Disconnect it first.", o.name);
        }
        if mode == Mode::Full {
            if let Some(o) = self.up.values().find(|u| u.mode == Mode::Full) {
                bail!("“{}” already sends all traffic. Only one tunnel can use “All traffic” at a time.", o.name);
            }
        }
        let iface = engine::start(&PathBuf::from(RUN_DIR).join(format!("{}.name", hash(&name))))?;
        let mut u = Up { name: name.clone(), interface: iface.clone(), mode, since: now(), private_key_hash: kh,
                         routes: vec![], dns_saved: vec![], dns_set: vec![], pins: vec![],
                         boot: boot_id(), socket_id: socket_id(&iface).unwrap_or(0) };
        let done = configure(&mut u, mode, &cfg).and_then(|()| if mode == Mode::Full { self.change_dns(&mut u, cfg.dns_servers()) } else { Ok(()) });
        if let Err(e) = done {
            self.up.remove(&name);
            self.restore.extend(teardown(&u, true));
            self.save();
            return Err(e);
        }
        log(&format!("up {name} on {iface} ({mode:?})"));
        self.up.insert(name, u);
        self.save();
        Ok(())
    }

    /// All traffic uses the tunnel's DNS servers. What was there before is on disk before anything changes.
    fn change_dns(&mut self, u: &mut Up, servers: Vec<String>) -> Result<()> {
        if servers.is_empty() {
            return Ok(());
        }
        // all of them are read before the first is touched
        let before = network_services().into_iter().map(|s| dns_servers(&s).map(|d| (s, d))).collect::<Result<Vec<_>>>()?;
        u.dns_set = servers;
        for (svc, mut prev) in before {
            // still another tunnel's: the real ones are the ones waiting to be put back
            if let Some(i) = self.restore.iter().position(|r| r.service == svc) {
                let r = self.restore.remove(i);
                if prev == r.ours {
                    prev = r.previous;
                }
            }
            u.dns_saved.push((svc, prev));
        }
        self.up.insert(u.name.clone(), u.clone());
        self.save();
        for (svc, _) in &u.dns_saved {
            if !set_dns(svc, &u.dns_set) {
                log(&format!("{}: could not set DNS of {svc}", u.name));
            }
        }
        Ok(())
    }

    fn down(&mut self, name: &str) -> Result<()> {
        let u = self.up.remove(name).ok_or_else(|| anyhow!("{name} is not connected"))?;
        self.restore.extend(teardown(&u, true));
        self.save();
        log(&format!("down {name} ({})", u.interface));
        Ok(())
    }

    fn status(&mut self) -> Vec<TunnelStatus> {
        self.reap();
        self.up.values().map(|u| {
            let peers = engine::status(&u.interface, now()).unwrap_or_else(|e| {
                log(&format!("{}: {e}", u.name));
                vec![]
            });
            TunnelStatus { name: u.name.clone(), interface: u.interface.clone(), mode: u.mode, since: u.since, peers }
        }).collect()
    }
}

fn add_route(u: &mut Up, v6: bool, args: Vec<String>) -> Result<()> {
    let family = family(v6);
    let mut full = vec!["-q".to_string(), "-n".into(), "add".into(), family.to_string()];
    full.extend(args.iter().cloned());
    route(&full)?;
    let mut del = vec![family.to_string()];
    del.extend(args);
    u.routes.push(del);
    Ok(())
}

/// Looks up every server name once, so that WireGuard and the route around the tunnel use the same address.
fn resolve_endpoints(cfg: &Config) -> Result<(Config, Vec<IpAddr>)> {
    let (mut cfg, mut ips) = (cfg.clone(), vec![]);
    for p in &mut cfg.peers {
        if let Some(e) = &p.endpoint {
            let (host, port) = split_endpoint(e)?;
            let all: Vec<_> = (host.as_str(), port).to_socket_addrs()
                .with_context(|| format!("cannot find the server {host}"))?.collect();
            let sa = all.iter().find(|a| a.is_ipv4()).or(all.first())
                .ok_or_else(|| anyhow!("cannot find the server {host}"))?;
            ips.push(sa.ip());
            p.endpoint = Some(sa.to_string());
        }
    }
    Ok((cfg, ips))
}

/// The networks a mode sends into the tunnel.
fn routed_nets(mode: Mode, cfg: &Config) -> Result<Vec<ipnet::IpNet>> {
    let has_v6 = cfg.has_ipv6();
    let mut nets: Vec<ipnet::IpNet> = vec![];
    match mode {
        Mode::AppsOnly => {}
        Mode::Split => {
            for a in cfg.peers.iter().flat_map(|p| &p.allowed_ips) {
                let net: ipnet::IpNet = a.parse()?;
                // 0.0.0.0/0 (or its two halves) in a split tunnel would be All traffic
                if net.prefix_len() > 1 && (net.addr().is_ipv4() || has_v6) && !nets.contains(&net.trunc()) {
                    nets.push(net.trunc());
                }
            }
        }
        // two halves win over the default route without replacing it
        Mode::Full => {
            nets.extend(["0.0.0.0/1".parse::<ipnet::IpNet>()?, "128.0.0.0/1".parse()?]);
            if has_v6 {
                nets.extend(["::/1".parse::<ipnet::IpNet>()?, "8000::/1".parse()?]);
            }
        }
    }
    Ok(nets)
}

fn configure(u: &mut Up, mode: Mode, cfg: &Config) -> Result<()> {
    let iface = u.interface.clone();
    let (cfg, servers) = resolve_endpoints(cfg)?;
    engine::configure(&iface, &cfg)?;
    for a in &cfg.addresses {
        let net = parse_addr(a).ok_or_else(|| anyhow!("bad address {a}"))?;
        match net.addr() {
            IpAddr::V4(ip) => run("/sbin/ifconfig", &[&iface, "inet", &net.to_string(), &ip.to_string(), "alias"])?,
            // only the address: its prefix would become a route that no list shows
            IpAddr::V6(ip) => run("/sbin/ifconfig", &[&iface, "inet6", &format!("{ip}/128"), "alias"])?,
        };
    }
    run("/sbin/ifconfig", &[&iface, "mtu", &cfg.mtu.unwrap_or(1420).to_string()])?;
    run("/sbin/ifconfig", &[&iface, "up"])?;
    // every mode: a scoped default route, so programs that bind to this interface reach the internet through it
    let scoped = vec!["-ifscope".to_string(), iface.clone(), "default".into(), "-interface".into(), iface.clone()];
    add_route(u, false, scoped.clone())?;
    if cfg.has_ipv6() {
        if let Err(e) = add_route(u, true, scoped) {
            log(&format!("{}: no IPv6 for bound programs: {e}", u.name));
        }
    }
    let nets = routed_nets(mode, &cfg)?;
    // a server inside a routed network must stay reachable outside the tunnel
    for ip in servers {
        if nets.iter().any(|n| n.contains(&ip)) && !u.pins.iter().any(|(p, _)| *p == ip) {
            u.pins.push((ip, None));
        }
    }
    pin_servers(u)?;
    for net in nets {
        add_route(u, net.addr().is_ipv6(), vec![net.to_string(), "-interface".into(), iface.clone()])?;
    }
    Ok(())
}

fn set_dns(svc: &str, servers: &[String]) -> bool {
    let mut args = vec!["-setdnsservers", svc];
    if servers.is_empty() {
        args.push("empty"); // back to automatic
    }
    args.extend(servers.iter().map(|s| s.as_str()));
    run("/usr/sbin/networksetup", &args).is_ok()
}

/// Undoes `configure`. `ours` = the interface is still this tunnel's; when it is gone, its routes went with it and the
/// name may belong to another VPN by now, so only what is not tied to the interface is undone.
/// Returns the DNS settings that could not be put back.
fn teardown(u: &Up, ours: bool) -> Vec<Restore> {
    let left: Vec<Restore> = u.dns_saved.iter()
        .map(|(svc, prev)| Restore { service: svc.clone(), previous: prev.clone(), ours: u.dns_set.clone() })
        .filter(|r| !restore_dns(r, dns_servers, set_dns)).collect();
    for r in &left {
        log(&format!("{}: could not restore DNS of {}, will try again", u.name, r.service));
    }
    if ours {
        for r in u.routes.iter().rev() {
            let mut args = vec!["-q".to_string(), "-n".into(), "delete".into()];
            args.extend(r.iter().cloned());
            let _ = route(&args);
        }
    }
    for (ip, gw) in &u.pins {
        if let Some(gw) = gw {
            // only if it is still our route (after a reboot it is not there)
            if gateway_of(ip).as_ref() == Some(gw) {
                let _ = run("/sbin/route", &["-q", "-n", "delete", family(ip.is_ipv6()), "-host", &ip.to_string()]);
            }
        }
    }
    if ours {
        // removing the control socket makes the engine exit, which destroys the interface
        let _ = std::fs::remove_file(engine::control_socket(&u.interface));
    }
    left
}

fn peer_uid(s: &UnixStream) -> Option<u32> {
    let (mut uid, mut gid) = (0 as libc::uid_t, 0 as libc::gid_t);
    (unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } == 0).then_some(uid)
}

fn serve(state: &Mutex<State>, s: UnixStream, allowed: u32) -> Result<()> {
    let uid = peer_uid(&s).ok_or_else(|| anyhow!("no peer uid"))?;
    if uid != allowed && uid != 0 {
        return Ok(()); // not logged: any user could fill the disk with it
    }
    let mut w = s.try_clone()?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut line = String::new();
    BufReader::new(s.take(1 << 20)).read_line(&mut line)?;
    let req: Request = serde_json::from_str(&line)?;
    let mut st = state.lock().unwrap_or_else(|p| p.into_inner());
    let error = match req {
        Request::Status => None,
        Request::Up { name, mode, config } => st.up(name, mode, config).err().map(|e| e.to_string()),
        Request::Down { name } => st.down(&name).err().map(|e| e.to_string()),
    };
    let resp = Response { protocol: PROTOCOL, error, tunnels: st.status() };
    w.write_all(serde_json::to_string(&resp)?.as_bytes())?;
    w.write_all(b"\n")?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == engine::FLAG) {
        return engine::run();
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
    let state = Arc::new(Mutex::new(State::load()));
    let ticker = state.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(TICK);
        ticker.lock().unwrap_or_else(|p| p.into_inner()).tick();
    });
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

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(addresses: &str, allowed: &str, endpoint: &str) -> Config {
        let k = tunnel_core::generate_private_key();
        let p = tunnel_core::public_key(&k).unwrap();
        Config::parse(&format!("[Interface]\nPrivateKey={k}\nAddress={addresses}\n[Peer]\nPublicKey={p}\nAllowedIPs={allowed}\nEndpoint={endpoint}\n")).unwrap()
    }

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

    #[test]
    fn dns_is_put_back_or_kept_for_later() {
        let r = Restore { service: "Wi-Fi".into(), previous: vec!["192.0.2.53".into()], ours: vec!["10.0.0.1".into()] };
        let ours = |_: &str| Ok(vec!["10.0.0.1".to_string()]);
        assert!(restore_dns(&r, ours, |s, d| s == "Wi-Fi" && d == ["192.0.2.53"]));
        assert!(!restore_dns(&r, ours, |_, _| false), "failed: try again");
        assert!(!restore_dns(&r, |_| bail!("not ready"), |_, _| panic!("must not touch it")), "cannot look: try again");
        assert!(restore_dns(&r, |_| Ok(vec![]), |_, _| panic!("must not touch it")), "changed by the user");
    }

    #[test]
    fn nets_per_mode() {
        let c = cfg("10.0.0.2/24", "0.0.0.0/0, ::/0, 10.1.2.3/16, fd00::/8", "192.0.2.1:1");
        let s = |m| routed_nets(m, &c).unwrap().iter().map(|n| n.to_string()).collect::<Vec<_>>();
        assert_eq!(s(Mode::Split), ["10.1.0.0/16"]);
        assert_eq!(s(Mode::Full), ["0.0.0.0/1", "128.0.0.0/1"]);
        assert!(s(Mode::AppsOnly).is_empty());
        let c = cfg("10.0.0.2/24, fd00::2/64", "0.0.0.0/0", "192.0.2.1:1");
        assert_eq!(routed_nets(Mode::Full, &c).unwrap().len(), 4);
    }

    #[test]
    fn endpoints_become_addresses() {
        let (c, ips) = resolve_endpoints(&cfg("10.0.0.2/24", "0.0.0.0/0", "localhost:51820")).unwrap();
        assert_eq!(c.peers[0].endpoint.as_deref(), Some("127.0.0.1:51820"));
        assert_eq!(ips.len(), 1);
        let (c, _) = resolve_endpoints(&cfg("10.0.0.2/24", "0.0.0.0/0", "[2001:db8::1]:51820")).unwrap();
        assert_eq!(c.peers[0].endpoint.as_deref(), Some("[2001:db8::1]:51820"));
    }
}
