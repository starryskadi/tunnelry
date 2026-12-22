//! Root helper (a launchd, systemd or Windows service). Owns everything that needs root: WireGuard interfaces, addresses,
//! routes, DNS. Talks to the app over a unix socket or named pipe (one JSON request per connection); only the installing
//! user (or root) may connect. Never runs a shell: every command is argv, every value from a config is validated first.

#[cfg_attr(unix, path = "engine/unix.rs")]
#[cfg_attr(windows, path = "engine/windows.rs")]
mod engine;
#[cfg_attr(unix, path = "service/unix.rs")]
#[cfg_attr(windows, path = "service/windows.rs")]
mod service;
#[cfg_attr(target_os = "macos", path = "sys/macos.rs")]
#[cfg_attr(target_os = "linux", path = "sys/linux.rs")]
#[cfg_attr(windows, path = "sys/windows.rs")]
mod sys;

use anyhow::{anyhow, bail, Context, Result};
use std::collections::BTreeMap;
use std::net::{IpAddr, ToSocketAddrs};
#[cfg(unix)]
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tunnel_core::{parse_addr, split_endpoint, Config, Mode, Request, Response, TunnelStatus, PROTOCOL};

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
    /// Tell our interface from a later one with the same name: this boot, and which engine it is.
    boot: String,
    socket_id: u64,
}

impl Up {
    fn alive(&self) -> bool {
        self.boot == sys::boot_id() && engine::id(&self.interface) == Some(self.socket_id) && sys::iface_exists(&self.interface)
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

#[cfg(unix)]
fn run(prog: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(prog).args(args).env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin").output()
        .with_context(|| format!("cannot start {prog}"))?;
    if !out.status.success() {
        bail!("{} {}: {}", prog, args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn log(msg: &str) {
    sys::log_line(&format!("{} {msg}", now()));
}

/// Not for security: only to notice the same key twice without keeping it in the state file.
fn hash(s: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    format!("{:016x}", h.finish())
}

/// Keeps the VPN servers reachable outside their own tunnel, through whatever network the Mac is on now.
fn pin_servers(u: &mut Up) -> Result<()> {
    for (ip, current) in &mut u.pins {
        let Some(gw) = sys::default_gateway(ip.is_ipv6()) else {
            if current.is_none() {
                bail!("no default gateway — is this computer online?");
            }
            continue; // offline for now: the next tick looks again
        };
        if current.as_ref() == Some(&gw) && sys::gateway_of(ip).as_ref() == Some(&gw) {
            continue;
        }
        if current.is_some() {
            sys::delete_host(ip);
        }
        sys::add_host(ip, &gw)?;
        *current = Some(gw);
    }
    Ok(())
}

/// Where a change of network overwrites the DNS servers (/etc/resolv.conf), the new ones become the ones to put back.
fn keep_dns(u: &mut Up) -> bool {
    let mut changed = false;
    if sys::DNS_IS_OVERWRITTEN {
        for (svc, prev) in &mut u.dns_saved {
            if let Ok(now) = sys::dns_servers(svc) {
                if now != u.dns_set {
                    *prev = now;
                    changed = sys::set_dns(svc, &u.dns_set);
                }
            }
        }
    }
    changed
}

/// Puts one service back. False = did not work, try again later.
fn restore_dns(r: &Restore, get: impl Fn(&str) -> Result<Vec<String>>, set: impl Fn(&str, &[String]) -> bool) -> bool {
    match get(&r.service) {
        Ok(now) if now != r.ours => true, // changed by someone else since: theirs to keep
        Ok(_) => set(&r.service, &r.previous),
        Err(_) => false,
    }
}

impl State {
    fn save(&self) {
        // replaced in one step: a crash half way must not lose the DNS servers to restore
        let write = |name: &str, data: serde_json::Result<Vec<u8>>| -> Result<()> {
            let (tmp, dst) = (sys::state_dir().join("state.tmp"), sys::state_dir().join(name));
            std::fs::write(&tmp, data?)?;
            Ok(std::fs::rename(&tmp, &dst)?)
        };
        let r = write("dns.json", serde_json::to_vec(&self.restore)).and_then(|()| write("state.json", serde_json::to_vec(&self.up)));
        if let Err(e) = r {
            log(&format!("cannot save state: {e}"));
        }
    }

    fn load() -> State {
        let read = |name: &str| std::fs::read(sys::state_dir().join(name)).ok();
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
            self.restore.retain(|r| !restore_dns(r, sys::dns_servers, sys::set_dns));
            changed = before != self.restore.len();
        }
        for u in self.up.values_mut() {
            let before = u.pins.clone();
            if let Err(e) = pin_servers(u) {
                log(&format!("{}: {e}", u.name));
            }
            changed |= before != u.pins;
            sys::follow(&u.interface);
            changed |= keep_dns(u);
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
        let iface = engine::start(&hash(&name))?;
        let mut u = Up { name: name.clone(), interface: iface.clone(), mode, since: now(), private_key_hash: kh,
                         routes: vec![], dns_saved: vec![], dns_set: vec![], pins: vec![],
                         boot: sys::boot_id(), socket_id: engine::id(&iface).unwrap_or(0) };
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
        if sys::interface_dns(&u.interface, &servers)? {
            return Ok(());
        }
        // all of them are read before the first is touched
        let before = sys::network_services().into_iter().map(|s| sys::dns_servers(&s).map(|d| (s, d))).collect::<Result<Vec<_>>>()?;
        u.dns_set = sys::dns_form(servers);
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
            if !sys::set_dns(svc, &u.dns_set) {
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

fn addresses(cfg: &Config) -> Result<Vec<ipnet::IpNet>> {
    cfg.addresses.iter().map(|a| parse_addr(a).ok_or_else(|| anyhow!("bad address {a}"))).collect()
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
    sys::set_up(&iface, &cfg)?;
    // every mode: programs that bind to this interface reach the internet through it
    u.routes.push(sys::bound_default(&iface, false)?);
    if cfg.has_ipv6() {
        match sys::bound_default(&iface, true) {
            Ok(r) => u.routes.push(r),
            Err(e) => log(&format!("{}: no IPv6 for bound programs: {e}", u.name)),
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
        u.routes.push(sys::add_net(&iface, &net)?);
    }
    Ok(())
}

/// Undoes `configure`. `ours` = the interface is still this tunnel's; when it is gone, its routes went with it and the
/// name may belong to another VPN by now, so only what is not tied to the interface is undone.
/// Returns the DNS settings that could not be put back.
fn teardown(u: &Up, ours: bool) -> Vec<Restore> {
    let left: Vec<Restore> = u.dns_saved.iter()
        .map(|(svc, prev)| Restore { service: svc.clone(), previous: prev.clone(), ours: u.dns_set.clone() })
        .filter(|r| !restore_dns(r, sys::dns_servers, sys::set_dns)).collect();
    for r in &left {
        log(&format!("{}: could not restore DNS of {}, will try again", u.name, r.service));
    }
    if ours {
        for r in u.routes.iter().rev() {
            sys::undo(r);
        }
    } else {
        sys::gone(&u.interface);
    }
    for (ip, gw) in &u.pins {
        if let Some(gw) = gw {
            // only if it is still our route (after a reboot it is not there)
            if sys::gateway_of(ip).as_ref() == Some(gw) {
                sys::delete_host(ip);
            }
        }
    }
    if ours {
        engine::stop(&u.interface);
    }
    left
}

/// Replaces the names of servers by their addresses, for at most 20 seconds in all.
fn look_up(config: &mut Config) -> Result<()> {
    config.validate()?;
    let (tx, rx) = std::sync::mpsc::channel();
    let c = config.clone();
    std::thread::spawn(move || tx.send(resolve_endpoints(&c)));
    *config = rx.recv_timeout(Duration::from_secs(20)).map_err(|_| anyhow!("finding the server takes too long"))??.0;
    Ok(())
}

/// One request, one answer (a line of JSON each).
fn answer(state: &Mutex<State>, line: &str) -> Result<String> {
    let mut req: Request = serde_json::from_str(line)?;
    // looked up before the state is locked: a slow name server must not block Disconnect
    let found = if let Request::Up { config, .. } = &mut req { look_up(config) } else { Ok(()) };
    let mut st = state.lock().unwrap_or_else(|p| p.into_inner());
    let error = match req {
        Request::Status => None,
        Request::Up { .. } if found.is_err() => found.err().map(|e| e.to_string()),
        Request::Up { name, mode, config } => st.up(name, mode, config).err().map(|e| e.to_string()),
        Request::Down { name } => st.down(&name).err().map(|e| e.to_string()),
    };
    Ok(serde_json::to_string(&Response { protocol: PROTOCOL, error, tunnels: st.status() })? + "\n")
}

/// Loads what was left by the last run and keeps it in order from now on.
fn begin() -> Arc<Mutex<State>> {
    let state = Arc::new(Mutex::new(State::load()));
    let ticker = state.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(TICK);
        ticker.lock().unwrap_or_else(|p| p.into_inner()).tick();
    });
    state
}

fn main() -> Result<()> {
    service::main(std::env::args().collect())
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
