//! Real test through the installed helper: two tunnels on this Mac that are each other's server, over 127.0.0.1.
//! A in "Split" with a list of its own (a network reserved for documentation, so no real traffic is moved), B in
//! "Only what I choose", without addresses. `cargo run -p tunnel-core --example loopback`
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::Duration;
use tunnel_core::{generate_private_key, public_key, Config, Mode, Peer, Request, Response, SOCKET};

fn ask(r: &Request) -> Response {
    let mut s = UnixStream::connect(SOCKET).expect("helper not running");
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    writeln!(s, "{}", serde_json::to_string(r).unwrap()).unwrap();
    let mut l = String::new();
    BufReader::new(s).read_line(&mut l).unwrap();
    serde_json::from_str(&l).unwrap()
}

pub fn main() {
    let (ka, kb) = (generate_private_key(), generate_private_key());
    let cfg = |k: &str, other: &str, ip: &str, port: u16, to: u16| Config {
        private_key: k.into(), addresses: vec![ip.into()], listen_port: Some(port),
        peers: vec![Peer { public_key: public_key(other).unwrap(), endpoint: Some(format!("127.0.0.1:{to}")),
                           allowed_ips: vec!["10.213.7.0/24".into()], keepalive: Some(5), ..Default::default() }],
        ..Default::default()
    };
    // an unused address of the network this Mac is on, already looked for there: the hardest case for a route
    let lan = std::env::args().nth(1);
    let look = |ip: &str| drop(Command::new("/sbin/ping").args(["-c", "2", "-t", "2", ip]).output());
    lan.iter().for_each(|ip| look(ip));
    // A's file says "everything"; the list decides
    let split = |mut c: Config| {
        c.peers[0].allowed_ips = vec!["0.0.0.0/0".into()];
        let mut l = vec!["198.51.100.0/24".to_string(), "10.213.7.0/24".into()];
        l.extend(lan.clone());
        c.with_split(&l).unwrap()
    };
    let route = |ip: &str| {
        let o = Command::new("/sbin/route").args(["-n", "get", ip]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).lines().find_map(|l| l.trim().strip_prefix("interface: ").map(str::to_string)).unwrap_or_default()
    };
    println!("route before: 198.51.100.9 -> {}, 192.0.2.9 -> {}", route("198.51.100.9"), route("192.0.2.9"));
    let up = |n: &str, c: Config| Request::Up { name: n.into(), mode: Mode::AppsOnly, config: c };
    let a = cfg(&ka, &kb, "10.213.7.1/32", 51901, 51902);
    let r = ask(&Request::Up { name: "selftest A".into(), mode: Mode::Split, config: split(a.clone()) });
    println!("up A: {:?}", r.error);
    println!("same key again (must be refused): {:?}", ask(&up("selftest A2", a)).error);
    println!("up B: {:?}", ask(&up("selftest B", cfg(&kb, &ka, "10.213.7.2/32", 51902, 51901))).error);
    let st = ask(&Request::Status);
    let ifa = st.tunnels.iter().find(|t| t.name == "selftest A").map(|t| t.interface.clone());
    println!("route now ({ifa:?}): 198.51.100.9 -> {}, 192.0.2.9 -> {}", route("198.51.100.9"), route("192.0.2.9"));
    if let Some(ip) = &lan {
        let tx = || ask(&Request::Status).tunnels.iter().find(|t| t.name == "selftest A").map_or(0, |t| t.peers[0].tx);
        let before = tx();
        look(ip);
        println!("local address -> {}, bytes sent into the tunnel: {}", route(ip), tx() - before);
    }
    if let Some(i) = &ifa {
        for _ in 0..3 {
            // no reply is expected (nobody has this address); the packets must cross from A to B
            let _ = Command::new("/sbin/ping").args(["-c", "2", "-t", "2", "-b", i, "10.213.7.99"]).output();
        }
    }
    for t in ask(&Request::Status).tunnels.iter().filter(|t| t.name.starts_with("selftest")) {
        let p = &t.peers[0];
        println!("{} {} handshake={} rx={} tx={}", t.name, t.interface, p.latest_handshake > 0, p.rx, p.tx);
    }
    for n in ["selftest A", "selftest B"] {
        println!("down {n}: {:?}", ask(&Request::Down { name: n.into() }).error);
    }
    std::thread::sleep(Duration::from_secs(2));
    println!("route after: 198.51.100.9 -> {}", route("198.51.100.9"));
    lan.iter().for_each(|ip| println!("local address after -> {}", route(ip)));
    println!("left over: {}", ask(&Request::Status).tunnels.iter().filter(|t| t.name.starts_with("selftest")).count());
}
