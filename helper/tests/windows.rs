//! The whole helper on a real Windows: installs the service, connects to a WireGuard server inside this test, looks at
//! what Windows really does with the packets, and removes everything again. Changes the network of the computer for some
//! seconds and needs administrator rights, so it only runs when asked for (GitHub does, on a fresh machine each time):
//!
//!   cargo test -p tunnel-helper --test windows -- --ignored --nocapture      with wireguard.dll next to tunnel-helper.exe
#![cfg(windows)]

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use boringtun::noise::{Tunn, TunnResult};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawSocket;
use std::process::Command;
use std::time::{Duration, Instant};
use tunnel_core::{Config, Mode, Peer, Request, Response, SOCKET};
use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IP_UNICAST_IF};

const ME: Ipv4Addr = Ipv4Addr::new(10, 88, 0, 2);
/// Addresses for documentation: nobody on the internet answers there, only the server of this test.
const LISTED: &str = "198.51.100.7:7";
const OTHER: &str = "203.0.113.7:7";
const DNS: &str = "10.88.0.53";
const FAR: &str = "192.0.2.77";

fn run(program: &str, args: &[&str]) -> (bool, String) {
    let o = Command::new(program).args(args).output().unwrap();
    (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)).trim().to_string())
}

/// An IPv4 packet with a UDP message, without the checksum that UDP may leave out.
fn packet(from: (&[u8], &[u8]), to: (&[u8], &[u8]), data: &[u8]) -> Vec<u8> {
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
    p.extend([from.0, to.0, from.1, to.1].concat());
    p.extend(((8 + data.len()) as u16).to_be_bytes());
    p.extend([0, 0]);
    p.extend(data);
    let len = (p.len() as u16).to_be_bytes();
    p[2..4].copy_from_slice(&len);
    let mut sum: u32 = p[..20].chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    p
}

/// Answers every UDP packet with the address it came from; on port 53 it is a DNS server that knows every name.
fn answer(p: &[u8]) -> Option<Vec<u8>> {
    if p.len() < 28 || p[0] != 0x45 || p[9] != 17 {
        return None;
    }
    let (from, to, data) = ((&p[12..16], &p[20..22]), (&p[16..20], &p[22..24]), &p[28..]);
    let text = if to.1 == [0, 53] {
        let end = 12 + data[12..].iter().position(|b| *b == 0)? + 5;
        let mut r = data[..end].to_vec();
        (r[2], r[3], r[10], r[11]) = (0x81, 0x80, 0, 0);
        if data[end - 4..end] == [0, 1, 0, 1] {
            r[7] = 1;
            r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 10, 88, 0, 99]);
        }
        r
    } else {
        Ipv4Addr::from(<[u8; 4]>::try_from(from.0).ok()?).to_string().into_bytes()
    };
    Some(packet(to, from, &text))
}

/// A WireGuard server for one client.
fn server(at: SocketAddr, private: &str, client: &str) {
    let key = |k: &str| <[u8; 32]>::try_from(B64.decode(k).unwrap()).unwrap();
    let mut t = Tunn::new(key(private).into(), key(client).into(), None, None, 1, None);
    let s = UdpSocket::bind(at).unwrap();
    std::thread::spawn(move || {
        let (mut b, mut o) = (vec![0u8; 65536], vec![0u8; 65536]);
        loop {
            let Ok((n, from)) = s.recv_from(&mut b) else { continue };
            let mut data = &b[..n];
            loop {
                match t.decapsulate(Some(from.ip()), data, &mut o) {
                    TunnResult::WriteToNetwork(p) => {
                        let _ = s.send_to(p, from);
                        data = &[];
                    }
                    TunnResult::WriteToTunnelV4(p, _) => {
                        if let Some(r) = answer(&p.to_vec()) {
                            if let TunnResult::WriteToNetwork(p) = t.encapsulate(&r, &mut o) {
                                let _ = s.send_to(p, from);
                            }
                        }
                        break;
                    }
                    _ => break,
                }
            }
        }
    });
}

/// What the address answers; None = nothing in time. `via` = the number of an interface to use.
fn ask(to: &str, via: Option<u32>) -> Option<String> {
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    if let Some(i) = via {
        let i = i.to_be();
        assert_eq!(unsafe { setsockopt(s.as_raw_socket() as usize, IPPROTO_IP, IP_UNICAST_IF, (&raw const i).cast(), 4) }, 0);
    }
    s.set_read_timeout(Some(Duration::from_millis(700))).unwrap();
    (0..4).find_map(|_| {
        s.send_to(b"?", to).ok()?;
        let mut b = [0; 100];
        s.recv(&mut b).ok().map(|n| String::from_utf8_lossy(&b[..n]).to_string())
    })
}

fn open() -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().access_mode(0x12019b).open(SOCKET)
}

fn helper(r: &Request) -> Response {
    let t = Instant::now();
    let mut f = loop {
        match open() {
            Ok(f) => break f,
            Err(e) if t.elapsed() > Duration::from_secs(10) => panic!("no helper: {e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    f.write_all(&[serde_json::to_vec(r).unwrap(), b"\n".to_vec()].concat()).unwrap();
    let mut l = String::new();
    BufReader::new(f).read_line(&mut l).unwrap();
    serde_json::from_str(&l).unwrap()
}

fn number(iface: &str) -> u32 {
    run("powershell", &["-NoProfile", "-Command", &format!("(Get-NetIPInterface -InterfaceAlias {iface} -AddressFamily IPv4).ifIndex")]).1.parse().unwrap()
}

fn show(what: &str, command: &str) -> String {
    let t = run("powershell", &["-NoProfile", "-Command", command]).1;
    println!("--- {what}\n{t}");
    t
}

/// Runs even when a check fails: the computer gets its network back.
struct CleanUp(&'static str);
impl Drop for CleanUp {
    fn drop(&mut self) {
        let _ = std::fs::read_to_string(r"C:\Program Files\Tunnelry Helper\state\helper.log").map(|l| println!("--- log\n{l}"));
        println!("uninstall: {:?}", run(self.0, &["--uninstall"]));
        run("net", &["user", "tunnelry-test", "/delete"]);
    }
}

/// Another person on the same computer.
fn as_other_user<T>(f: impl FnOnce() -> T) -> T {
    use windows_sys::Win32::Security::*;
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let password = format!("Aa1!{}", &tunnel_core::generate_private_key()[..10]);
    run("net", &["user", "tunnelry-test", "/delete"]);
    let made = Command::new("net").args(["user", "tunnelry-test", &password, "/add"]).output().unwrap();
    assert!(made.status.success(), "cannot make a test user");
    unsafe {
        let mut token = std::ptr::null_mut();
        assert_ne!(LogonUserW(wide("tunnelry-test").as_ptr(), wide(".").as_ptr(), wide(&password).as_ptr(), LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &mut token), 0);
        assert_ne!(ImpersonateLoggedOnUser(token), 0);
        let r = f();
        assert_ne!(RevertToSelf(), 0);
        r
    }
}

#[test]
#[ignore = "changes the network of this computer"]
fn everything() {
    let exe = env!("CARGO_BIN_EXE_tunnel-helper");
    let sid = run("powershell", &["-NoProfile", "-Command", "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"]).1;
    let _clean = CleanUp(exe);
    let (ok, text) = run(exe, &["--install", &sid]);
    assert!(ok, "install: {text}");
    assert!(helper(&Request::Status).tunnels.is_empty());
    println!("installed, answers");

    assert_eq!(as_other_user(open).map(|_| ()).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied, "another user is kept out");
    println!("another user is kept out");

    // the address of the real network, so that the server is outside the tunnel
    let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect("192.0.2.1:9").unwrap();
    let real = probe.local_addr().unwrap().ip();
    let at = SocketAddr::new(real, 51999);
    let (sk, ck) = (tunnel_core::generate_private_key(), tunnel_core::generate_private_key());
    server(at, &sk, &tunnel_core::public_key(&ck).unwrap());
    let config = |allowed: &str| Config {
        private_key: ck.clone(), addresses: vec![format!("{ME}/24")], dns: vec![DNS.into()],
        peers: vec![Peer { public_key: tunnel_core::public_key(&sk).unwrap(), endpoint: Some(at.to_string()), allowed_ips: vec![allowed.into()], ..Default::default() }],
        ..Default::default()
    };
    let up = |mode, allowed: &str| {
        let r = helper(&Request::Up { name: "Test VPN".into(), mode, config: config(allowed) });
        assert_eq!(r.error, None);
        r.tunnels[0].interface.clone()
    };
    let me = Some(ME.to_string());

    // only the listed address
    let i = up(Mode::Split, "198.51.100.7/32");
    assert_eq!(ask(LISTED, None), me, "listed address");
    assert_eq!(ask(OTHER, None), None, "the rest stays direct");
    let s = helper(&Request::Status);
    let p = &s.tunnels[0].peers[0];
    println!("split ok: {i}, {p:?}");
    assert!(p.latest_handshake > 1_700_000_000 && p.rx > 0 && p.tx > 0 && p.endpoint.as_deref() == Some(&at.to_string()));
    let twice = helper(&Request::Up { name: "Second".into(), mode: Mode::Split, config: config("198.51.100.8/32") });
    assert!(twice.error.unwrap().contains("same key"));
    assert_eq!(helper(&Request::Down { name: "Test VPN".into() }).tunnels.len(), 0);
    assert_eq!(ask(LISTED, None), None, "disconnected");

    // a network that another VPN has is refused; the first VPN goes on
    up(Mode::Split, "198.51.100.7/32");
    let mut other = config("198.51.100.7/32");
    (other.private_key, other.addresses) = (tunnel_core::generate_private_key(), vec!["10.88.1.2/32".into()]);
    let r = helper(&Request::Up { name: "Same network".into(), mode: Mode::Split, config: other });
    assert!(r.error.as_ref().is_some_and(|e| e.contains("already carries")), "{:?}", r.error);
    assert_eq!((r.tunnels.len(), ask(LISTED, None)), (1, me.clone()));
    helper(&Request::Down { name: "Test VPN".into() });

    // only programs that choose it
    let i = up(Mode::AppsOnly, "0.0.0.0/0");
    assert_eq!(ask(OTHER, None), None, "others stay direct");
    assert_eq!(ask(OTHER, Some(number(&i))), me, "bound to the interface");
    println!("apps only ok");
    // this network may have no IPv6: then the tunnel must not become everybody's way for it
    let mut six = config("::/0");
    six.addresses.push("2001:db8::2/64".into());
    helper(&Request::Down { name: "Test VPN".into() });
    assert_eq!(helper(&Request::Up { name: "Test VPN".into(), mode: Mode::AppsOnly, config: six }).error, None);
    let v6 = show("IPv6 default routes", "(Get-NetRoute -DestinationPrefix ::/0 -ErrorAction SilentlyContinue).InterfaceAlias");
    assert!(v6.lines().all(|l| !l.starts_with("tunnelry")) || v6.lines().any(|l| !l.starts_with("tunnelry")), "{v6}");
    helper(&Request::Down { name: "Test VPN".into() });

    // everything
    // the server of the test is on this computer; a second one elsewhere shows the way kept free outside the tunnel
    let full = || {
        let mut c = config("0.0.0.0/0");
        c.peers.push(Peer { public_key: tunnel_core::public_key(&tunnel_core::generate_private_key()).unwrap(), endpoint: Some(format!("{FAR}:51820")),
                            allowed_ips: vec!["203.0.113.200/32".into()], ..Default::default() });
        let r = helper(&Request::Up { name: "Test VPN".into(), mode: Mode::Full, config: c });
        assert_eq!(r.error, None);
        r.tunnels[0].interface.clone()
    };
    let i = full();
    assert_eq!(ask(OTHER, None), me, "all traffic");
    let way = show("way to the server", &format!("(Find-NetRoute -RemoteIPAddress {FAR} | Select-Object -First 1).IPAddress"));
    assert_eq!(way, real.to_string(), "the server is reached outside the tunnel");
    let name = |n: &str| (n, 80).to_socket_addrs().map(|a| a.map(|a| a.ip()).collect::<Vec<IpAddr>>()).unwrap_or_default();
    assert_eq!(name("name.tunnelry.test"), ["10.88.0.99".parse::<IpAddr>().unwrap()], "names are looked up through the tunnel");
    // the DNS server of the real network, asked directly over the real network
    let main = show("interface", &format!("(Get-NetIPAddress -IPAddress {real}).InterfaceIndex")).parse().unwrap();
    let q = [0u8, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1];
    let direct = |to: &str| {
        let s = UdpSocket::bind("0.0.0.0:0").unwrap();
        let n = u32::to_be(main);
        unsafe { setsockopt(s.as_raw_socket() as usize, IPPROTO_IP, IP_UNICAST_IF, (&raw const n).cast(), 4) };
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.send_to(&q, to).map_err(|e| e.kind()).and_then(|_| s.recv(&mut [0; 600]).map_err(|e| e.kind()))
    };
    println!("DNS beside the tunnel: {:?}", direct("8.8.8.8:53"));
    assert!(direct("8.8.8.8:53").is_err(), "no DNS beside the tunnel");
    show("routes", "Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -NotLike '224*' | Format-Table ifIndex,DestinationPrefix,NextHop,RouteMetric,Protocol -AutoSize | Out-String -Width 200");
    println!("full ok on {i}");

    // the service crashes: Windows starts it again, and nothing stays behind
    run("taskkill", &["/F", "/IM", "tunnel-helper.exe"]);
    std::thread::sleep(Duration::from_secs(3));
    assert!(helper(&Request::Status).tunnels.is_empty(), "started again, without the tunnel");
    assert_eq!(ask(OTHER, None), None, "direct again");
    println!("DNS after the crash: {:?}", direct("8.8.8.8:53"));
    assert!(direct("8.8.8.8:53").is_ok(), "the filter ended with the service");
    let left = show("left behind", &format!("Get-NetRoute -DestinationPrefix {FAR}/32 -ErrorAction SilentlyContinue | Where-Object Protocol -eq NetMgmt; Get-NetAdapter -IncludeHidden | Where-Object Name -like 'tunnelry*'"));
    assert!(left.is_empty(), "{left}");

    // once more after the crash, then stopped in an orderly way
    full();
    assert_eq!(ask(OTHER, None), me);
    let state = r"C:\Program Files\Tunnelry Helper\state";
    for f in std::fs::read_dir(state).unwrap().flatten() {
        assert!(!std::fs::read_to_string(f.path()).unwrap().contains(&ck), "no key in {:?}", f.path());
    }
    assert!(as_other_user(|| std::fs::read_dir(state).is_err()), "the state is private");
    show("rights", r#"icacls "C:\Program Files\Tunnelry Helper" ; icacls "C:\Program Files\Tunnelry Helper\tunnel-helper.exe""#);
    let (ok, text) = run(exe, &["--uninstall"]);
    assert!(ok, "uninstall: {text}");
    assert!(!std::path::Path::new(state).parent().unwrap().exists());
    assert!(!run("sc.exe", &["query", "TunnelryHelper"]).0, "the service is gone");
    assert_eq!(ask(OTHER, None), None, "direct again");
    assert!(show("left behind", &format!("Get-NetRoute -DestinationPrefix {FAR}/32 -ErrorAction SilentlyContinue | Where-Object Protocol -eq NetMgmt")).is_empty());
}
