//! A SOCKS5 + HTTP proxy on 127.0.0.1 whose connections leave only through one tunnel (sockets bound to its
//! interface). It fails closed: no tunnel, or a destination the tunnel does not carry, is an error, never a direct
//! connection. Names are looked up through the tunnel too.
//!
//! No password: any program of any user on this Mac can already bind a socket to the interface, so the proxy opens
//! nothing new. It listens on loopback only and refuses loopback destinations and ordinary web requests.

use anyhow::{anyhow, bail, Context, Result};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tunnel_core::{store::Tunnel, Config};

const MAX_CONNECTIONS: usize = 1024;
const CONNECT: Duration = Duration::from_secs(12);
const HANDSHAKE: Duration = Duration::from_secs(20);
const MAX_HEAD: usize = 64 * 1024;

/// An app started from the Dock may open only 256 files at once: a busy web page would use them up, and then even the
/// helper could not be reached to disconnect.
pub fn more_files() {
    #[cfg(unix)]
    raise_limit();
}

#[cfg(unix)]
fn raise_limit() {
    let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 && l.rlim_cur < 10240 {
            l.rlim_cur = l.rlim_max.min(10240);
            libc::setrlimit(libc::RLIMIT_NOFILE, &l);
        }
    }
}

/// Where a tunnel goes out, taken from its settings when it connects.
#[derive(Clone, Debug, PartialEq)]
pub struct Route {
    /// None = not bound to an interface (tests only)
    index: Option<NonZeroU32>,
    nets: Vec<ipnet::IpNet>,
    v4: bool,
    v6: bool,
    dns: Vec<SocketAddr>,
}

/// The socket uses this interface or fails; it never goes out another way.
#[cfg(target_os = "macos")]
fn bind(s: &Socket, i: NonZeroU32, v4: bool) -> std::io::Result<()> {
    if v4 { s.bind_device_by_index_v4(Some(i)) } else { s.bind_device_by_index_v6(Some(i)) }
}

#[cfg(windows)]
fn bind(s: &Socket, i: NonZeroU32, v4: bool) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF};
    // for IPv4 the number is in network order
    let (level, option, value) = if v4 { (IPPROTO_IP, IP_UNICAST_IF, i.get().to_be()) } else { (IPPROTO_IPV6, IPV6_UNICAST_IF, i.get()) };
    match unsafe { setsockopt(s.as_raw_socket() as usize, level, option, (&raw const value).cast(), 4) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

#[cfg(target_os = "linux")]
fn bind(s: &Socket, i: NonZeroU32, _v4: bool) -> std::io::Result<()> {
    let mut name = [0u8; libc::IF_NAMESIZE];
    if unsafe { libc::if_indextoname(i.get(), name.as_mut_ptr().cast()) }.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    s.bind_device(name.split(|b| *b == 0).next())
}

#[cfg(unix)]
fn index_of(iface: &str) -> Option<NonZeroU32> {
    let name = std::ffi::CString::new(iface).ok()?;
    NonZeroU32::new(unsafe { libc::if_nametoindex(name.as_ptr()) })
}

#[cfg(windows)]
use crate::win::index as index_of;

impl Route {
    /// From what the engine really got: with a list of its own, a tunnel carries that and not what its file says.
    pub fn of(iface: &str, t: &Tunnel) -> Result<Route> {
        Route::new(iface, &t.effective()?)
    }

    fn new(iface: &str, c: &Config) -> Result<Route> {
        let index = index_of(iface)
            .ok_or_else(|| anyhow!("no interface {iface}"))?;
        let mut r = Route { index: Some(index), nets: c.allowed_nets(), v4: c.has_ipv4(), v6: c.has_ipv6(), dns: vec![] };
        let servers = c.dns_servers().into_iter().filter_map(|d| d.parse().ok()).filter(|d| r.carries(d));
        r.dns = servers.map(|ip| SocketAddr::new(ip, 53)).collect();
        if r.dns.is_empty() {
            // none of its own inside the tunnel: public ones, still through the tunnel
            r.dns = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)].into_iter().map(IpAddr::V4)
                .filter(|ip| r.carries(ip)).map(|ip| SocketAddr::new(ip, 53)).collect();
        }
        Ok(r)
    }

    fn carries(&self, ip: &IpAddr) -> bool {
        (if ip.is_ipv4() { self.v4 } else { self.v6 }) && self.nets.iter().any(|n| n.contains(ip))
    }

    fn socket(&self, to: &SocketAddr, kind: Type) -> Result<Socket> {
        let s = Socket::new(Domain::for_address(*to), kind, None::<Protocol>)?;
        if let Some(i) = self.index {
            bind(&s, i, to.is_ipv4())?;
        }
        Ok(s)
    }

    /// One byte into the tunnel, to nobody in particular (port 9, "discard"): makes WireGuard greet its server.
    pub fn nudge(&self) {
        if let Some(to) = self.inside() {
            let _ = self.socket(&to, Type::DGRAM).and_then(|s| Ok(s.send_to(&[0], &to.into())?));
        }
    }

    /// Some address this tunnel carries. The engine drops everything else without a word to the server.
    fn inside(&self) -> Option<SocketAddr> {
        let ip = self.dns.first().map(|d| d.ip()).or_else(|| self.nets.iter().map(|n| n.addr()).find(|a| self.carries(a)))?;
        Some(SocketAddr::new(ip, 9))
    }

    fn connect(&self, to: SocketAddr) -> Result<TcpStream> {
        let ip = to.ip().to_canonical();
        let to = SocketAddr::new(ip, to.port());
        if self.index.is_some() && (ip.is_loopback() || ip.is_unspecified() || ip.is_multicast()) {
            bail!("{ip} is not reachable through a tunnel");
        }
        if !self.carries(&ip) {
            bail!("this tunnel does not carry {ip}");
        }
        // the Mac's own addresses (only those can be bound): a web site must not reach its services this way
        if self.index.is_some() && UdpSocket::bind((ip, 0)).is_ok() {
            bail!("{ip} is this computer");
        }
        let s = self.socket(&to, Type::STREAM)?;
        s.connect_timeout(&to.into(), CONNECT)?;
        s.set_tcp_nodelay(true)?;
        s.set_tcp_keepalive(&TcpKeepalive::new().with_time(Duration::from_secs(60)))?;
        Ok(s.into())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// names

fn query(id: u16, host: &str, v6: bool) -> Result<Vec<u8>> {
    let host = host.trim_end_matches('.');
    let mut q = vec![(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        bail!("bad host name");
    }
    for l in host.split('.') {
        if l.is_empty() || l.len() > 63 {
            bail!("bad host name");
        }
        q.push(l.len() as u8);
        q.extend(l.as_bytes());
    }
    q.extend([0, 0, if v6 { 28 } else { 1 }, 0, 1]);
    Ok(q)
}

fn skip_name(b: &[u8], mut p: usize) -> Option<usize> {
    loop {
        match *b.get(p)? {
            0 => return Some(p + 1),
            l if l & 0xc0 == 0xc0 => return Some(p + 2),
            l => p += 1 + l as usize,
        }
    }
}

struct Answer {
    ips: Vec<IpAddr>,
    ttl: u32,
    truncated: bool,
}

/// None = not a valid answer to `q`.
fn parse_answer(q: &[u8], b: &[u8]) -> Option<Answer> {
    // same id, a response, and the same question back
    if b.len() < q.len() || b[..2] != q[..2] || b[2] & 0x80 == 0 || !b[12..q.len()].eq_ignore_ascii_case(&q[12..]) {
        return None;
    }
    let mut a = Answer { ips: vec![], ttl: 300, truncated: b[2] & 2 != 0 };
    match b[3] & 15 {
        0 => {}
        3 => return Some(a), // no such name
        _ => return None,
    }
    let mut p = q.len();
    for _ in 0..u16::from_be_bytes([b[6], b[7]]) {
        let Some(n) = skip_name(b, p) else { break };
        let Some(h) = b.get(n..n + 10) else { break };
        let (kind, ttl, len) = (u16::from_be_bytes([h[0], h[1]]), u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
                                u16::from_be_bytes([h[8], h[9]]) as usize);
        let Some(d) = b.get(n + 10..n + 10 + len) else { break };
        match (kind, len) {
            (1, 4) => a.ips.push(IpAddr::V4(Ipv4Addr::new(d[0], d[1], d[2], d[3]))),
            (28, 16) => a.ips.push(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(d).ok()?))),
            _ => {}
        }
        a.ttl = a.ttl.min(ttl);
        p = n + 10 + len;
    }
    Some(a)
}

fn ask(r: &Route, server: SocketAddr, host: &str, v6: bool) -> Result<Answer> {
    let q = query(tunnel_core::random_u32() as u16, host, v6)?;
    let s: UdpSocket = r.socket(&server, Type::DGRAM)?.into();
    s.connect(server)?; // only this server can answer
    s.send(&q)?;
    let (t0, mut buf) = (Instant::now(), [0u8; 4096]);
    let limit = Duration::from_millis(2500);
    let a = loop {
        let left = limit.checked_sub(t0.elapsed()).filter(|d| !d.is_zero()).ok_or_else(|| anyhow!("no answer from {server}"))?;
        s.set_read_timeout(Some(left))?;
        let n = s.recv(&mut buf)?;
        if let Some(a) = parse_answer(&q, &buf[..n]) {
            break a;
        }
    };
    if !a.truncated {
        return Ok(a);
    }
    let mut t = r.connect(server)?;
    t.set_read_timeout(Some(limit))?;
    t.write_all(&(q.len() as u16).to_be_bytes())?;
    t.write_all(&q)?;
    let mut len = [0u8; 2];
    t.read_exact(&mut len)?;
    let mut b = vec![0u8; u16::from_be_bytes(len) as usize];
    t.read_exact(&mut b)?;
    parse_answer(&q, &b).ok_or_else(|| anyhow!("bad answer from {server}"))
}

type Cache = Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>;

fn lookup(r: &Route, cache: &Cache, host: &str) -> Result<Vec<IpAddr>> {
    let key = host.to_ascii_lowercase();
    if let Some((until, ips)) = cache.lock().unwrap_or_else(|p| p.into_inner()).get(&key) {
        if *until > Instant::now() {
            return Ok(ips.clone());
        }
    }
    if r.dns.is_empty() {
        bail!("this tunnel has no DNS server it can reach");
    }
    let mut last = anyhow!("{host} has no address");
    for server in &r.dns {
        let (mut ips, mut ttl, mut answered) = (vec![], 300, true);
        for v6 in [false, true] {
            // IPv6 only when there is nothing else: one address family is enough to connect
            if (if v6 { !r.v6 || !ips.is_empty() } else { !r.v4 }) || !answered {
                continue;
            }
            match ask(r, *server, host, v6) {
                Ok(a) => {
                    ttl = ttl.min(a.ttl);
                    ips.extend(a.ips);
                }
                Err(e) => {
                    last = e;
                    answered = false;
                }
            }
        }
        if !ips.is_empty() {
            let mut c = cache.lock().unwrap_or_else(|p| p.into_inner());
            if c.len() > 2000 {
                c.clear();
            }
            c.insert(key, (Instant::now() + Duration::from_secs(ttl.max(5) as u64), ips.clone()));
            return Ok(ips);
        }
        if answered {
            break; // it exists nowhere: another server would say the same
        }
    }
    Err(last)
}

// ---------------------------------------------------------------------------------------------------------------
// proxy

#[derive(Default)]
struct Shared {
    route: Mutex<Option<Arc<Route>>>,
    cache: Cache,
    open: Mutex<HashMap<u64, [Arc<TcpStream>; 2]>>,
    count: AtomicUsize,
    next: AtomicU64,
    stop: AtomicBool,
}

pub struct Proxy {
    pub port: u16,
    shared: Arc<Shared>,
}

impl Proxy {
    /// Another port of our own range, away from `used` (ports of other tunnels). The start is random, so that a port
    /// an app still remembers from a deleted tunnel is unlikely to become another tunnel's.
    pub fn start_new(used: &[u16]) -> Result<Proxy> {
        let first = (tunnel_core::random_u32() % 900) as u16;
        (0..900).map(|i| 17080 + (first + i) % 900).filter(|p| !used.contains(p)).find_map(|p| Proxy::start(p).ok())
            .ok_or_else(|| anyhow!("no free local port"))
    }

    /// Exactly this port (0 = any): browsers are set to it.
    pub fn start(port: u16) -> Result<Proxy> {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).with_context(|| format!("port {port} is used by another program"))?;
        let (port, shared) = (l.local_addr()?.port(), Arc::new(Shared::default()));
        let sh = shared.clone();
        std::thread::Builder::new().name("proxy".into()).spawn(move || {
            for c in l.incoming() {
                if sh.stop.load(Ordering::Relaxed) {
                    return;
                }
                let Ok(c) = c else {
                    std::thread::sleep(Duration::from_millis(100)); // out of files: do not spin
                    continue;
                };
                if sh.count.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                    continue;
                }
                sh.count.fetch_add(1, Ordering::Relaxed);
                let s = sh.clone();
                let started = std::thread::Builder::new().stack_size(256 * 1024).spawn(move || {
                    let _ = serve(&s, c);
                    s.count.fetch_sub(1, Ordering::Relaxed);
                });
                if started.is_err() {
                    sh.count.fetch_sub(1, Ordering::Relaxed);
                }
            }
        })?;
        Ok(Proxy { port, shared })
    }

    /// The tunnel connected, changed or went away (None). Connections of the old one are closed.
    pub fn set_route(&self, r: Option<Route>) {
        let mut cur = self.shared.route.lock().unwrap_or_else(|p| p.into_inner());
        if cur.as_deref() == r.as_ref() {
            return;
        }
        *cur = r.map(Arc::new);
        self.shared.cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
        for (_, pair) in self.shared.open.lock().unwrap_or_else(|p| p.into_inner()).drain() {
            for s in pair {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.set_route(None);
        self.shared.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)); // wakes the listener
    }
}

enum Target {
    Ip(IpAddr),
    Name(String),
}

fn dial(sh: &Shared, t: &Target, port: u16) -> Result<(TcpStream, Arc<Route>)> {
    let r = sh.route.lock().unwrap_or_else(|p| p.into_inner()).clone().ok_or_else(|| anyhow!("the tunnel is not connected"))?;
    let ips = match t {
        Target::Ip(ip) => vec![*ip],
        Target::Name(n) => lookup(&r, &sh.cache, n)?,
    };
    let mut last = anyhow!("no address");
    for ip in ips.into_iter().take(4) {
        match r.connect(SocketAddr::new(ip, port)) {
            Ok(s) => return Ok((s, r)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn target(host: &str) -> Target {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.parse().map_or_else(|_| Target::Name(h.to_string()), Target::Ip)
}

fn serve(sh: &Shared, mut c: TcpStream) -> Result<()> {
    c.set_nodelay(true)?;
    c.set_read_timeout(Some(HANDSHAKE))?;
    c.set_write_timeout(Some(HANDSHAKE))?;
    let mut first = [0u8; 1];
    c.read_exact(&mut first)?;
    let (up, route, one) = if first[0] == 5 { socks(sh, &mut c).map(|(s, r)| (s, r, None))? } else { http(sh, &mut c, first[0])? };
    c.set_read_timeout(None)?;
    c.set_write_timeout(None)?;
    relay(sh, c, up, &route, one)
}

fn socks(sh: &Shared, c: &mut TcpStream) -> Result<(TcpStream, Arc<Route>)> {
    let mut n = [0u8; 1];
    c.read_exact(&mut n)?;
    let mut methods = vec![0u8; n[0] as usize];
    c.read_exact(&mut methods)?;
    if !methods.contains(&0) {
        c.write_all(&[5, 0xff])?;
        bail!("no common method");
    }
    c.write_all(&[5, 0])?;
    let mut h = [0u8; 4];
    c.read_exact(&mut h)?;
    let reply = |c: &mut TcpStream, code: u8| c.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]);
    let t = match h[3] {
        1 => {
            let mut b = [0u8; 4];
            c.read_exact(&mut b)?;
            Target::Ip(IpAddr::from(b))
        }
        4 => {
            let mut b = [0u8; 16];
            c.read_exact(&mut b)?;
            Target::Ip(IpAddr::from(b))
        }
        3 => {
            c.read_exact(&mut n)?;
            let mut b = vec![0u8; n[0] as usize];
            c.read_exact(&mut b)?;
            target(&String::from_utf8(b)?)
        }
        _ => {
            reply(c, 8)?;
            bail!("bad address type");
        }
    };
    let mut p = [0u8; 2];
    c.read_exact(&mut p)?;
    if h[0] != 5 || h[1] != 1 {
        reply(c, 7)?; // only CONNECT: UDP would need its own way through
        bail!("unsupported command");
    }
    match dial(sh, &t, u16::from_be_bytes(p)) {
        Ok(s) => {
            reply(c, 0)?;
            Ok(s)
        }
        Err(e) => {
            reply(c, 4)?;
            Err(e)
        }
    }
}

fn host_port(s: &str, default: Option<u16>) -> Option<(&str, u16)> {
    match s.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && !p.contains(']') => Some((h, p.parse().ok()?)),
        _ => Some((s, default?)).filter(|(h, _)| !h.is_empty()),
    }
}

/// Bytes of the body that follow this head; an error when that is not certain.
fn body_length(headers: &str) -> Result<u64> {
    let mut n = None;
    for (k, v) in headers.split("\r\n").filter_map(|h| h.split_once(':')) {
        if k.trim().eq_ignore_ascii_case("transfer-encoding") {
            bail!("a request without a length");
        }
        if k.trim().eq_ignore_ascii_case("content-length") {
            let v = v.trim();
            if n.is_some() || v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                bail!("a request with a strange length");
            }
            n = Some(v.parse()?);
        }
    }
    Ok(n.unwrap_or(0))
}

/// The head of an answer, saying that the connection ends after it: the client must not send its next request here.
fn last_answer(head: &str) -> String {
    let mut out = String::new();
    for h in head.split("\r\n").filter(|h| !h.is_empty()) {
        let k = h.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        if !["connection", "keep-alive", "proxy-connection"].contains(&k.as_str()) {
            out += h;
            out += "\r\n";
        }
    }
    out + "Connection: close\r\n\r\n"
}

/// Reads up to and including the empty line. Returns the head and what came after it.
fn read_head(mut from: impl Read, mut head: Vec<u8>) -> Result<(String, Vec<u8>)> {
    let mut buf = [0u8; 4096];
    loop {
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = head.split_off(i + 4);
            return Ok((String::from_utf8(head)?, rest));
        }
        if head.len() > MAX_HEAD {
            bail!("head too long");
        }
        match from.read(&mut buf)? {
            0 => bail!("closed"),
            n => head.extend(&buf[..n]),
        }
    }
}

/// Passes on the answer to one plain HTTP request.
fn answer(mut s: &TcpStream, mut c: &TcpStream) -> Result<()> {
    let mut rest = vec![];
    loop {
        let (head, more) = read_head(s, rest)?;
        let code = head.strip_prefix("HTTP/1.").and_then(|h| h.get(2..5)).ok_or_else(|| anyhow!("not an HTTP answer"))?;
        // "100 Continue" and the like come before the real one
        if code.starts_with('1') && code != "101" {
            c.write_all(head.as_bytes())?;
            rest = more;
            continue;
        }
        c.write_all(last_answer(&head).as_bytes())?;
        c.write_all(&more)?;
        std::io::copy(&mut s, &mut c)?;
        return Ok(());
    }
}

/// Rewrites `GET http://host/path` for the server itself. Returns host, port and the new head.
fn plain_http(head: &str) -> Option<(String, u16, String)> {
    let (line, headers) = head.split_once("\r\n")?;
    let mut f = line.split(' ');
    let (method, url, version) = (f.next()?, f.next()?, f.next()?);
    let rest = url.get(..7).filter(|s| s.eq_ignore_ascii_case("http://")).map(|_| &url[7..])?;
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (host, port) = host_port(&rest[..cut], Some(80))?;
    let path = if rest[cut..].starts_with('/') { rest[cut..].to_string() } else { format!("/{}", &rest[cut..]) };
    let mut out = format!("{method} {path} {version}\r\n");
    for h in headers.split("\r\n").filter(|h| !h.is_empty()) {
        let k = h.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        // one request per connection: the next one may be for another host
        if !k.starts_with("proxy-") && !["connection", "keep-alive", "upgrade"].contains(&k.as_str()) {
            out += h;
            out += "\r\n";
        }
    }
    Some((host.to_string(), port, out + "Connection: close\r\n\r\n"))
}

/// Also returns, for a plain HTTP request, how much of its body is still to come (None = CONNECT: anything goes).
fn http(sh: &Shared, c: &mut TcpStream, first: u8) -> Result<(TcpStream, Arc<Route>, Option<u64>)> {
    let (head, mut body) = read_head(&*c, vec![first])?;
    let say = |c: &mut TcpStream, code: &str, why: &str| {
        c.write_all(format!("HTTP/1.1 {code}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{why}", why.len()).as_bytes())
    };
    let connect = head.strip_prefix("CONNECT ").and_then(|r| r.split(' ').next()).and_then(|h| host_port(h, None))
        .map(|(h, p)| (h.to_string(), p, None));
    let Some((host, port, request)) = connect.or_else(|| plain_http(&head).map(|(h, p, r)| (h, p, Some(r)))) else {
        say(c, "400 Bad Request", "This is a proxy, not a web page.")?;
        bail!("not a proxy request");
    };
    let mut left = None;
    if request.is_some() {
        let n = match body_length(head.split_once("\r\n").map_or("", |h| h.1)) {
            Ok(n) => n,
            Err(e) => {
                say(c, "411 Length Required", &format!("Tunnelry: {e}\n"))?;
                return Err(e);
            }
        };
        body.truncate(usize::try_from(n).unwrap_or(usize::MAX));
        left = Some(n - body.len() as u64);
    }
    match dial(sh, &target(&host), port) {
        Ok((mut s, r)) => {
            match request {
                Some(req) => s.write_all(req.as_bytes())?,
                None => c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?,
            }
            s.write_all(&body)?;
            Ok((s, r, left))
        }
        Err(e) => {
            say(c, "502 Bad Gateway", &format!("Tunnelry: {e}\n"))?;
            Err(e)
        }
    }
}

/// `one`: a single plain HTTP request, with this much of its body still to come.
fn relay(sh: &Shared, c: TcpStream, s: TcpStream, route: &Arc<Route>, one: Option<u64>) -> Result<()> {
    let id = sh.next.fetch_add(1, Ordering::Relaxed);
    // shared, not cloned: every clone would use up another open file
    let (c, s) = (Arc::new(c), Arc::new(s));
    let pair = [c.clone(), s.clone()];
    {
        // under the route lock: a tunnel that went away meanwhile must not leave this connection behind
        let cur = sh.route.lock().unwrap_or_else(|p| p.into_inner());
        if !cur.as_ref().is_some_and(|r| Arc::ptr_eq(r, route)) {
            bail!("the tunnel changed");
        }
        sh.open.lock().unwrap_or_else(|p| p.into_inner()).insert(id, pair);
    }
    let copy = |mut a: &TcpStream, mut b: &TcpStream| {
        let _ = std::io::copy(&mut a, &mut b);
        let _ = b.shutdown(Shutdown::Write);
        let _ = a.shutdown(Shutdown::Read);
    };
    let (c2, s2) = (c.clone(), s.clone());
    let up = std::thread::Builder::new().stack_size(128 * 1024).spawn(move || match one {
        None => copy(&c2, &s2),
        Some(n) => {
            let _ = std::io::copy(&mut (&*c2).take(n), &mut &*s2);
            // whatever else the client sends is not for this server; it ends when the client leaves
            let _ = std::io::copy(&mut &*c2, &mut std::io::sink());
            let _ = s2.shutdown(Shutdown::Both);
        }
    });
    match one {
        None if up.is_ok() => copy(&s, &c),
        Some(_) if up.is_ok() => {
            let _ = answer(&s, &c);
            let _ = c.shutdown(Shutdown::Both);
            let _ = s.shutdown(Shutdown::Both);
        }
        _ => {}
    }
    if let Ok(t) = up {
        let _ = t.join();
    }
    sh.open.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn direct(nets: &[&str], dns: Vec<SocketAddr>) -> Route {
        Route { index: None, nets: nets.iter().map(|n| n.parse().unwrap()).collect(), v4: true, v6: false, dns }
    }

    #[test]
    fn first_packet_stays_on_the_list() {
        let config = Config {
            addresses: vec!["203.0.113.50/24".into()],
            peers: vec![tunnel_core::Peer { allowed_ips: vec!["203.0.113.0/24".into(), "198.51.100.0/24".into()], ..Default::default() }],
            ..Default::default()
        };
        let t = Tunnel { name: "office".into(), mode: tunnel_core::Mode::Split, config, split: vec!["198.51.100.43".into()] };
        assert_eq!(Route::of(if cfg!(target_os = "macos") { "lo0" } else if cfg!(windows) { "Loopback Pseudo-Interface 1" } else { "lo" }, &t).unwrap().inside(), Some("198.51.100.43:9".parse().unwrap()));
    }

    /// A web server that answers every connection with the request line it got.
    fn echo() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut b = [0u8; 4096];
                    let n = c.read(&mut b).unwrap();
                    let t = String::from_utf8_lossy(&b[..n]).to_string();
                    let _ = c.write_all(format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{t}", t.len()).as_bytes());
                });
            }
        });
        a
    }

    /// A DNS server that knows one name.
    fn dns() -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let a = s.local_addr().unwrap();
        std::thread::spawn(move || loop {
            let mut b = [0u8; 512];
            let (n, from) = s.recv_from(&mut b).unwrap();
            let mut r = b[..n].to_vec();
            r[2] = 0x81;
            if b[..n].windows(4).any(|w| w == b"site") {
                r[7] = 1;
                r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            } else {
                r[3] = 3;
            }
            s.send_to(&r, from).unwrap();
        });
        a
    }

    fn curl(proxy: &str, url: &str, extra: &[&str]) -> (bool, String) {
        let o = crate::client::curl().args(["-q", "-s", "-m", "10", "--noproxy", "", "-x", proxy]).args(extra).arg(url).output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&o.stdout).to_string())
    }

    #[test]
    fn socks_and_http_through_the_route_only() {
        let (web, p) = (echo(), Proxy::start(0).unwrap());
        let (socks, http) = (format!("socks5h://127.0.0.1:{}", p.port), format!("http://127.0.0.1:{}", p.port));
        let url = format!("http://my.site.test:{}/a?b=1", web.port());
        assert!(!curl(&socks, &url, &[]).0, "no tunnel, no connection");
        assert!(curl(&http, &url, &[]).1.contains("not connected"));
        p.set_route(Some(direct(&["127.0.0.0/8"], vec![dns()])));
        assert!(curl(&socks, &url, &[]).1.starts_with("GET /a?b=1 HTTP/1.1"));
        let (_, plain) = curl(&http, &url, &["-H", "Proxy-Secret: x"]);
        assert!(plain.starts_with("GET /a?b=1 HTTP/1.1") && plain.contains("Host: my.site.test") && !plain.contains("Proxy-"), "{plain}");
        assert!(curl(&http, &url, &["-p"]).1.starts_with("GET /a?b=1 HTTP/1.1"), "CONNECT");
        assert!(curl(&http, "http://unknown.test/", &[]).1.contains("has no address"));
        assert!(curl(&http, "http://192.0.2.7/", &[]).1.contains("does not carry"), "never falls back to a direct connection");
        // a web page that talks to the port itself gets nothing
        let mut c = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut s = String::new();
        c.read_to_string(&mut s).unwrap();
        assert!(s.starts_with("HTTP/1.1 400"));
        p.set_route(None);
        assert!(!curl(&socks, &url, &[]).0);
    }

    /// A server that would like to keep the connection must not be sent the client's next request, for another host.
    #[test]
    fn a_plain_request_never_shares_its_connection() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let (tx, seen) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let (mut b, mut got) = ([0u8; 4096], String::new());
                    c.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
                    while let Ok(n @ 1..) = c.read(&mut b) {
                        if got.is_empty() {
                            c.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=99\r\nContent-Length: 2\r\n\r\nok").unwrap();
                        }
                        got += &String::from_utf8_lossy(&b[..n]);
                    }
                    tx.send(got).unwrap();
                });
            }
        });
        let p = Proxy::start(0).unwrap();
        p.set_route(Some(direct(&["127.0.0.0/8"], vec![])));
        let mut c = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
        c.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        c.write_all(format!("POST http://{at}/a HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nab").as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        c.write_all(b"cdGET http://intranet/ HTTP/1.1\r\nCookie: secret\r\n\r\n").unwrap();
        let mut s = String::new();
        let _ = c.read_to_string(&mut s);
        assert!(s.contains("200 OK") && s.contains("\r\nConnection: close\r\n") && !s.to_lowercase().contains("keep-alive") && s.ends_with("ok"), "{s}");
        let got = seen.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(got.ends_with("\r\n\r\nabcd"), "only its own request: {got}");
        // curl asks twice over one proxy address: two connections
        let u = format!("http://{at}/");
        let (ok, t) = curl(&format!("http://127.0.0.1:{}", p.port), &u, &[&u]);
        assert!(ok && t == "okok", "{t}");
        assert_eq!((0..2).filter(|_| seen.recv_timeout(Duration::from_secs(5)).unwrap().matches("GET").count() == 1).count(), 2);
        for bad in ["Transfer-Encoding: chunked", "Content-Length: 1\r\nContent-Length: 2", "Content-Length: +1"] {
            let mut c = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
            c.write_all(format!("POST http://{at}/ HTTP/1.1\r\n{bad}\r\n\r\n").as_bytes()).unwrap();
            let mut s = String::new();
            let _ = c.read_to_string(&mut s);
            assert!(s.starts_with("HTTP/1.1 411"), "{bad}: {s}");
        }
    }

    #[test]
    fn this_mac_is_not_reachable() {
        let mut r = direct(&["0.0.0.0/0"], vec![]);
        r.index = NonZeroU32::new(1);
        let own = UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect("192.0.2.1:9").and_then(|()| s.local_addr()));
        if let Ok(a) = own {
            let e = r.connect(SocketAddr::new(a.ip(), 22)).unwrap_err().to_string();
            assert!(e.contains("is this computer"), "{e}");
        }
    }

    #[test]
    fn disconnecting_closes_open_connections() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = l.local_addr().unwrap();
        let p = Proxy::start(0).unwrap();
        p.set_route(Some(direct(&["127.0.0.0/8"], vec![])));
        let mut c = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
        c.write_all(format!("CONNECT {to} HTTP/1.1\r\n\r\n").as_bytes()).unwrap();
        let mut b = [0u8; 200];
        assert!(c.read(&mut b).unwrap() > 0);
        let (mut server, _) = l.accept().unwrap();
        server.write_all(b"hi").unwrap();
        assert_eq!(c.read(&mut b).unwrap(), 2);
        p.set_route(None);
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_eq!(c.read(&mut b).unwrap(), 0, "closed");
    }

    #[test]
    fn ports() {
        let a = Proxy::start(0).unwrap();
        let port = a.port;
        assert!(Proxy::start(port).is_err(), "never silently another port");
        drop(a);
        let t0 = Instant::now();
        while Proxy::start(port).is_err() {
            assert!(t0.elapsed() < Duration::from_secs(5), "a dropped proxy frees its port");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!((17080..17980).contains(&Proxy::start_new(&[]).unwrap().port));
    }

    #[test]
    fn bad_dns_answers() {
        let q = query(7, "a.example", false).unwrap();
        assert!(query(7, "a..b", false).is_err());
        let mut r = q.clone();
        r[2] = 0x81;
        r[7] = 9; // promises more than there is
        assert!(parse_answer(&q, &r).unwrap().ips.is_empty());
        r.extend([0xc0]);
        assert!(parse_answer(&q, &r).unwrap().ips.is_empty());
        r[0] = 1;
        assert!(parse_answer(&q, &r).is_none(), "other id");
        assert!(parse_answer(&q, &[]).is_none());
    }

    /// `TUNNEL_IFACE=utun9 cargo test -p app real_tunnel -- --ignored --nocapture`, with WARP connected on it.
    #[test]
    #[ignore = "needs a connected tunnel"]
    fn real_tunnel() {
        let iface = std::env::var("TUNNEL_IFACE").unwrap();
        let k = tunnel_core::generate_private_key();
        let c = Config::parse(&format!("[Interface]\nPrivateKey={k}\nAddress=172.16.0.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey={k}\nAllowedIPs=0.0.0.0/0\n")).unwrap();
        let p = Proxy::start(0).unwrap();
        p.set_route(Some(Route::new(&iface, &c).unwrap()));
        for scheme in ["socks5h", "http"] {
            let (ok, t) = curl(&format!("{scheme}://127.0.0.1:{}", p.port), "https://www.cloudflare.com/cdn-cgi/trace", &[]);
            assert!(ok && t.contains("warp=on"), "{scheme}: {t}");
        }
        assert!(!curl(&format!("socks5h://127.0.0.1:{}", p.port), "http://127.0.0.1:22/", &[]).0);
    }
}
