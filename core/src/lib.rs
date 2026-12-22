//! Shared by the app and the root helper: WireGuard config model (parse / write), keys, routing modes and the
//! app <-> helper protocol (one JSON object per line over a unix socket).

pub mod store;

#[cfg(all(target_arch = "x86_64", not(curve25519_dalek_backend = "serial")))]
compile_error!("RUSTSEC-2026-0620: see .cargo/config.toml (the variable RUSTFLAGS replaces what is set there)");

use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};

/// The name people see. The identifiers and folders below keep the working title "tunnel app", so that an installed
/// helper and saved tunnels stay valid when the name changes.
pub const APP_NAME: &str = "Tunnelry";
#[cfg(unix)]
pub const SOCKET: &str = "/var/run/tunnel-app.sock";
#[cfg(windows)]
pub const SOCKET: &str = r"\\.\pipe\tunnelry-helper";
/// How texts call the user's computer.
pub const COMPUTER: &str = if cfg!(target_os = "macos") { "Mac" } else { "computer" };
pub const HELPER_LABEL: &str = "com.starry.tunnelapp.helper";
#[cfg(target_os = "macos")]
pub const HELPER_PATH: &str = "/Library/PrivilegedHelperTools/com.starry.tunnelapp.helper";
#[cfg(target_os = "linux")]
pub const HELPER_PATH: &str = "/usr/local/libexec/tunnelry-helper";
pub const PROTOCOL: u32 = 2;

// ---------------------------------------------------------------------------------------------------------------
// routing mode

/// How a connected tunnel is used. Several tunnels can be up at once; only one may be `Full`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// All internet traffic goes through the tunnel.
    Full,
    /// Only the peers' AllowedIPs go through the tunnel (company networks); everything else stays direct.
    #[default]
    Split,
    /// No routes change. Only programs that choose the tunnel use it (bound sockets, later the local proxy).
    AppsOnly,
}

impl Mode {
    /// `Split` and `AppsOnly` are one choice for the user: "only what I choose", with or without addresses in the list.
    pub fn title(self) -> &'static str {
        match self {
            Mode::Full => "All traffic",
            Mode::Split | Mode::AppsOnly => "Only what I choose",
        }
    }
    /// Default for an imported config: everything in AllowedIPs -> Full, otherwise Split.
    pub fn guess(conf: &Config) -> Mode {
        if conf.peers.iter().any(|p| p.allowed_ips.iter().any(|a| a == "0.0.0.0/0" || a == "0.0.0.0/1")) {
            Mode::Full
        } else {
            Mode::Split
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// config

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Config {
    pub private_key: String,
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub listen_port: Option<u16>,
    pub mtu: Option<u16>,
    pub peers: Vec<Peer>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Peer {
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    pub keepalive: Option<u16>,
}

pub fn split_list(v: &str) -> Vec<String> {
    v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

impl Config {
    /// The DNS entries that are servers (not search domains).
    pub fn dns_servers(&self) -> Vec<String> {
        self.dns.iter().filter(|d| d.parse::<std::net::IpAddr>().is_ok()).cloned().collect()
    }

    pub fn has_ipv4(&self) -> bool {
        self.addresses.iter().filter_map(|a| parse_addr(a)).any(|n| n.addr().is_ipv4())
    }

    /// Every network the servers may carry.
    pub fn allowed_nets(&self) -> Vec<ipnet::IpNet> {
        self.peers.iter().flat_map(|p| &p.allowed_ips).filter_map(|a| a.parse().ok()).collect()
    }

    /// The networks `Mode::Split` really uses: the whole internet (0.0.0.0/0, or its two halves) is left out, since
    /// that would be `Mode::Full`.
    pub fn split_nets(&self) -> Vec<ipnet::IpNet> {
        let v6 = self.has_ipv6();
        let mut nets: Vec<ipnet::IpNet> = vec![];
        for n in self.allowed_nets().into_iter().map(|n| n.trunc()) {
            if n.prefix_len() > 1 && (n.addr().is_ipv4() || v6) && !nets.contains(&n) {
                nets.push(n);
            }
        }
        nets
    }

    /// The config that makes `Mode::Split` carry exactly `list` (addresses or networks), whatever the file's
    /// AllowedIPs say. "The whole internet" entries stay: `Split` never routes them, but apps on the proxy use them.
    pub fn with_split(&self, list: &[String]) -> Result<Config> {
        let mut c = self.clone();
        let mut nets: Vec<ipnet::IpNet> = vec![];
        for a in list {
            let n = parse_addr(a).ok_or_else(|| anyhow!("Networks: {a:?} is not an address or network, such as 10.0.0.0/8"))?.trunc();
            if n.prefix_len() < 2 {
                bail!("Networks: {a} is the whole internet. Choose “All traffic” for that.");
            }
            if n.addr().is_loopback() || n.addr().is_multicast() {
                bail!("Networks: {a} cannot go through a tunnel");
            }
            if !(if n.addr().is_ipv4() { self.has_ipv4() } else { self.has_ipv6() }) {
                bail!("Networks: this tunnel has no {} address for {a}", if n.addr().is_ipv4() { "IPv4" } else { "IPv6" });
            }
            if !nets.contains(&n) {
                nets.push(n);
            }
        }
        for p in &mut c.peers {
            p.allowed_ips.retain(|a| a.parse::<ipnet::IpNet>().is_ok_and(|n| n.prefix_len() < 2));
        }
        for n in nets {
            // the server whose AllowedIPs fit best; the first one if the file mentions the network nowhere
            let fit = |p: &Peer| p.allowed_ips.iter().filter_map(|a| a.parse::<ipnet::IpNet>().ok())
                .filter(|a| a.contains(&n)).map(|a| a.prefix_len() as i32).max().unwrap_or(-1);
            let best = (0..self.peers.len()).rev().max_by_key(|i| fit(&self.peers[*i])).ok_or_else(|| anyhow!("no peer"))?;
            c.peers[best].allowed_ips.push(n.to_string());
        }
        Ok(c)
    }

    pub fn has_ipv6(&self) -> bool {
        self.addresses.iter().filter_map(|a| parse_addr(a)).any(|n| n.addr().is_ipv6())
    }

    /// Parses a wg-quick style file. Script hooks (PreUp/PostUp/...) and Table are ignored on purpose: the helper
    /// runs as root and never executes text from a config; routing comes from the tunnel's Mode.
    pub fn parse(text: &str) -> Result<Config> {
        let mut c = Config::default();
        let mut section = String::new();
        for (n, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                if section == "peer" {
                    c.peers.push(Peer::default());
                }
                continue;
            }
            let (k, v) = line.split_once('=').ok_or_else(|| anyhow!("line {}: expected key = value", n + 1))?;
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match (section.as_str(), k.as_str()) {
                ("interface", "privatekey") => c.private_key = v.to_string(),
                ("interface", "address") => c.addresses.extend(split_list(v)),
                ("interface", "dns") => c.dns.extend(split_list(v)),
                ("interface", "listenport") => c.listen_port = Some(v.parse()?),
                ("interface", "mtu") => c.mtu = Some(v.parse()?),
                ("peer", key) => {
                    let p = c.peers.last_mut().ok_or_else(|| anyhow!("line {}: key outside [Peer]", n + 1))?;
                    match key {
                        "publickey" => p.public_key = v.to_string(),
                        "presharedkey" => p.preshared_key = Some(v.to_string()),
                        "endpoint" => p.endpoint = Some(v.to_string()),
                        "allowedips" => p.allowed_ips.extend(split_list(v)),
                        "persistentkeepalive" => p.keepalive = if v == "off" { None } else { Some(v.parse()?) },
                        _ => {}
                    }
                }
                _ => {} // Table, PostUp, SaveConfig, FwMark ...: ignored
            }
        }
        if c.private_key.is_empty() {
            bail!("no PrivateKey in [Interface]");
        }
        Ok(c)
    }

    fn peers_text(&self) -> String {
        let mut s = String::new();
        for p in &self.peers {
            s += &format!("\n[Peer]\nPublicKey = {}\n", p.public_key);
            if let Some(k) = &p.preshared_key {
                s += &format!("PresharedKey = {k}\n");
            }
            if !p.allowed_ips.is_empty() {
                s += &format!("AllowedIPs = {}\n", p.allowed_ips.join(", "));
            }
            if let Some(e) = &p.endpoint {
                s += &format!("Endpoint = {e}\n");
            }
            if let Some(k) = p.keepalive {
                s += &format!("PersistentKeepalive = {k}\n");
            }
        }
        s
    }

    /// Full wg-quick style text (what the app stores and exports).
    pub fn to_text(&self) -> String {
        let mut s = format!("[Interface]\nPrivateKey = {}\n", self.private_key);
        if !self.addresses.is_empty() {
            s += &format!("Address = {}\n", self.addresses.join(", "));
        }
        if !self.dns.is_empty() {
            s += &format!("DNS = {}\n", self.dns.join(", "));
        }
        if let Some(p) = self.listen_port {
            s += &format!("ListenPort = {p}\n");
        }
        if let Some(m) = self.mtu {
            s += &format!("MTU = {m}\n");
        }
        s + &self.peers_text()
    }

    /// Strict checks before anything is handed to root: keys, addresses, CIDRs, endpoints.
    pub fn validate(&self) -> Result<()> {
        check_key(&self.private_key).map_err(|e| anyhow!("Private key: {e}"))?;
        if self.addresses.is_empty() {
            bail!("Addresses is empty");
        }
        for a in &self.addresses {
            parse_addr(a).ok_or_else(|| anyhow!("Address {a:?} is not an IP/prefix"))?;
        }
        for d in &self.dns {
            // wg-quick also allows search domains here; they are kept in the file but only servers are applied
            if d.parse::<std::net::IpAddr>().is_err() && !is_domain(d) {
                bail!("DNS {d:?} is not an IP address or a domain");
            }
        }
        if self.mtu.is_some_and(|m| m < 576) {
            bail!("MTU must be at least 576");
        }
        if self.peers.is_empty() {
            bail!("no peer");
        }
        for (i, p) in self.peers.iter().enumerate() {
            check_key(&p.public_key).map_err(|e| anyhow!("Server {}: Server key: {e}", i + 1))?;
            if self.peers[..i].iter().any(|o| o.public_key.trim() == p.public_key.trim()) {
                bail!("Server {}: same key as another server", i + 1);
            }
            if let Some(k) = &p.preshared_key {
                check_key(k).map_err(|e| anyhow!("Server {}: preshared key: {e}", i + 1))?;
            }
            for a in &p.allowed_ips {
                a.parse::<ipnet::IpNet>().map_err(|_| anyhow!("Server {}: Allowed IP {a:?} is not a CIDR", i + 1))?;
            }
            if let Some(e) = &p.endpoint {
                split_endpoint(e).map_err(|err| anyhow!("Server {}: Server address: {err}", i + 1))?;
            }
        }
        Ok(())
    }
}

fn is_domain(d: &str) -> bool {
    d.starts_with(|c: char| c.is_ascii_alphanumeric())
        && d.chars().any(|c| c.is_ascii_alphabetic())
        && d.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// "10.0.0.2/24" or "10.0.0.2" -> network with prefix.
pub fn parse_addr(a: &str) -> Option<ipnet::IpNet> {
    a.parse::<ipnet::IpNet>().ok().or_else(|| a.parse::<std::net::IpAddr>().ok().map(ipnet::IpNet::from))
}

/// host:port or [v6]:port -> (host, port). Host: IP or DNS name (letters, digits, '-', '.').
pub fn split_endpoint(e: &str) -> Result<(String, u16)> {
    let (h, p) = if let Some(rest) = e.strip_prefix('[') {
        let (h, p) = rest.split_once("]:").ok_or_else(|| anyhow!("expected [ipv6]:port"))?;
        (h.to_string(), p)
    } else {
        let (h, p) = e.rsplit_once(':').ok_or_else(|| anyhow!("expected host:port"))?;
        (h.to_string(), p)
    };
    let port: u16 = p.parse().map_err(|_| anyhow!("bad port {p:?}"))?;
    if h.is_empty() || !h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c)) {
        bail!("bad host {h:?}");
    }
    Ok((h, port))
}

pub fn check_key(k: &str) -> Result<()> {
    let b = B64.decode(k.trim()).map_err(|_| anyhow!("not base64"))?;
    if b.len() != 32 {
        bail!("must be 32 bytes");
    }
    Ok(())
}

/// Public key of a private key (both base64), for showing the interface's own public key.
pub fn public_key(private_b64: &str) -> Option<String> {
    let b: [u8; 32] = B64.decode(private_b64.trim()).ok()?.try_into().ok()?;
    let secret = x25519_dalek::StaticSecret::from(b);
    Some(B64.encode(x25519_dalek::PublicKey::from(&secret).as_bytes()))
}

/// For ids that others must not guess.
pub fn random_u32() -> u32 {
    use rand_core::RngCore;
    rand_core::OsRng.next_u32()
}

pub fn generate_private_key() -> String {
    let secret = x25519_dalek::StaticSecret::random_from_rng(rand_core::OsRng);
    B64.encode(secret.to_bytes())
}

/// Tunnel names become file names and log labels: keep them simple.
pub fn check_name(n: &str) -> Result<()> {
    // ".." would name the folder above
    if n.is_empty() || n.len() > 40 || n.starts_with('.') || !n.chars().all(|c| c.is_ascii_alphanumeric() || " -_.()".contains(c)) {
        bail!("Name: 1-40 letters, digits, space, - _ . ( ), not starting with a dot");
    }
    // Windows would silently save it under another name, or not at all
    let device = |s: &str| ["con", "prn", "aux", "nul"].contains(&s) || (s.len() == 4 && (s.starts_with("com") || s.starts_with("lpt")) && s.ends_with(|c: char| c.is_ascii_digit()));
    if cfg!(windows) && (n.ends_with(['.', ' ']) || device(n.to_lowercase().split('.').next().unwrap_or_default().trim())) {
        bail!("Windows does not allow this name");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// protocol

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    Up { name: String, mode: Mode, config: Config },
    Down { name: String },
}

/// An address or network a person may put on the list of a tunnel.
pub fn parse_route(a: &str) -> Result<ipnet::IpNet> {
    let n = parse_addr(a.trim()).ok_or_else(|| anyhow!("{a:?} is not an address or network, such as 192.168.1.40 or 10.0.0.0/8"))?.trunc();
    let ip = n.addr();
    if n.prefix_len() < if ip.is_ipv4() { 8 } else { 16 } {
        bail!("{n} is too big for a single route. Use “All traffic” of a tunnel for that.");
    }
    let link_local = match ip {
        std::net::IpAddr::V4(i) => i.is_link_local() || i.is_broadcast(),
        std::net::IpAddr::V6(i) => i.segments()[0] & 0xffc0 == 0xfe80,
    };
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() || link_local {
        bail!("{n} cannot go through a tunnel");
    }
    Ok(n)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct TunnelStatus {
    pub name: String,
    pub interface: String,
    pub mode: Mode,
    pub since: u64, // unix seconds
    pub peers: Vec<PeerStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct PeerStatus {
    pub public_key: String,
    pub endpoint: Option<String>,
    pub latest_handshake: u64, // unix seconds, 0 = never
    pub rx: u64,
    pub tx: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Response {
    pub protocol: u32,
    pub error: Option<String>,
    pub tunnels: Vec<TunnelStatus>,
}

#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.2/24, fd00::2/64\nDNS = 1.1.1.1\nTable = off\nPostUp = rm -rf /\n\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n";

    #[test]
    fn roundtrip_and_ignores_scripts() {
        let c = Config::parse(SAMPLE).unwrap();
        c.validate().unwrap();
        assert_eq!(c.addresses, ["10.0.0.2/24", "fd00::2/64"]);
        assert_eq!(Mode::guess(&c), Mode::Full);
        let t = c.to_text();
        assert!(!t.contains("PostUp") && !t.contains("Table"));
        assert_eq!(Config::parse(&t).unwrap(), c);
        assert!(public_key(&c.private_key).is_some());
        assert!(check_key(&generate_private_key()).is_ok());
    }

    #[test]
    fn rejects_bad_input() {
        let mut c = Config::parse(SAMPLE).unwrap();
        c.peers[0].endpoint = Some("host;rm:51820".into());
        assert!(c.validate().is_err());
        let mut c = Config::parse(SAMPLE).unwrap();
        c.dns = vec!["10.0.0.1".into(), "corp.example".into()];
        assert!(c.validate().is_ok());
        assert_eq!(c.dns_servers(), ["10.0.0.1"]);
        c.dns = vec!["-setdnsservers".into()];
        assert!(c.validate().is_err());
        let mut c = Config::parse(SAMPLE).unwrap();
        c.peers.push(c.peers[0].clone());
        assert!(c.validate().is_err(), "the engine cannot take the same peer twice");
        assert!(check_name("a/b").is_err());
        assert!(check_name("Office VPN (full)").is_ok());
    }

    #[test]
    fn split_list_of_your_own() {
        let (k, a, b) = (generate_private_key(), public_key(&generate_private_key()).unwrap(), public_key(&generate_private_key()).unwrap());
        let c = Config::parse(&format!("[Interface]\nPrivateKey={k}\nAddress=10.0.0.2/32\n[Peer]\nPublicKey={a}\nAllowedIPs=0.0.0.0/0, 172.16.0.0/12\n\
                                        [Peer]\nPublicKey={b}\nAllowedIPs=10.0.0.0/8\n")).unwrap();
        let l = |v: &[&str]| c.with_split(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let r = l(&["10.1.2.3/16", "203.0.113.9", "203.0.113.9/32"]).unwrap();
        assert_eq!(r.peers[0].allowed_ips, ["0.0.0.0/0", "203.0.113.9/32"]);
        assert_eq!(r.peers[1].allowed_ips, ["10.1.0.0/16"], "the server that carries it");
        assert_eq!(r.split_nets().len(), 2);
        for bad in ["0.0.0.0/0", "example.com", "fd00::/8", "127.0.0.1"] {
            assert!(l(&[bad]).is_err(), "{bad}");
        }
        // a file that does not list the network at all
        let mut only = c.clone();
        only.peers.remove(0);
        assert_eq!(only.with_split(&["203.0.113.0/24".into()]).unwrap().peers[0].allowed_ips, ["203.0.113.0/24"]);
    }

    #[test]
    fn addresses_to_list() {
        assert_eq!(parse_route(" 192.168.1.40 ").unwrap().to_string(), "192.168.1.40/32");
        assert_eq!(parse_route("10.1.2.3/8").unwrap().to_string(), "10.0.0.0/8");
        for bad in ["0.0.0.0/0", "0.0.0.0/1", "127.0.0.1", "224.0.0.1", "169.254.1.1", "fe80::1", "example.com", "1.2.3.4; id", "-host", ""] {
            assert!(parse_route(bad).is_err(), "{bad}");
        }
    }
}
