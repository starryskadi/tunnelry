//! The WireGuard engine on Windows: WireGuard's own signed driver, through the documented calls of `wireguard.dll`
//! (https://git.zx2c4.com/wireguard-nt/about/). An interface lives as long as this service holds it open: when the
//! service ends, Windows removes the interface with its addresses, routes and DNS servers.

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, MutexGuard, OnceLock};
use tunnel_core::{Config, PeerStatus};
use windows_sys::core::{GUID, PCWSTR};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_MORE_DATA};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32};

use crate::sys::{last_error, wide, AF_INET, AF_INET6, PREFIX};

type Handle = *mut c_void;

/// The functions of wireguard.dll that are used here.
struct Dll {
    create: unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> Handle,
    close: unsafe extern "system" fn(Handle),
    luid: unsafe extern "system" fn(Handle, *mut u64),
    state: unsafe extern "system" fn(Handle, i32) -> i32,
    set: unsafe extern "system" fn(Handle, *const c_void, u32) -> i32,
    get: unsafe extern "system" fn(Handle, *mut c_void, *mut u32) -> i32,
}

const KEY: usize = 32;
/// One side of 100 ns intervals since 1601, in seconds until 1970.
const UNIX_EPOCH_1601: u64 = 11_644_473_600;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Interface {
    flags: u32,
    listen_port: u16,
    private_key: [u8; KEY],
    public_key: [u8; KEY],
    peers: u32,
}

/// SOCKADDR_INET
#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct Endpoint([u8; 28]);

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Peer {
    flags: u32,
    reserved: u32,
    public_key: [u8; KEY],
    preshared_key: [u8; KEY],
    keepalive: u16,
    endpoint: Endpoint,
    tx: u64,
    rx: u64,
    last_handshake: u64,
    allowed_ips: u32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct AllowedIp {
    address: Address,
    family: u16,
    cidr: u8,
    flags: u32,
}

#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct Address([u8; 16]);

const INTERFACE_HAS_PRIVATE_KEY: u32 = 1 << 1;
const INTERFACE_HAS_LISTEN_PORT: u32 = 1 << 2;
const INTERFACE_REPLACE_PEERS: u32 = 1 << 3;
const PEER_HAS_PUBLIC_KEY: u32 = 1 << 0;
const PEER_HAS_PRESHARED_KEY: u32 = 1 << 1;
const PEER_HAS_KEEPALIVE: u32 = 1 << 2;
const PEER_HAS_ENDPOINT: u32 = 1 << 3;
const PEER_REPLACE_ALLOWED_IPS: u32 = 1 << 5;

/// The memory layout the driver reads and writes: the interface, then each peer followed by its addresses.
#[derive(Default)]
struct Block(Vec<u64>);

impl Block {
    fn put<T: Copy>(&mut self, v: &T) {
        assert_eq!((size_of::<T>() % 8, align_of::<T>()), (0, 8));
        let at = self.0.len();
        self.0.resize(at + size_of::<T>() / 8, 0);
        // the target is aligned to 8 and exactly this long
        unsafe { self.0.as_mut_ptr().add(at).cast::<T>().write(*v) };
    }

    /// `at` counts in units of 8 bytes. Only for the plain structs above, for which any bytes are valid.
    fn take<T: Copy>(&self, at: &mut usize) -> Option<T> {
        let end = *at + size_of::<T>() / 8;
        let s = self.0.get(*at..end)?;
        *at = end;
        Some(unsafe { s.as_ptr().cast::<T>().read() })
    }

    fn bytes(&self) -> u32 {
        (self.0.len() * 8) as u32
    }
}

impl Drop for Block {
    /// It holds the private key.
    fn drop(&mut self) {
        for x in &mut self.0 {
            unsafe { std::ptr::write_volatile(x, 0) };
        }
    }
}

struct Adapter {
    handle: usize,
    luid: u64,
    id: u64,
}

static ADAPTERS: Mutex<BTreeMap<String, Adapter>> = Mutex::new(BTreeMap::new());

fn adapters() -> MutexGuard<'static, BTreeMap<String, Adapter>> {
    ADAPTERS.lock().unwrap_or_else(|p| p.into_inner())
}

/// Loaded by its full path from the folder of this program, which only administrators can write to.
fn load() -> Result<Dll> {
    let path = std::env::current_exe()?.with_file_name("wireguard.dll");
    let name = wide(path.to_str().context("the folder has a strange name")?);
    let m = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if m.is_null() {
        return Err(last_error("cannot load wireguard.dll"));
    }
    macro_rules! f {
        ($name:literal) => {
            // the types are those of wireguard.h
            unsafe { std::mem::transmute(GetProcAddress(m, concat!($name, "\0").as_ptr()).ok_or_else(|| anyhow!("wireguard.dll has no {}", $name))?) }
        };
    }
    Ok(Dll {
        create: f!("WireGuardCreateAdapter"),
        close: f!("WireGuardCloseAdapter"),
        luid: f!("WireGuardGetAdapterLUID"),
        state: f!("WireGuardSetAdapterState"),
        set: f!("WireGuardSetConfiguration"),
        get: f!("WireGuardGetConfiguration"),
    })
}

fn dll() -> Result<&'static Dll> {
    static DLL: OnceLock<Dll> = OnceLock::new();
    if DLL.get().is_none() {
        let _ = DLL.set(load()?);
    }
    DLL.get().ok_or_else(|| anyhow!("wireguard.dll"))
}

/// The number Windows gives an interface; None when it is not (or no longer) ours.
pub fn luid(iface: &str) -> Option<u64> {
    adapters().get(iface).map(|a| a.luid)
}

pub fn luids() -> Vec<u64> {
    adapters().values().map(|a| a.luid).collect()
}

pub fn id(iface: &str) -> Option<u64> {
    adapters().get(iface).map(|a| a.id)
}

/// Windows removes the interface, and everything set on it, when its last handle is closed.
pub fn stop(iface: &str) {
    let gone = adapters().remove(iface);
    if let (Some(a), Ok(d)) = (gone, dll()) {
        unsafe { (d.close)(a.handle as Handle) };
        crate::sys::stopped(iface);
    }
}

pub fn stop_all() {
    let all: Vec<String> = adapters().keys().cloned().collect();
    for i in all {
        stop(&i);
    }
}

/// `tag`: always the same for a VPN, so that Windows sees the same network each time and not one more.
pub fn start(tag: &str) -> Result<String> {
    let d = dll()?;
    let mut all = adapters();
    let name = (0..100).map(|n| format!("{PREFIX}{n}")).find(|n| !all.contains_key(n) && !crate::sys::name_taken(n))
        .ok_or_else(|| anyhow!("too many VPNs are connected"))?;
    let t = u64::from_str_radix(tag, 16).context("bad tag")?;
    // "Tunn" + version 8 (made up by a program) + the tag
    let b = t.to_be_bytes();
    let guid = GUID { data1: 0x5475_6e6e, data2: (t >> 48) as u16, data3: 0x8000 | (t >> 36) as u16 & 0x0fff,
                      data4: [0x80 | b[3] & 0x3f, b[4], b[5], b[6], b[7], b[0], b[1], b[2]] };
    let (n, kind) = (wide(&name), wide(tunnel_core::APP_NAME));
    let handle = unsafe { (d.create)(n.as_ptr(), kind.as_ptr(), &guid) };
    if handle.is_null() {
        return Err(last_error("cannot create the interface"));
    }
    let mut luid = 0;
    unsafe { (d.luid)(handle, &mut luid) };
    let id = u64::from(tunnel_core::random_u32()) << 32 | u64::from(tunnel_core::random_u32());
    all.insert(name.clone(), Adapter { handle: handle as usize, luid, id });
    Ok(name)
}

fn key(b64: &str) -> Result<[u8; KEY]> {
    B64.decode(b64.trim()).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| anyhow!("bad key"))
}

impl Endpoint {
    fn new(a: SocketAddr) -> Endpoint {
        let mut b = [0u8; 28];
        b[2..4].copy_from_slice(&a.port().to_be_bytes());
        match a.ip() {
            IpAddr::V4(ip) => {
                b[..2].copy_from_slice(&AF_INET.to_ne_bytes());
                b[4..8].copy_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                b[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
                b[8..24].copy_from_slice(&ip.octets());
            }
        }
        Endpoint(b)
    }

    fn address(&self) -> Option<SocketAddr> {
        let b = &self.0;
        let ip: IpAddr = match u16::from_ne_bytes([b[0], b[1]]) {
            AF_INET => <[u8; 4]>::try_from(&b[4..8]).ok()?.into(),
            AF_INET6 => <[u8; 16]>::try_from(&b[8..24]).ok()?.into(),
            _ => return None,
        };
        Some(SocketAddr::new(ip, u16::from_be_bytes([b[2], b[3]])))
    }
}

fn block(cfg: &Config) -> Result<Block> {
    let mut b = Block::default();
    b.put(&Interface { flags: INTERFACE_HAS_PRIVATE_KEY | INTERFACE_REPLACE_PEERS | if cfg.listen_port.is_some() { INTERFACE_HAS_LISTEN_PORT } else { 0 },
                       listen_port: cfg.listen_port.unwrap_or(0), private_key: key(&cfg.private_key)?, public_key: [0; KEY], peers: cfg.peers.len() as u32 });
    for p in &cfg.peers {
        let mut w = Peer { flags: PEER_HAS_PUBLIC_KEY | PEER_REPLACE_ALLOWED_IPS, reserved: 0, public_key: key(&p.public_key)?, preshared_key: [0; KEY],
                           keepalive: 0, endpoint: Endpoint([0; 28]), tx: 0, rx: 0, last_handshake: 0, allowed_ips: p.allowed_ips.len() as u32 };
        if let Some(k) = &p.preshared_key {
            w.flags |= PEER_HAS_PRESHARED_KEY;
            w.preshared_key = key(k)?;
        }
        if let Some(k) = p.keepalive {
            w.flags |= PEER_HAS_KEEPALIVE;
            w.keepalive = k;
        }
        if let Some(e) = &p.endpoint {
            w.flags |= PEER_HAS_ENDPOINT;
            w.endpoint = Endpoint::new(e.parse()?);
        }
        b.put(&w);
        for a in &p.allowed_ips {
            let net = a.parse::<ipnet::IpNet>()?.trunc();
            let mut address = [0u8; 16];
            let family = match net.addr() {
                IpAddr::V4(ip) => {
                    address[..4].copy_from_slice(&ip.octets());
                    AF_INET
                }
                IpAddr::V6(ip) => {
                    address = ip.octets();
                    AF_INET6
                }
            };
            b.put(&AllowedIp { address: Address(address), family, cidr: net.prefix_len(), flags: 0 });
        }
    }
    Ok(b)
}

fn handle(iface: &str) -> Result<Handle> {
    adapters().get(iface).map(|a| a.handle as Handle).ok_or_else(|| anyhow!("{iface} is gone"))
}

pub fn configure(iface: &str, cfg: &Config) -> Result<()> {
    let (d, h, b) = (dll()?, handle(iface)?, block(cfg)?);
    if unsafe { (d.set)(h, b.0.as_ptr().cast(), b.bytes()) } == 0 {
        return Err(last_error("WireGuard refused the settings"));
    }
    if unsafe { (d.state)(h, 1) } == 0 {
        return Err(last_error("cannot switch the interface on"));
    }
    Ok(())
}

fn peers(b: &Block) -> Vec<PeerStatus> {
    let (mut at, mut out) = (0, vec![]);
    let Some(i) = b.take::<Interface>(&mut at) else { return out };
    for _ in 0..i.peers {
        let Some(p) = b.take::<Peer>(&mut at) else { break };
        at += p.allowed_ips as usize * (size_of::<AllowedIp>() / 8);
        out.push(PeerStatus {
            public_key: B64.encode(p.public_key),
            endpoint: p.endpoint.address().map(|a| a.to_string()),
            latest_handshake: (p.last_handshake / 10_000_000).saturating_sub(UNIX_EPOCH_1601),
            rx: p.rx,
            tx: p.tx,
            ..Default::default()
        });
    }
    out
}

pub fn status(iface: &str, _now: u64) -> Result<Vec<PeerStatus>> {
    let (d, h) = (dll()?, handle(iface)?);
    let mut size = 4096u32;
    for _ in 0..5 {
        let mut b = Block(vec![0; size.div_ceil(8) as usize]);
        size = b.bytes();
        if unsafe { (d.get)(h, b.0.as_mut_ptr().cast(), &mut size) } != 0 {
            return Ok(peers(&b));
        }
        if unsafe { GetLastError() } != ERROR_MORE_DATA {
            return Err(last_error("no answer from WireGuard"));
        }
    }
    bail!("no answer from WireGuard")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_of_the_driver() {
        // wireguard.h
        assert_eq!((size_of::<Interface>(), size_of::<Peer>(), size_of::<AllowedIp>()), (80, 136, 24));
        assert_eq!((std::mem::offset_of!(Peer, endpoint), std::mem::offset_of!(Peer, tx), std::mem::offset_of!(Interface, peers)), (76, 104, 72));
    }

    #[test]
    fn there_and_back() {
        let k = B64.encode([1u8; 32]);
        let p = |n: u8, e: &str| format!("[Peer]\nPublicKey={}\nAllowedIPs=10.1.2.3/16, fd00::/8\nEndpoint={e}\nPersistentKeepalive=25\n", B64.encode([n; 32]));
        let cfg = Config::parse(&format!("[Interface]\nPrivateKey={k}\nAddress=10.0.0.2/32\n{}{}", p(2, "192.0.2.1:51820"), p(3, "[2001:db8::1]:7"))).unwrap();
        let b = block(&cfg).unwrap();
        assert_eq!(b.bytes(), 80 + 2 * (136 + 2 * 24));
        let s = peers(&b);
        assert_eq!(s.iter().map(|p| p.endpoint.clone().unwrap()).collect::<Vec<_>>(), ["192.0.2.1:51820", "[2001:db8::1]:7"]);
        assert_eq!((s[1].public_key.clone(), s[1].latest_handshake), (B64.encode([3u8; 32]), 0));
        let mut at = (80 + 136) / 8;
        let a: AllowedIp = b.take(&mut at).unwrap();
        assert_eq!((&a.address.0[..4], a.family, a.cidr), (&[10, 1, 0, 0][..], AF_INET, 16));
    }
}
