//! Windows: the IP Helper functions, and the Windows filtering platform against DNS questions beside the tunnel.
//! Everything here belongs to an interface or to this process and goes away with it, except routes to VPN servers.

use crate::{engine, log};
use anyhow::{anyhow, bail, Result};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use tunnel_core::Config;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, MIB_IPPROTO_NETMGMT, SOCKADDR_INET};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

pub const AF_INET: u16 = windows_sys::Win32::Networking::WinSock::AF_INET;
pub const AF_INET6: u16 = windows_sys::Win32::Networking::WinSock::AF_INET6;
/// Interfaces are called tunnelry0, tunnelry1 ...
pub const PREFIX: &str = "tunnelry";
/// Route metric that loses against every real default route.
const LAST: u32 = 9000;

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn check(what: &str, code: u32) -> Result<()> {
    if code != 0 {
        bail!("{what}: {}", std::io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

pub fn last_error(what: &str) -> anyhow::Error {
    anyhow!("{what}: {}", std::io::Error::last_os_error())
}

/// Beside the installed program, in Program Files: only administrators can write there.
pub fn state_dir() -> &'static Path {
    static DIR: LazyLock<PathBuf> = LazyLock::new(|| std::env::current_exe().map(|e| e.with_file_name("state")).unwrap_or_default());
    &DIR
}

/// A service has no output, so there is a file, started anew when it gets long.
pub fn log_line(line: &str) {
    let path = state_dir().join("helper.log");
    let long = std::fs::metadata(&path).is_ok_and(|m| m.len() > 1 << 20);
    let f = std::fs::OpenOptions::new().create(true).write(true).append(!long).truncate(long).open(path);
    if let Ok(mut f) = f {
        let _ = writeln!(f, "{line}");
    }
}

pub const DNS_IS_OVERWRITTEN: bool = false;

pub fn iface_exists(i: &str) -> bool {
    engine::luid(i).is_some()
}

/// An interface of this name that is not ours.
pub fn name_taken(i: &str) -> bool {
    let mut l = NET_LUID_LH { Value: 0 };
    unsafe { ConvertInterfaceAliasToLuid(wide(i).as_ptr(), &mut l) == 0 }
}

/// Not needed: no interface outlives this process.
pub fn boot_id() -> String {
    String::new()
}

fn luid(iface: &str) -> Result<NET_LUID_LH> {
    engine::luid(iface).map(|l| NET_LUID_LH { Value: l }).ok_or_else(|| anyhow!("not our interface: {iface}"))
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut a: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match ip {
        IpAddr::V4(ip) => {
            a.Ipv4.sin_family = AF_INET;
            a.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        }
        IpAddr::V6(ip) => {
            a.Ipv6.sin6_family = AF_INET6;
            a.Ipv6.sin6_addr.u.Byte = ip.octets();
        }
    }
    a
}

fn ip_of(a: &SOCKADDR_INET) -> Option<IpAddr> {
    // the family says which part is valid
    unsafe {
        match a.si_family {
            AF_INET => Some(IpAddr::from(a.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())),
            AF_INET6 => Some(IpAddr::from(a.Ipv6.sin6_addr.u.Byte)),
            _ => None,
        }
    }
}

fn any(v6: bool) -> IpAddr {
    if v6 { IpAddr::from([0u8; 16]) } else { IpAddr::from([0u8; 4]) }
}

fn routes(v6: bool) -> Vec<MIB_IPFORWARD_ROW2> {
    let mut t: *mut MIB_IPFORWARD_TABLE2 = null_mut();
    unsafe {
        if GetIpForwardTable2(if v6 { AF_INET6 } else { AF_INET }, &mut t) != 0 {
            return vec![];
        }
        let out = std::slice::from_raw_parts((&raw const (*t).Table).cast::<MIB_IPFORWARD_ROW2>(), (*t).NumEntries as usize).to_vec();
        FreeMibTable(t.cast());
        out
    }
}

/// A way out as text for the state file: `<interface> <next address>`.
fn way(r: &MIB_IPFORWARD_ROW2) -> Option<String> {
    let l = unsafe { r.InterfaceLuid.Value };
    (!engine::luids().contains(&l)).then(|| ip_of(&r.NextHop).map(|h| format!("{l} {h}")))?
}

fn interface(l: NET_LUID_LH, v6: bool) -> Result<MIB_IPINTERFACE_ROW> {
    unsafe {
        let mut i: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        InitializeIpInterfaceEntry(&mut i);
        i.InterfaceLuid = l;
        i.Family = if v6 { AF_INET6 } else { AF_INET };
        check("interface", GetIpInterfaceEntry(&mut i))?;
        i.SitePrefixLength = 0; // must be 0 when it is written back
        Ok(i)
    }
}

/// The way of the real network: the best default route that is not a tunnel's.
pub fn default_gateway(v6: bool) -> Option<String> {
    routes(v6).iter().filter(|r| r.DestinationPrefix.PrefixLength == 0)
        .filter_map(|r| Some((way(r)?, interface(r.InterfaceLuid, v6).ok().filter(|i| i.Connected)?.Metric.saturating_add(r.Metric))))
        .min_by_key(|(_, m)| *m).map(|(w, _)| w)
}

/// The way the system uses now to reach `ip`.
pub fn gateway_of(ip: &IpAddr) -> Option<String> {
    unsafe {
        let (to, mut row, mut from) = (sockaddr(*ip), std::mem::zeroed::<MIB_IPFORWARD_ROW2>(), std::mem::zeroed::<SOCKADDR_INET>());
        (GetBestRoute2(null(), 0, null(), &to, 0, &mut row, &mut from) == 0).then(|| way(&row))?
    }
}

fn add_route(l: NET_LUID_LH, net: IpAddr, prefix: u8, hop: IpAddr, metric: u32) -> Result<()> {
    unsafe {
        let mut r: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut r);
        r.InterfaceLuid = l;
        r.DestinationPrefix.Prefix = sockaddr(net);
        r.DestinationPrefix.PrefixLength = prefix;
        r.NextHop = sockaddr(hop);
        r.Metric = metric;
        r.Protocol = MIB_IPPROTO_NETMGMT;
        match CreateIpForwardEntry2(&r) {
            ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
            e => check(&format!("route to {net}/{prefix}"), e),
        }
    }
}

pub fn add_host(ip: &IpAddr, gw: &str) -> Result<()> {
    if own_addresses(ip.is_ipv6()).iter().any(|(_, a)| a == ip) {
        return Ok(()); // a server on this computer: the router would not send it back
    }
    let (l, hop) = gw.split_once(' ').ok_or_else(|| anyhow!("bad gateway"))?;
    add_route(NET_LUID_LH { Value: l.parse()? }, *ip, if ip.is_ipv4() { 32 } else { 128 }, hop.parse()?, 0)
}

pub fn delete_host(ip: &IpAddr) {
    let all = if ip.is_ipv4() { 32 } else { 128 };
    for r in routes(ip.is_ipv6()) {
        // those that Windows made itself (its own addresses) have another origin
        if r.DestinationPrefix.PrefixLength == all && r.Protocol == MIB_IPPROTO_NETMGMT && ip_of(&r.DestinationPrefix.Prefix) == Some(*ip) && way(&r).is_some() {
            unsafe { DeleteIpForwardEntry2(&r) };
        }
    }
}

pub fn set_up(iface: &str, cfg: &Config) -> Result<()> {
    let l = luid(iface)?;
    for net in crate::addresses(cfg)? {
        let ip = net.addr();
        unsafe {
            let mut a: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
            InitializeUnicastIpAddressEntry(&mut a);
            a.InterfaceLuid = l;
            a.Address = sockaddr(ip);
            // only the address: its prefix would become a route that no list shows
            a.OnLinkPrefixLength = if ip.is_ipv4() { 32 } else { 128 };
            a.DadState = IpDadStatePreferred;
            // the new interface can need a moment before it takes addresses
            let mut e = 0;
            for _ in 0..50 {
                e = CreateUnicastIpAddressEntry(&a);
                if e != ERROR_NOT_FOUND {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            if e != ERROR_OBJECT_ALREADY_EXISTS {
                check(&format!("address {ip}"), e)?;
            }
        }
    }
    for v6 in [false, true] {
        if if v6 { cfg.has_ipv6() } else { cfg.has_ipv4() } {
            let mut i = interface(l, v6)?;
            i.NlMtu = u32::from(cfg.mtu.unwrap_or(1420));
            check("MTU", unsafe { SetIpInterfaceEntry(&mut i) })?;
        }
    }
    // an "All traffic" VPN that is already there must let the DNS questions of this one pass
    refresh_guard();
    Ok(())
}

/// A default route for programs bound to this interface. All others use a better one, but only if there is one: see `follow`.
pub fn bound_default(iface: &str, v6: bool) -> Result<Vec<String>> {
    let l = luid(iface)?;
    if default_gateway(v6).is_some() {
        add_route(l, any(v6), 0, any(v6), LAST)?;
    }
    Ok(vec![])
}

/// Without a default route of the real network (often so for IPv6), the one of `bound_default` would take everybody's
/// traffic into the tunnel. So it comes and goes with the real one.
pub fn follow(iface: &str) {
    let Ok(l) = luid(iface) else { return };
    for v6 in [false, true] {
        let ours = routes(v6).into_iter().find(|r| r.DestinationPrefix.PrefixLength == 0 && unsafe { r.InterfaceLuid.Value == l.Value });
        match (default_gateway(v6).is_some(), ours) {
            (false, Some(r)) => {
                unsafe { DeleteIpForwardEntry2(&r) };
            }
            (true, None) if has_address(l, v6) => {
                if let Err(e) = add_route(l, any(v6), 0, any(v6), LAST) {
                    log(&format!("{iface}: {e}"));
                }
            }
            _ => {}
        }
    }
}

/// The addresses of this computer, with the interface of each.
fn own_addresses(v6: bool) -> Vec<(u64, IpAddr)> {
    let mut t: *mut MIB_UNICASTIPADDRESS_TABLE = null_mut();
    unsafe {
        if GetUnicastIpAddressTable(if v6 { AF_INET6 } else { AF_INET }, &mut t) != 0 {
            return vec![];
        }
        let out = std::slice::from_raw_parts((&raw const (*t).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(), (*t).NumEntries as usize).iter()
            .filter_map(|r| Some((r.InterfaceLuid.Value, ip_of(&r.Address)?))).collect();
        FreeMibTable(t.cast());
        out
    }
}

/// An address given to it by `set_up`: Windows itself adds a link-local one for IPv6.
fn has_address(l: NET_LUID_LH, v6: bool) -> bool {
    own_addresses(v6).iter().any(|(i, ip)| *i == unsafe { l.Value } && !matches!(ip, IpAddr::V6(a) if a.is_unicast_link_local()))
}

pub fn add_net(iface: &str, net: &ipnet::IpNet) -> Result<Vec<String>> {
    let (l, v6) = (luid(iface)?, net.addr().is_ipv6());
    // Windows would accept both and use one of them, while the other shows as connected
    let others = engine::luids();
    let same = |r: &MIB_IPFORWARD_ROW2| r.DestinationPrefix.PrefixLength == net.prefix_len() && ip_of(&r.DestinationPrefix.Prefix) == Some(net.addr());
    if routes(v6).iter().any(|r| same(r) && unsafe { r.InterfaceLuid.Value != l.Value && others.contains(&r.InterfaceLuid.Value) }) {
        bail!("another connected VPN already carries {net}");
    }
    add_route(l, net.addr(), net.prefix_len(), any(v6), 0).map(|()| vec![])
}

/// Nothing to do: routes go away with the interface.
pub fn undo(_: &[String]) {}

pub fn gone(_: &str) {}

/// The servers belong to the interface: nothing to put back later.
pub fn interface_dns(iface: &str, servers: &[String]) -> Result<bool> {
    let l = luid(iface)?;
    let mut guid: GUID = unsafe { std::mem::zeroed() };
    check("interface", unsafe { ConvertInterfaceLuidToGuid(&l, &mut guid) })?;
    for v6 in [false, true] {
        let list = servers.iter().filter(|s| s.contains(':') == v6).map(|s| s.as_str()).collect::<Vec<_>>().join(",");
        if list.is_empty() {
            continue;
        }
        let mut list = wide(&list);
        let mut s: DNS_INTERFACE_SETTINGS = unsafe { std::mem::zeroed() };
        s.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        s.Flags = u64::from(DNS_SETTING_NAMESERVER | if v6 { DNS_SETTING_IPV6 } else { 0 });
        s.NameServer = list.as_mut_ptr();
        check("DNS", unsafe { SetInterfaceDnsSettings(guid, &s) })?;
        // the servers of the best interface are asked first
        let mut i = interface(l, v6)?;
        (i.UseAutomaticMetric, i.Metric) = (false, 1);
        check("metric", unsafe { SetIpInterfaceEntry(&mut i) })?;
    }
    *guard() = Some(Guard { iface: iface.into(), session: open_guard()? });
    Ok(true)
}

/// Never called: `interface_dns` always does it.
pub fn network_services() -> Vec<String> {
    vec![]
}

pub fn dns_servers(service: &str) -> Result<Vec<String>> {
    bail!("no such service: {service}")
}

pub fn dns_form(servers: Vec<String>) -> Vec<String> {
    servers
}

pub fn set_dns(_: &str, _: &[String]) -> bool {
    false
}

// ---------------------------------------------------------------------------------------------------------------
// Windows asks the DNS servers of every network at the same time. While a VPN carries all traffic, questions outside a
// tunnel are blocked, as the WireGuard app does. The filters belong to this process: they cannot stay behind.

struct Guard {
    iface: String,
    session: Session,
}

struct Session(usize);

impl Drop for Session {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0 as HANDLE) };
    }
}

fn guard() -> std::sync::MutexGuard<'static, Option<Guard>> {
    static GUARD: Mutex<Option<Guard>> = Mutex::new(None);
    GUARD.lock().unwrap_or_else(|p| p.into_inner())
}

/// After an interface came or went: which ones may ask has changed.
fn refresh_guard() {
    let mut g = guard();
    if let Some(x) = g.as_mut() {
        match open_guard() {
            Ok(s) => x.session = s,
            Err(e) => log(&format!("DNS filter: {e}")),
        }
    }
}

/// An interface was removed.
pub fn stopped(iface: &str) {
    guard().take_if(|x| x.iface == iface);
}

fn open_guard() -> Result<Session> {
    // the texts are only read during the calls
    let mut name = wide("Tunnelry: DNS only through the VPN");
    let text = FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() };
    unsafe {
        let mut s: FWPM_SESSION0 = std::mem::zeroed();
        s.displayData = text;
        s.flags = FWPM_SESSION_FLAG_DYNAMIC;
        let mut h: HANDLE = null_mut();
        check("DNS filter", FwpmEngineOpen0(null(), RPC_C_AUTHN_DEFAULT as u32, null(), &s, &mut h))?;
        let session = Session(h as usize);
        // a new one each time: the old filters stay until the new ones are in place
        let r = [0; 4].map(|_: u32| tunnel_core::random_u32());
        let key = GUID::from_u128(u128::from(r[0]) << 96 | u128::from(r[1]) << 64 | u128::from(r[2]) << 32 | u128::from(r[3]));
        let mut l: FWPM_SUBLAYER0 = std::mem::zeroed();
        l.subLayerKey = key;
        l.displayData = text;
        l.weight = u16::MAX;
        check("DNS filter", FwpmSubLayerAdd0(h, &l, null_mut()))?;
        let mut port: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
        port.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        port.matchType = FWP_MATCH_EQUAL;
        port.conditionValue.r#type = FWP_UINT16;
        port.conditionValue.Anonymous.uint16 = 53;
        let mut local: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
        local.fieldKey = FWPM_CONDITION_FLAGS;
        local.matchType = FWP_MATCH_FLAGS_ALL_SET;
        local.conditionValue.r#type = FWP_UINT32;
        local.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
        let mut ours = engine::luids();
        let mut rules = vec![(FWP_ACTION_BLOCK, 1u8, vec![port]), (FWP_ACTION_PERMIT, 15, vec![port, local])];
        for l in &mut ours {
            let mut c: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
            c.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.r#type = FWP_UINT64;
            c.conditionValue.Anonymous.uint64 = l;
            rules.push((FWP_ACTION_PERMIT, 15, vec![port, c]));
        }
        for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
            for (action, weight, conditions) in &mut rules {
                let mut f: FWPM_FILTER0 = std::mem::zeroed();
                f.displayData = text;
                f.layerKey = layer;
                f.subLayerKey = key;
                f.weight.r#type = FWP_UINT8;
                f.weight.Anonymous.uint8 = *weight;
                f.numFilterConditions = conditions.len() as u32;
                f.filterCondition = conditions.as_mut_ptr();
                f.action.r#type = *action;
                check("DNS filter", FwpmFilterAdd0(h, &f, null_mut(), null_mut()))?;
            }
        }
        Ok(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_there_and_back() {
        for a in ["192.0.2.7", "2001:db8::7"] {
            let ip: IpAddr = a.parse().unwrap();
            assert_eq!(ip_of(&sockaddr(ip)), Some(ip));
        }
    }

    /// Only looks.
    #[test]
    fn finds_the_real_network() {
        let gw = default_gateway(false).expect("online");
        assert_eq!(gateway_of(&"192.0.2.1".parse().unwrap()), Some(gw));
        assert!(!name_taken("tunnelry77"));
    }
}
