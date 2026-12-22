//! Small pieces of Windows that several parts of the app use.

use anyhow::{bail, Result};
use std::net::IpAddr;
use std::num::NonZeroU32;
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};
use windows_sys::Win32::System::Registry::*;

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// A text in the registry; `name` "" is the default value of the key.
pub fn read(root: HKEY, key: &str, name: &str) -> Option<String> {
    let (k, n) = (wide(key), wide(name));
    let mut buf = [0u16; 2048];
    let mut len = size_of_val(&buf) as u32;
    let r = unsafe { RegGetValueW(root, k.as_ptr(), n.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut len) };
    // the length includes the 0 at the end
    (r == 0).then(|| String::from_utf16_lossy(&buf[..(len as usize / 2).saturating_sub(1)]))
}

/// None removes it.
pub fn write(key: &str, name: &str, value: Option<&str>) -> Result<()> {
    let (k, n) = (wide(key), wide(name));
    let r = match value {
        Some(v) => {
            let v = wide(v);
            unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, k.as_ptr(), n.as_ptr(), REG_SZ, v.as_ptr().cast(), size_of_val(&v[..]) as u32) }
        }
        None => match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, k.as_ptr(), n.as_ptr()) } {
            windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND => 0,
            r => r,
        },
    };
    if r != 0 {
        bail!("registry: {}", std::io::Error::from_raw_os_error(r as i32));
    }
    Ok(())
}

fn luid(iface: &str) -> Option<NET_LUID_LH> {
    let mut l = NET_LUID_LH { Value: 0 };
    (unsafe { ConvertInterfaceAliasToLuid(wide(iface).as_ptr(), &mut l) } == 0).then_some(l)
}

pub fn index(iface: &str) -> Option<NonZeroU32> {
    let (l, mut i) = (luid(iface)?, 0);
    unsafe { ConvertInterfaceLuidToIndex(&l, &mut i) };
    NonZeroU32::new(i)
}

/// The addresses of an interface, IPv4 first.
pub fn addresses(iface: &str) -> Vec<IpAddr> {
    let Some(l) = luid(iface) else { return vec![] };
    let mut out = vec![];
    unsafe {
        let mut t: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        if GetUnicastIpAddressTable(AF_UNSPEC, &mut t) != 0 {
            return out;
        }
        for r in std::slice::from_raw_parts((&raw const (*t).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(), (*t).NumEntries as usize) {
            if r.InterfaceLuid.Value == l.Value {
                match r.Address.si_family {
                    AF_INET => out.push(IpAddr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())),
                    AF_INET6 => out.push(IpAddr::from(r.Address.Ipv6.sin6_addr.u.Byte)),
                    _ => {}
                }
            }
        }
        FreeMibTable(t.cast());
    }
    out.sort_by_key(|a| a.is_ipv6());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_there_and_back() {
        let (k, n) = (r"Software\Tunnelry Test", format!("t{}", std::process::id()));
        write(k, &n, Some("a \"b\" é")).unwrap();
        assert_eq!(read(HKEY_CURRENT_USER, k, &n).as_deref(), Some("a \"b\" é"));
        write(k, &n, None).unwrap();
        write(k, &n, None).unwrap();
        assert_eq!(read(HKEY_CURRENT_USER, k, &n), None);
    }

    #[test]
    fn interfaces() {
        assert_eq!(index("no such interface"), None);
        assert!(addresses("no such interface").is_empty());
    }
}
