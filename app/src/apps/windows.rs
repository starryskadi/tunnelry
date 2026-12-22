//! Windows: browsers from the "App Paths" of the registry, Electron apps from the folders programs are installed in.

use super::{AppInfo, Kind};
use crate::win::{self, wide};
use anyhow::{anyhow, Result};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, SystemParametersInfoW, ICONINFO, SPI_GETCLIENTAREAANIMATION};

/// Chromium browsers that take a separate profile folder and a proxy on the command line.
const BROWSERS: [(&str, &str); 5] = [("chrome.exe", "Google Chrome"), ("msedge.exe", "Microsoft Edge"), ("brave.exe", "Brave"), ("vivaldi.exe", "Vivaldi"), ("opera.exe", "Opera")];

fn file(p: &Path) -> String {
    p.file_name().unwrap_or_default().to_string_lossy().to_lowercase()
}

pub fn name(p: &Path) -> String {
    let f = file(p);
    BROWSERS.iter().find(|(e, _)| *e == f).map_or_else(|| p.file_stem().unwrap_or_default().to_string_lossy().to_string(), |(_, n)| n.to_string())
}

/// None = it would ignore the proxy, so it is not offered.
pub fn kind(app: &Path) -> Option<Kind> {
    let f = file(app);
    if !app.is_file() {
        return None;
    }
    if BROWSERS.iter().any(|(e, _)| *e == f) {
        return Some(Kind::Browser);
    }
    let res = app.parent()?.join("resources");
    (res.join("app.asar").exists() || res.join("app").exists()).then_some(Kind::Electron)
}

fn folders(d: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect()
}

/// The program of an Electron app: the biggest one in its folder; the others install, update or report.
fn electron(dir: &Path) -> Option<PathBuf> {
    if !dir.join("chrome_100_percent.pak").exists() {
        return None;
    }
    let size = |p: &PathBuf| std::fs::metadata(p).map_or(0, |m| m.len());
    std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")))
        .max_by_key(size).filter(|p| kind(p) == Some(Kind::Electron))
}

/// `app-1.2.10` after `app-1.2.9`
fn version(p: &Path) -> Vec<u32> {
    file(p).trim_start_matches("app-").split('.').map(|n| n.parse().unwrap_or(0)).collect()
}

/// Installed apps that can use a proxy: browsers first, then by name.
pub fn installed() -> Vec<AppInfo> {
    let mut found: Vec<PathBuf> = BROWSERS.iter().filter_map(|(exe, _)| {
        let key = format!(r"Software\Microsoft\Windows\CurrentVersion\App Paths\{exe}");
        [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE].into_iter().filter_map(|root| win::read(root, &key, "")).map(|v| PathBuf::from(v.trim_matches('"')))
            .find(|p| kind(p) == Some(Kind::Browser))
    }).collect();
    let var = |k: &str| std::env::var_os(k).map(PathBuf::from);
    for root in [var("LOCALAPPDATA").map(|d| d.join("Programs")), var("ProgramFiles"), var("ProgramFiles(x86)")].into_iter().flatten() {
        found.extend(folders(&root).iter().filter_map(|d| electron(d)));
    }
    // Slack, Discord ...: a folder for each version
    for d in var("LOCALAPPDATA").iter().flat_map(|d| folders(d)) {
        let newest = folders(&d).into_iter().filter(|p| file(p).starts_with("app-")).max_by_key(|p| version(p));
        found.extend(newest.and_then(|p| electron(&p)));
    }
    let mut out: Vec<AppInfo> = vec![];
    for path in found {
        if let (Some(kind), false) = (kind(&path), out.iter().any(|a| a.path == path)) {
            out.push(AppInfo { icon: icon(&path), path, kind });
        }
    }
    out.sort_by_key(|a| (a.kind != Kind::Browser, name(&a.path).to_lowercase()));
    out
}

pub fn icon(app: &Path) -> Option<Arc<gpui::Image>> {
    let (w, h, rgba) = unsafe {
        let mut i: SHFILEINFOW = std::mem::zeroed();
        let path = wide(app.to_str()?);
        if SHGetFileInfoW(path.as_ptr(), 0, &mut i, size_of::<SHFILEINFOW>() as u32, SHGFI_ICON | SHGFI_LARGEICON) == 0 || i.hIcon.is_null() {
            return None;
        }
        let mut parts: ICONINFO = std::mem::zeroed();
        let ok = GetIconInfo(i.hIcon, &mut parts) != 0;
        DestroyIcon(i.hIcon);
        if !ok {
            return None;
        }
        let pixels = pixels(parts.hbmColor);
        DeleteObject(parts.hbmColor);
        DeleteObject(parts.hbmMask);
        pixels?
    };
    let mut png = std::io::Cursor::new(vec![]);
    image::RgbaImage::from_raw(w, h, rgba)?.write_to(&mut png, image::ImageFormat::Png).ok()?;
    Some(Arc::new(gpui::Image::from_bytes(gpui::ImageFormat::Png, png.into_inner())))
}

unsafe fn pixels(b: HBITMAP) -> Option<(u32, u32, Vec<u8>)> {
    unsafe {
        let mut m: BITMAP = std::mem::zeroed();
        if b.is_null() || GetObjectW(b, size_of::<BITMAP>() as i32, (&raw mut m).cast()) == 0 || !(1..=1024).contains(&m.bmWidth) || !(1..=1024).contains(&m.bmHeight) {
            return None;
        }
        let mut i: BITMAPINFO = std::mem::zeroed();
        i.bmiHeader = BITMAPINFOHEADER { biSize: size_of::<BITMAPINFOHEADER>() as u32, biWidth: m.bmWidth, biHeight: -m.bmHeight, biPlanes: 1, biBitCount: 32, ..i.bmiHeader };
        let mut out = vec![0u8; (m.bmWidth * m.bmHeight * 4) as usize];
        let dc = GetDC(std::ptr::null_mut());
        let lines = GetDIBits(dc, b, 0, m.bmHeight as u32, out.as_mut_ptr().cast(), &mut i, DIB_RGB_COLORS);
        ReleaseDC(std::ptr::null_mut(), dc);
        if lines == 0 {
            return None;
        }
        // an old icon without transparency has none anywhere
        let solid = out.chunks_exact(4).all(|p| p[3] == 0);
        for p in out.chunks_exact_mut(4) {
            p.swap(0, 2);
            if solid {
                p[3] = 255;
            }
        }
        Some((m.bmWidth as u32, m.bmHeight as u32, out))
    }
}

/// Any program from the folder of the app.
pub fn is_running(app: &Path) -> Result<bool> {
    let home = app.parent().ok_or_else(|| anyhow!("no folder"))?.to_string_lossy().to_lowercase();
    unsafe {
        let all = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if all == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let (mut more, mut found) = (Process32FirstW(all, &mut e) != 0, false);
        while more && !found {
            let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, e.th32ProcessID);
            if !p.is_null() {
                let (mut path, mut n) = ([0u16; 1024], 1024);
                if QueryFullProcessImageNameW(p, PROCESS_NAME_WIN32, path.as_mut_ptr(), &mut n) != 0 {
                    found = Path::new(&String::from_utf16_lossy(&path[..n as usize]).to_lowercase()).starts_with(&home);
                }
                CloseHandle(p);
            }
            more = Process32NextW(all, &mut e) != 0;
        }
        CloseHandle(all);
        Ok(found)
    }
}

pub fn start(app: &Path, variables: Vec<(&str, String)>, flags: Vec<String>) -> Result<()> {
    Command::new(app).args(flags).envs(variables).creation_flags(CREATE_NEW_PROCESS_GROUP)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    Ok(())
}

/// Settings > Accessibility > Visual effects > Animation effects
pub fn reduce_motion() -> bool {
    let mut on = 1i32;
    unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut on).cast(), 0) != 0 && on == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_electron_apps() {
        let d = std::env::temp_dir().join(format!("tunnelry-apps-{}", std::process::id()));
        std::fs::create_dir_all(d.join("resources")).unwrap();
        for (f, n) in [("Chat.exe", 50), ("Update.exe", 5), ("chrome_100_percent.pak", 1), ("resources/app.asar", 1)] {
            std::fs::write(d.join(f), vec![0u8; n]).unwrap();
        }
        assert_eq!(electron(&d), Some(d.join("Chat.exe")));
        std::fs::remove_dir_all(&d).unwrap();
        assert!(version(Path::new("app-1.2.10")) > version(Path::new("app-1.2.9")));
        assert_eq!(name(Path::new(r"C:\x\chrome.exe")), "Google Chrome");
    }

    #[test]
    fn icons_and_processes() {
        let me = std::env::current_exe().unwrap();
        assert!(is_running(&me).unwrap());
        assert!(!is_running(Path::new(r"C:\nowhere\x.exe")).unwrap());
        let i = icon(Path::new(r"C:\Windows\explorer.exe")).unwrap();
        assert!(i.bytes().starts_with(b"\x89PNG"));
    }
}
