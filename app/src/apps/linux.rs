//! Linux: .desktop files. Snap and Flatpak apps are left out: their sandbox hides the profile folder from them.

use super::{AppInfo, Kind};
use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, LazyLock, Mutex};

/// Chromium browsers that take a separate profile folder and a proxy on the command line.
const BROWSERS: [&str; 6] = ["google-chrome", "chromium", "microsoft-edge", "brave-browser", "vivaldi", "opera"];

/// The value of a key in the [Desktop Entry] part.
fn entry<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().map(str::trim).skip_while(|l| *l != "[Desktop Entry]").skip(1).take_while(|l| !l.starts_with('['))
        .find_map(|l| l.split_once('=').filter(|(k, _)| k.trim() == key).map(|(_, v)| v.trim()))
}

/// The program and its arguments from an Exec line, without the %U of files to open.
fn command(exec: &str) -> Vec<String> {
    let (mut out, mut word, mut quoted, mut any) = (vec![], String::new(), false, false);
    let mut c = exec.chars();
    while let Some(x) = c.next() {
        match x {
            '"' => (quoted, any) = (!quoted, true),
            '\\' if quoted => word.extend(c.next()),
            ' ' if !quoted => {
                if any || !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
                any = false;
            }
            x => word.push(x),
        }
    }
    if any || !word.is_empty() {
        out.push(word);
    }
    out.retain(|w| !(w.len() == 2 && w.starts_with('%')) && !w.starts_with("@@"));
    // `env NAME=value program`
    if out.first().is_some_and(|w| w == "env" || w.ends_with("/env")) {
        let n = out.iter().skip(1).take_while(|w| w.contains('=')).count();
        out.drain(..n + 1);
    }
    out
}

fn find(program: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH").unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into());
    let p = if program.starts_with('/') { PathBuf::from(program) } else {
        std::env::split_paths(&paths).map(|d| d.join(program)).find(|p| p.is_file())?
    };
    p.canonicalize().ok()
}

/// The name in the menu of the desktop. Remembered: it is asked for with every picture of the window.
pub fn name(p: &Path) -> String {
    static NAMES: LazyLock<Mutex<HashMap<PathBuf, String>>> = LazyLock::new(Default::default);
    let mut names = NAMES.lock().unwrap_or_else(|p| p.into_inner());
    names.entry(p.to_path_buf()).or_insert_with(|| {
        std::fs::read_to_string(p).ok().and_then(|t| entry(&t, "Name").map(String::from))
            .unwrap_or_else(|| p.file_stem().unwrap_or_default().to_string_lossy().to_string())
    }).clone()
}

fn data_dirs() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    let mut d = vec![std::env::var_os("XDG_DATA_HOME").map_or(home.join(".local/share"), PathBuf::from)];
    d.extend(std::env::split_paths(&std::env::var_os("XDG_DATA_DIRS").unwrap_or_else(|| "/usr/local/share:/usr/share".into())));
    d
}

fn picture(name: &str) -> Option<PathBuf> {
    if name.starts_with('/') {
        return Some(name.into());
    }
    let mut at = vec![];
    for d in data_dirs() {
        at.extend(["64x64", "128x128", "48x48", "256x256"].map(|s| d.join(format!("icons/hicolor/{s}/apps/{name}.png"))));
        at.push(d.join(format!("icons/hicolor/scalable/apps/{name}.svg")));
        at.push(d.join(format!("pixmaps/{name}.png")));
    }
    at.into_iter().find(|p| p.is_file())
}

pub fn icon(app: &Path) -> Option<Arc<gpui::Image>> {
    let p = picture(entry(&std::fs::read_to_string(app).ok()?, "Icon")?)?;
    let format = match p.extension()?.to_str()? {
        "png" => gpui::ImageFormat::Png,
        "svg" => gpui::ImageFormat::Svg,
        _ => return None,
    };
    if std::fs::metadata(&p).ok()?.len() > 4 << 20 {
        return None;
    }
    Some(Arc::new(gpui::Image::from_bytes(format, std::fs::read(p).ok()?)))
}

/// The folder of the program with Electron's or Chromium's files in it.
fn home_of(program: &Path) -> Option<PathBuf> {
    program.ancestors().skip(1).take(2).find(|d| d.join("chrome_100_percent.pak").exists()).map(Path::to_path_buf)
}

/// None = it would ignore the proxy, so it is not offered.
pub fn kind(app: &Path) -> Option<Kind> {
    let text = std::fs::read_to_string(app).ok()?;
    let is = |k: &str| entry(&text, k).is_some_and(|v| v == "true");
    if entry(&text, "Type") != Some("Application") || is("NoDisplay") || is("Hidden") {
        return None;
    }
    let cmd = command(entry(&text, "Exec")?);
    let short = Path::new(cmd.first()?).file_name()?.to_str()?.to_string();
    let program = find(cmd.first()?)?;
    let is_snap = |p: &Path| p.starts_with("/snap") || p.file_name().is_some_and(|n| n == "snap" || n == "flatpak");
    // Ubuntu's /usr/bin/chromium-browser is a script that starts the snap
    let script = || std::fs::metadata(&program).is_ok_and(|m| m.len() < 64 * 1024)
        && std::fs::read_to_string(&program).is_ok_and(|t| t.starts_with("#!") && t.contains("/snap/"));
    if is_snap(&program) || is_snap(Path::new(&short)) || script() {
        return None;
    }
    if home_of(&program).is_some_and(|d| d.join("resources/app.asar").exists() || d.join("resources/app").exists()) {
        return Some(Kind::Electron);
    }
    let own = |b: &str| short.strip_prefix(b).is_some_and(|r| ["", "-stable", "-browser", "-beta", "-dev"].contains(&r));
    BROWSERS.iter().any(|b| own(b)).then_some(Kind::Browser)
}

/// Installed apps that can use a proxy: browsers first, then by name.
pub fn installed() -> Vec<AppInfo> {
    let mut out: Vec<AppInfo> = vec![];
    for d in data_dirs() {
        for path in std::fs::read_dir(d.join("applications")).into_iter().flatten().flatten().map(|e| e.path()) {
            // a file in an earlier folder replaces the one of the same name in a later one
            let known = out.iter().any(|a| a.path.file_name() == path.file_name() || name(&a.path) == name(&path));
            if known || path.extension().is_none_or(|x| x != "desktop") {
                continue;
            }
            if let Some(kind) = kind(&path) {
                out.push(AppInfo { icon: icon(&path), path, kind });
            }
        }
    }
    out.sort_by_key(|a| (a.kind != Kind::Browser, name(&a.path).to_lowercase()));
    out
}

fn program(app: &Path) -> Result<(PathBuf, Vec<String>)> {
    let text = std::fs::read_to_string(app)?;
    let mut cmd = command(entry(&text, "Exec").ok_or_else(|| anyhow!("no command in {}", app.display()))?);
    let p = cmd.first().and_then(|c| find(c)).ok_or_else(|| anyhow!("its program is not there"))?;
    cmd.remove(0);
    Ok((p, cmd))
}

pub fn is_running(app: &Path) -> Result<bool> {
    let (p, _) = program(app)?;
    let home = home_of(&p).unwrap_or(p);
    Ok(std::fs::read_dir("/proc")?.flatten().any(|e| std::fs::read_link(e.path().join("exe")).is_ok_and(|x| x.starts_with(&home))))
}

pub fn start(app: &Path, variables: Vec<(&str, String)>, flags: Vec<String>) -> Result<()> {
    let (p, args) = program(app)?;
    let mut child = Command::new(p).args(args).args(flags).envs(variables).process_group(0)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    std::thread::spawn(move || child.wait());
    Ok(())
}

pub fn reduce_motion() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_files() {
        let t = "[Desktop Entry]\nName=Web\nName[de]=Netz\nExec=/usr/bin/x %U\n[Desktop Action new]\nName=New\nIcon=no\n";
        assert_eq!((entry(t, "Name"), entry(t, "Icon")), (Some("Web"), None));
        assert_eq!(command("env A=1 B=2 \"/opt/my app/run\" --x=\"a \\\" b\" %U @@u"), ["/opt/my app/run", "--x=a \" b"]);
        assert_eq!(command("code --new-window %F"), ["code", "--new-window"]);
    }

    #[test]
    fn kinds() {
        let d = std::env::temp_dir().join(format!("tunnelry-apps-{}", std::process::id()));
        std::fs::create_dir_all(d.join("chat/resources/app")).unwrap();
        for f in ["chat/run", "chat/chrome_100_percent.pak", "chromium", "editor"] {
            std::fs::write(d.join(f), "x").unwrap();
        }
        std::fs::write(d.join("chromium-browser"), "#!/bin/sh\nexec /snap/bin/chromium").unwrap();
        let k = |program: &str, more: &str| {
            let f = d.join("t.desktop");
            std::fs::write(&f, format!("[Desktop Entry]\nType=Application\nName=T\nExec={}/{program} %U\n{more}", d.display())).unwrap();
            kind(&f)
        };
        assert_eq!(k("chat/run", ""), Some(Kind::Electron));
        assert_eq!(k("chromium", ""), Some(Kind::Browser));
        assert_eq!(k("chromium-browser", ""), None, "a snap");
        assert_eq!((k("editor", ""), k("gone", ""), k("chromium", "NoDisplay=true")), (None, None, None));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
