//! Tunnels on disk: one `<name>.conf` (0600) per tunnel plus `modes.json` and `extras.json`, all in a 0700 directory of the user.
//! Also reads what the WireGuard app exports (`.conf` files or a `.zip` of them).

use crate::{check_name, Config, Mode};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// A WireGuard config is a few hundred bytes; anything bigger is not one (and could be a zip bomb).
const MAX_CONF: u64 = 256 * 1024;
const MAX_ZIP_ENTRIES: usize = 1000;

#[derive(Clone, Debug, PartialEq)]
pub struct Tunnel {
    pub name: String,
    pub mode: Mode,
    pub config: Config,
    /// What `Mode::Split` carries; empty = the AllowedIPs of the config.
    pub split: Vec<String>,
}

impl Tunnel {
    /// What the helper gets.
    pub fn effective(&self) -> Result<Config> {
        if self.mode == Mode::Split && !self.split.is_empty() { self.config.with_split(&self.split) } else { Ok(self.config.clone()) }
    }
}

/// What a WireGuard file has no place for.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Extra {
    pub split: Vec<String>,
    /// apps opened through this tunnel
    pub apps: Vec<PathBuf>,
    /// the local proxy; fixed, since browsers are set to it
    pub port: Option<u16>,
    /// switched on by the user: connects again after a restart of the Mac
    pub on: bool,
}

#[cfg(unix)]
fn home() -> Result<PathBuf> {
    Ok(PathBuf::from(std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not set"))?))
}

/// A folder that only this user can look into: everything in the user's AppData folder is.
#[cfg(windows)]
pub fn private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))
}

/// A folder that only this user can look into.
#[cfg(unix)]
pub fn private_dir(dir: &Path) -> Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    Ok(fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?)
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    #[cfg(target_os = "macos")]
    pub fn default_dir() -> Result<PathBuf> {
        Ok(home()?.join("Library/Application Support/TunnelApp"))
    }

    #[cfg(target_os = "linux")]
    pub fn default_dir() -> Result<PathBuf> {
        Ok(std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|d| d.is_absolute()).map_or_else(|| home().map(|h| h.join(".config")), Ok)?.join("tunnelry"))
    }

    #[cfg(windows)]
    pub fn default_dir() -> Result<PathBuf> {
        Ok(PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or_else(|| anyhow!("LOCALAPPDATA is not set"))?).join("Tunnelry"))
    }

    pub fn open(dir: impl Into<PathBuf>) -> Result<Store> {
        let dir = dir.into();
        private_dir(&dir)?;
        Ok(Store { dir })
    }

    fn conf(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.conf"))
    }

    /// Only a missing file counts as empty. Guessing after a read error could send traffic the wrong way, and the next
    /// save would make the loss permanent.
    fn table<T: serde::de::DeserializeOwned>(&self, file: &str) -> Result<BTreeMap<String, T>> {
        match fs::read(self.dir.join(file)) {
            Ok(b) => serde_json::from_slice(&b).with_context(|| format!("cannot read {file}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(e).with_context(|| format!("cannot read {file}")),
        }
    }

    fn modes(&self) -> Result<BTreeMap<String, Mode>> {
        self.table("modes.json")
    }

    pub fn extras(&self) -> Result<BTreeMap<String, Extra>> {
        self.table("extras.json")
    }

    fn write_tables(&self, modes: &BTreeMap<String, Mode>, extras: &BTreeMap<String, Extra>) -> Result<()> {
        self.write(&self.dir.join("modes.json"), &serde_json::to_vec_pretty(modes)?)?;
        self.write(&self.dir.join("extras.json"), &serde_json::to_vec_pretty(extras)?)
    }

    pub fn change_extra(&self, name: &str, f: impl FnOnce(&mut Extra)) -> Result<()> {
        let mut all = self.extras()?;
        f(all.entry(name.to_string()).or_default());
        self.write(&self.dir.join("extras.json"), &serde_json::to_vec_pretty(&all)?)
    }

    /// Where this tunnel's browser profiles live.
    pub fn profiles(&self, name: &str) -> PathBuf {
        self.dir.join("browsers").join(name)
    }

    /// Written to a new private file, then renamed over the old one: never half a config, never readable by others.
    fn write(&self, path: &Path, data: &[u8]) -> Result<()> {
        let tmp = self.dir.join(format!(".tmp-{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let r = (|| -> Result<()> {
            let mut o = fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            o.mode(0o600);
            let mut f = o.open(&tmp)?;
            f.write_all(data)?;
            f.sync_all()?;
            Ok(fs::rename(&tmp, path)?)
        })();
        if r.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        r.with_context(|| format!("cannot write {}", path.display()))
    }

    /// All tunnels by name, and a message for each file that could not be read.
    pub fn list(&self) -> Result<(Vec<Tunnel>, Vec<String>)> {
        let (modes, mut extras) = (self.modes()?, self.extras()?);
        let (mut out, mut bad) = (vec![], vec![]);
        for e in fs::read_dir(&self.dir)? {
            let path = e?.path();
            if path.extension().is_none_or(|x| x != "conf") {
                continue;
            }
            let name = path.file_stem().unwrap_or_default().to_string_lossy().to_string();
            match read_conf(&path) {
                Ok(config) => {
                    let mode = modes.get(&name).copied().unwrap_or_else(|| Mode::guess(&config));
                    let split = extras.remove(&name).unwrap_or_default().split;
                    out.push(Tunnel { name, mode, config, split });
                }
                Err(e) => bad.push(format!("{name}: {e}")),
            }
        }
        out.sort_by_key(|t| t.name.to_lowercase());
        Ok((out, bad))
    }

    fn names(&self) -> Vec<String> {
        fs::read_dir(&self.dir).into_iter().flatten().flatten().map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "conf"))
            .filter_map(|p| p.file_stem().map(|s| s.to_string_lossy().to_string())).collect()
    }

    /// Creates (`old` = None), updates or renames (`old` = the name it had) a tunnel.
    pub fn save(&self, old: Option<&str>, t: &Tunnel) -> Result<()> {
        check_name(&t.name)?;
        t.config.validate()?;
        t.config.with_split(&t.split)?;
        // the Mac's file system ignores case, so "VPN" and "vpn" are the same file
        let taken = self.names().iter().any(|n| {
            n.eq_ignore_ascii_case(&t.name) && !old.is_some_and(|o| o.eq_ignore_ascii_case(n))
        });
        if taken {
            bail!("A tunnel named “{}” already exists", t.name);
        }
        let (mut modes, mut extras) = (self.modes()?, self.extras()?);
        let old = old.filter(|o| *o != t.name);
        if let Some(o) = old {
            check_name(o)?;
            if let Some(e) = extras.get(o).cloned() {
                extras.insert(t.name.clone(), e);
            }
        }
        // mode and list first: whatever fails after this, a config is never on disk under a name without them
        modes.insert(t.name.clone(), t.mode);
        extras.entry(t.name.clone()).or_default().split = t.split.clone();
        self.write_tables(&modes, &extras)?;
        if let Some(o) = old.filter(|o| self.conf(o).exists()) {
            fs::rename(self.conf(o), self.conf(&t.name))?;
        }
        self.write(&self.conf(&t.name), t.config.to_text().as_bytes())?;
        if let Some(o) = old {
            // only the logins of its browsers: not worth failing for
            let _ = fs::remove_dir_all(self.profiles(&t.name));
            let _ = fs::rename(self.profiles(o), self.profiles(&t.name));
            modes.remove(o);
            extras.remove(o);
            self.write_tables(&modes, &extras)?;
        }
        Ok(())
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        check_name(name)?;
        let (mut modes, mut extras) = (self.modes()?, self.extras()?);
        // first, so that no logins stay behind for a later VPN of the same name
        if self.profiles(name).exists() {
            fs::remove_dir_all(self.profiles(name)).context("Close the browser of this VPN first. Cannot delete its profile")?;
        }
        fs::remove_file(self.conf(name))?;
        modes.remove(name);
        extras.remove(name);
        self.write_tables(&modes, &extras)
    }

    /// `base` made valid as a tunnel name, with " 2", " 3" ... when it is taken.
    pub fn free_name(&self, base: &str) -> String {
        let clean: String = base.chars()
            .map(|c| if c.is_ascii_alphanumeric() || " -_.()".contains(c) { c } else { '-' }).take(36).collect();
        let clean = match clean.trim().trim_start_matches('.') {
            "" => "Tunnel",
            s => s,
        };
        let names = self.names();
        let free = |n: &str| !names.iter().any(|x| x.eq_ignore_ascii_case(n));
        if free(clean) {
            return clean.to_string();
        }
        (2..).map(|i| format!("{clean} {i}")).find(|n| free(n)).unwrap_or_default()
    }

    /// Imports `.conf` files and `.zip` exports. Returns the names added and a message per config that was refused.
    pub fn import(&self, paths: &[PathBuf]) -> (Vec<String>, Vec<String>) {
        let (mut added, mut bad) = (vec![], vec![]);
        for p in paths {
            let label = p.file_name().unwrap_or_default().to_string_lossy().to_string();
            let found = match read_any(p) {
                Ok(f) => f,
                Err(e) => {
                    bad.push(format!("{label}: {e}"));
                    continue;
                }
            };
            for (base, cfg) in found {
                let r = cfg.and_then(|config| {
                    let t = Tunnel { name: self.free_name(&base), mode: Mode::guess(&config), config, split: vec![] };
                    self.save(None, &t).map(|()| t.name)
                });
                match r {
                    Ok(n) => added.push(n),
                    Err(e) => bad.push(format!("{base}: {e}")),
                }
            }
        }
        (added, bad)
    }
}

fn read_text(r: impl Read) -> Result<String> {
    let mut s = String::new();
    r.take(MAX_CONF + 1).read_to_string(&mut s).context("not a text file")?;
    if s.len() as u64 > MAX_CONF {
        bail!("too big for a WireGuard config");
    }
    Ok(s)
}

fn read_conf(p: &Path) -> Result<Config> {
    Config::parse(&read_text(fs::File::open(p)?)?)
}

fn read_any(p: &Path) -> Result<Vec<(String, Result<Config>)>> {
    let stem = |p: &Path| p.file_stem().unwrap_or_default().to_string_lossy().to_string();
    if !p.extension().is_some_and(|x| x.eq_ignore_ascii_case("zip")) {
        return Ok(vec![(stem(p), read_conf(p))]);
    }
    let mut z = zip::ZipArchive::new(fs::File::open(p)?).context("not a zip file")?;
    if z.len() > MAX_ZIP_ENTRIES {
        bail!("too many files in the zip");
    }
    let mut out = vec![];
    for i in 0..z.len() {
        let f = z.by_index(i)?;
        // only the last path part is used, and only as a label: nothing is extracted to disk
        let path = PathBuf::from(f.name()?.to_string());
        let mac_junk = path.components().any(|c| c.as_os_str() == "__MACOSX");
        if f.is_dir() || mac_junk || !path.extension().is_some_and(|x| x.eq_ignore_ascii_case("conf")) {
            continue;
        }
        out.push((stem(&path), read_text(f).and_then(|t| Config::parse(&t))));
    }
    if out.is_empty() {
        bail!("no .conf files in the zip");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(n: &str) -> Tmp {
            let d = std::env::temp_dir().join(format!("tunnel-core-{}-{n}", std::process::id()));
            fs::create_dir_all(&d).unwrap();
            Tmp(d)
        }
        fn store(&self) -> Store {
            Store::open(self.0.join("store")).unwrap()
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn text(allowed: &str) -> String {
        let k = crate::generate_private_key();
        let p = crate::public_key(&crate::generate_private_key()).unwrap();
        format!("[Interface]\nPrivateKey = {k}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {p}\nAllowedIPs = {allowed}\nEndpoint = 192.0.2.1:51820\n")
    }

    fn tunnel(name: &str) -> Tunnel {
        Tunnel { name: name.into(), mode: Mode::AppsOnly, config: Config::parse(&text("10.0.0.0/24")).unwrap(), split: vec!["10.0.0.7".into()] }
    }

    #[test]
    fn save_rename_delete_and_permissions() {
        let t = Tmp::new("save");
        let s = t.store();
        let mut a = tunnel("Office");
        s.save(None, &a).unwrap();
        #[cfg(unix)]
        assert_eq!(fs::metadata(s.conf("Office")).unwrap().permissions().mode() & 0o777, 0o600);
        #[cfg(unix)]
        assert_eq!(fs::metadata(&s.dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(s.save(None, &tunnel("office")).is_err(), "same name, other case");
        // change of case only must not delete the file
        a.name = "OFFICE".into();
        s.save(Some("Office"), &a).unwrap();
        assert_eq!(s.list().unwrap().0, [a.clone()]);
        s.change_extra("OFFICE", |e| e.port = Some(17080)).unwrap();
        fs::create_dir_all(s.profiles("OFFICE").join("Chrome")).unwrap();
        a.name = "Home".into();
        s.save(Some("OFFICE"), &a).unwrap();
        assert_eq!(s.list().unwrap().0, [a.clone()]);
        s.save(None, &tunnel("Other")).unwrap();
        assert!(s.save(Some("Home"), &Tunnel { name: "Other".into(), ..a }).is_err(), "rename onto another tunnel");
        assert_eq!(s.extras().unwrap()["Home"], Extra { split: vec!["10.0.0.7".into()], apps: vec![], port: Some(17080), on: false }, "moves along");
        assert!(s.profiles("Home").join("Chrome").exists());
        s.delete("Home").unwrap();
        assert!(!s.extras().unwrap().contains_key("Home") && !s.profiles("Home").exists());
        assert_eq!(s.list().unwrap().0.len(), 1);
        assert!(s.delete("../x").is_err());
    }

    #[test]
    fn imports_conf_and_zip() {
        let t = Tmp::new("import");
        let s = t.store();
        let conf = t.0.join("vpn=1.conf");
        fs::write(&conf, text("0.0.0.0/0")).unwrap();
        let zip_path = t.0.join("export.zip");
        let mut z = zip::ZipWriter::new(fs::File::create(&zip_path).unwrap());
        let o = zip::write::SimpleFileOptions::default();
        for (n, body) in [("vpn-1.conf", text("10.1.0.0/16")), ("../../evil.conf", text("10.2.0.0/16")),
                          ("broken.conf", "hello".into()), ("huge.conf", "#".repeat(300_000)), ("readme.txt", "x".into())] {
            z.start_file(n, o).unwrap();
            z.write_all(body.as_bytes()).unwrap();
        }
        z.finish().unwrap();
        let (added, bad) = s.import(&[conf, zip_path, t.0.join("missing.conf")]);
        assert_eq!(added, ["vpn-1", "vpn-1 2", "evil"]);
        assert_eq!(bad.len(), 3, "{bad:?}");
        let (l, _) = s.list().unwrap();
        assert_eq!(l.iter().map(|t| t.mode).collect::<Vec<_>>(), [Mode::Split, Mode::Full, Mode::Split]);
        assert!(!t.0.join("evil.conf").exists());
    }

    #[test]
    fn mode_and_list_survive_trouble() {
        let d = std::env::temp_dir().join(format!("tunnel-store-trouble-{}", std::process::id()));
        let s = Store::open(&d).unwrap();
        let k = crate::generate_private_key();
        let config = Config::parse(&format!("[Interface]\nPrivateKey={k}\nAddress=10.0.0.2/32\n[Peer]\nPublicKey={k}\nAllowedIPs=10.0.0.0/8\n")).unwrap();
        let t = |name: &str| Tunnel { name: name.into(), mode: Mode::Full, config: config.clone(), split: vec!["10.0.0.7".into()] };
        for bad in [".", "..", ".hidden"] {
            assert!(s.save(None, &t(bad)).is_err() && s.delete(bad).is_err(), "{bad}");
        }
        s.save(None, &t("Old")).unwrap();
        // logins left under the new name must not stop the renaming half way
        fs::create_dir_all(s.profiles("Old").join("mine")).unwrap();
        fs::create_dir_all(s.profiles("New").join("left")).unwrap();
        s.save(Some("Old"), &t("New")).unwrap();
        assert_eq!(s.list().unwrap().0, [t("New")]);
        assert!(s.profiles("New").join("mine").exists() && !s.profiles("New").join("left").exists());
        // a damaged file is an error, not "everything as guessed", and is not written over
        fs::write(d.join("modes.json"), "{").unwrap();
        assert!(s.list().is_err() && s.save(None, &t("Other")).is_err() && s.delete("New").is_err());
        assert_eq!(fs::read(d.join("modes.json")).unwrap(), b"{");
        fs::remove_dir_all(&d).unwrap();
    }
}
