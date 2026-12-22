//! Windows: a service that runs as LocalSystem and listens on a named pipe.
//!
//!   tunnel-helper --install <SID>     copies itself to Program Files and starts the service (needs administrator rights)
//!   tunnel-helper --uninstall         removes all of it
//!   tunnel-helper --service <SID>     started by Windows; only the user with this SID can open the pipe

use crate::{answer, begin, engine, log, sys, State};
use anyhow::{anyhow, bail, Context, Result};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use sys::{last_error, wide};
use tunnel_core::{APP_NAME, PROTOCOL, SOCKET};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{GetTokenInformation, RevertToSelf, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::Storage::FileSystem::{CreateDirectoryW, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};

const NAME: &str = "TunnelryHelper";

/// `S-1-5-21-...`: it becomes part of a security descriptor.
fn valid_sid(s: &str) -> bool {
    s.len() < 190 && s.strip_prefix("S-1-").is_some_and(|r| r.split('-').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())))
}

/// LocalSystem may do everything; the one user may read and write, but not create another pipe of this name. The owner
/// lets the app see that it talks to the service: other users cannot make something that belongs to LocalSystem.
fn rights(sid: &str) -> String {
    format!("O:SYG:SYD:P(A;;GA;;;SY)(A;;0x12019b;;;{sid})")
}

fn listen(state: Arc<Mutex<State>>, sid: &str) -> Result<()> {
    let mut sd = null_mut();
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(&rights(sid)).as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) } == 0 {
        return Err(last_error("pipe rights"));
    }
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
    let name = wide(SOCKET);
    let make = |first: u32| {
        let h = unsafe {
            CreateNamedPipeW(name.as_ptr(), PIPE_ACCESS_DUPLEX | first, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                             PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, &sa)
        };
        // closed with the file
        if h == INVALID_HANDLE_VALUE { Err(last_error("cannot create the pipe")) } else { Ok(unsafe { std::fs::File::from_raw_handle(h) }) }
    };
    // fails while another program has a pipe of this name. The VPNs must not end because of that, so it tries again
    let mut said = false;
    let mut here = loop {
        match make(FILE_FLAG_FIRST_PIPE_INSTANCE) {
            Ok(f) => break f,
            Err(e) if !said => {
                said = true;
                log(&format!("{e:#}; trying again"));
            }
            Err(_) => std::thread::sleep(Duration::from_secs(1)),
        }
    };
    loop {
        let ok = unsafe { ConnectNamedPipe(here.as_raw_handle(), null_mut()) } != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        // the next one is there before this one can end: the name is never free for somebody else to take
        let next = loop {
            match make(0) {
                Ok(f) => break f,
                Err(e) => log(&format!("{e:#}")),
            }
            std::thread::sleep(Duration::from_secs(1));
        };
        let f = std::mem::replace(&mut here, next);
        if !ok {
            continue;
        }
        let (state, sid) = (state.clone(), sid.to_string());
        std::thread::spawn(move || {
            if let Err(e) = serve(&state, f, &sid) {
                log(&format!("request failed: {e}"));
            }
        });
    }
}

/// The user at the other end. The rights of the pipe keep others out already; this does not depend on them.
fn asked_by(f: &std::fs::File) -> Result<String> {
    unsafe {
        if ImpersonateNamedPipeClient(f.as_raw_handle()) == 0 {
            return Err(last_error("who asks"));
        }
        let mut token = null_mut();
        let ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) != 0;
        let e = last_error("who asks");
        if RevertToSelf() == 0 {
            // going on in the name of the user would be wrong in every way
            std::process::abort();
        }
        if !ok {
            return Err(e);
        }
        // aligned for the structure at its start
        let (mut buf, mut len, mut text) = ([0u64; 32], 0, null_mut());
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut len) != 0
            && ConvertSidToStringSidW((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text) != 0;
        CloseHandle(token);
        if !ok {
            return Err(last_error("who asks"));
        }
        let n = (0..).take_while(|i| *text.add(*i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text.cast());
        Ok(s)
    }
}

fn serve(state: &Mutex<State>, f: std::fs::File, allowed: &str) -> Result<()> {
    let mut line = String::new();
    BufReader::new((&f).take(1 << 20)).read_line(&mut line)?;
    if asked_by(&f)? != allowed {
        return Ok(());
    }
    (&f).write_all(answer(state, &line)?.as_bytes())?;
    // wait until the app has read it: closing would throw it away
    f.sync_all()?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// the service

static STATUS: AtomicUsize = AtomicUsize::new(0);
static STOP: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

fn report(state: u32, code: u32) {
    let s = SERVICE_STATUS { dwServiceType: SERVICE_WIN32_OWN_PROCESS, dwCurrentState: state,
                             dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
                             dwWin32ExitCode: code, dwServiceSpecificExitCode: 0, dwCheckPoint: 0, dwWaitHint: 20_000 };
    unsafe { SetServiceStatus(STATUS.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE, &s) };
}

unsafe extern "system" fn control(code: u32, _: u32, _: *mut core::ffi::c_void, _: *mut core::ffi::c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report(SERVICE_STOP_PENDING, 0);
            *STOP.0.lock().unwrap_or_else(|p| p.into_inner()) = true;
            STOP.1.notify_all();
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut windows_sys::core::PWSTR) {
    let h = unsafe { RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), Some(control), null()) };
    STATUS.store(h as usize, Ordering::SeqCst);
    report(SERVICE_START_PENDING, 0);
    let code = match work() {
        Ok(()) => 0,
        Err(e) => {
            log(&format!("{e:#}"));
            ERROR_SERVICE_SPECIFIC_ERROR
        }
    };
    report(SERVICE_STOPPED, code);
}

fn work() -> Result<()> {
    let sid = std::env::args().nth(2).filter(|s| valid_sid(s)).ok_or_else(|| anyhow!("no user"))?;
    let state = begin();
    let s = state.clone();
    std::thread::spawn(move || {
        if let Err(e) = listen(s, &sid) {
            log(&format!("{e:#}"));
            // Windows starts it again after a failure
            std::process::exit(1);
        }
    });
    report(SERVICE_RUNNING, 0);
    log(&format!("helper up, protocol {PROTOCOL}"));
    let mut stop = STOP.0.lock().unwrap_or_else(|p| p.into_inner());
    while !*stop {
        stop = STOP.1.wait(stop).unwrap_or_else(|p| p.into_inner());
    }
    drop(stop);
    // the interfaces end with this process; take the routes to the servers along
    let mut st = state.lock().unwrap_or_else(|p| p.into_inner());
    for n in st.up.keys().cloned().collect::<Vec<_>>() {
        let _ = st.down(&n);
    }
    engine::stop_all();
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// installing

/// Asked from Windows, not from the environment, which the user can change.
fn folder() -> Result<PathBuf> {
    unsafe {
        let mut p = null_mut();
        if SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, null_mut(), &mut p) != 0 {
            bail!("no Program Files folder");
        }
        let n = (0..).take_while(|i| *p.add(*i) != 0).count();
        let s = String::from_utf16(std::slice::from_raw_parts(p, n));
        CoTaskMemFree(p.cast());
        Ok(PathBuf::from(s?).join("Tunnelry Helper"))
    }
}

struct Service(SC_HANDLE);

impl Drop for Service {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager() -> Result<Service> {
    let m = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
    if m.is_null() { Err(last_error("cannot manage services")) } else { Ok(Service(m)) }
}

fn existing(m: &Service) -> Option<Service> {
    let s = unsafe { OpenServiceW(m.0, wide(NAME).as_ptr(), SERVICE_ALL_ACCESS) };
    (!s.is_null()).then_some(Service(s))
}

fn stop_service(s: &Service) -> Result<()> {
    unsafe {
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        ControlService(s.0, SERVICE_CONTROL_STOP, &mut st);
        for _ in 0..200 {
            if QueryServiceStatus(s.0, &mut st) != 0 && st.dwCurrentState == SERVICE_STOPPED {
                // its files are free a moment later
                std::thread::sleep(Duration::from_millis(300));
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    bail!("the old helper does not stop")
}

/// Names and servers of VPNs are nobody else's business: only the service and administrators may look.
fn private_folder(d: &Path) -> Result<()> {
    let mut sd = null_mut();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)").as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
            return Err(last_error("folder rights"));
        }
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let made = CreateDirectoryW(wide(d.to_str().context("strange folder")?).as_ptr(), &sa) != 0 || GetLastError() == ERROR_ALREADY_EXISTS;
        let e = last_error("cannot create the folder for the state");
        LocalFree(sd);
        if made { Ok(()) } else { Err(e) }
    }
}

fn install(sid: &str) -> Result<()> {
    if !valid_sid(sid) {
        bail!("not a user: {sid}");
    }
    let (m, dir, me) = (manager()?, folder()?, std::env::current_exe()?);
    let old = existing(&m);
    if let Some(s) = &old {
        stop_service(s)?;
    }
    std::fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    private_folder(&dir.join("state"))?;
    let exe = dir.join("tunnel-helper.exe");
    for (from, to) in [(me.clone(), exe.clone()), (me.with_file_name("wireguard.dll"), dir.join("wireguard.dll"))] {
        std::fs::copy(&from, &to).with_context(|| format!("cannot copy {}", from.display()))?;
    }
    let command = wide(&format!("\"{}\" --service {sid}", exe.display()));
    let (name, title) = (wide(NAME), wide(&format!("{APP_NAME} Helper")));
    let s = match old {
        Some(s) => {
            if unsafe { ChangeServiceConfigW(s.0, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, command.as_ptr(), null(), null_mut(), null(), null(), null(), title.as_ptr()) } == 0 {
                return Err(last_error("cannot change the service"));
            }
            s
        }
        None => {
            let s = unsafe { CreateServiceW(m.0, name.as_ptr(), title.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                            command.as_ptr(), null(), null_mut(), null(), null(), null()) };
            if s.is_null() {
                return Err(last_error("cannot create the service"));
            }
            Service(s)
        }
    };
    unsafe {
        // started again a second after a crash
        let mut again = [SC_ACTION { Type: SC_ACTION_RESTART, Delay: 1000 }];
        let f = SERVICE_FAILURE_ACTIONSW { dwResetPeriod: 60, lpRebootMsg: null_mut(), lpCommand: null_mut(), cActions: 1, lpsaActions: again.as_mut_ptr() };
        ChangeServiceConfig2W(s.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const f).cast());
        if StartServiceW(s.0, 0, null()) == 0 {
            return Err(last_error("cannot start the service"));
        }
        for _ in 0..100 {
            let mut st: SERVICE_STATUS = std::mem::zeroed();
            if QueryServiceStatus(s.0, &mut st) != 0 && st.dwCurrentState == SERVICE_RUNNING {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    bail!("the helper does not start; see {}", dir.join("state").join("helper.log").display())
}

fn uninstall() -> Result<()> {
    if let Some(s) = existing(&manager()?) {
        stop_service(&s)?;
        if unsafe { DeleteService(s.0) } == 0 {
            return Err(last_error("cannot remove the service"));
        }
    }
    let dir = folder()?;
    if dir.exists() {
        std::fs::remove_dir_all(&dir).with_context(|| format!("cannot remove {}", dir.display()))?;
    }
    Ok(())
}

/// The app that asked for the rights cannot see the output, so the reason of a failure is passed on in a file it names.
fn tell(r: Result<()>, file: Option<&String>) -> Result<()> {
    if let (Err(e), Some(f)) = (&r, file) {
        // only a new file: an old one, or a link, stays as it is
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).create_new(true).open(Path::new(f)) {
            let _ = write!(f, "{e:#}");
        }
    }
    r
}

pub fn main(args: Vec<String>) -> Result<()> {
    match args.get(1).map(|s| s.as_str()) {
        Some("--install") => tell(install(args.get(2).context("no user")?), args.get(3)),
        Some("--uninstall") => tell(uninstall(), args.get(2)),
        Some("--service") => {
            let mut name = wide(NAME);
            let table = [SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
                         SERVICE_TABLE_ENTRYW { lpServiceName: null_mut(), lpServiceProc: None }];
            if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
                return Err(last_error("not started by Windows"));
            }
            Ok(())
        }
        _ => bail!("usage: tunnel-helper --install <SID> | --uninstall"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_sids() {
        assert!(valid_sid("S-1-5-21-1-2-3-1001"));
        for bad in ["", "S-1-", "S-1-5)(A;;GA;;;WD", "WD", "S-1-5-21-1-2-3-1001 "] {
            assert!(!valid_sid(bad), "{bad}");
        }
    }

    #[test]
    fn rights_are_well_formed() {
        let mut sd = null_mut();
        let text = wide(&rights("S-1-5-21-1-2-3-1001"));
        assert_ne!(unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) }, 0);
        unsafe { LocalFree(sd) };
    }
}
