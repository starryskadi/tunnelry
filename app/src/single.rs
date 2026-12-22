//! One Tunnelry at a time: two would fight over the proxies. Starting it again shows the window of the first.

use anyhow::Result;
use futures::channel::mpsc::{unbounded, UnboundedReceiver};
use std::path::Path;

/// None = another one runs, and has been told to show itself. Otherwise a stream with an item each time that happens here.
#[cfg(target_os = "linux")]
pub fn first(dir: &Path) -> Result<Option<UnboundedReceiver<()>>> {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixDatagram;
    tunnel_core::store::private_dir(dir)?;
    let (lock, path) = (std::fs::File::create(dir.join("running.lock"))?, dir.join("running.sock"));
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        UnixDatagram::unbound()?.send_to(b"show", &path)?;
        return Ok(None);
    }
    let _ = std::fs::remove_file(&path); // left by a crash
    let s = UnixDatagram::bind(&path)?;
    let (tx, rx) = unbounded();
    std::thread::spawn(move || {
        let _held = lock; // the lock ends with the program
        while s.recv(&mut [0; 8]).is_ok() && tx.unbounded_send(()).is_ok() {}
    });
    Ok(Some(rx))
}

/// None = another one runs, and has been told to show itself. Otherwise a stream with an item each time that happens here.
#[cfg(windows)]
pub fn first(dir: &Path) -> Result<Option<UnboundedReceiver<()>>> {
    use std::hash::{Hash, Hasher};
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject, INFINITE};
    let mut h = std::hash::DefaultHasher::new();
    dir.hash(&mut h);
    // "Local": one for each logged-in user
    let name = crate::win::wide(&format!(r"Local\Tunnelry-{:016x}", h.finish()));
    let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) };
    let there = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    if event.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    if there {
        unsafe { SetEvent(event) };
        return Ok(None);
    }
    let (tx, rx) = unbounded();
    // never closed: the event ends with the program
    let event = event as usize;
    std::thread::spawn(move || {
        while unsafe { WaitForSingleObject(event as _, INFINITE) } == WAIT_OBJECT_0 && tx.unbounded_send(()).is_ok() {}
    });
    Ok(Some(rx))
}

#[cfg(all(test, not(target_os = "macos")))]
mod tests {
    #[test]
    fn second_one_wakes_the_first() {
        let d = std::env::temp_dir().join(format!("tunnelry-single-{}", std::process::id()));
        let mut rx = super::first(&d).unwrap().expect("the first");
        assert!(super::first(&d).unwrap().is_none());
        assert_eq!(futures::executor::block_on(futures::StreamExt::next(&mut rx)), Some(()));
        let _ = std::fs::remove_dir_all(&d);
    }
}
