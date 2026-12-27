//! Firefox can outlive the launcher during an update. Its lock files can
//! outlive both, so ask the OS whether the managed profile is still in use.

use crate::ipc::Request;
use crate::startup::{Progress, Stage};
use std::io;
use std::path::Path;
use std::time::Duration;

#[cfg(unix)]
const LOCK_FILE: &str = ".parentlock";
#[cfg(windows)]
const LOCK_FILE: &str = "parent.lock";

pub fn in_use(profile: &Path) -> Result<bool, String> {
    match locked(&profile.join(LOCK_FILE)) {
        Ok(busy) => Ok(busy),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("Could not check the Epix Browser profile: {e}")),
    }
}

/// Recheck immediately before a fresh launch rewrites the profile. Firefox
/// can restart itself and reacquire the lock while the node is starting.
pub fn require_available(profile: &Path) -> Result<(), String> {
    if in_use(profile)? {
        return Err("Close the previous Epix Browser, then try again.".into());
    }
    Ok(())
}

#[cfg(windows)]
fn locked(path: &Path) -> io::Result<bool> {
    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;

    // Firefox opens parent.lock without sharing, even for reads.
    match std::fs::File::open(path) {
        Ok(_) => Ok(false),
        Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => Ok(true),
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn locked(path: &Path) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let file = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    // Firefox uses a POSIX record lock, independent of flock(2). F_GETLK
    // queries the whole file without taking a competing lock or using a PID.
    // SAFETY: flock contains only integers. Zero start and length select
    // the whole file. The descriptor and writable struct live across fcntl.
    unsafe {
        let mut lock: libc::flock = std::mem::zeroed();
        lock.l_type = libc::F_WRLCK as _;
        lock.l_whence = libc::SEEK_SET as _;
        if libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut lock) == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(lock.l_type != libc::F_UNLCK as libc::c_short)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Available,
    Quit,
}

/// A previous window may contain unsaved work. Let it finish closing and
/// continue the same launch, including its original navigation target.
pub async fn wait_for_release(
    profile: &Path,
    progress: &Progress,
    requests: &mut std::sync::mpsc::Receiver<Request>,
    timeout: Duration,
) -> Result<Status, String> {
    if !in_use(profile)? {
        return Ok(Status::Available);
    }
    progress.report(Stage::PreviousBrowser);
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(250)).await;
        // Before confirm_data_root the control listener only accepts Quit
        // and liveness probes, so no navigation can be consumed here.
        if matches!(requests.try_recv(), Ok(Request::Quit)) {
            return Ok(Status::Quit);
        }
        if !in_use(profile)? {
            return Ok(Status::Available);
        }
    }
    Err("The previous Epix Browser is still open. Close it, then start EpixNet again.".into())
}

#[cfg(test)]
#[path = "tests/profile_lock.rs"]
mod tests;
