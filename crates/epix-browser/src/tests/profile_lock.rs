use super::*;
use std::process::{Command, Stdio};

#[test]
fn missing_and_leftover_files_do_not_block_or_get_deleted() {
    let profile = tempfile::tempdir().unwrap();
    let path = profile.path().join(LOCK_FILE);
    assert!(!in_use(profile.path()).unwrap());
    assert!(!path.exists());
    std::fs::write(&path, b"leftover").unwrap();
    assert!(!in_use(profile.path()).unwrap());
    assert_eq!(std::fs::read(path).unwrap(), b"leftover");
}

#[cfg(unix)]
#[test]
fn a_link_does_not_redirect_the_profile_check() {
    let profile = tempfile::tempdir().unwrap();
    let other = tempfile::NamedTempFile::new().unwrap();
    std::os::unix::fs::symlink(other.path(), profile.path().join(LOCK_FILE)).unwrap();
    assert!(in_use(profile.path()).is_err());
}

const HOLDER: &str = "EPIX_TEST_PROFILE_LOCK";

// POSIX reports only locks held by other processes. Keep the file open in
// a test subprocess until the parent closes the pipe, even on test failure.
#[test]
fn hold_profile() {
    let Some(dir) = std::env::var_os(HOLDER) else {
        return;
    };
    let profile = Path::new(&dir);
    let mut options = std::fs::File::options();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
    }
    let file = options
        .write(true)
        .create_new(true)
        .open(profile.join(LOCK_FILE))
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: the file is open for writing. Zero locks through EOF.
        assert_eq!(
            unsafe { libc::lockf(file.as_raw_fd(), libc::F_TLOCK, 0) },
            0
        );
    }
    std::fs::write(profile.join("ready"), []).unwrap();
    std::io::stdin().read_line(&mut String::new()).unwrap();
    drop(file);
}

#[tokio::test]
async fn waits_only_for_the_selected_profile_and_resumes_on_release() {
    let profile = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "profile_lock::tests::hold_profile"])
        .env(HOLDER, profile.path())
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !profile.path().join("ready").exists() {
        assert!(child.try_wait().unwrap().is_none());
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(require_available(profile.path()).is_err());
    let progress = Progress::default();
    let (tx, mut requests) = std::sync::mpsc::channel();
    wait_for_release(other.path(), &progress, &mut requests, Duration::ZERO)
        .await
        .unwrap();
    let error = wait_for_release(profile.path(), &progress, &mut requests, Duration::ZERO)
        .await
        .unwrap_err();
    assert!(error.contains("Close it"));
    tx.send(Request::Quit).unwrap();
    assert_eq!(
        wait_for_release(
            profile.path(),
            &progress,
            &mut requests,
            Duration::from_secs(1)
        )
        .await
        .unwrap(),
        Status::Quit
    );
    let mut waiting = std::pin::pin!(wait_for_release(
        profile.path(),
        &progress,
        &mut requests,
        Duration::from_secs(5)
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(25), &mut waiting)
            .await
            .is_err()
    );
    // Child::wait closes stdin before waiting.
    assert!(child.wait().unwrap().success());
    assert_eq!(waiting.await.unwrap(), Status::Available);
    require_available(profile.path()).unwrap();
    assert!(profile.path().join(LOCK_FILE).exists());
}
