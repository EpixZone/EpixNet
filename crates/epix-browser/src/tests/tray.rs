use super::*;
use crate::ipc::Request;
use std::sync::mpsc;

#[test]
fn background_without_tray_waits_for_quit() {
    let (tx, rx) = mpsc::channel();
    tx.send(Request::Open("dashboard.epix".into())).unwrap();
    tx.send(Request::Quit).unwrap();
    tx.send(Request::Open("later.epix".into())).unwrap();
    drop(tx);
    wait_without_tray(&mut None, Path::new("firefox"), &rx);
    assert_eq!(rx.try_recv(), Ok(Request::Open("later.epix".into())));
}

#[test]
fn quit_without_tray_closes_the_owned_browser() {
    let profile = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let process = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    #[cfg(windows)]
    let process = Command::new("ping.exe")
        .args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut child = Some(Child::spawned(process, profile.path()));
    let (tx, rx) = mpsc::channel();
    tx.send(Request::Quit).unwrap();
    let started = Instant::now();
    wait_without_tray(&mut child, Path::new("firefox"), &rx);
    assert!(started.elapsed() < Duration::from_secs(15));
    assert!(child.as_mut().unwrap().try_wait().unwrap().is_some());
    assert!(rx.try_recv().is_err());
}
