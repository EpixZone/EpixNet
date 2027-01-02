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

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a display, run with xvfb-run on Linux"]
fn open_menu_wakes_idle_loop() {
    use gtk::prelude::*;
    use tao::platform::run_return::EventLoopExtRunReturn;
    use tray_icon::menu::ContextMenu;

    let mut event_loop = create_event_loop();
    let menu = Menu::new();
    let open = MenuItem::new("Open EpixNet", true, None);
    menu.append(&open).unwrap();
    let native = menu.gtk_context_menu();
    let item = native.children()[0]
        .clone()
        .downcast::<gtk::MenuItem>()
        .unwrap();

    // Activate once without sending a follow-up pointer event or polling the menu.
    gtk::glib::timeout_add_local_once(Duration::from_millis(50), move || item.emit_activate());
    let proxy = event_loop.create_proxy();
    let watchdog = gtk::glib::timeout_add_local_once(Duration::from_secs(5), move || {
        let _ = proxy.send_event(DesktopEvent::StartupFinished);
    });

    let mut received = None;
    event_loop.run_return(|event, _, flow| {
        *flow = ControlFlow::Wait;
        if let Event::UserEvent(action) = event {
            if let DesktopEvent::Menu(click) = action {
                received = Some(click.id);
            }
            *flow = ControlFlow::Exit;
        }
    });
    assert_eq!(received.as_ref(), Some(open.id()));
    watchdog.remove();
}
