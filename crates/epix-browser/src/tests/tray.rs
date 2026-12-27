use super::*;
use gtk::prelude::*;
use tao::platform::run_return::EventLoopExtRunReturn;
use tray_icon::menu::ContextMenu;

#[test]
#[ignore = "requires a display, run with xvfb-run on Linux"]
fn open_menu_wakes_idle_loop() {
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
