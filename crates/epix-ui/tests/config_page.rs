//! Run with EPIX_BROWSER_TEST_TOOLS=/path/to/node_modules cargo test -p epix-ui
//! --test config_page -- --ignored --nocapture.

use epix_ui::{AppState, UiServer};
use std::{path::Path, time::Duration};
use tokio::{net::TcpListener, process::Command, time::timeout};

#[tokio::test]
#[ignore = "requires Node, Playwright and Chromium"]
async fn manage_settings_in_chromium() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("config-browser-test", root.path());
    state.set_homepage("dashboard.epix");
    state.set_supervised_restart();
    state.snapshot_boot_config().await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serving = tokio::spawn(UiServer::new(state).serve_on(listener));
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/tests/config-page-browser.cjs");
    let browser = Command::new("node")
        .arg(script)
        .arg(port.to_string())
        .arg(root.path())
        .kill_on_drop(true)
        .status();
    let result = timeout(Duration::from_secs(90), browser).await;
    serving.abort();
    let status = result
        .expect("Config browser test timed out")
        .expect("failed to run Node");
    assert!(status.success(), "Config browser test failed with {status}");
}
