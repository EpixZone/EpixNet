//! Browser interaction with the local wrapper, both production plugins and a confined EVX worker.
#![cfg(all(
    feature = "evx",
    any(target_os = "linux", target_os = "macos", windows)
))]

use epix_plugin::PluginRegistry;
use epix_ui::{AppState, UiServer};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc, time::Duration};

async fn signed_xite(state: &Arc<AppState>, title: &str) -> String {
    let (address, key) = state.create_xite().await.unwrap();
    let storage = XiteStorage::new(state.xite_dir(&address).unwrap());
    let wasm = include_bytes!("../../../fuzz/corpus/wasm_profile/valid-core.wasm");
    storage.write("calc.wasm", wasm).unwrap();
    storage
        .write(
            "index.html",
            b"<!doctype html><title>Local EVX fixture</title>",
        )
        .unwrap();
    let mut root: Value = serde_json::from_slice(&storage.read("content.json").unwrap()).unwrap();
    root["title"] = json!(title);
    root["evx"] = json!({
        "version": 1,
        "programs": {"calc": {"runtime_profile":"wasm-core-v1", "entry":"calc.wasm",
            "allow_run_once":true, "capabilities":[], "limits":{"storage_bytes":1048576}}},
        "jobs": {"sync": {"program":"calc", "max_concurrency":1,
            "schedule":{"type":"interval", "seconds":86400, "anchor":"unix_epoch", "missed":"skip"}}}
    });
    storage
        .write("content.json", root.to_string().as_bytes())
        .unwrap();
    state.sign_xite(&address, &key).await.unwrap();
    address
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Playwright and EVX_WORKER pointing at a built evx-worker"]
async fn manage_jobs_limits_and_node_activity_in_chromium() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("evx-console-test", root.path());
    let first = signed_xite(&state, "Console first xite").await;
    let second = signed_xite(&state, "Console second xite").await;
    state
        .set_plugins(vec!["Sidebar".into(), "Evx".into()])
        .await;
    state.set_homepage(&first);
    state.log("INFO", "Test node ready").await;
    state.log("WARNING", "Literal <peer> in the log").await;
    let mut plugins = PluginRegistry::new();
    plugins.register(Arc::new(epix_plugins::SidebarPlugin));
    let worker = std::env::var_os("EVX_WORKER").expect("set EVX_WORKER to the built worker");
    plugins.register(Arc::new(epix_evx::EvxPlugin::with_worker(worker.into())));
    plugins.start_all(&state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    state.set_ui_port(port).await;
    state.set_ui_loopback(true).await;
    let server = UiServer::with_registry_and_media(
        state,
        plugins.command_registry(),
        plugins.media_bundle(),
    );
    let serving = tokio::spawn(server.serve_on(listener));
    let driver = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../ui/tests/evx-console-real-browser.cjs");
    let result = tokio::time::timeout(
        Duration::from_secs(180),
        tokio::task::spawn_blocking(move || {
            std::process::Command::new("node")
                .arg(driver)
                .arg(port.to_string())
                .arg(first)
                .arg(second)
                .status()
        }),
    )
    .await
    .expect("EVX browser test timed out")
    .unwrap()
    .unwrap();
    serving.abort();
    assert!(result.success(), "EVX browser test failed");
}
