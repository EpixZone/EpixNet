//! Run with scripts/test-evx-mobile.py. The server speaks EDX over loopback.
//! The two external tracker feeds are deliberately supplied offline.
use crate::tracker_fixture::{install_tracker_fixture, TRACKER_REQUEST};
use crate::{EvxPlugin, EvxService, GrantMode, GrantRequest, Shown, CAPABILITY_KEY};
use epix_core::PeerAddr;
use epix_plugin::Plugin;
use epix_ui::{AppState, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

async fn fixture(
    workspace: Option<&str>,
) -> (tempfile::TempDir, Arc<AppState>, Arc<EvxService>, String) {
    let dir = tempfile::tempdir().unwrap();
    let app = AppState::with_data_dir("test", dir.path());
    let key = epix_crypt::new_seed();
    let xite = epix_crypt::privatekey_to_address(&key).unwrap();
    let signer = app.test_support_link_identity("tracker").await;
    app.identity_select(&xite, Some(&signer)).await.unwrap();
    let storage = XiteStorage::new(dir.path().join("data").join(&xite));
    std::fs::create_dir_all(dir.path().join("data").join(&xite).join("evx")).unwrap();
    let module = wat::parse_str(workspace.unwrap_or(TRACKER_REQUEST)).unwrap();
    storage.write("evx/main.wasm", &module).unwrap();
    let mut content = json!({
        "address": xite, "title": "Mobile EVX", "modified": 1_700_000_000.0,
        "files": { "evx/main.wasm": { "size": module.len(), "sha512": XiteStorage::hash_bytes(&module) } },
        "evx": { "version": 1, "programs": { "calc": {
            "runtime_profile": "wasm-core-v1", "entry": "evx/main.wasm", "allow_run_once": true,
            "capabilities": [{ "api": "trackers.refresh" }]
        } }, "jobs": { "sync": { "program": "calc", "max_concurrency": 1 } } }
    });
    if workspace.is_some() {
        let evx = &mut content["evx"];
        evx["jobs"] = json!({});
        evx["programs"]["calc"]["capabilities"] = json!([{"api":"workspace.write"}]);
        evx["programs"]["calc"]["limits"] = json!({"storage_bytes": 16});
    } else {
        install_tracker_fixture(&app, &storage, &mut content, &key);
    }
    epix_content::sign(&mut content, &key).unwrap();
    storage
        .write(
            "content.json",
            epix_content::dumps_content(&content).as_bytes(),
        )
        .unwrap();
    app.add_xite(
        &xite,
        XiteEntry {
            storage,
            content: Some(content),
        },
    )
    .await;
    EvxPlugin::default().start(&app);
    let service = app.capability::<EvxService>(CAPABILITY_KEY).unwrap();
    assert!(service.next_wake_ms(&app).await.is_none());
    let view = service.inspect(&app, &xite).await.unwrap();
    service
        .grant(
            &app,
            GrantRequest {
                xite: xite.clone(),
                declaration_digest: view.digest.clone(),
                mode: GrantMode::Enable,
                program: None,
                limits: None,
                label: None,
                shown: Some(Shown::of(&view)),
            },
        )
        .await
        .unwrap();
    if workspace.is_some() {
        assert!(service.next_wake_ms(&app).await.is_none());
        return (dir, app, service, xite);
    }
    let job = service.durable().jobs(&xite).unwrap().remove(0);
    let now = crate::service::now_unix().unwrap();
    let slot = evx_state::DurableState::slot_at(&job.schedule, now).unwrap();
    service
        .durable()
        .set_job_next_due(&xite, &job.job, Some(slot.start_unix))
        .unwrap();
    assert_eq!(service.next_wake_ms(&app).await, Some(0));
    (dir, app, service, xite)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mobile_sleep_offline_expiry_and_concurrent_wakes_never_spend_a_slot() {
    let (_dir, app, service, xite) = fixture(None).await;
    let (tx, rx) = tokio::sync::watch::channel(false);
    assert!(
        !service
            .run_background(rx.clone(), Duration::from_millis(150))
            .await
    );
    let runner = service.clone();
    let wake =
        tokio::spawn(async move { runner.run_background(rx, Duration::from_secs(20)).await });
    tokio::time::timeout(Duration::from_secs(3), async {
        while !service.mobile.active() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        !service
            .run_background(tx.subscribe(), Duration::from_secs(5))
            .await
    );
    tx.send_replace(true);
    assert!(!wake.await.unwrap());
    assert!(!service.mobile.active());
    assert!(service.run_once(&app, &xite, "calc", None).await.is_err());
    assert!(service.durable().runs(&xite).unwrap().is_empty());
    assert!(service
        .durable()
        .incomplete_occurrences(None)
        .unwrap()
        .is_empty());
    assert_eq!(
        service
            .durable()
            .daily_runs(&xite, crate::service::now_unix().unwrap())
            .unwrap(),
        0
    );
    assert_eq!(service.next_wake_ms(&app).await, Some(0));
    service.revoke(&app, &xite).await.unwrap();
    assert_eq!(service.next_wake_ms(&app).await, None);
    service.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mobile_wake_publishes_the_signed_child_before_sleep() {
    let (dir, app, service, xite) = fixture(None).await;
    let auth = app.user_auth_address(&xite).await.unwrap();
    let endpoint = std::env::var("EVX_TEST_PEER").unwrap();
    let capture = std::path::PathBuf::from(std::env::var_os("EVX_TEST_CAPTURE").unwrap())
        .join("update-0.json");
    assert!(endpoint.starts_with("127.0.0.1:"));
    let store = epix_runtime::edx::enable_serving(&app, dir.path(), epix_crypt::new_seed(), None)
        .await
        .unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let runner = service.clone();
    let waiter = rx.clone();
    let wake =
        tokio::spawn(async move { runner.run_background(waiter, Duration::from_secs(40)).await });
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(!wake.is_finished());
    assert!(service
        .durable()
        .incomplete_occurrences(None)
        .unwrap()
        .is_empty());
    app.set_transport(Arc::new(epix_transport::TcpTransport))
        .await;
    app.add_peers(&xite, [PeerAddr::parse(&endpoint).unwrap()])
        .await;
    assert!(wake.await.unwrap());
    assert!(!service.mobile.active());
    assert_eq!(service.scheduler.busy(), 0);
    assert!(service
        .durable()
        .incomplete_occurrences(None)
        .unwrap()
        .is_empty());
    let runs = service.durable().runs(&xite).unwrap();
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_eq!(runs[0].status, "ok", "{runs:?}");
    assert!(
        runs[0]
            .message
            .as_deref()
            .unwrap()
            .contains("published to 1 peer"),
        "{runs:?}"
    );
    let signed = std::fs::read(&capture).unwrap();
    let parsed = serde_json::from_slice(&signed).unwrap();
    assert!(epix_content::verify_signer(&parsed, &auth));
    let storage = XiteStorage::new(dir.path().join("data").join(&xite));
    assert_eq!(
        signed,
        storage
            .read(&format!("data/users/{auth}/content.json"))
            .unwrap()
    );
    assert!(service.next_wake_ms(&app).await.unwrap() > 0);
    assert!(service.run_background(rx, Duration::from_secs(5)).await);
    assert_eq!(service.durable().runs(&xite).unwrap().len(), 1);
    assert!(!capture.with_file_name("update-1.json").exists());
    service.shutdown();
    drop(store);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workspace_charges_staging_and_traps_discard_writes() {
    let request = r#"{"op":"workspace.write","path":"data","text":"abcdefgh"}"#;
    let literal: String = request
        .bytes()
        .map(|byte| format!(r"\{byte:02x}"))
        .collect();
    for trap in [false, true] {
        let end = if trap { "unreachable" } else { "" };
        let guest = format!(
            r#"(module
            (import "evx" "call" (func $call (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 0) "{literal}")
            (func (export "run") (result i32)
                (call $call (i32.const 0) (i32.const {}) (i32.const 4096) (i32.const 4096))
                {end}))"#,
            request.len()
        );
        let (_dir, app, service, xite) = fixture(Some(&guest)).await;
        let dir = service.workspace_dir(&xite);
        service.set_foreground(true);
        let run = || service.run_once(&app, &xite, "calc", None);
        let result = run().await.unwrap();
        if trap {
            assert_ne!(result["status"], "ok", "{result}");
            assert!(!dir.join("workspace.json").exists());
        } else {
            assert_eq!(result["status"], "ok", "{result}");
            assert_eq!(
                run().await.unwrap()["responses"][0],
                json!({"ok":true,"bytes":8})
            );
            assert_eq!(service.workspace_usage(&xite).unwrap()["used_bytes"], 8);
            let mut limits = service
                .durable()
                .xite_grant(&xite)
                .unwrap()
                .unwrap()
                .0
                .limits;
            limits.storage_bytes = 15;
            service.set_limits(&app, &xite, &limits).await.unwrap();
            assert_eq!(run().await.unwrap()["responses"][0]["ok"], false);
            let kept: serde_json::Value =
                serde_json::from_slice(&std::fs::read(dir.join("workspace.json")).unwrap())
                    .unwrap();
            assert_eq!(kept, json!({"data":"abcdefgh"}));
        }
        assert!(!dir.join("data").exists());
        service.shutdown();
    }
}
