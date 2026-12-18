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

mod interactive;

enum Guest<'a> {
    Tracker,
    Workspace(&'a str),
    Terminal,
    Interactive(&'a str, &'a [serde_json::Value]),
    Calculation,
    CalculationWithTerminal,
}

async fn fixture(guest: Guest<'_>) -> (tempfile::TempDir, Arc<AppState>, Arc<EvxService>, String) {
    let dir = tempfile::tempdir().unwrap();
    let app = AppState::with_data_dir("test", dir.path());
    EvxPlugin::default().start(&app);
    let service = app.capability::<EvxService>(CAPABILITY_KEY).unwrap();
    assert!(service.next_wake_ms(&app).await.is_none());
    let xite = add_guest(&dir, &app, &service, guest).await;
    (dir, app, service, xite)
}

async fn add_guest(
    dir: &tempfile::TempDir,
    app: &Arc<AppState>,
    service: &EvxService,
    guest: Guest<'_>,
) -> String {
    let key = epix_crypt::new_seed();
    let xite = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(dir.path().join("data").join(&xite));
    let source = match guest {
        Guest::Tracker => TRACKER_REQUEST,
        Guest::Workspace(source) | Guest::Interactive(source, _) => source,
        // Check the compact broker replies a text guest receives. Only say
        // "ready" after reading ABC across two image parts, seeing a refused
        // ping and receiving the user's A (hex 41) on the opening socket.
        Guest::Terminal => {
            r#"(module
            (import "evx" "call" (func $call (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 0) "{\"op\":\"program.read\",\"offset\":0}")
            (data (i32.const 64) "{\"op\":\"network.ping\",\"host\":\"127.0.0.1\"}")
            (data (i32.const 128) "{\"op\":\"terminal.io\",\"output\":\"\",\"wait_ms\":100}")
            (data (i32.const 192) "{\"op\":\"terminal.io\",\"output\":\"7265616479\",\"wait_ms\":100}")
            (func (export "run") (result i32)
                (drop (call $call (i32.const 0) (i32.const 32) (i32.const 4096) (i32.const 4096)))
                ;; Read.data_b64 = QUJD (ABC)
                (if (i32.ne (i32.load (i32.const 4119)) (i32.const 0x444a5551)) (then unreachable))
                (drop (call $call (i32.const 64) (i32.const 40) (i32.const 4096) (i32.const 4096)))
                ;; Error.ok = false
                (if (i32.ne (i32.load8_u (i32.const 4102)) (i32.const 102)) (then unreachable))
                (loop $input
                    (drop (call $call (i32.const 128) (i32.const 46) (i32.const 4096) (i32.const 4096)))
                    (br_if $input (i32.ne (i32.load16_u (i32.const 4116)) (i32.const 0x3134))))
                (loop $again
                    (drop (call $call (i32.const 192) (i32.const 56) (i32.const 4096) (i32.const 4096)))
                    (br $again))
                i32.const 0))"#
        }
        Guest::Calculation | Guest::CalculationWithTerminal => {
            r#"(module (memory (export "memory") 1)
            (func (export "run") (result i32) i32.const 42))"#
        }
    };
    let module = wat::parse_str(source).unwrap();
    storage.write("evx/main.wasm", &module).unwrap();
    let mut content = json!({
        "address": xite, "title": "Mobile EVX", "modified": 1_700_000_000.0,
        "files": { "evx/main.wasm": { "size": module.len(), "sha512": XiteStorage::hash_bytes(&module) } },
        "evx": { "version": 1, "programs": { "calc": {
            "runtime_profile": "wasm-core-v1", "entry": "evx/main.wasm", "allow_run_once": true,
            "capabilities": [{ "api": "trackers.refresh" }]
        } }, "jobs": { "sync": { "program": "calc", "max_concurrency": 1 } } }
    });
    match guest {
        Guest::Tracker => {
            let signer = app.test_support_link_identity("tracker").await;
            app.identity_select(&xite, Some(&signer)).await.unwrap();
            install_tracker_fixture(app, &storage, &mut content, &key);
        }
        Guest::Workspace(_) => {
            let evx = &mut content["evx"];
            evx["jobs"] = json!({});
            evx["programs"]["calc"]["capabilities"] = json!([{"api":"workspace.write"}]);
            evx["programs"]["calc"]["limits"] = json!({"storage_bytes": 16});
        }
        Guest::Terminal => {
            for (name, data) in [
                ("evx/z.bin", b"AB".as_slice()),
                ("evx/a.bin", b"C".as_slice()),
            ] {
                storage.write(name, data).unwrap();
                content["files"][name] = json!({
                    "size": data.len(), "sha512": XiteStorage::hash_bytes(data)
                });
            }
            let evx = &mut content["evx"];
            evx["jobs"] = json!({});
            let program = &mut evx["programs"]["calc"];
            program["dependencies"] = json!(["evx/z.bin", "evx/a.bin"]);
            program["capabilities"] = json!([
                {"api":"terminal.io"}, {"api":"program.read"},
                {"api":"network.ping","destinations":["example.org"]}
            ]);
            program["limits"] =
                json!({"wall_seconds":300, "host_calls":16000, "fuel":300000000000u64});
        }
        Guest::Interactive(_, capabilities) => {
            let evx = &mut content["evx"];
            evx["jobs"] = json!({});
            let program = &mut evx["programs"]["calc"];
            program["capabilities"] = json!(capabilities);
            program["limits"] = json!({
                "wall_seconds": 30, "host_call_seconds": 5, "host_calls": 128,
                "fuel": 1_000_000, "storage_bytes": 3
            });
        }
        Guest::Calculation | Guest::CalculationWithTerminal => {
            content["evx"]["programs"]["calc"]["capabilities"] = json!([]);
            if matches!(guest, Guest::CalculationWithTerminal) {
                let programs = &mut content["evx"]["programs"];
                programs["calc"]["allow_run_once"] = json!(false);
                programs["calc"]["capabilities"] = json!([{"api": "workspace.read"}]);
                programs["calc"]["limits"] = json!({"host_calls": 5});
                programs["console"] = json!({
                    "runtime_profile": "wasm-core-v1", "entry": "evx/main.wasm",
                    "allow_run_once": true, "limits": {"host_calls": 16000},
                    "capabilities": [
                        {"api":"terminal.io"}, {"api":"program.read"},
                        {"api":"network.tcp","destinations":["*"]}
                    ]
                });
            }
            // Keep all wake attempts in the same slot even across a minute boundary.
            let now = crate::service::now_unix().unwrap();
            content["evx"]["jobs"]["sync"]["schedule"] = json!({
                "type": "daily_utc", "minute": (now / 60 + 1440 - 60) % 1440, "missed": "coalesce"
            });
        }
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
    if matches!(guest, Guest::Terminal | Guest::Interactive(..)) {
        // Even a signed mobile console needs a fresh single-use approval.
        return xite;
    }
    let view = service.inspect(app, &xite).await.unwrap();
    service
        .grant(
            app,
            GrantRequest {
                source_digest: None,
                persistent_storage: false,
                allow_network: false,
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
    if matches!(guest, Guest::Workspace(_)) {
        assert!(service.next_wake_ms(app).await.is_none());
        return xite;
    }
    let job = service.durable().jobs(&xite).unwrap().remove(0);
    let now = crate::service::now_unix().unwrap();
    let slot = evx_state::DurableState::slot_at(&job.schedule, now).unwrap();
    service
        .durable()
        .set_job_next_due(&xite, &job.job, Some(slot.start_unix))
        .unwrap();
    assert_eq!(service.next_wake_ms(app).await, Some(0));
    xite
}

fn once(xite: &str, digest: &str, allow_network: bool, persistent_storage: bool) -> GrantRequest {
    GrantRequest {
        source_digest: None,
        allow_network,
        persistent_storage,
        xite: xite.to_owned(),
        declaration_digest: digest.to_owned(),
        mode: GrantMode::Once,
        program: Some("calc".into()),
        limits: None,
        label: None,
        shown: None,
    }
}

#[tokio::test]
async fn mobile_terminal_only_cannot_be_enabled() {
    let (_dir, app, service, xite) = fixture(Guest::Terminal).await;
    let view = service.inspect(&app, &xite).await.unwrap();
    let payload = service.inspect_json(&app, &xite).await.unwrap();
    assert_eq!(payload["host"]["mobile_interactive"], true);
    assert_eq!(payload["host"]["terminal_options"], true);
    assert_eq!(payload["host"]["terminal_resources"], false);
    assert_eq!(payload["requested"]["programs"], json!([]));
    assert_eq!(payload["requested"]["capabilities"], json!([]));
    assert!(payload["effective"]["limits"].is_null());
    assert_eq!(payload["effective"]["allow_run_once"], false);
    let terminal = &payload["declaration"]["programs"]["calc"];
    assert_eq!(terminal["usable"], true);
    assert_eq!(terminal["allow_run_once"], true);
    assert_eq!(terminal["effective_limits"]["host_calls"], 16000);
    let request = GrantRequest {
        xite: xite.clone(),
        declaration_digest: view.digest.clone(),
        source_digest: None,
        persistent_storage: false,
        allow_network: false,
        mode: GrantMode::Enable,
        program: None,
        limits: None,
        label: None,
        shown: Some(Shown::of(&view)),
    };
    let error = service.grant(&app, request).await.unwrap_err();
    assert!(error.contains("Allow once"), "{error}");
    assert!(service.durable().xite_grant(&xite).unwrap().is_none());
    service.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mobile_saved_grant_covers_the_job_without_terminal_or_network_authority() {
    let (dir, app, service, xite) = fixture(Guest::CalculationWithTerminal).await;
    let view = service.inspect(&app, &xite).await.unwrap();
    let now = crate::service::now_unix().unwrap();
    assert!(view.covers_declaration(now));
    assert!(view.covers_program(now, "calc"));
    assert!(!view.covers_program(now, "console"));
    let shown = Shown::of(&view);
    assert_eq!(shown.programs, ["calc"]);
    assert_eq!(shown.jobs, ["sync"]);
    assert!(shown.allow_background);
    assert!(!shown.allow_run_once);
    let payload = service.inspect_json(&app, &xite).await.unwrap();
    assert_eq!(payload["requested"]["programs"], json!(["calc"]));
    assert_eq!(payload["requested"]["limits"]["host_calls"], 5);
    assert_eq!(
        payload["effective"]["capabilities"],
        json!(["workspace.read"])
    );
    let terminal = &payload["declaration"]["programs"]["console"];
    assert_eq!(terminal["usable"], true);
    assert_eq!(terminal["effective_limits"]["host_calls"], 16000);
    assert_eq!(terminal["destinations"]["network.tcp"], json!(["*"]));
    // A saved grant for the job must reject either interactive permission.
    for (allow_network, persistent_storage) in [(true, false), (false, true)] {
        let request = GrantRequest {
            mode: GrantMode::Enable,
            program: None,
            shown: Some(shown.clone()),
            ..once(&xite, &view.digest, allow_network, persistent_storage)
        };
        let error = service.grant(&app, request).await.unwrap_err();
        assert!(error.contains("Allow once"), "{error}");
    }
    let (grant, _) = view.grant.unwrap();
    assert_eq!(
        grant.capabilities,
        [evx_api::Capability::WorkspaceRead].into()
    );
    assert!(grant.network_digest.is_none());
    assert_eq!(grant.limits.host_calls, 5);
    assert!(!grant.allow_run_once);
    assert!(grant.allow_background);
    connect_fixture_peer(&dir, &app, &xite).await;
    let (_tx, rx) = tokio::sync::watch::channel(false);
    assert!(service.run_background(rx, Duration::from_secs(10)).await);
    assert_one_run(&service, &xite);
    service.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mobile_terminal_checks_signed_reads_and_stops_on_revocation_or_background() {
    use crate::terminal::{TerminalOptions, TerminalRequest};
    for revoke in [true, false] {
        let (_dir, app, service, xite) = fixture(Guest::Terminal).await;
        let view = service.inspect(&app, &xite).await.unwrap();
        let grant = service
            .grant(&app, once(&xite, &view.digest, true, false))
            .await
            .unwrap();
        let request = || TerminalRequest {
            xite: xite.clone(),
            program: "calc".into(),
            token: Some(grant["token"].as_str().unwrap().into()),
            digest: view.digest.clone(),
            source_digest: None,
            options: TerminalOptions::default(),
        };
        assert!(service.open_terminal(&app, 1, request()).await.is_err());
        service.set_foreground(true);
        let no_consent = TerminalRequest {
            token: None,
            ..request()
        };
        assert!(service.open_terminal(&app, 1, no_consent).await.is_err());
        assert!(service.run_once(&app, &xite, "calc", None).await.is_err());
        for invalid in [
            json!({"unlimited_runtime":true}),
            json!({"persistent_storage":true}),
            json!({"resource_limits": evx_api::Limits::default()}),
            json!({"guest_ram_bytes":33554432}),
        ] {
            let mut req = request();
            req.options = serde_json::from_value(invalid).unwrap();
            assert!(service.open_terminal(&app, 1, req).await.is_err());
        }
        let handle = service.open_terminal(&app, 1, request()).await.unwrap();
        assert_eq!(handle["persistent_storage"], false);
        assert_eq!(handle["unlimited_runtime"], false);
        let id = handle["terminal"].as_str().unwrap();
        let poll = |socket, input| {
            service
                .terminals
                .exchange(socket, &xite, id, input, None, false)
        };
        assert!(poll(2, Some("A".into())).await.is_err());
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut reply = poll(1, Some("A".into())).await.unwrap();
            loop {
                assert_eq!(reply["done"], false, "{reply}");
                if reply["output"].as_str().unwrap().contains("ready") {
                    break;
                }
                reply = poll(1, None).await.unwrap();
            }
            if revoke {
                service.revoke(&app, &xite).await.unwrap();
            } else {
                service.set_foreground(false);
                service.set_foreground(true);
            }
            while poll(1, None).await.unwrap()["done"] != true {}
            if !revoke {
                // Opening allocates the channel first. Execution must reject
                // reuse of its token before the first guest instruction.
                let replay = service.open_terminal(&app, 1, request()).await.unwrap();
                let id = replay["terminal"].as_str().unwrap();
                loop {
                    let reply = service
                        .terminals
                        .exchange(1, &xite, id, None, None, false)
                        .await
                        .unwrap();
                    assert_eq!(reply["output"], "");
                    if reply["done"] == true {
                        assert!(reply["message"].as_str().unwrap().contains("token refused"));
                        break;
                    }
                }
            }
        })
        .await
        .unwrap();
        assert!(!service.workspace_dir(&xite).join("workspace.json").exists());
        service.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mobile_sleep_offline_expiry_and_concurrent_wakes_never_spend_a_slot() {
    let (_dir, app, service, xite) = fixture(Guest::Tracker).await;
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
    let (dir, app, service, xite) = fixture(Guest::Tracker).await;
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
    let signed = tokio::fs::read(&capture).await.unwrap();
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
        let (_dir, app, service, xite) = fixture(Guest::Workspace(&guest)).await;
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
                serde_json::from_slice(&tokio::fs::read(dir.join("workspace.json")).await.unwrap())
                    .unwrap();
            assert_eq!(kept, json!({"data":"abcdefgh"}));
        }
        assert!(!dir.join("data").exists());
        service.shutdown();
    }
}

async fn connect_fixture_peer(
    dir: &tempfile::TempDir,
    app: &Arc<AppState>,
    xite: &str,
) -> PeerAddr {
    let endpoint = std::env::var("EVX_TEST_PEER").unwrap();
    assert!(endpoint.starts_with("127.0.0.1:"));
    let peer = PeerAddr::parse(&endpoint).unwrap();
    epix_runtime::edx::enable_serving(app, dir.path(), epix_crypt::new_seed(), None)
        .await
        .unwrap();
    app.set_transport(Arc::new(epix_transport::TcpTransport))
        .await;
    app.add_peers(xite, [peer.clone()]).await;
    peer
}

fn assert_one_run(service: &EvxService, xite: &str) {
    let runs = service.durable().runs(xite).unwrap();
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_eq!(runs[0].status, "ok");
    assert_eq!(runs[0].trigger, "job");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_wake_reaches_a_live_xite_after_an_offline_job_or_recovery() {
    for recovery in [false, true] {
        let (dir, app, service, offline) = fixture(Guest::Calculation).await;
        let live = add_guest(&dir, &app, &service, Guest::Calculation).await;
        let now = crate::service::now_unix().unwrap();
        let state = service.durable();
        state
            .set_job_next_due(&offline, "sync", Some(now - evx_state::SECONDS_PER_DAY))
            .unwrap();
        let due = state.due_jobs(now).unwrap();
        assert_eq!(due.len(), 2);
        assert_eq!(due[0].xite, offline);
        if recovery {
            // Simulate a process exit after claiming the slot but before guest admission.
            let row = &due[0];
            let slot = evx_state::DurableState::slot_at(&row.schedule, now).unwrap();
            let request = crate::service::occurrence_request(row, &slot);
            state
                .claim_occurrence(&offline, row, &slot, &request, now)
                .unwrap();
            state
                .reserve_daily_run(&offline, now, crate::BACKGROUND_RUNS_PER_DAY)
                .unwrap();
        }
        let peer = connect_fixture_peer(&dir, &app, &live).await;
        assert!(app.connectable_peers(&offline, 6).await.is_empty());
        let (_tx, rx) = tokio::sync::watch::channel(false);
        // One full peer timeout would consume this entire wake. Finish the
        // live calculation and request a retry for the remaining offline job.
        let budget = Duration::from_secs(4);
        assert!(!service.run_background(rx.clone(), budget).await);
        assert_one_run(&service, &live);
        assert!(state.runs(&offline).unwrap().is_empty());
        assert_eq!(
            state.retained_occurrences(&offline).unwrap(),
            u64::from(recovery)
        );
        assert_eq!(
            state.daily_runs(&offline, now).unwrap(),
            u32::from(recovery)
        );
        assert_eq!(service.next_wake_ms(&app).await, Some(0));
        // Cached outages last only for this wake. Retry the same slot without
        // duplicating the completed calculation or its reservation.
        app.add_peers(&offline, [peer]).await;
        assert!(service.run_background(rx, budget).await);
        assert_one_run(&service, &offline);
        assert_one_run(&service, &live);
        assert_eq!(state.retained_occurrences(&offline).unwrap(), 1);
        assert!(state.incomplete_occurrences(None).unwrap().is_empty());
        service.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transient_inspection_pause_schedules_a_cold_recheck_without_user_action() {
    for (file, reason) in [
        ("evx/main.wasm", "content_incomplete"),
        ("content.json", "declaration_unavailable"),
    ] {
        let (dir, app, service, xite) = fixture(Guest::Calculation).await;
        let path = dir.path().join("data").join(&xite).join(file);
        let saved = dir.path().join("missing");
        tokio::fs::rename(&path, &saved).await.unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let budget = Duration::from_secs(4);
        assert!(service.run_background(rx.clone(), budget).await);
        let row = service.durable().jobs(&xite).unwrap().remove(0);
        assert_eq!(row.paused_reason.as_deref(), Some(reason));
        assert_eq!(row.last_slot, None);
        assert_eq!(row.failures, 0);
        let retry = Some(crate::scheduler::INSPECTION_RECHECK * 1000);
        assert_eq!(service.next_wake_ms(&app).await, retry);
        service.shutdown();

        // A cold service only has the saved pause. No explicit inspect,
        // management command or content event should be needed to recover.
        tokio::fs::rename(&saved, &path).await.unwrap();
        EvxPlugin::default().start(&app);
        let reopened = app.capability::<EvxService>(CAPABILITY_KEY).unwrap();
        assert_eq!(reopened.next_wake_ms(&app).await, retry);
        connect_fixture_peer(&dir, &app, &xite).await;
        assert!(reopened.run_background(rx, budget).await);
        assert_one_run(&reopened, &xite);
        reopened.job_pause(&app, &xite, "sync").await.unwrap();
        assert_eq!(reopened.next_wake_ms(&app).await, None);
        reopened.shutdown();
    }
}
