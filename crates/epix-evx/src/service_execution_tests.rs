//! Scheduler regression that observes the private broker to prove guest
//! execution, without exposing a testing hook through the management API.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use epix_plugin::Plugin;
use epix_ui::{AppState, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::json;

use crate::{EvxPlugin, EvxService, GrantMode, GrantRequest, Shown, CAPABILITY_KEY, HOST_CEILING, PLUGIN_NAME};

// One effect-free host call proves guest entry. The dependent floating-point
// loop then outlives the policy change, bounded by fuel and the wall ceiling.
const READY_THEN_SPIN: &str = r#"(module
    (import "evx" "call" (func $call (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 0) "{\22op\22:\22game.score.get\22}")
    (func (export "run") (result i32)
        (local $x f64)
        (drop (call $call (i32.const 0) (i32.const 23) (i32.const 4096) (i32.const 4096)))
        (local.set $x (f64.const 1234567.5))
        (loop
            (local.set $x (f64.div (f64.const 98765432.25) (f64.sqrt (f64.div (f64.const 8765432.5) (f64.sqrt (f64.add (local.get $x) (f64.const 2.5)))))))
            (local.set $x (f64.div (f64.const 12345678.75) (f64.sqrt (f64.div (f64.const 7654321.5) (f64.sqrt (f64.add (local.get $x) (f64.const 3.5)))))))
            (local.set $x (f64.div (f64.const 23456789.25) (f64.sqrt (f64.div (f64.const 6543210.5) (f64.sqrt (f64.add (local.get $x) (f64.const 4.5)))))))
            (local.set $x (f64.div (f64.const 34567890.75) (f64.sqrt (f64.div (f64.const 5432109.5) (f64.sqrt (f64.add (local.get $x) (f64.const 5.5)))))))
            (br 0))
        i32.const 0))"#;

fn build_worker_binary() -> PathBuf {
    let mut command = std::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    command.args(["build", "-p", "evx-worker", "--locked"])
        .current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."));
    if evx_runtime::engine::backend_name().starts_with("pulley") {
        command.args(["--features", "evx-runtime/pulley"]);
    }
    if !cfg!(debug_assertions) {
        command.arg("--release");
    }
    private_worker_copy(&built_executable(command, "evx-worker"))
}

/// Run a nested `cargo build` and return the executable it reports for
/// `name`. Since Rust 1.100 test binaries no longer live in
/// `target/<profile>/deps`, so the path cannot be derived from this one.
fn built_executable(mut command: std::process::Command, name: &str) -> PathBuf {
    let output = command
        .arg("--message-format=json-render-diagnostics")
        .stderr(std::process::Stdio::inherit())
        .output()
        .unwrap_or_else(|e| panic!("cargo build {name}: {e}"));
    assert!(output.status.success(), "building {name} failed");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|message| message["reason"] == "compiler-artifact" && message["target"]["name"] == name)
        .find_map(|message| message["executable"].as_str().map(PathBuf::from))
        .unwrap_or_else(|| panic!("cargo build reported no executable for {name}"))
}

/// Cargo hard-links the uplifted worker to its `deps/` copy, and the Windows
/// worker rule requires exactly one link; run a private per-process copy
/// there. Unix keeps the canonical build output.
fn private_worker_copy(built: &std::path::Path) -> PathBuf {
    if !cfg!(windows) {
        return std::fs::canonicalize(built).unwrap();
    }
    // Securely created and uniquely named; kept for the rest of the test
    // process because the pinned image must outlive every fixture.
    let dir = tempfile::Builder::new()
        .prefix("epix-evx-unit-worker-")
        .tempdir()
        .unwrap()
        .keep();
    let copy = dir.join(built.file_name().unwrap());
    std::fs::copy(built, &copy).unwrap();
    copy
}

fn worker_binary() -> PathBuf {
    static WORKER: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    WORKER.get_or_init(build_worker_binary).clone()
}

async fn wait_for(what: &str, check: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

/// The fixture's data root; dropping it deletes the AppContainer profiles
/// its workspaces created on Windows (production profiles are retained).
struct TestRoot { dir: tempfile::TempDir, owner: String }
impl Drop for TestRoot {
    fn drop(&mut self) {
        let workspaces = self.dir.path().join("private/evx/workspaces");
        #[cfg(windows)]
        if let Ok(entries) = std::fs::read_dir(&workspaces) {
            for entry in entries.flatten() {
                if entry.path().is_dir() {
                    let _ = evx_supervisor::windows::forget_workspace_profiles(&entry.path());
                }
            }
        }
        #[cfg(not(windows))]
        drop(workspaces);
    }
}

async fn fixture(with_job: bool, scheduler: bool) -> (TestRoot, Arc<AppState>, Arc<EvxService>, String) {
    fixture_with_program(with_job, scheduler, READY_THEN_SPIN, "game.score.get", None).await
}

async fn fixture_with_program(
    with_job: bool, scheduler: bool, program: &str, capability: &str, requested_storage: Option<u64>,
) -> (TestRoot, Arc<AppState>, Arc<EvxService>, String) {
    let worker = worker_binary();
    let dir = tempfile::tempdir().unwrap();
    let app = AppState::with_data_dir("test", dir.path());
    let key = epix_crypt::new_seed();
    let xite = epix_crypt::privatekey_to_address(&key).unwrap();
    if capability == "trackers.refresh" {
        let signer = app.test_support_link_identity("tracker").await;
        app.identity_select(&xite, Some(&signer)).await.unwrap();
    }
    let served = dir.path().join("data").join(&xite);
    tokio::fs::create_dir_all(served.join("evx")).await.unwrap();
    let storage = XiteStorage::new(&served);
    let module = evx_runtime::text_to_binary(program).unwrap();
    storage.write("evx/main.wasm", &module).unwrap();
    let mut content = json!({
        "address": xite, "title": "EVX cancellation fixture", "modified": 1_700_000_000.0,
        "files": { "evx/main.wasm": { "size": module.len(), "sha512": XiteStorage::hash_bytes(&module) } },
        "evx": { "version": 1, "programs": { "calc": {
            "runtime_profile": "wasm-core-v1", "entry": "evx/main.wasm", "allow_run_once": true,
            "capabilities": [{ "api": capability }],
            "limits": { "fuel": HOST_CEILING.fuel, "wall_seconds": 30.0, "process_cpu_seconds": 30.0 }
        } }, "jobs": { "sync": {
            "program": "calc", "schedule": { "type": "interval", "seconds": 1, "anchor": "unix_epoch", "missed": "skip" },
            "max_concurrency": 1
        } } }
    });
    if let Some(bytes) = requested_storage {
        content["evx"]["programs"]["calc"]["limits"]["storage_bytes"] = json!(bytes);
    }
    if capability == "trackers.refresh" {
        install_tracker_fixture(&app, &storage, &mut content, &key);
    }
    if !with_job {
        content["evx"]["jobs"] = json!({});
    }
    epix_content::sign(&mut content, &key).unwrap();
    storage.write("content.json", epix_content::dumps_content(&content).as_bytes()).unwrap();
    app.add_xite(&xite, XiteEntry { storage, content: Some(content) }).await;
    let service = if scheduler {
        EvxPlugin::with_worker(worker).start(&app);
        app.capability::<EvxService>(CAPABILITY_KEY).unwrap()
    } else {
        Arc::new(EvxService::for_node(&app, Some(worker)).unwrap())
    };
    let inspection = service.inspect(&app, &xite).await.unwrap();
    service.grant(&app, GrantRequest {
        xite: xite.clone(), declaration_digest: inspection.digest.clone(), mode: GrantMode::Enable,
        program: None, limits: None, label: None, shown: Some(Shown::of(&inspection)),
    }).await.unwrap();

    (TestRoot { dir, owner: key }, app, service, xite)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activity_quota_editor_changes_real_guest_write_capacity_above_and_below_request() {
    let request = r#"{"op":"workspace.write","path":"data","text":"abcdefgh"}"#;
    let literal: String = request.bytes().map(|byte| format!(r"\{byte:02x}")).collect();
    let guest = format!(r#"(module
        (import "evx" "call" (func $call (param i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "{literal}")
        (func (export "run") (result i32)
            (call $call (i32.const 0) (i32.const {}) (i32.const 4096) (i32.const 4096))))"#, request.len());
    let (_dir, app, service, xite) = fixture_with_program(false, false, &guest, "workspace.write", Some(4)).await;
    let file = service.workspace_dir(&xite).join("data");
    let request = || service.run_once(&app, &xite, "calc", None);
    let check_denied = |result: &serde_json::Value| {
        let response = &result["responses"][0];
        assert_eq!(response["ok"], false, "{result}");
        assert!(response["error"].as_str().is_some_and(|s| s.contains("quota")), "{result}");
    };
    check_denied(&request().await.unwrap());
    assert!(!file.exists());
    let (grant, generation) = service.durable().xite_grant(&xite).unwrap().unwrap();
    assert_eq!(grant.limits.storage_bytes, 4);
    let mut limits = grant.limits;
    limits.storage_bytes = 32;
    service.set_limits_if_current(&app, &xite, &limits, Some((generation.generation, generation.limits_generation))).await.unwrap();
    let allowed = request().await.unwrap();
    assert_eq!(allowed["responses"][0], json!({"ok":true,"bytes":8}), "{allowed}");
    assert_eq!(std::fs::read(&file).unwrap(), b"abcdefgh");
    assert_eq!(service.workspace_usage(&xite).unwrap()["used_bytes"], 8);
    limits.storage_bytes = 2;
    service.set_limits(&app, &xite, &limits).await.unwrap();
    check_denied(&request().await.unwrap());
    let usage = service.workspace_usage(&xite).unwrap();
    assert_eq!(usage["limit_bytes"], 2);
    assert_eq!(usage["used_bytes"], 8);
    assert_eq!(std::fs::read(&file).unwrap(), b"abcdefgh");
}

const TRACKER_REQUEST: &str = r#"(module
  (import "evx" "call" (func $call (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "{\"op\":\"trackers.refresh\"}")
  (data (i32.const 32) "{\"ok\":true,\"queued\":true}")

  (func (export "run") (result i32)
    (local $i i32)
    ;; Only the broker's positive acknowledgement permits normal completion.
    (if (i32.ne (call $call (i32.const 0) (i32.const 25)
                            (i32.const 128) (i32.const 4096))
                (i32.const 25))
      (then unreachable))
    (loop $compare
      (if (i32.ne (i32.load8_u offset=32 (local.get $i))
                  (i32.load8_u offset=128 (local.get $i)))
        (then unreachable))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $compare (i32.lt_u (local.get $i) (i32.const 25))))
    (i32.const 0)))"#;

fn install_tracker_fixture(
    app: &AppState, storage: &XiteStorage, root: &mut serde_json::Value, owner: &str,
) {
    const PRIMARY: &str = "https://newtrackon.com/api/stable";
    const MIRROR: &str = "https://ngosang.github.io/trackerslist/trackers_best.txt";
    const SECOND: &str = "https://cf.trackerslist.com/best.txt";
    let feeds = json!({"sources": [{"url": PRIMARY, "mirrors": [MIRROR]}, SECOND]});
    let bytes = serde_json::to_vec(&feeds).unwrap();
    storage.write("sources.json", &bytes).unwrap();
    root["inner_path"] = json!("content.json");
    root["evx"]["programs"]["calc"]["limits"] = json!({
        "host_calls": 1, "host_call_seconds": 5, "wall_seconds": 30,
        "fuel": 10000, "memory_bytes": 65536, "storage_bytes": 0
    });
    root["files"]["sources.json"] = json!({"size": bytes.len(), "sha512": XiteStorage::hash_bytes(&bytes)});
    root["includes"] = json!({"data/users/content.json": {"signers": [], "signers_required": 1}});
    let mut governor = json!({
        "address": root["address"], "inner_path": "data/users/content.json", "modified": 1,
        "files": {}, "user_contents": {
            "cert_signers": {"xid.epix": ["chain"]},
            "permission_rules": {".*": {
                "files_allowed": "^trackers\\.txt$", "max_size": 131072,
                "files_allowed_optional": "^$", "max_size_optional": 0, "includes_allowed": false
            }}
        }
    });
    epix_content::sign(&mut governor, owner).unwrap();
    storage.write("data/users/content.json", &serde_json::to_vec(&governor).unwrap()).unwrap();

    // A closed feed map exercises fallback without using external DNS or HTTP.
    crate::trackers::set_test_feeds(app, [
        (MIRROR.into(), "# mirror\nudp://one.example:80/announce\ninvalid".into()),
        (SECOND.into(), "udp://one.example:80/announce\nhttps://two.example/announce".into()),
    ].into());
    // The current slot started an hour ago, outside startup jitter on every host.
    let now = crate::service::now_unix().unwrap();
    root["evx"]["jobs"]["sync"]["schedule"] = json!({
        "type": "daily_utc", "minute": (now / 60 + 1440 - 60) % 1440, "missed": "coalesce"
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daily_tracker_job_publishes_a_signed_user_list_without_a_browser() {
    let (dir, app, service, xite) =
        fixture_with_program(true, true, TRACKER_REQUEST, "trackers.refresh", None).await;
    let auth = app.user_auth_address(&xite).await.unwrap();
    let storage = XiteStorage::new(dir.dir.path().join("data").join(&xite));
    let root = storage.read("content.json").unwrap();
    let governor = storage.read("data/users/content.json").unwrap();
    assert!(!app.xite_owned(&xite).await);
    assert!(!storage.exists(&format!("data/users/{auth}/trackers.txt")));

    // Place the granted daily job at its current overdue slot, as after a
    // node restart. Wake the ordinary scheduler; no run-once or page call.
    let job = service.durable().jobs(&xite).unwrap().remove(0);
    let now = crate::service::now_unix().unwrap();
    let slot = evx_state::DurableState::slot_at(&job.schedule, now).unwrap();
    service.durable().set_job_next_due(&xite, &job.job, Some(slot.start_unix)).unwrap();
    service.wake();
    wait_for("the persisted daily tracker update", || {
        !service.durable().runs(&xite).unwrap().is_empty()
            && service.durable().incomplete_occurrences(Some(&xite)).unwrap().is_empty()
    }).await;
    let runs = service.durable().runs(&xite).unwrap();
    assert_eq!(runs.len(), 1);
    let run = &runs[0];
    assert_eq!(run.status, "ok", "{run:?}");
    let occurrence = evx_state::DurableState::occurrence_id(&job.job, &slot);
    assert_eq!(run.occurrence.as_deref(), Some(occurrence.as_str()));
    let row = service.durable().jobs(&xite).unwrap().remove(0);
    assert_eq!(row.last_slot, Some(slot.index));
    assert_eq!(row.failures, 0);
    assert!(row.next_due_unix.unwrap() > now);

    let expected = b"udp://one.example:80/announce\nhttps://two.example/announce";
    let child_dir = format!("data/users/{auth}");
    let signed = storage.read(&format!("{child_dir}/content.json")).unwrap();
    let child: serde_json::Value = serde_json::from_slice(&signed).unwrap();
    assert!(epix_content::verify_signer(&child, &auth));
    assert_eq!(child["cert_user_id"], "tracker@xid.epix");
    assert_eq!(child["files"]["trackers.txt"]["sha512"], XiteStorage::hash_bytes(expected));
    assert_eq!(storage.read(&format!("{child_dir}/trackers.txt")).unwrap(), expected);
    assert_eq!(storage.read("content.json").unwrap(), root);
    assert_eq!(storage.read("data/users/content.json").unwrap(), governor);
    assert!(!storage.exists("trackers.txt"));
    for signer in [None, Some("tracker.epix")] {
        let bytes = app.user_tracker_list(&xite, signer, |data| Some(data.to_vec())).await;
        assert_eq!(bytes.as_deref(), Some(expected.as_slice()), "reader {signer:?}");
    }
    assert!(app.user_tracker_list(&xite, Some("someoneelse.epix"), |_| Some(())).await.is_none());
    service.shutdown();
}

fn edit_tracker_root(
    storage: &XiteStorage, owner: &str, edit: impl FnOnce(&mut serde_json::Value),
) {
    let mut root: serde_json::Value = serde_json::from_slice(&storage.read("content.json").unwrap()).unwrap();
    edit(&mut root);
    epix_content::sign(&mut root, owner).unwrap();
    storage.write("content.json", epix_content::dumps_content(&root).as_bytes()).unwrap();
}

fn replace_tracker_feeds(storage: &XiteStorage, owner: &str, sources: serde_json::Value) {
    let bytes = serde_json::to_vec(&json!({ "sources": sources })).unwrap();
    storage.write("sources.json", &bytes).unwrap();
    edit_tracker_root(storage, owner, |root| {
        root["files"]["sources.json"] = json!({"size":bytes.len(),"sha512":XiteStorage::hash_bytes(&bytes)});
    });
}

fn tracker_consent(inspection: &crate::service::Inspection, mode: GrantMode) -> GrantRequest {
    let once = matches!(mode, GrantMode::Once);
    GrantRequest {
        xite: inspection.xite.clone(), declaration_digest: inspection.digest.clone(), mode,
        program: once.then(|| "calc".into()), limits: None, label: None,
        shown: Some(Shown::of(inspection)),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tracker_scope_handles_stale_dialogs_tokens_and_unrelated_scheduled_programs() {
    const A: &str = "https://newtrackon.com/api/stable";
    const B: &str = "https://ngosang.github.io/trackerslist/trackers_best.txt";
    const C: &str = "https://cf.trackerslist.com/best.txt";
    const D: &str = "https://cf.trackerslist.com/changed.txt";
    let (root, app, service, xite) = fixture_with_program(true, false, TRACKER_REQUEST, "trackers.refresh", None).await;
    let storage = XiteStorage::new(root.dir.path().join("data").join(&xite));
    // Two programs on the same xite, only one of which calls the network.
    let local = evx_runtime::text_to_binary(r#"(module (memory (export "memory") 1) (func (export "run") (result i32) i32.const 0))"#).unwrap();
    storage.write("evx/local.wasm", &local).unwrap();
    edit_tracker_root(&storage, &root.owner, |manifest| {
        manifest["files"]["evx/local.wasm"] = json!({"size":local.len(),"sha512":XiteStorage::hash_bytes(&local)});
        let mut program = manifest["evx"]["programs"]["calc"].clone();
        program["entry"] = json!("evx/local.wasm");
        program["capabilities"] = json!([]);
        manifest["evx"]["programs"]["local"] = program;
        let mut job = manifest["evx"]["jobs"]["sync"].clone();
        job["program"] = json!("local");
        manifest["evx"]["jobs"]["local-job"] = job;
    });
    let inspect = || service.inspect(&app, &xite);
    let first = inspect().await.unwrap();
    let enabled = service.grant(&app, tracker_consent(&first, GrantMode::Enable)).await.unwrap();
    let sorted = json!([C, A, B]);
    assert_eq!(enabled["grant"]["tracker_urls"], sorted);
    let token = service.grant(&app, tracker_consent(&first, GrantMode::Once)).await.unwrap();

    // Move a mirror into a primary slot and remove an approved path.
    replace_tracker_feeds(&storage, &root.owner, json!([B, A]));
    let reduced = inspect().await.unwrap();
    assert_eq!(first.digest, reduced.digest);
    let now = crate::service::now_unix().unwrap();
    assert!(reduced.covers_declaration(now));
    assert!(service.durable().jobs(&xite).unwrap().iter().all(|row| row.paused_reason.is_none()));
    assert!(service.run_once(&app, &xite, "calc", token["token"].as_str()).await.unwrap_err().contains("token refused"));
    for mode in [GrantMode::Enable, GrantMode::Once] {
        assert_eq!(service.grant(&app, tracker_consent(&first, mode)).await.unwrap_err(), crate::service::SHOWN_CHANGED);
    }
    // Same allowlisted host, different path, used only as fallback.
    replace_tracker_feeds(&storage, &root.owner, json!([{"url": A, "mirrors": [B, D]}]));
    let expanded = inspect().await.unwrap();
    assert_eq!(expanded.digest, first.digest);
    let view = expanded.to_json(now, Ok(()));
    assert_eq!(view["tracker_feeds"], json!([{"url":A,"mirrors":[B,D]}]));
    assert_eq!(view["grant"]["tracker_urls"], sorted);
    assert_eq!(view["grant"]["covers_declaration"], false);
    for row in service.durable().jobs(&xite).unwrap() {
        let expected = (row.job == "sync").then_some("declaration_outgrew_grant");
        assert_eq!(row.paused_reason.as_deref(), expected, "{}", row.job);
    }
    assert!(service.run_once(&app, &xite, "calc", None).await.unwrap_err().contains("fresh consent"));
    assert_eq!(service.run_once(&app, &xite, "local", None).await.unwrap()["status"], "ok");
    let granted = service.grant(&app, tracker_consent(&expanded, GrantMode::Enable)).await.unwrap();
    assert_eq!(granted["grant"]["tracker_urls"], json!([D, A, B]));
    assert!(service.durable().jobs(&xite).unwrap().iter().all(|row| row.paused_reason.is_none()));

    // A migrated row retains its signer and its other permissions, but has
    // no record of approved destinations. Its first refresh needs a prompt.
    let (mut legacy, _) = service.durable().xite_grant(&xite).unwrap().unwrap();
    legacy.tracker_urls = None;
    service.durable().set_xite_grant(&legacy).unwrap();
    assert!(!inspect().await.unwrap().covers_declaration(now));
    assert!(service.run_once(&app, &xite, "calc", None).await.unwrap_err().contains("fresh consent"));
    assert_eq!(service.run_once(&app, &xite, "local", None).await.unwrap()["status"], "ok");

    // A malformed tracker configuration doesn't prevent unrelated consent.
    replace_tracker_feeds(&storage, &root.owner, json!(["http://newtrackon.com/invalid"]));
    let invalid = inspect().await.unwrap();
    let view = invalid.to_json(now, Ok(()));
    assert!(view["tracker_feeds"].is_null());
    assert!(view["tracker_feeds_error"].is_string());
    assert_eq!(view["requested"]["programs"], json!(["local"]));
    let local_request = GrantRequest { program: Some("local".into()), shown: None,
        ..tracker_consent(&invalid, GrantMode::Once) };
    assert!(service.grant(&app, local_request).await.unwrap()["token"].is_string());
    let reenabled = service.grant(&app, tracker_consent(&invalid, GrantMode::Enable)).await.unwrap();
    assert!(reenabled["grant"]["tracker_urls"].is_null());
    replace_tracker_feeds(&storage, &root.owner, json!([A]));
    let recovered = inspect().await.unwrap();
    assert!(recovered.covers_program(now, "local"));
    assert!(!recovered.covers_program(now, "calc"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tracker_url_reapproval_preserves_concurrent_quota_edits_unless_an_explicit_limit_is_supplied() {
    let (root, app, service, xite) = fixture_with_program(false, false, TRACKER_REQUEST, "trackers.refresh", None).await;
    let storage = XiteStorage::new(root.dir.path().join("data").join(&xite));
    replace_tracker_feeds(&storage, &root.owner, json!(["https://newtrackon.com/updated"]));
    let inspection = service.inspect(&app, &xite).await.unwrap();
    let allow = tracker_consent(&inspection, GrantMode::Enable);
    let (current, _) = service.durable().xite_grant(&xite).unwrap().unwrap();
    let mut custom = current.limits;
    assert_eq!(custom.storage_bytes, 0);
    custom.storage_bytes = 4096;
    service.set_limits(&app, &xite, &custom).await.unwrap();
    let fresh = service.inspect_json(&app, &xite).await.unwrap();
    assert_eq!(fresh["effective"]["retains_tracker_limits"], true);
    assert_eq!(fresh["effective"]["limits"]["storage_bytes"], 0);
    assert_eq!(fresh["grant"]["limits"]["storage_bytes"], 4096);
    let result = service.grant(&app, allow).await.unwrap();
    assert_eq!(result["grant"]["limits"]["storage_bytes"], 4096);

    custom.storage_bytes = 128;
    let mut explicit = tracker_consent(&inspection, GrantMode::Enable);
    explicit.limits = Some(custom);
    let result = service.grant(&app, explicit).await.unwrap();
    assert_eq!(result["grant"]["limits"]["storage_bytes"], 128);

    service.revoke(&app, &xite).await.unwrap();
    let fresh = service.inspect_json(&app, &xite).await.unwrap();
    assert_eq!(fresh["effective"]["retains_tracker_limits"], false);
    let result = service.grant(&app, tracker_consent(&inspection, GrantMode::Enable)).await.unwrap();
    assert_eq!(result["grant"]["limits"]["storage_bytes"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tracker_scope_is_rechecked_after_the_guest_exits() {
    for once in [true, false] {
        let (root, app, service, xite) =
            fixture_with_program(false, false, TRACKER_REQUEST, "trackers.refresh", None).await;
        let storage = XiteStorage::new(root.dir.path().join("data").join(&xite));
        let signer = app.user_auth_address(&xite).await.unwrap();
        let token = if once {
            let inspection = service.inspect(&app, &xite).await.unwrap();
            Some(service.grant(&app, tracker_consent(&inspection, GrantMode::Once)).await.unwrap())
        } else { None };
        let signer_key = root.owner.clone();
        let hook_storage = storage.clone();
        service.before_run_classification.lock().unwrap().replace(Box::new(move |_, result| {
            assert!(result.tracker_refresh_requested);
            let url = if once { "https://cf.trackerslist.com/best.txt" } else { "https://cf.trackerslist.com/changed.txt" };
            replace_tracker_feeds(&hook_storage, &signer_key, json!([url]));
        }));
        let result = service.run_once(&app, &xite, "calc", token.as_ref().and_then(|v| v["token"].as_str())).await.unwrap();
        assert_eq!(result["status"], "denied", "{result}");
        assert!(!storage.exists(&format!("data/users/{signer}/trackers.txt")));
    }
}

// The worker finishes with a real, authorized intent. A concurrent revocation
// or limits change between that request and the node effect must still win.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tracker_refresh_rechecks_policy_after_clean_guest_exit() {
    for revoke in [true, false] {
        let (_dir, app, service, xite) = fixture_with_program(false, false, TRACKER_REQUEST, "trackers.refresh", None).await;
        let state = Arc::clone(&service);
        let target = xite.clone();
        service.before_run_classification.lock().unwrap().replace(Box::new(move |_, result| {
            assert!(result.tracker_refresh_requested, "{result:?}");
            if revoke {
                state.durable().revoke_xite(&target).unwrap();
            } else {
                let (grant, _) = state.durable().xite_grant(&target).unwrap().unwrap();
                let limits = evx_api::Limits { fuel: grant.limits.fuel - 1, ..grant.limits };
                state.durable().set_xite_limits(&target, &limits).unwrap();
            }
        }));
        let result = service.run_once(&app, &xite, "calc", None).await.unwrap();
        assert_eq!(result["status"], "denied", "{result}");
        let expected = if revoke { "execution grant revoked" } else { "limits changed during tracker refresh" };
        assert_eq!(result["error"], expected);
        assert_eq!(service.durable().runs(&xite).unwrap()[0].message.as_deref(), Some(expected));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tracker_grants_and_once_tokens_bind_the_selected_identity() {
    let (_dir, app, service, xite) = fixture_with_program(false, false, TRACKER_REQUEST, "trackers.refresh", None).await;
    let first = service.inspect(&app, &xite).await.unwrap();
    let shown = Shown::of(&first);
    let request = || GrantRequest {
        xite: xite.clone(), declaration_digest: first.digest.clone(), mode: GrantMode::Once,
        program: Some("calc".into()), limits: None, label: None, shown: Some(shown.clone()),
    };
    let token = service.grant(&app, request()).await.unwrap();
    let other = app.test_support_link_identity("another").await;
    app.identity_select(&xite, Some(&other)).await.unwrap();

    assert!(service.grant(&app, request()).await.is_err(), "a pending prompt binds its original signer");
    assert!(service.run_once(&app, &xite, "calc", None).await.unwrap_err().contains("identity"));
    assert!(service.run_once(&app, &xite, "calc", token["token"].as_str()).await.unwrap_err().contains("token refused"));
    assert!(service.durable().runs(&xite).unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabling_an_admitted_guest_does_not_delay_the_next_slot_after_re_enable() {
    let (_dir, app, service, xite) = fixture(true, true).await;
    wait_for("a host call from the running guest", || {
        let broker = service.running.lock().unwrap().get(&xite).cloned();
        broker.is_some_and(|broker| broker.lock().calls >= 1)
    }).await;
    let reserved = service.durable().incomplete_occurrences(Some(&xite)).unwrap().remove(0);
    assert!(reserved.execution_started);
    let used = service.durable().snapshot(&xite).unwrap().grant.unwrap().used;
    app.set_plugin_enabled(PLUGIN_NAME, false).await;
    wait_for("cancelled occurrence completion", || {
        !service.durable().runs(&xite).unwrap().is_empty()
            && service.durable().incomplete_occurrences(Some(&xite)).unwrap().is_empty()
    }).await;
    assert_eq!(service.durable().runs(&xite).unwrap()[0].status, "error", "active-guest revocation was exercised");
    let after = service.durable().jobs(&xite).unwrap().remove(0);
    assert_eq!(after.failures, 0, "an operator stop must not introduce task backoff");
    assert_eq!(after.paused_reason, None);
    assert_eq!(service.durable().snapshot(&xite).unwrap().grant.unwrap().used, used, "spent budget was preserved");
    assert_eq!(after.last_occurrence.as_deref(), Some(reserved.occurrence.as_str()), "the claimed occurrence remains reserved");
    let old_slot = after.last_slot;
    app.set_plugin_enabled(PLUGIN_NAME, true).await;
    wait_for("the next eligible slot after re-enable", || {
        service.durable().jobs(&xite).unwrap()[0].last_slot > old_slot
    }).await;
    app.set_plugin_enabled(PLUGIN_NAME, false).await;
    service.shutdown();
    wait_for("scheduler shutdown completion", || {
        service.scheduler.busy() == 0
            && service.running.lock().unwrap().is_empty()
            && service.durable().incomplete_occurrences(Some(&xite)).unwrap().is_empty()
    }).await;
}

async fn admitted_broker(service: &EvxService, xite: &str) -> Arc<evx_supervisor::Broker> {
    wait_for("a host call from the running guest", || {
        service.running.lock().unwrap().get(xite).is_some_and(|broker| broker.lock().calls >= 1)
    }).await;
    service.running.lock().unwrap().get(xite).unwrap().clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aborted_manual_request_keeps_its_lease_broker_and_run_history() {
    let (_dir, app, service, xite) = fixture(false, false).await;
    let s = service.clone();
    let a = app.clone();
    let x = xite.clone();
    let request = tokio::spawn(async move { s.run_once(&a, &x, "calc", None).await });
    let broker = admitted_broker(&service, &xite).await;
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    let free_while_running = service.run_lock_free(&xite).await;
    let s = service.clone();
    let a = app.clone();
    let x = xite.clone();
    let followup = tokio::spawn(async move { s.run_once(&a, &x, "calc", None).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let followup_finished_early = followup.is_finished();
    let original_registered = service.running.lock().unwrap().get(&xite)
        .is_some_and(|current| Arc::ptr_eq(current, &broker));
    let revoked = service.revoke(&app, &xite).await.unwrap();
    let original_revoked = !broker.grant().enabled;
    // Always clean up the fixture, including when exercising the broken code.
    broker.revoke();
    wait_for("original worker cleanup", || !broker.lock().running).await;
    let next = tokio::time::timeout(Duration::from_secs(20), followup).await.unwrap().unwrap();
    assert!(!free_while_running, "request abort released a live execution lease");
    assert!(!followup_finished_early, "a replacement ran while the first guest was live");
    assert!(original_registered, "a replacement hid the first guest's broker");
    assert!(original_revoked && revoked["stopped_run"] == true, "revoke missed the detached guest");
    assert!(next.is_err(), "queued request admitted after revoke: {next:?}");
    wait_for("detached run history", || service.durable().runs(&xite).unwrap().len() == 1).await;
    assert!(service.running.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aborted_manual_job_finishes_its_durable_occurrence() {
    let (_dir, app, service, xite) = fixture(true, false).await;
    let s = service.clone();
    let a = app.clone();
    let x = xite.clone();
    let request = tokio::spawn(async move { s.run_job(&a, &x, "sync").await });
    let broker = admitted_broker(&service, &xite).await;
    let open = service.durable().incomplete_occurrences(Some(&xite)).unwrap().remove(0);
    assert!(open.execution_started);
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    service.revoke(&app, &xite).await.unwrap();
    wait_for("original worker cleanup", || !broker.lock().running).await;
    wait_for("detached occurrence completion", || {
        service.durable().incomplete_occurrences(Some(&xite)).unwrap().is_empty()
            && !service.scheduler.holds(&xite, &open.occurrence)
    }).await;
    assert_eq!(service.durable().runs(&xite).unwrap().len(), 1);
    assert_eq!(service.durable().jobs(&xite).unwrap()[0].last_occurrence.as_deref(), Some(open.occurrence.as_str()));
    assert!(service.running.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_revokes_a_detached_guest_and_refuses_queued_admission() {
    let (_dir, app, service, xite) = fixture(false, false).await;
    let s = service.clone();
    let a = app.clone();
    let x = xite.clone();
    let request = tokio::spawn(async move { s.run_once(&a, &x, "calc", None).await });
    let broker = admitted_broker(&service, &xite).await;
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    service.shutdown();
    let authority_after_shutdown = broker.grant().enabled;
    broker.revoke();
    wait_for("shutdown cleanup", || !broker.lock().running).await;
    assert!(!authority_after_shutdown, "shutdown left a detached guest enabled");
    assert!(service.run_once(&app, &xite, "calc", None).await.unwrap_err().contains("stopped"));
    wait_for("shutdown run history", || service.durable().runs(&xite).unwrap().len() == 1).await;
    assert!(service.running.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn execution_lease_extends_through_durable_occurrence_completion() {
    let (_dir, app, service, xite) = fixture(true, false).await;
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    *service.before_occurrence_finish.lock().unwrap() = Some(Box::new(move || {
        entered_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    }));
    let s = service.clone();
    let a = app.clone();
    let x = xite.clone();
    let request = tokio::spawn(async move { s.run_job(&a, &x, "sync").await });
    let broker = admitted_broker(&service, &xite).await;
    service.revoke(&app, &xite).await.unwrap();
    entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let free_before_completion = service.run_lock_free(&xite).await;
    assert!(!broker.lock().running, "test hook must run after worker cleanup");
    assert_eq!(service.durable().incomplete_occurrences(Some(&xite)).unwrap().len(), 1);
    release_tx.send(()).unwrap();
    request.await.unwrap().unwrap();
    assert!(!free_before_completion, "lease released before the occurrence result and pause were durable");
    assert!(service.durable().incomplete_occurrences(Some(&xite)).unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_request_cannot_miss_plugin_disable_and_reenable() {
    let (_dir, app, service, xite) = fixture(false, false).await;
    let s = service.clone();
    let a = app.clone();
    let x = xite.clone();
    let first = tokio::spawn(async move { s.run_once(&a, &x, "calc", None).await });
    let broker = admitted_broker(&service, &xite).await;
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    *service.before_execution_wait.lock().unwrap() = Some(Box::new(move || {
        entered_tx.send(()).unwrap();
    }));
    let s = service.clone();
    let a = app.clone();
    let x = xite.clone();
    let second = tokio::spawn(async move { s.run_once(&a, &x, "calc", None).await });
    entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    app.set_plugin_enabled(PLUGIN_NAME, false).await;
    app.set_plugin_enabled(PLUGIN_NAME, true).await;
    // The fixture has no scheduler. Stop just the current broker, preserving
    // durable consent so only the queued request's captured epoch can deny it.
    broker.revoke();
    first.await.unwrap().unwrap();
    wait_for("queued request decision", || {
        second.is_finished() || service.running.lock().unwrap().get(&xite)
            .is_some_and(|broker| broker.lock().calls >= 1)
    }).await;
    if let Some(broker) = service.running.lock().unwrap().get(&xite) {
        broker.revoke();
    }
    let result = second.await.unwrap();
    if let Ok(result) = result {
        assert_eq!(result["worker_started"], false, "queued request missed the disabled epoch: {result}");
    }
}

#[path = "tracker_url_browser_tests.rs"]
mod tracker_url_browser_tests;
