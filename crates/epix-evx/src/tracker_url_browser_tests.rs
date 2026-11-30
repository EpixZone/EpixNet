//! Browser approval and two independently observed HTTPS paths, with the real scheduler.
use super::TRACKER_REQUEST;
use crate::{trackers::TestFeedRoute, EvxPlugin, EvxService, CAPABILITY_KEY};
use epix_plugin::PluginRegistry;
use epix_ui::{AppState, UiServer};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PRIMARY: &str = "https://newtrackon.com/consent/primary";
const MIRROR: &str = "https://newtrackon.com/consent/fallback";
const PERIOD: u64 = 12;

const PAGE: &[u8] = br#"<!doctype html><meta charset="utf-8"><title>Tracker consent fixture</title>
<button disabled>Review tracker feeds</button><output></output><script src="app.js"></script>"#;
const FRAME: &[u8] = br#"
const nonce = new URL(location.href).searchParams.get("wrapper_nonce");
function send(id, cmd, params) {parent.postMessage({cmd, params, id, wrapper_nonce:nonce}, "*");}
const button = document.querySelector("button"), output = document.querySelector("output");
window.addEventListener("message", e => {
 if (e.source !== parent) return;
 if (e.data.cmd === "wrapperReady") send(1,"innerReady",{});
 if (e.data.cmd === "wrapperOpenedWebsocket") send(2,"siteInfo",{});
 if (e.data.cmd === "response" && e.data.to === 2) button.disabled = false;
 if (e.data.cmd === "response" && e.data.to === 3) {
   output.textContent = JSON.stringify(e.data.result);
   output.dataset.approved = String(e.data.result && e.data.result.granted === true);
 }
});
button.addEventListener("click", () => send(3,"evxRequest",{program:"refresh"}));
send(1,"innerReady",{}); send(2,"siteInfo",{});
"#;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn driver() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/tests/evx-tracker-feed-consent.cjs")
}

struct FeedServer(Child);
impl Drop for FeedServer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn serve_feeds(dir: &Path, app: &AppState) -> FeedServer {
    let child = Command::new("node")
        .arg(driver())
        .arg("serve")
        .arg(dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut server = FeedServer(child);
    let mut line = String::new();
    BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port: u16 = line
        .trim()
        .parse()
        .expect("local TLS feed fixture failed to start");
    let ca = reqwest::Certificate::from_pem(&fs::read(dir.join("ca.pem")).unwrap()).unwrap();
    app.install_capability(
        "evx-test-tracker-tls-route",
        Arc::new(TestFeedRoute {
            host: "newtrackon.com",
            endpoint: ([127, 0, 0, 1], port).into(),
            ca,
        }),
    );
    server
}

async fn signed_xite(app: &Arc<AppState>) -> (String, String, String, XiteStorage) {
    let (xite, owner) = app.create_xite().await.unwrap();
    let signer = app
        .test_support_link_identity("scheduled-feed-consent")
        .await;
    app.identity_select(&xite, Some(&signer)).await.unwrap();
    let storage = XiteStorage::new(app.xite_dir(&xite).unwrap());
    let wasm = evx_runtime::text_to_binary(TRACKER_REQUEST).unwrap();
    storage.write("index.html", PAGE).unwrap();
    storage.write("app.js", FRAME).unwrap();
    storage.write("evx/refresh.wasm", &wasm).unwrap();
    let mut root: Value = serde_json::from_slice(&storage.read("content.json").unwrap()).unwrap();
    root["title"] = json!("Tracker URL consent fixture");
    root["ignore"] = json!("data/users/.*");
    root["includes"] = json!({"data/users/content.json":{"signers":[],"signers_required":1}});
    root["evx"] = json!({"version":1,"programs":{"refresh":{"runtime_profile":"wasm-core-v1",
        "entry":"evx/refresh.wasm","allow_run_once":true,"capabilities":[{"api":"trackers.refresh"}],
        "limits":{"host_calls":1,"host_call_seconds":5,"wall_seconds":30,"fuel":10000,"memory_bytes":65536,"storage_bytes":0}}},
        "jobs":{"sync":{"program":"refresh","max_concurrency":1,
            "schedule":{"type":"interval","seconds":PERIOD,"anchor":"unix_epoch","missed":"skip"}}}});
    storage
        .write("content.json", &serde_json::to_vec(&root).unwrap())
        .unwrap();
    let mut gov = json!({"address":xite,"inner_path":"data/users/content.json","modified":1,
        "files":{},"user_contents":{"cert_signers":{"xid.epix":["chain"]},"permission_rules":{".*":{
            "files_allowed":"^trackers\\.txt$","max_size":131072,"files_allowed_optional":"^$",
            "max_size_optional":0,"includes_allowed":false}}}});
    epix_content::sign(&mut gov, &owner).unwrap();
    storage
        .write(
            "data/users/content.json",
            &serde_json::to_vec(&gov).unwrap(),
        )
        .unwrap();
    sign_sources(app, &storage, &xite, &owner, &[]).await;
    (xite, owner, signer, storage)
}

async fn sign_sources(
    app: &AppState,
    storage: &XiteStorage,
    xite: &str,
    owner: &str,
    mirrors: &[&str],
) {
    let sources = json!({"sources":[{"url":PRIMARY,"mirrors":mirrors}]});
    storage
        .write("sources.json", &serde_json::to_vec(&sources).unwrap())
        .unwrap();
    let signed = app.sign_xite(xite, owner).await.unwrap();
    let root: Value = serde_json::from_slice(&signed).unwrap();
    assert!(epix_content::verify_signer(&root, xite));
}

async fn approve(port: u16, xite: &str, expanded: bool) -> Value {
    let xite = xite.to_owned();
    let output = tokio::task::spawn_blocking(move || {
        let mut command = Command::new("node");
        command
            .arg(driver())
            .arg("approve")
            .arg(port.to_string())
            .arg(xite)
            .arg(PRIMARY);
        if expanded {
            command.arg(MIRROR);
        }
        command.output().unwrap()
    })
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "browser consent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn requests(dir: &Path) -> Vec<Value> {
    let path = dir.join("requests.jsonl");
    if !path.exists() {
        return vec![];
    }
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

async fn until<T>(label: &str, mut outcome: impl FnMut() -> Option<T>) -> T {
    tokio::time::timeout(Duration::from_secs(75), async {
        loop {
            if let Some(value) = outcome() {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {label}"))
}

async fn scheduled_after(service: &EvxService, xite: &str, closed_ms: u64) -> Value {
    until(
        "successful scheduled run starting after browser exit",
        || {
            service
                .durable()
                .runs(xite)
                .unwrap()
                .into_iter()
                .find(|run| {
                    run.status == "ok"
                        && run.trigger == "job"
                        && run.started_unix * 1000 > closed_ms
                })
                .map(|run| serde_json::to_value(run).unwrap())
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Playwright, openssl, and EVX_WORKER pointing to the confined worker"]
async fn browser_closed_tracker_url_consent() {
    let root = tempfile::tempdir().unwrap();
    let app = AppState::with_data_dir("feed-consent-test", root.path());
    let _feed = serve_feeds(root.path(), &app);
    let (xite, owner, signer, storage) = signed_xite(&app).await;
    app.set_plugins(vec!["Evx".to_owned()]).await;
    app.set_homepage(&xite);
    let mut plugins = PluginRegistry::new();
    let worker = std::env::var_os("EVX_WORKER").expect("set EVX_WORKER");
    plugins.register(Arc::new(EvxPlugin::with_worker(worker.into())));
    plugins.start_all(&app);
    let service = app.capability::<EvxService>(CAPABILITY_KEY).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    app.set_ui_port(port).await;
    app.set_ui_loopback(true).await;
    let server = UiServer::with_registry_and_media(
        app.clone(),
        plugins.command_registry(),
        plugins.media_bundle(),
    );
    let serving = tokio::spawn(server.serve_on(listener));
    use sha2::{Digest, Sha256};
    let sha = |path| hex::encode(Sha256::digest(storage.read(path).unwrap()));
    let initial_root = sha("content.json");
    let guest_digest = sha("evx/refresh.wasm");
    let first = approve(port, &xite, false).await;
    let first_closed = first["browser_closed_ms"].as_u64().unwrap();
    let before = scheduled_after(&service, &xite, first_closed).await;
    let child = format!("data/users/{signer}/trackers.txt");
    assert_eq!(
        storage.read(&child).unwrap(),
        b"https://original.example/announce"
    );
    let grants = || {
        service
            .durable()
            .xite_grant(&xite)
            .unwrap()
            .unwrap()
            .0
            .tracker_urls
            .unwrap()
    };
    assert_eq!(grants(), [PRIMARY.to_owned()].into_iter().collect());
    let first_requests = requests(root.path());
    assert!(first_requests
        .iter()
        .any(|r| r["ms"].as_u64().unwrap() > first_closed));
    assert!(first_requests
        .iter()
        .all(|r| r["path"] == "/consent/primary" && r["status"] == 200));
    let original_digest = before["declaration_digest"].clone();
    let previous_job = service.durable().jobs(&xite).unwrap().remove(0);
    let next_due = previous_job
        .next_due_unix
        .expect("real next scheduled occurrence");

    let signed_ms = now_ms();
    sign_sources(&app, &storage, &xite, &owner, &[MIRROR]).await;
    fs::write(root.path().join("primary-down"), []).unwrap();
    let paused = until("scheduler to pause the stale tracker grant", || {
        service
            .durable()
            .jobs(&xite)
            .unwrap()
            .into_iter()
            .find(|j| j.paused_reason.as_deref() == Some("declaration_outgrew_grant"))
    })
    .await;
    let paused_ms = now_ms();
    assert_eq!(grants(), [PRIMARY.to_owned()].into_iter().collect());
    // Cover a complete ordinary interval after scheduler reconciliation, including jitter.
    tokio::time::sleep(Duration::from_secs(PERIOD + 2)).await;
    let idle_until_ms = now_ms();
    assert!(
        idle_until_ms > next_due * 1000,
        "did not cover the next real due time"
    );
    assert_eq!(
        requests(root.path()),
        first_requests,
        "unapproved settings caused network traffic"
    );
    assert_eq!(
        storage.read(&child).unwrap(),
        b"https://original.example/announce"
    );

    let second = approve(port, &xite, true).await;
    let second_closed = second["browser_closed_ms"].as_u64().unwrap();
    assert_eq!(
        grants(),
        [PRIMARY.to_owned(), MIRROR.to_owned()]
            .into_iter()
            .collect()
    );
    let after = scheduled_after(&service, &xite, second_closed).await;
    assert_eq!(after["declaration_digest"], original_digest);
    assert_ne!(before["occurrence"], after["occurrence"]);
    let traffic = requests(root.path());
    assert!(traffic.iter().all(|r| r["host"] == "newtrackon.com"
        && r["tls_sni"] == "newtrackon.com"
        && r["method"] == "GET"));
    let clicked = second["approval_action_ms"].as_u64().unwrap();
    assert!(
        traffic.iter().all(|request| {
            let ms = request["ms"].as_u64().unwrap();
            ms < signed_ms || ms >= clicked
        }),
        "the node contacted a feed while the updated URLs were awaiting approval"
    );
    let closed_traffic: Vec<_> = traffic
        .iter()
        .filter(|r| r["ms"].as_u64().unwrap() > second_closed)
        .collect();
    assert!(closed_traffic
        .windows(2)
        .any(|events| events[0]["path"] == "/consent/primary"
            && events[0]["status"] == 503
            && events[1]["path"] == "/consent/fallback"
            && events[1]["status"] == 200));
    assert!(traffic
        .iter()
        .filter(|r| r["path"] == "/consent/fallback")
        .all(|r| r["ms"].as_u64().unwrap() >= clicked));
    assert_eq!(
        storage.read(&child).unwrap(),
        b"https://mirror.example/announce"
    );
    let proof: Value = serde_json::from_slice(
        &storage
            .read(&format!("data/users/{signer}/content.json"))
            .unwrap(),
    )
    .unwrap();
    assert!(epix_content::verify_signer(&proof, &signer));
    let result = json!({"xite":xite,"public_signer":signer,"initial_signed_root_sha256":initial_root,
        "updated_signed_root_sha256":sha("content.json"),"guest_sha256":guest_digest,"initial_consent":first,"initial_run":before,"source_resigned_ms":signed_ms,
        "unapproved_due_unix":next_due,"observed_paused_ms":paused_ms,"paused_job":paused,"unapproved_idle_until_ms":idle_until_ms,
        "second_consent":second,"reapproved_run":after,"https_requests":traffic,
        "signed_output_verified":true,"interval_seconds":PERIOD});
    println!("{}", serde_json::to_string_pretty(&result).unwrap());
    if let Some(output) = std::env::var_os("EPIX_BROWSER_TEST_OUTPUT") {
        fs::create_dir_all(&output).unwrap();
        fs::write(
            Path::new(&output).join("tracker-feed-consent.json"),
            serde_json::to_vec_pretty(&result).unwrap(),
        )
        .unwrap();
    }
    serving.abort();
}
