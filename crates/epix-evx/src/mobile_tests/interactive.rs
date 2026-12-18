//! Exercise the real mobile guest ABI and the same one-use grants the wrapper obtains.
use super::{fixture, once, Guest};
use crate::terminal::TerminalRequest;
use crate::{EvxPlugin, EvxService, GrantRequest, CAPABILITY_KEY};
use epix_plugin::Plugin;
use epix_ui::{AppState, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

// The guest displays each compact broker reply as a JSON line. Tests observe
// only the terminal output, without relying on field order or run history.
fn script(calls: &[Value]) -> String {
    use std::fmt::Write;
    let mut data = String::new();
    let mut run = String::new();
    let mut offset = 16384;
    for call in calls {
        let request = call.to_string();
        let len = request.len();
        writeln!(data, "(data (i32.const {offset}) {request:?})").unwrap();
        writeln!(run, "(call $show (i32.const {offset}) (i32.const {len}))").unwrap();
        offset += len;
    }
    format!(
        r#"(module
        (import "evx" "call" (func $call (param i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "0123456789abcdef")
        (data (i32.const 32) "0a\",\"wait_ms\":0}}")
        (data (i32.const 8192) "{{\"op\":\"terminal.io\",\"output\":\"")
        {data}
        (func $show (param $offset i32) (param $len i32)
            (local $n i32) (local $i i32) (local $out i32) (local $b i32)
            (local.set $n (call $call (local.get $offset) (local.get $len) (i32.const 4096) (i32.const 4096)))
            (if (i32.gt_u (local.get $n) (i32.const 2999)) (then unreachable))
            ;; Write the reply as hex after the 30-byte terminal.io prefix.
            (local.set $out (i32.const 8222))
            (loop $encode
                (local.set $b (i32.load8_u offset=4096 (local.get $i)))
                (i32.store8 (local.get $out) (i32.load8_u (i32.shr_u (local.get $b) (i32.const 4))))
                (i32.store8 offset=1 (local.get $out) (i32.load8_u (i32.and (local.get $b) (i32.const 15))))
                (local.set $out (i32.add (local.get $out) (i32.const 2)))
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br_if $encode (i32.lt_u (local.get $i) (local.get $n))))
            (memory.copy (local.get $out) (i32.const 32) (i32.const 16))
            (local.set $len (i32.add (i32.sub (local.get $out) (i32.const 8192)) (i32.const 16)))
            (drop (call $call (i32.const 8192) (local.get $len) (i32.const 4096) (i32.const 4096))))
        (func (export "run") (result i32) {run} (i32.const 0)))"#
    )
}

async fn approve(
    app: &Arc<AppState>,
    service: &Arc<EvxService>,
    approval: GrantRequest,
    persistent: bool,
) -> TerminalRequest {
    let digest = approval.declaration_digest.clone();
    let xite = approval.xite.clone();
    let grant = service.grant(app, approval).await.unwrap();
    TerminalRequest {
        xite,
        program: "calc".into(),
        token: Some(grant["token"].as_str().unwrap().to_owned()),
        digest,
        source_digest: None,
        options: serde_json::from_value(json!({"persistent_storage":persistent})).unwrap(),
    }
}

async fn open(
    app: &Arc<AppState>,
    service: &Arc<EvxService>,
    approval: GrantRequest,
    persistent: bool,
) -> String {
    let request = approve(app, service, approval, persistent).await;
    let handle = service.open_terminal(app, 1, request).await.unwrap();
    assert_eq!(handle["persistent_storage"], persistent);
    handle["terminal"].as_str().unwrap().to_owned()
}

async fn drain(service: &EvxService, xite: &str, id: &str) -> (Vec<Value>, String) {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut output = String::new();
        loop {
            let reply = service
                .terminals
                .exchange(1, xite, id, None, None, false)
                .await
                .unwrap();
            output.push_str(reply["output"].as_str().unwrap());
            if reply["done"] == true {
                let lines = output
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                return (lines, reply["message"].as_str().unwrap().to_owned());
            }
        }
    })
    .await
    .unwrap()
}

async fn wait_for_inbox(service: &EvxService, xite: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !service.terminals.accepts_peer(xite, "") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacing_signed_wasm_requires_new_mobile_network_and_storage_consent() {
    let dir = tempfile::tempdir().unwrap();
    let app = AppState::with_data_dir("test", dir.path());
    EvxPlugin::default().start(&app);
    let service = app.capability::<EvxService>(CAPABILITY_KEY).unwrap();
    service.set_foreground(true);
    let key = epix_crypt::new_seed();
    let xite = epix_crypt::privatekey_to_address(&key).unwrap();
    let publish = |calls: &[Value]| {
        let storage = XiteStorage::new(dir.path().join("data").join(&xite));
        let module = wat::parse_str(script(calls)).unwrap();
        storage.write("evx/main.wasm", &module).unwrap();
        let mut content = json!({
            "address": xite, "title": "Republished EVX guest", "modified": 1_700_000_000.0,
            "files": {"evx/main.wasm": {
                "size": module.len(), "sha512": XiteStorage::hash_bytes(&module)
            }},
            "evx": {"version": 1, "jobs": {}, "programs": {"calc": {
                "runtime_profile": "wasm-core-v1", "entry": "evx/main.wasm", "allow_run_once": true,
                "capabilities": [
                    {"api":"terminal.io"}, {"api":"terminal.storage"},
                    {"api":"network.ping","destinations":["example.org"]}
                ],
                "limits": {
                    "wall_seconds": 30, "host_call_seconds": 5, "host_calls": 128,
                    "fuel": 1_000_000, "storage_bytes": 3
                }
            }}}
        });
        epix_content::sign(&mut content, &key).unwrap();
        storage
            .write(
                "content.json",
                epix_content::dumps_content(&content).as_bytes(),
            )
            .unwrap();
        XiteEntry {
            storage,
            content: Some(content),
        }
    };
    app.add_xite(&xite, publish(&[])).await;
    let original = service.inspect(&app, &xite).await.unwrap();
    let grant = || once(&xite, &original.digest, true, true);
    // Omit the optional client review digest. The token itself must pin the signed bytes.
    let request = approve(&app, &service, grant(), true).await;
    let status = json!({"op":"terminal.storage","operation":{"action":"status"}});
    app.add_xite(&xite, publish(&[status])).await;
    let replaced = service.inspect(&app, &xite).await.unwrap();
    assert_eq!(original.digest, replaced.digest);
    assert_ne!(original.source_digest, replaced.source_digest);
    let handle = service.open_terminal(&app, 1, request).await.unwrap();
    let (output, message) = drain(&service, &xite, handle["terminal"].as_str().unwrap()).await;
    assert!(output.is_empty());
    assert!(message.contains("token refused"), "{message}");

    let id = open(&app, &service, grant(), true).await;
    let (output, message) = drain(&service, &xite, &id).await;
    assert_eq!(message, "Session ended.");
    assert_eq!(output[0]["enabled"], true);
    service.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_fresh_persistent_grant_can_access_the_signed_program_snapshot() {
    let operation = |action: Value| json!({"op":"terminal.storage","operation":action});
    let source = script(&[
        operation(json!({"action":"status"})),
        operation(json!({"action":"read","offset":0})),
        operation(json!({"action":"begin"})),
        operation(json!({"action":"append","offset":0,"data_b64":"YWJj"})),
        operation(json!({"action":"commit","bytes":3})),
        operation(json!({"action":"begin"})),
        operation(json!({"action":"append","offset":0,"data_b64":"YWJjZA=="})),
        operation(json!({"action":"commit","bytes":4})),
    ]);
    let caps = [
        json!({"api":"terminal.io"}),
        json!({"api":"terminal.storage"}),
    ];
    let (_dir, app, service, xite) = fixture(Guest::Interactive(&source, &caps)).await;
    service.set_foreground(true);
    let digest = service.inspect(&app, &xite).await.unwrap().digest;
    let grant = |persistent| once(&xite, &digest, false, persistent);
    // A page must not be able to change a temporary token into a persistent one.
    let id = open(&app, &service, grant(false), true).await;
    let (output, message) = drain(&service, &xite, &id).await;
    assert!(output.is_empty());
    assert!(message.contains("token refused"), "{message}");

    let id = open(&app, &service, grant(true), true).await;
    let (first, message) = drain(&service, &xite, &id).await;
    assert_eq!(message, "Session ended.");
    assert_eq!(first[0]["enabled"], true);
    assert_eq!(first[1]["bytes"], 0);
    assert!(first[2..=4].iter().all(|r| r["ok"] == true), "{first:?}");
    assert_eq!(first[5]["ok"], true);
    assert_eq!(first[6]["ok"], false, "three-byte signed quota");
    assert_eq!(first[7]["ok"], false, "incomplete replacement");

    service.shutdown();
    EvxPlugin::default().start(&app);
    let restarted = app.capability::<EvxService>(CAPABILITY_KEY).unwrap();
    restarted.set_foreground(true);
    let id = open(&app, &restarted, grant(false), false).await;
    let (temporary, message) = drain(&restarted, &xite, &id).await;
    assert_eq!(message, "Session ended.");
    assert_eq!(temporary[0]["enabled"], false);
    assert!(
        temporary[1..].iter().all(|r| r["ok"] == false),
        "{temporary:?}"
    );
    let id = open(&app, &restarted, grant(true), true).await;
    let (restored, message) = drain(&restarted, &xite, &id).await;
    assert_eq!(message, "Session ended.");
    assert_eq!(restored[1], json!({"ok":true,"bytes":3,"data_b64":"YWJj"}));
    restarted.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_destination_scopes_gate_mobile_peer_replies_and_direct_requests() {
    let peer = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
    let source = script(&[
        json!({"op":"epix.connect","action":"receive","wait_ms":3000}),
        json!({"op":"epix.connect","action":"reply","id":1,"data_b64":"b2s="}),
        json!({"op":"network.tcp","action":"open","host":"127.0.0.1","port":81}),
        json!({"op":"network.udp","action":"open","host":"127.0.0.1","port":81}),
        json!({"op":"network.http","method":"GET","url":"http://127.0.0.1:81","data_b64":""}),
        json!({"op":"network.tcp","action":"open","host":"127.0.0.1","port":80}),
        json!({"op":"network.ping","host":"127.0.0.1"}),
    ]);
    let caps = [
        json!({"api":"terminal.io"}),
        json!({"api":"epix.connect","destinations":[peer]}),
        json!({"api":"network.tcp","destinations":["127.0.0.1:80"]}),
        json!({"api":"network.udp","destinations":["127.0.0.1:80"]}),
        json!({"api":"network.http","destinations":["127.0.0.1:80"]}),
    ];
    let (_dir, app, service, xite) = fixture(Guest::Interactive(&source, &caps)).await;
    service.set_foreground(true);
    let digest = service.inspect(&app, &xite).await.unwrap().digest;
    assert!(service
        .grant(&app, once(&xite, &digest, false, false))
        .await
        .is_err());
    let id = open(&app, &service, once(&xite, &digest, true, false), false).await;
    let terminals = &service.terminals;
    wait_for_inbox(&service, &xite).await;
    assert!(!terminals.accepts_peer(&xite, &xite));
    assert!(terminals
        .deliver(&xite, xite.clone(), vec![1])
        .await
        .is_none());
    let reply = tokio::time::timeout(
        Duration::from_secs(5),
        terminals.deliver(&xite, peer.clone(), b"hi".to_vec()),
    )
    .await
    .unwrap();
    assert_eq!(reply.as_deref(), Some(b"ok".as_slice()));
    let (answers, message) = drain(&service, &xite, &id).await;
    assert_eq!(message, "Session ended.");
    assert_eq!(
        answers[0],
        json!({"ok":true,"id":1,"address":peer,"data_b64":"aGk="})
    );
    assert_eq!(answers[1], json!({"ok":true,"bytes":2}));
    for denied in &answers[2..=4] {
        assert_eq!(denied["error"], "destination not approved", "{denied}");
    }
    assert_eq!(
        answers[5]["ok"], false,
        "private addresses stay blocked in scope"
    );
    assert_eq!(answers[6]["error"], "capability denied");
    assert!(!terminals.accepts_peer(&xite, &peer));
    service.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_during_a_peer_wait_closes_the_inbox_and_prevents_commit() {
    let source = script(&[
        json!({"op":"terminal.storage","operation":{"action":"begin"}}),
        json!({"op":"terminal.storage","operation":{"action":"append","offset":0,"data_b64":"YWJj"}}),
        json!({"op":"epix.connect","action":"receive","wait_ms":3000}),
        json!({"op":"terminal.storage","operation":{"action":"commit","bytes":3}}),
    ]);
    let caps = [
        json!({"api":"terminal.io"}),
        json!({"api":"terminal.storage"}),
        json!({"api":"epix.connect","destinations":["*"]}),
    ];
    let (_dir, app, service, xite) = fixture(Guest::Interactive(&source, &caps)).await;
    service.set_foreground(true);
    let digest = service.inspect(&app, &xite).await.unwrap().digest;
    let id = open(&app, &service, once(&xite, &digest, true, true), true).await;
    wait_for_inbox(&service, &xite).await;
    let revoked = service.revoke(&app, &xite).await.unwrap();
    assert_eq!(revoked["stopped_run"], true);
    assert!(!service.terminals.accepts_peer(&xite, ""));
    let (result, message) = drain(&service, &xite, &id).await;
    assert_eq!(result.len(), 2, "{message}: {result:?}");
    assert!(result.iter().all(|reply| reply["ok"] == true), "{result:?}");
    assert!(!service
        .root()
        .join("terminal-storage")
        .join(&xite)
        .join("calc/snapshot")
        .exists());
    service.shutdown();
}
