//! Exercise the real wrapper prompt and a local resolver without a network.
use async_trait::async_trait;
use epix_ui::{
    command::{CommandRegistry, WsSession, WRAPPER_ID_BASE},
    state::{AppState, OnDemandResolver, ResolvedHost, XiteEntry},
};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

const COMMAND: &str = "xitePrerequisite";

struct Resolver {
    node: Weak<AppState>,
    storage: XiteStorage,
    calls: Mutex<Vec<String>>,
}

#[async_trait]
impl OnDemandResolver for Resolver {
    async fn resolve(&self, _: &str) -> Option<ResolvedHost> {
        panic!("a dependency must be addressed directly")
    }

    async fn ensure(&self, address: &str) -> Result<(), String> {
        self.calls.lock().unwrap().push(address.to_owned());
        let root = serde_json::from_slice(&self.storage.read("content.json").unwrap()).unwrap();
        self.node
            .upgrade()
            .unwrap()
            .add_xite(
                address,
                XiteEntry {
                    content: Some(root),
                    storage: self.storage.clone(),
                },
            )
            .await;
        Ok(())
    }
}

fn signed(root: &std::path::Path, dependencies: Value) -> (String, XiteEntry) {
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(root.join("data").join(&address));
    let mut root = json!({
        "address":address, "files":{}, "modified":1, "prerequisites":dependencies
    });
    epix_content::sign(&mut root, &key).unwrap();
    storage
        .write(
            "content.json",
            epix_content::dumps_content(&root).as_bytes(),
        )
        .unwrap();
    (
        address,
        XiteEntry {
            storage,
            content: Some(root),
        },
    )
}

struct Fixture {
    dir: tempfile::TempDir,
    page: WsSession,
    registry: CommandRegistry,
    resolver: Arc<Resolver>,
    target: String,
    caller: String,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        let indirect = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        let (target, remote) = signed(
            dir.path(),
            json!([
                {"address":indirect,"title":"Other","required":true}
            ]),
        );
        let resolver = Arc::new(Resolver {
            node: Arc::downgrade(&state),
            storage: remote.storage,
            calls: Mutex::default(),
        });
        state.set_on_demand(resolver.clone()).await;
        let (caller, local) = signed(
            dir.path(),
            json!([
                {"address":target,"title":"Gallery <script>","required":false}
            ]),
        );
        state.add_xite(&caller, local).await;
        let page = WsSession::new_wrapper(state.clone(), Some(caller.clone()));
        state.register_bound_conn(&caller, page.id);
        Self {
            dir,
            page,
            registry: CommandRegistry::with_defaults(),
            resolver,
            target,
            caller,
        }
    }

    async fn dispatch(&self, params: Value) -> Result<Value, String> {
        self.registry
            .dispatch(&self.page, COMMAND, &params, 1)
            .await
    }

    async fn ask(&self, allow: bool, change_settings: bool) -> Result<Value, String> {
        let state = &self.page.state;
        let mut events = state.subscribe_events();
        let install = self.dispatch(json!({"address":self.target, "download":true}));
        let reply = async {
            loop {
                let event = events.recv().await.unwrap();
                let payload: Value = serde_json::from_str(&event.payload).unwrap();
                if payload["cmd"] != "confirm" {
                    continue;
                }
                assert_eq!(event.only, Some(self.page.id));
                let body = payload["params"][0].as_str().unwrap();
                assert!(body.contains(&self.target));
                assert!(!body.contains("<script>"));
                let duplicate = self
                    .dispatch(json!({"address":self.target, "download":true}))
                    .await;
                assert!(duplicate.unwrap_err().contains("pending"));
                if change_settings {
                    state.config_set("no_new_sites", json!(true)).await;
                }
                assert!(self.resolver.calls.lock().unwrap().is_empty());
                assert!(state.resolve_callback(payload["id"].as_i64().unwrap(), json!(allow)));
                break;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(install, reply).0
        })
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn only_a_confirmed_direct_dependency_installs_and_never_grants_access() {
    let f = Fixture::new().await;
    let query = json!({"address":f.target});
    assert_eq!(
        f.dispatch(query.clone()).await.unwrap()["status"],
        "missing"
    );
    let admin = WsSession::new_trusted(f.page.state.clone(), Some(f.caller.clone()));
    assert_eq!(
        f.registry
            .dispatch(&admin, COMMAND, &query, 1)
            .await
            .unwrap()["status"],
        "missing"
    );
    assert_eq!(f.ask(false, false).await.unwrap()["status"], "declined");
    assert!(f.ask(true, true).await.is_err());
    f.page.state.config_set("no_new_sites", json!(false)).await;
    assert_eq!(
        f.ask(true, false).await.unwrap(),
        json!({
            "address": f.target, "status": "ready", "title": "Gallery <script>",
            "required": false, "clone_status": null
        })
    );
    assert_eq!(
        f.dispatch(json!({"address":f.target, "download":true}))
            .await
            .unwrap()["status"],
        "ready"
    );
    assert!(f.page.state.set_serving(&f.target, false).await);
    assert!(f.dispatch(query).await.is_err());
    assert_eq!(*f.resolver.calls.lock().unwrap(), vec![f.target]);
    assert!(f.page.state.xite_permissions(&f.caller).await.is_empty());
}

#[tokio::test]
async fn invalid_undeclared_paused_or_blocked_requests_do_not_prompt_or_download() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let other = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
    let mut events = state.subscribe_events();
    for address in ["bogus", &f.caller, &other] {
        assert!(f
            .dispatch(json!({"address":address,"download":true}))
            .await
            .is_err());
    }
    let query = json!({"address":f.target,"download":true});
    assert!(f
        .dispatch(json!({"address":f.target,"download":"true"}))
        .await
        .is_err());
    let direct = WsSession::new(state.clone(), Some(f.caller.clone()));
    assert!(f
        .registry
        .dispatch(&direct, COMMAND, &query, WRAPPER_ID_BASE)
        .await
        .is_err());
    let rebound = json!({"address":f.caller,"cmd":COMMAND,"params":query});
    assert!(f
        .registry
        .dispatch(&f.page, "as", &rebound, WRAPPER_ID_BASE)
        .await
        .is_err());
    let operator = WsSession::new_trusted(state.clone(), Some(f.caller.clone()));
    assert!(f
        .registry
        .dispatch(&operator, COMMAND, &query, 1)
        .await
        .is_err());
    state.config_set("no_new_sites", json!(true)).await;
    assert!(f.dispatch(query.clone()).await.is_err());
    state.config_set("no_new_sites", json!(false)).await;
    state.config_set("ui_restrict", json!(true)).await;
    assert!(f.dispatch(query.clone()).await.is_err());
    state.config_set("ui_restrict", json!(false)).await;
    state.siteblock_add(&f.target, "blocked").await;
    assert!(f.dispatch(query).await.is_err());
    assert!(f.resolver.calls.lock().unwrap().is_empty());
    while let Ok(event) = events.try_recv() {
        let payload: Value = serde_json::from_str(&event.payload).unwrap();
        assert_ne!(payload["cmd"], "confirm");
    }
}

#[tokio::test]
async fn an_edited_manifest_cannot_authorize_a_new_target() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let mut root = state.content(&f.caller).await.unwrap();
    let forged = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
    root["prerequisites"][0]["address"] = json!(forged);
    let storage = XiteStorage::new(state.xite_dir(&f.caller).unwrap());
    storage
        .write(
            "content.json",
            epix_content::dumps_content(&root).as_bytes(),
        )
        .unwrap();
    assert!(f.dispatch(json!({"address":forged})).await.is_err());
    assert!(f.dispatch(json!({"address":f.target})).await.is_err());
    assert!(f.resolver.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn progress_is_scoped_to_the_requesting_wrapper_and_contains_no_private_details() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    state
        .add_xite(
            &f.target,
            XiteEntry {
                storage: XiteStorage::new(f.dir.path().join("pending")),
                content: None,
            },
        )
        .await;
    state.set_clone_status(&f.target, "waiting", Some("no_peers"), Some(42));
    state.push_clone_event(
        &f.target,
        json!(["file_done", "private-name"]),
        json!({
            "started_task_num": 7, "tasks": 5, "bad_files": 1, "peers_serving": 2,
            "detail": "private detail"
        }),
    );
    let mut events = state.subscribe_events();
    let result = f
        .dispatch(json!({"address":f.target, "download":true}))
        .await
        .unwrap();
    assert_eq!(
        result,
        json!({
            "address":f.target, "title":"Gallery <script>",
            "required":false, "status":"downloading",
            "clone_status": {
                "state":"waiting", "reason":"no_peers", "next_retry_at":42, "peers":0, "attempt":0,
                "started_task_num":7, "tasks":5, "bad_files":1, "peers_serving":2
            }
        })
    );
    let event = events.try_recv().unwrap();
    assert_eq!(event.only, Some(f.page.id));
    let payload: Value = serde_json::from_str(&event.payload).unwrap();
    assert_eq!(payload["cmd"], "setPrerequisite");
    assert_eq!(payload["params"], result);
    state.set_clone_status(&f.target, "waiting", Some("private detail"), None);
    let result = f.dispatch(json!({"address":f.target})).await.unwrap();
    assert!(result["clone_status"]["reason"].is_null());
    assert!(f.resolver.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn ambiguous_or_unbounded_signed_declarations_are_refused() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let dep = json!({"address":f.target,"title":"Gallery","required":true});
    let mut oversized = vec![dep.clone()];
    for _ in 0..8 {
        let address = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        oversized.push(json!({"address":address,"title":"Other","required":false}));
    }
    for deps in [
        json!([dep, dep]),
        json!([{"address":f.target,"title":"Gallery","required":"true"}]),
        json!([{"address":f.target,"title":"Gallery\n","required":true}]),
        json!([{"address":f.target,"title":"Gallery\u{202e}","required":true}]),
        Value::Array(oversized),
    ] {
        let (caller, entry) = signed(f.dir.path(), deps);
        state.add_xite(&caller, entry).await;
        let page = WsSession::new_wrapper(state.clone(), Some(caller));
        assert!(f
            .registry
            .dispatch(&page, COMMAND, &json!({"address":f.target}), 1)
            .await
            .is_err());
    }
    assert!(f.resolver.calls.lock().unwrap().is_empty());
}
