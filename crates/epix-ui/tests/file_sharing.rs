//! Local signed fixtures exercise the command registry and wrapper dialogs.
use epix_ui::{
    command::{CommandRegistry, WsSession, WRAPPER_ID_BASE},
    state::{AppState, XiteEntry},
};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::{path::Path, time::Duration};

const GET: &str = "fileSharing";
const SET: &str = "fileSetSharing";
const FIRST: &str = "parts/0.bin";
const SECOND: &str = "parts/1.bin";

fn info(bytes: &[u8]) -> Value {
    json!({"size":bytes.len(),"sha512":XiteStorage::hash_bytes(bytes),
         "b3":epix_blob::ObjId::of(bytes).to_string()})
}

async fn install(state: &AppState, dir: &Path) -> (String, XiteStorage) {
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(dir.join("data").join(&address));
    let mut root = json!({"address":address,"modified":1,"edx":1,"files":{},
                       "files_optional":{"offline.mp3":info(b"optional")}});
    for (path, body) in [(FIRST, "one"), (SECOND, "two"), ("other.txt", "other")] {
        root["files"][path] = info(body.as_bytes());
        storage.write(path, body.as_bytes()).unwrap();
    }
    epix_content::sign(&mut root, &key).unwrap();
    storage
        .write(
            "content.json",
            epix_content::dumps_content(&root).as_bytes(),
        )
        .unwrap();
    state
        .add_xite(
            &address,
            XiteEntry {
                storage: storage.clone(),
                content: Some(root),
            },
        )
        .await;
    (address, storage)
}

struct Fixture {
    _dir: tempfile::TempDir,
    registry: CommandRegistry,
    page: WsSession,
    caller: String,
    target: String,
    storage: XiteStorage,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        state.set_ui_loopback(true).await;
        let (caller, storage) = install(&state, dir.path()).await;
        let (target, _) = install(&state, dir.path()).await;
        let page = WsSession::new_wrapper(state.clone(), Some(caller.clone()));
        state.register_bound_conn(&caller, page.id);
        Self {
            _dir: dir,
            registry: CommandRegistry::with_defaults(),
            page,
            caller,
            target,
            storage,
        }
    }

    async fn get(&self, paths: Value) -> Result<Value, String> {
        self.registry
            .dispatch(&self.page, GET, &json!({"inner_paths":paths}), 1)
            .await
    }

    async fn change(
        &self,
        paths: Value,
        sharing: bool,
        allow: bool,
        revoke: bool,
    ) -> Result<Value, String> {
        let params = json!({"inner_paths":paths,"sharing":sharing});
        let grant = format!("Cors:{}", self.target);
        self.change_with(params, allow, revoke.then_some(grant.as_str()))
            .await
    }

    async fn change_with(
        &self,
        params: Value,
        allow: bool,
        revoke: Option<&str>,
    ) -> Result<Value, String> {
        let state = &self.page.state;
        let mut events = state.subscribe_events();
        let request = self.registry.dispatch(&self.page, SET, &params, 1);
        let answer = async {
            loop {
                let event = events.recv().await.unwrap();
                let payload: Value = serde_json::from_str(&event.payload).unwrap();
                if payload["cmd"] != "confirm" {
                    continue;
                }
                assert_eq!(event.only, Some(self.page.id));
                let text = payload["params"][0].as_str().unwrap();
                assert!(text.contains("identical copies"));
                assert!(text.contains("packages"));
                assert!(text.contains(&self.caller));
                if params["inner_paths"].as_array().unwrap().len() == 2 {
                    assert!(text.contains("0.bin through 1.bin"));
                }
                let duplicate = self.registry.dispatch(&self.page, SET, &params, 2).await;
                assert!(duplicate.unwrap_err().contains("pending"));
                if let Some(grant) = revoke {
                    assert!(text.contains(&self.target));
                    state.remove_permission(&self.caller, grant).await;
                }
                assert!(state.resolve_callback(payload["id"].as_i64().unwrap(), json!(allow)));
                return;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(request, answer).0
        })
        .await
        .expect("expected a wrapper confirmation")
    }
}

#[tokio::test]
async fn mixed_selection_requires_consent_in_both_directions() {
    let f = Fixture::new().await;
    let both = json!([FIRST, SECOND]);
    let initial = f.get(both.clone()).await.unwrap();
    assert_eq!(
        initial,
        json!({"sharing":true,"serving":initial["serving"],"mixed":false})
    );
    assert!(initial["serving"].is_boolean());
    let declined = f.change(json!([FIRST]), false, false, false).await.unwrap();
    assert_eq!(declined["declined"], true);
    assert_eq!(f.get(both.clone()).await.unwrap(), initial);

    assert_eq!(
        f.change(json!([FIRST]), false, true, false).await.unwrap()["sharing"],
        false
    );
    let mixed = f.get(both.clone()).await.unwrap();
    assert_eq!(mixed["mixed"], true);
    assert_eq!(mixed["sharing"], false);
    let stopped = f.change(both.clone(), false, true, false).await.unwrap();
    assert_eq!(stopped["sharing"], false);
    assert_eq!(stopped["mixed"], false);
    assert_eq!(f.get(json!(["other.txt"])).await.unwrap(), initial);
    assert_eq!(f.change(both, true, true, false).await.unwrap(), initial);
    assert_eq!(f.storage.read(FIRST).unwrap(), b"one");
}

#[tokio::test]
async fn a_grant_is_required_and_rechecked_after_consent() {
    let f = Fixture::new().await;
    let paths = json!([format!("cors-{}/{FIRST}", f.target)]);
    let grant = format!("Cors:{}", f.target);
    let state = &f.page.state;
    assert!(f.get(paths.clone()).await.is_err());
    state.add_permission(&f.caller, &grant).await;
    assert_eq!(f.get(paths.clone()).await.unwrap()["sharing"], true);
    assert!(f.change(paths.clone(), false, true, true).await.is_err());
    state.add_permission(&f.caller, &grant).await;
    assert_eq!(f.get(paths.clone()).await.unwrap()["sharing"], true);
    assert_eq!(
        f.change(paths, false, true, false).await.unwrap()["sharing"],
        false
    );
    // The same bytes also appear under the caller's own signed root.
    assert_eq!(f.get(json!([FIRST])).await.unwrap()["sharing"], false);
    assert_eq!(f.get(json!([SECOND])).await.unwrap()["sharing"], true);
}

#[tokio::test]
async fn dashboard_requires_admin_and_rechecks_it_after_confirmation() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let params = json!({"address": f.target, "inner_paths": [FIRST], "sharing": false});
    for command in [GET, SET] {
        assert!(f
            .registry
            .dispatch(&f.page, command, &params, 1)
            .await
            .is_err());
    }

    state.add_permission(&f.caller, "ADMIN").await;
    let read = f.registry.dispatch(&f.page, GET, &params, 1).await.unwrap();
    assert_eq!(read["sharing"], true);
    let declined = f.change_with(params.clone(), false, None).await.unwrap();
    assert_eq!(declined["declined"], true);
    assert_eq!(
        f.change_with(params.clone(), true, None).await.unwrap()["sharing"],
        false
    );

    // Even a second, valid read grant must not rescue a revoked ADMIN request.
    state
        .add_permission(&f.caller, &format!("Cors:{}", f.target))
        .await;
    let mut restore = params.clone();
    restore["sharing"] = json!(true);
    assert!(f.change_with(restore, true, Some("ADMIN")).await.is_err());
    assert!(f.registry.dispatch(&f.page, GET, &params, 1).await.is_err());
    let granted = json!([format!("cors-{}/{FIRST}", f.target)]);
    assert_eq!(f.get(granted).await.unwrap()["sharing"], false);
}

#[tokio::test]
async fn dashboard_rejects_invalid_targets_and_mixed_routes() {
    let f = Fixture::new().await;
    f.page.state.add_permission(&f.caller, "ADMIN").await;
    let cross = format!("cors-{}/{FIRST}", f.target);
    for params in [
        json!({"address": "all", "inner_paths": [FIRST]}),
        json!({"address": null, "inner_paths": [FIRST]}),
        json!({"address": f.target.to_uppercase(), "inner_paths": [FIRST]}),
        json!({"address": f.target, "inner_paths": [cross]}),
        json!({"address": f.target, "inner_paths": [FIRST, cross]}),
    ] {
        assert!(
            f.registry.dispatch(&f.page, GET, &params, 1).await.is_err(),
            "{params}"
        );
    }
}

#[tokio::test]
async fn accepts_only_distinct_exact_paths_from_one_signed_source() {
    let f = Fixture::new().await;
    let foreign = format!("cors-{}/{FIRST}", f.target);
    f.page
        .state
        .add_permission(&f.caller, &format!("Cors:{}", f.target))
        .await;
    for bad in [
        json!([]),
        json!([FIRST, FIRST]),
        json!(vec![SECOND; 257]),
        json!([1]),
        json!(FIRST),
        json!(["/parts/0.bin"]),
        json!(["parts/../other.txt"]),
        json!(["parts/*"]),
        json!(["undeclared.bin"]),
        json!([FIRST, foreign]),
        json!([foreign, SECOND]),
    ] {
        assert!(f.get(bad.clone()).await.is_err(), "{bad}");
    }
    let params = json!({"inner_paths":[FIRST],"sharing":"false"});
    assert!(f.registry.dispatch(&f.page, SET, &params, 1).await.is_err());
    assert!(!f.storage.exists("offline.mp3"));
    assert_eq!(
        f.get(json!(["offline.mp3"])).await.unwrap()["sharing"],
        true
    );
    assert!(!f.storage.exists("offline.mp3"));
}

#[tokio::test]
async fn disallows_writes_from_unbound_raw_remote_restricted_operator_and_as() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let params = json!({"inner_paths":[FIRST],"sharing":true});
    // Even an idempotent write must pass the caller gates before returning.
    assert!(f.registry.dispatch(&f.page, SET, &params, 1).await.is_ok());
    for session in [
        WsSession::new(state.clone(), Some(f.caller.clone())),
        WsSession::new_wrapper(state.clone(), None),
        WsSession::new_trusted(state.clone(), Some(f.caller.clone())),
    ] {
        assert!(f
            .registry
            .dispatch(&session, SET, &params, WRAPPER_ID_BASE)
            .await
            .is_err());
    }
    let rebound = json!({"address":f.caller,"cmd":SET,"params":params});
    assert!(f
        .registry
        .dispatch(&f.page, "as", &rebound, WRAPPER_ID_BASE)
        .await
        .is_err());
    state.set_ui_loopback(false).await;
    assert!(f.registry.dispatch(&f.page, SET, &params, 1).await.is_err());
    state.set_ui_loopback(true).await;
    state.config_set("ui_restrict", json!(true)).await;
    assert!(f.registry.dispatch(&f.page, SET, &params, 1).await.is_err());
}

#[tokio::test]
async fn pausing_a_source_or_going_offline_preserves_the_preference() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    state
        .add_permission(&f.caller, &format!("Cors:{}", f.target))
        .await;
    let paths = json!([format!("cors-{}/{FIRST}", f.target)]);
    let paused = json!({"sharing":true, "serving":false, "mixed":false});
    state.set_offline_by_policy(true);
    assert_eq!(f.get(paths.clone()).await.unwrap(), paused);
    state.set_offline_by_policy(false);
    assert_eq!(f.get(paths.clone()).await.unwrap()["serving"], true);
    assert!(state.set_serving(&f.target, false).await);
    assert_eq!(f.get(paths).await.unwrap(), paused);
}
