//! A signed read grant may request a local cleanup. Only the bound wrapper
//! can approve it, and the downloaded revision must still match.
use epix_ui::{
    command::{CommandRegistry, WsSession, WRAPPER_ID_BASE},
    state::{AppState, XiteEntry},
};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::{path::Path, time::Duration};

const REMOVE: &str = "fileRemoveLocal";
const PDF: &str = "a&b.pdf";
const WAIT: Duration = Duration::from_secs(5);

fn info(bytes: &[u8]) -> Value {
    json!({"size":bytes.len(), "sha512":XiteStorage::hash_bytes(bytes),
        "b3":epix_blob::ObjId::of(bytes).to_string()})
}

fn item(path: &str, bytes: &[u8]) -> Value {
    json!({"inner_path":path, "sha512":XiteStorage::hash_bytes(bytes)})
}

async fn install(state: &AppState, dir: &Path) -> (String, XiteStorage) {
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(dir.join("data").join(&address));
    let mut root = json!({
        "address":address, "modified":1, "edx":1,
        "files":{"index.html":info(b"index")},
        "files_optional":{(PDF):info(b"pdf"), "other.bin":info(b"other"), "missing.bin":info(b"missing")}
    });
    storage.write("index.html", b"index").unwrap();
    storage.write(PDF, b"pdf").unwrap();
    storage.write("other.bin", b"other").unwrap();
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
        let (caller, _) = install(&state, dir.path()).await;
        let (target, storage) = install(&state, dir.path()).await;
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

    fn grant(&self) -> String {
        format!("Cors:{}", self.target)
    }

    fn remote(&self, path: &str, bytes: &[u8]) -> Value {
        item(&format!("cors-{}/{path}", self.target), bytes)
    }

    async fn direct(&self, params: &Value) -> Result<Value, String> {
        tokio::time::timeout(WAIT, self.registry.dispatch(&self.page, REMOVE, params, 1))
            .await
            .expect("unexpected confirmation")
    }

    async fn ask(&self, params: &Value, allow: bool, revoke: bool) -> Result<Value, String> {
        let state = &self.page.state;
        let mut events = state.subscribe_events();
        let request = self.registry.dispatch(&self.page, REMOVE, params, 1);
        let answer = async {
            loop {
                let event = events.recv().await.unwrap();
                let payload: Value = serde_json::from_str(&event.payload).unwrap();
                if payload["cmd"] != "confirm" {
                    continue;
                }
                assert_eq!(event.only, Some(self.page.id));
                let text = payload["params"][0].as_str().unwrap();
                assert!(text.contains(&self.caller) && text.contains(&self.target));
                assert!(text.contains("a&amp;b.pdf"));
                assert_eq!(payload["params"][1], "Remove downloads");
                let duplicate = self.registry.dispatch(&self.page, REMOVE, params, 2).await;
                assert!(duplicate.unwrap_err().contains("pending"));
                if revoke {
                    state.remove_permission(&self.caller, &self.grant()).await;
                }
                assert!(state.resolve_callback(payload["id"].as_i64().unwrap(), json!(allow)));
                return;
            }
        };
        tokio::time::timeout(WAIT, async { tokio::join!(request, answer).0 })
            .await
            .expect("expected a wrapper confirmation")
    }
}

#[tokio::test]
async fn approval_removes_only_downloaded_files_and_preserves_the_manifest() {
    let f = Fixture::new().await;
    let manifest = f.storage.read("content.json").unwrap();
    let params = json!({"files":[f.remote(PDF,b"pdf"), f.remote("missing.bin",b"missing")]});
    assert!(f.direct(&params).await.is_err());
    let state = &f.page.state;
    state.add_permission(&f.caller, &f.grant()).await;
    assert_eq!(
        f.ask(&params, false, false).await.unwrap(),
        json!({"removed":0,"declined":true})
    );
    assert_eq!(f.storage.read(PDF).unwrap(), b"pdf");
    assert!(f.ask(&params, true, true).await.is_err());
    assert_eq!(f.storage.read(PDF).unwrap(), b"pdf");
    state.add_permission(&f.caller, &f.grant()).await;
    assert_eq!(
        f.ask(&params, true, false).await.unwrap(),
        json!({"removed":1})
    );
    assert!(!f.storage.exists(PDF));
    assert!(!f.storage.exists("missing.bin"));
    assert_eq!(f.storage.read("other.bin").unwrap(), b"other");
    assert_eq!(f.storage.read("content.json").unwrap(), manifest);
    assert_eq!(f.direct(&params).await.unwrap(), json!({"removed":0}));
}

#[tokio::test]
async fn rejects_ambiguous_or_stale_selections_without_asking() {
    let f = Fixture::new().await;
    let file = item(PDF, b"pdf");
    f.page.state.add_permission(&f.caller, &f.grant()).await;
    for bad in [
        json!({"files":[]}),
        json!({"files":[file,file]}),
        json!({"files":[file, f.remote("other.bin",b"other")]}),
        json!({"files":[item("../a&b.pdf",b"pdf")]}),
        json!({"files":[{"inner_path":PDF}]}),
        json!({"files":[{"inner_path":PDF,"sha512":"A".repeat(64)}]}),
        json!({"files":[item(PDF,b"stale")]}),
        json!({"files":[file], "address":f.target}),
        json!({"files":[item("index.html", b"index")]}),
    ] {
        assert!(f.direct(&bad).await.is_err(), "{bad}");
    }
    f.page.state.set_pin(&f.target, PDF, true).await;
    let pinned = json!({"files":[f.remote(PDF,b"pdf")]});
    assert!(f.direct(&pinned).await.is_err());
    assert_eq!(f.storage.read(PDF).unwrap(), b"pdf");
}

#[tokio::test]
async fn only_a_bound_local_page_can_request_removal() {
    let f = Fixture::new().await;
    let state = &f.page.state;
    let params = json!({"files":[item("missing.bin",b"missing")]});
    assert_eq!(f.direct(&params).await.unwrap(), json!({"removed":0}));
    for session in [
        WsSession::new(state.clone(), Some(f.caller.clone())),
        WsSession::new_wrapper(state.clone(), Some(f.caller.clone())),
        WsSession::new_trusted(state.clone(), Some(f.caller.clone())),
    ] {
        assert!(f
            .registry
            .dispatch(&session, REMOVE, &params, 1)
            .await
            .is_err());
    }
    assert!(f
        .registry
        .dispatch(&f.page, REMOVE, &params, WRAPPER_ID_BASE)
        .await
        .is_err());
    let rebound = json!({"address":f.caller, "cmd":REMOVE, "params":params});
    assert!(f
        .registry
        .dispatch(&f.page, "as", &rebound, WRAPPER_ID_BASE)
        .await
        .is_err());
    state.set_ui_loopback(false).await;
    assert!(f.direct(&params).await.is_err());
    state.set_ui_loopback(true).await;
    state.config_set("ui_restrict", json!(true)).await;
    assert!(f.direct(&params).await.is_err());
}
