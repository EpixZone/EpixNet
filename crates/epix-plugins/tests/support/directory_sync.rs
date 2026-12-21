//! Selective directory peer for the real three-node mail fixture. Copy one
//! signed folder at a time and require the receiving node to verify it.
use super::{AppState, Device, Hub, XiteStorage};
use epix_ui::state::ContentSyncer;
use serde_json::Value;
use std::sync::{Arc, Mutex, Weak};

pub(super) struct DirectorySync {
    source: XiteStorage,
    destination: XiteStorage,
    state: Weak<AppState>,
    name: String,
    queries: Mutex<Vec<String>>,
}

impl DirectorySync {
    pub(super) fn new(source: &Device, destination: &Device) -> Self {
        Self {
            source: source.directory_files.clone(),
            destination: destination.directory_files.clone(),
            state: Arc::downgrade(&destination.state),
            name: source.xid.clone(),
            queries: Mutex::default(),
        }
    }

    pub(super) fn assert_sender_lookups(&self, receiver: &Device, expected: usize) {
        let calls = self.queries.lock().unwrap();
        assert_eq!(
            calls.iter().filter(|name| **name == self.name).count(),
            expected,
            "directory lookups for {} on {}: {calls:?}",
            self.name,
            receiver.xid,
        );
        assert!(calls
            .iter()
            .all(|name| *name == self.name || *name == receiver.xid));
    }

    pub(super) async fn copy_signed_folder(&self, directory: &str) {
        let prefix = format!("data/users/{}", self.name);
        let manifest = format!("{prefix}/content.json");
        let signed = self.source.read(&manifest).unwrap();
        let content: Value = serde_json::from_slice(&signed).unwrap();
        let files = content["files"].as_object().unwrap();
        for file in files.keys() {
            assert!(epix_content::xid::bundle_filename(file));
            let path = format!("{prefix}/{file}");
            self.destination
                .write(&path, &self.source.read(&path).unwrap())
                .unwrap();
        }
        self.destination.write(&manifest, &signed).unwrap();
        // This fixture copies directly, outside the normal EDX ingest path.
        // Install the verified snapshot before asking the recipient to read.
        let state = self.state.upgrade().unwrap();
        state.rebuild_xite_db_reverify(directory).await;
        assert_eq!(
            state.xid_bundle_files(directory, &self.name).await.len(),
            files.len()
        );
    }
}

#[async_trait::async_trait]
impl ContentSyncer for DirectorySync {
    async fn sync_user_content(&self, _: &str) -> (u64, Vec<String>) {
        panic!("a private message should not need a directory scan");
    }

    async fn sync_xid_names(&self, directory: &str, names: &[String]) -> Result<(), String> {
        self.queries.lock().unwrap().extend_from_slice(names);
        if names.contains(&self.name) {
            self.copy_signed_folder(directory).await;
        }
        Ok(())
    }
}

pub(super) async fn check_pending_action(hub: &Hub, bob: &Device, peer: &DirectorySync) -> bool {
    let rows = bob.state.identity_config_rows().await;
    let Some(action) = rows
        .iter()
        .flat_map(|r| {
            r["status"]["Channels"]["actions"]
                .as_array()
                .into_iter()
                .flatten()
        })
        .find(|a| a["cmd"] == "channelVerifySender")
    else {
        return false;
    };
    assert_eq!(action["params"][0]["sender"], peer.name);
    assert_eq!(action["params"][0]["auth_address"], bob.auth);
    assert_eq!(action["params"][0]["channel"], hub.address);
    assert!(bob.messages().await.is_empty());
    assert!(bob
        .registry
        .dispatch(&bob.session, "channelVerifySender", &action["params"], 2)
        .await
        .is_err());
    peer.assert_sender_lookups(bob, 0);

    let operator = epix_ui::WsSession::new_trusted(bob.state.clone(), None);
    bob.registry
        .dispatch(&operator, "channelVerifySender", &action["params"], 3)
        .await
        .unwrap();
    peer.assert_sender_lookups(bob, 1);
    true
}
