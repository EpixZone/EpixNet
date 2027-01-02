//! Resumable optional uploads. Each request is an ordinary owner write.
//! No CORS grants, filesystem paths, or connection IDs confer authority.
use super::{
    b64_decode,
    file_join::{lower_hex, passive_path, public_path},
    require_file_permission, WsCommand, WsSession,
};
use crate::state::file_upload::{Operation, Upload};
use async_trait::async_trait;
use serde_json::Value;

pub(super) struct FileUpload;
pub(super) const COMMAND: &str = "fileUpload";
pub(super) const MAX_EXACT_SIZE: u64 = (1 << 53) - 1;
const WINDOW: u64 = 2 * 1024 * 1024;
const INVALID: &str = "Invalid fileUpload request";

// Existing Xites can keep their media directory (for example video/).
// Inside the reserved data tree only the public namespace is eligible.
pub(super) fn destination(path: &str) -> bool {
    let Some((folder, _)) = path.split_once('/') else {
        return false;
    };
    if crate::page_path::same_name(folder, "data") {
        return public_path(path);
    }
    !folder.starts_with("cors-") && !folder.starts_with("merged-") && passive_path(path)
}

fn operation(input: &Value) -> Result<Operation, String> {
    let offset = || input["offset"].as_u64().ok_or(INVALID);
    Ok(match input["action"].as_str() {
        Some("begin") => {
            let size = input["size"]
                .as_u64()
                .filter(|n| (1..=MAX_EXACT_SIZE).contains(n))
                .ok_or(INVALID)?;
            let metadata = input
                .get("metadata")
                .map_or(Some(""), Value::as_str)
                .filter(|text| text.len() <= 512 * 1024)
                .ok_or(INVALID)?;
            Operation::Begin {
                size,
                metadata: metadata.into(),
            }
        }
        Some("append") => {
            let bytes = input["content_base64"]
                .as_str()
                .filter(|s| s.len() <= 4 * WINDOW.div_ceil(3) as usize)
                .and_then(b64_decode)
                .filter(|b| !b.is_empty() && b.len() <= WINDOW as usize)
                .ok_or(INVALID)?;
            Operation::Append {
                offset: offset()?,
                bytes,
            }
        }
        Some("read") => {
            let length = input["length"]
                .as_u64()
                .filter(|n| (1..=WINDOW).contains(n))
                .ok_or(INVALID)?;
            Operation::Read {
                offset: offset()?,
                length,
            }
        }
        Some("finish") => {
            let hash = input["sha512"]
                .as_str()
                .filter(|s| lower_hex(s, 64))
                .ok_or(INVALID)?;
            Operation::Finish(hash.to_owned())
        }
        Some("cancel") => Operation::Cancel,
        _ => return Err(INVALID.into()),
    })
}

#[async_trait]
impl WsCommand for FileUpload {
    fn name(&self) -> &'static str {
        COMMAND
    }

    async fn handle(&self, s: &WsSession, input: &Value) -> Result<Value, String> {
        let route = input["inner_path"].as_str().ok_or(INVALID)?;
        if route.len() > 4096
            || route.starts_with("cors-")
            || crate::page_path::canonical(route)? != route
        {
            return Err(INVALID.into());
        }
        let id = input["upload_id"]
            .as_str()
            .filter(|s| lower_hex(s, 32))
            .ok_or(INVALID)?;
        let (target, path, caller) = s.resolve_write_target(route).await?;
        if !destination(&path) || !s.state.xite_owned(&target).await {
            return Err(INVALID.into());
        }
        require_file_permission(s, &target, &path, &caller).await?;
        let upload = Upload {
            target,
            path,
            caller,
            id: id.to_owned(),
        };
        s.state.file_upload(upload, operation(input)?).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        command::{b64_encode, CommandRegistry},
        state::AppState,
    };
    use epix_xite::XiteStorage;
    use serde_json::json;

    #[test]
    fn ordinary_xites_can_use_their_own_media_directory() {
        assert!(destination("video/example.m4v"));
        assert!(destination("media/sets/one.flac"));
        for path in [
            "DATA/users/x/data.bin",
            "data/objects/t.bin",
            "data/other.bin",
            "merged-Files/x/asset.mp4",
            "cors-site/file.jpg",
            "media/.git/blob.bin",
            "file.zip",
            "video/page.js",
            "data/public/content.json",
        ] {
            assert!(!destination(path), "{path}");
        }
    }

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const PATH: &str = "data/public/Films/scene.mp4";
    struct Client {
        page: WsSession,
        commands: CommandRegistry,
    }

    impl Client {
        fn new(state: std::sync::Arc<AppState>, address: &str) -> Self {
            Self {
                page: WsSession::new_wrapper(state, Some(address.into())),
                commands: CommandRegistry::with_defaults(),
            }
        }
        async fn send(&self, mut input: Value) -> Result<Value, String> {
            if input.get("upload_id").is_none() {
                input["upload_id"] = json!(ID);
            }
            if input.get("inner_path").is_none() {
                input["inner_path"] = json!(PATH);
            }
            self.commands.dispatch(&self.page, COMMAND, &input, 1).await
        }
    }

    async fn owner(dir: &tempfile::TempDir) -> (Client, String, String) {
        let state = AppState::with_data_dir("test", dir.path());
        let (site, key) = state.create_xite().await.unwrap();
        let mut root = state.content(&site).await.unwrap();
        root["optional"] = json!("^data/public/.*");
        root["merged_type"] = json!("Files");
        state
            .write_file(&site, "content.json", &serde_json::to_vec(&root).unwrap())
            .await
            .unwrap();
        state.sign_xite(&site, &key).await.unwrap();
        state.persist_xites().await;
        state.save_user().await;
        (Client::new(state, &site), site, key)
    }

    #[tokio::test]
    async fn resume_after_restart_retries_finish_and_reads_signed_tail() {
        let dir = tempfile::tempdir().unwrap();
        let (client, site, key) = owner(&dir).await;
        let begin = json!({"action":"begin","size":8,"metadata":"sealed"});
        assert_eq!(client.send(begin.clone()).await.unwrap()["offset"], 0);
        let first = json!({"action":"append","offset":0,"content_base64":b64_encode(b"1234")});
        assert_eq!(client.send(first.clone()).await.unwrap()["offset"], 4);
        assert!(client.send(first).await.is_err());
        let finish = json!({"action":"finish","sha512":XiteStorage::hash_bytes(b"12345678")});
        assert!(client.send(finish.clone()).await.is_err());
        assert!(client.page.state.read_file(&site, PATH).await.is_none());
        drop(client);

        let state = AppState::with_data_dir("test", dir.path());
        assert_eq!(state.restore_xites().await, 1);
        let resumed = Client::new(state.clone(), &site);
        let reply = resumed
            .send(json!({"action":"begin","size":8,"metadata":"discarded"}))
            .await
            .unwrap();
        assert_eq!(reply, json!({"offset":4,"metadata":"sealed","size":8}));
        let read = json!({"action":"read","offset":1,"length":3});
        assert_eq!(
            resumed.send(read.clone()).await.unwrap()["content_base64"],
            b64_encode(b"234")
        );
        resumed
            .send(json!({"action":"append","offset":4,"content_base64":b64_encode(b"5678")}))
            .await
            .unwrap();
        assert!(resumed
            .send(json!({"action":"finish","sha512":"a".repeat(64)}))
            .await
            .is_err());
        assert!(state.read_file(&site, PATH).await.is_none());
        let end = resumed.send(finish.clone()).await.unwrap();
        assert_eq!(end["size"], 8);
        assert_eq!(end["sha512"], finish["sha512"]);
        assert_eq!(resumed.send(finish.clone()).await.unwrap(), end);
        assert_eq!(
            resumed.send(begin.clone()).await.unwrap()["sha512"],
            finish["sha512"]
        );
        state.sign_xite(&site, &key).await.unwrap();
        for _ in 0..2 {
            assert_eq!(
                resumed.send(json!({"action":"cancel"})).await.unwrap(),
                "ok"
            );
        }
        assert!(resumed.send(read).await.is_err());
        assert!(resumed.send(begin).await.is_err());
        let range = json!({"inner_path":PATH,"sha512":finish["sha512"],"offset":5,"length":3});
        let tail = resumed
            .commands
            .dispatch(&resumed.page, "fileReadRange", &range, 2)
            .await
            .unwrap();
        assert_eq!(tail, b64_encode(b"678"));
    }

    #[tokio::test]
    async fn large_sessions_do_not_preallocate_or_transfer_between_xites() {
        let dir = tempfile::tempdir().unwrap();
        let (client, site, _) = owner(&dir).await;
        let size = 5_u64 << 40;
        let begin = json!({"action":"begin","size":size});
        assert_eq!(client.send(begin.clone()).await.unwrap()["size"], size);
        let state = &client.page.state;
        let (manager, _) = state.create_xite().await.unwrap();
        let merger = Client::new(state.clone(), &manager);
        let path = format!("merged-Files/{site}/{PATH}");
        let start = json!({"inner_path":path,"action":"begin","size":size});
        assert!(merger.send(start.clone()).await.is_err());
        state.add_permission(&manager, "Merger:Files").await;
        let write = json!({"action":"append","offset":0,"content_base64":b64_encode(b"abc")});
        client.send(write.clone()).await.unwrap();
        assert_eq!(merger.send(start).await.unwrap()["offset"], 0);
        for input in [
            json!({"action":"read","offset":u64::MAX,"length":2}),
            json!({"action":"read","offset":0,"length":4}),
            json!({"action":"read","offset":0,"length":WINDOW+1}),
            json!({"action":"read","offset":0,"length":3,"inner_path":"data/public/other.bin"}),
            json!({"action":"read","offset":0,"length":3,"upload_id":"a".repeat(32)}),
            json!({"action":"begin","size":3,"inner_path":"data/public/active.js"}),
            json!({"action":"begin","size":3,"inner_path":format!("cors-{site}/{PATH}")}),
            json!({"action":"begin","size":3,"inner_path":"data/public/../private/a.bin"}),
            json!({"action":"begin","size":3,"inner_path":"data/public/other/content.json"}),
            json!({"action":"begin","size":1_u64<<53}),
            json!({"action":"begin","size":0}),
            json!({"action":"append","offset":3,"content_base64":"???"}),
        ] {
            assert!(client.send(input.clone()).await.is_err(), "{input}");
        }
        assert_eq!(client.send(begin).await.unwrap()["offset"], 3);
        state.set_owned(&site, false).await;
        assert!(client
            .send(json!({"action":"read","offset":0,"length":3}))
            .await
            .is_err());
    }
}
