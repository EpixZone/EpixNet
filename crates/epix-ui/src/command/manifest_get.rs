//! Read the exact local UTF-8 text of a previously accepted manifest.
//! A distinct command lets callers fail closed on older nodes where an
//! unrecognized flag on fileGet would quietly return an unsigned draft.
use super::{WsCommand, WsSession};
use async_trait::async_trait;
use epix_content::verify;
use serde::Deserialize;
use serde_json::Value;

pub(super) struct ManifestGetVerified;

const INVALID: &str = "Invalid manifestGetVerified request";
const UNAVAILABLE: &str = "Verified manifest unavailable";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    inner_path: &'a str,
    max_bytes: u64,
}

impl Request<'_> {
    async fn target(&self, session: &WsSession) -> Result<(String, String), String> {
        // Bind reads to the same concrete merged address on both checks.
        // An alias can be rebound while a grant remains active.
        if self.inner_path.starts_with("merged-")
            && !self
                .inner_path
                .split('/')
                .nth(1)
                .is_some_and(epix_crypt::is_xite_address)
        {
            return Err(INVALID.into());
        }
        let (address, path) = session.cors_target(self.inner_path).await?;
        // A Cors grant cannot borrow the other Xite's merger permissions.
        let (address, path) = if self.inner_path.starts_with("cors-") {
            (address, path)
        } else {
            session
                .state
                .resolve_merged(&address, &path)
                .await?
                .unwrap_or((address, path))
        };
        if path.starts_with("cors-")
            || path.starts_with("merged-")
            || (path != "content.json" && !verify::is_child_manifest_path(&path))
            || verify::is_vcs_control_path(&path)
        {
            return Err(INVALID.into());
        }
        if session.state.siteblock_reason(&address).await.is_some()
            || !session.state.serves_user_manifest(&address, &path).await
        {
            return Err(UNAVAILABLE.into());
        }
        Ok((address, path))
    }
}

#[async_trait]
impl WsCommand for ManifestGetVerified {
    fn name(&self) -> &'static str {
        "manifestGetVerified"
    }

    async fn handle(&self, session: &WsSession, params: &Value) -> Result<Value, String> {
        let request = Request::deserialize(params).map_err(|_| INVALID)?;
        if !params.is_object()
            || !(1..=epix_edx::fetch::MAX_SIGNED_BYTES as u64).contains(&request.max_bytes)
            || request.inner_path.len() > 4096
            || !verify::is_valid_relative_path(request.inner_path)
        {
            return Err(INVALID.into());
        }
        let target = request.target(session).await?;
        let text = session
            .state
            .local_verified_manifest(&target.0, &target.1, request.max_bytes)
            .await
            .map_err(|_| UNAVAILABLE)?;
        if request.target(session).await? != target {
            return Err(UNAVAILABLE.into());
        }
        Ok(text.map_or(Value::Null, Value::String))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AppState, CommandRegistry, XiteEntry};
    use epix_xite::XiteStorage;
    use serde_json::json;

    const COMMAND: &str = "manifestGetVerified";
    const ROOT: &str = "content.json";

    fn request(path: &str) -> Value {
        json!({ "inner_path": path, "max_bytes": 1024 * 1024 })
    }

    #[tokio::test]
    async fn reads_fresh_owned_hybrid_root_and_rejects_managed_drafts() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        let (address, key) = state.create_xite().await.unwrap();
        let registry = CommandRegistry::with_defaults();
        assert!(registry.has(COMMAND));
        let page = WsSession::new(state.clone(), Some(address.clone()));
        let bytes = state.read_xite_file(&address, ROOT).await.unwrap();
        let text = registry
            .dispatch(&page, COMMAND, &request(ROOT), 1)
            .await
            .unwrap();
        assert_eq!(text.as_str().unwrap().as_bytes(), bytes);
        let mut draft: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(draft["epix_publisher"].is_object());
        draft["settings"] = json!({ "checkpoint": 9 });
        state
            .write_file(&address, ROOT, &serde_json::to_vec(&draft).unwrap())
            .await
            .unwrap();
        assert!(registry
            .dispatch(&page, COMMAND, &request(ROOT), 2)
            .await
            .is_err());
        let signed = state.sign_xite(&address, &key).await.unwrap();
        let text = registry
            .dispatch(&page, COMMAND, &request(ROOT), 3)
            .await
            .unwrap();
        assert_eq!(text.as_str().unwrap().as_bytes(), signed);
        assert_eq!(
            serde_json::from_str::<Value>(text.as_str().unwrap()).unwrap()["settings"],
            draft["settings"]
        );
        for invalid in [
            json!([ROOT, 1024]),
            json!({ "inner_path": ROOT }),
            json!({ "inner_path": ROOT, "max_bytes": 0 }),
            json!({ "inner_path": ROOT, "max_bytes": signed.len() - 1 }),
            json!({ "inner_path": ROOT, "max_bytes": epix_edx::fetch::MAX_SIGNED_BYTES + 1 }),
            json!({ "inner_path": ROOT, "max_bytes": 10000, "required": true }),
            request("index.html"),
            request("../content.json"),
            request(".git/content.json"),
            request("merged-Directory/example.epix/content.json"),
        ] {
            assert!(
                registry
                    .dispatch(&page, COMMAND, &invalid, 4)
                    .await
                    .is_err(),
                "{invalid}"
            );
        }
    }

    #[tokio::test]
    async fn cross_site_read_needs_the_matching_grant_and_an_accepted_parent() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        let signer = state.test_link_identity("manifestreader").await;
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let storage = XiteStorage::new(dir.path().join("data").join(&address));
        let rules = "data/users/content.json";
        let mut child = json!({
            "address": address, "inner_path": rules, "modified": 1.0,
            "user_contents": { "permissions": {}, "cert_signers": { "xid.epix": ["chain"] } }
        });
        epix_content::sign(&mut child, &key).unwrap();
        storage
            .write(rules, &serde_json::to_vec(&child).unwrap())
            .unwrap();
        let mut root = json!({
            "address": address, "modified": 1.0, "merged_type": "Directory",
            "files": {}, "includes": { (rules): {} }
        });
        epix_content::sign(&mut root, &key).unwrap();
        storage
            .write(ROOT, &serde_json::to_vec(&root).unwrap())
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
        let (caller, _) = state.create_xite().await.unwrap();
        let page = WsSession::new(state.clone(), Some(caller.clone()));
        let registry = CommandRegistry::with_defaults();
        let merged = format!("merged-Directory/{address}");
        for (prefix, grant) in [
            (format!("cors-{address}"), format!("Cors:{address}")),
            (merged.clone(), "Merger:Directory".into()),
        ] {
            let params = request(&format!("{prefix}/{rules}"));
            assert!(registry.dispatch(&page, COMMAND, &params, 1).await.is_err());
            state.add_permission(&caller, &grant).await;
            let text = registry.dispatch(&page, COMMAND, &params, 2).await.unwrap();
            assert_eq!(
                text.as_str().unwrap().as_bytes(),
                storage.read(rules).unwrap()
            );
            let nested = request(&format!("{prefix}/{merged}/{ROOT}"));
            assert!(registry.dispatch(&page, COMMAND, &nested, 3).await.is_err());
            state.remove_permission(&caller, &grant).await;
            assert!(registry.dispatch(&page, COMMAND, &params, 4).await.is_err());
        }
        state.add_permission(&caller, "Merger:Directory").await;
        let folder = format!("{merged}/data/users/manifestreader.epix");
        let manifest = format!("{folder}/content.json");
        let params = request(&manifest);
        assert!(registry
            .dispatch(&page, COMMAND, &params, 5)
            .await
            .unwrap()
            .is_null());
        let write = json!([
            format!("{folder}/data.json"),
            super::super::b64_encode(b"{}")
        ]);
        registry
            .dispatch(&page, "fileWrite", &write, 6)
            .await
            .unwrap();
        registry
            .dispatch(&page, "siteSign", &json!({ "inner_path": manifest }), 7)
            .await
            .unwrap();
        let text = registry.dispatch(&page, COMMAND, &params, 8).await.unwrap();
        let signed: Value = serde_json::from_str(text.as_str().unwrap()).unwrap();
        assert!(signed["signs"][&signer].is_string());
        state.set_owned(&address, true).await;
        let owner = WsSession::new_trusted(state, Some(address));
        let local = request("data/users/manifestreader.epix/content.json");
        assert_eq!(
            registry.dispatch(&owner, COMMAND, &local, 9).await.unwrap(),
            text
        );
        storage.write(rules, b"{}").unwrap();
        assert!(registry
            .dispatch(&page, COMMAND, &params, 10)
            .await
            .is_err());
        let draft = "data/users/fresh.epix/content.json";
        storage.write(draft, b"{}").unwrap();
        assert!(registry
            .dispatch(&owner, COMMAND, &request(draft), 11)
            .await
            .is_err());
    }
}
