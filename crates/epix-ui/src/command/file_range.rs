//! Exact byte windows of verified optional files. The path, permissions and
//! signed object are checked again after the transfer, before returning bytes.
use super::{b64_encode, now_secs, WsCommand, WsSession};
use crate::state::EdxObjectRef;
use async_trait::async_trait;
use epix_blob::ObjId;
use serde::Deserialize;
use serde_json::Value;
use std::ops::Range;

pub(super) struct FileReadRange;
const MAX_LENGTH: u64 = 1024 * 1024;
const INVALID: &str = "Invalid fileReadRange request";
const CHANGED: &str = "Signed file revision changed";
const UNAVAILABLE: &str = "Verified file range unavailable";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    inner_path: &'a str,
    offset: u64,
    length: u64,
    sha512: &'a str,
    #[serde(default)]
    local_only: bool,
    #[serde(default)]
    mirror: bool,
}

#[derive(PartialEq, Eq)]
struct Target {
    address: String,
    path: String,
    size: u64,
    object: Option<ObjId>,
}

impl<'a> Request<'a> {
    fn parse(params: &'a Value) -> Result<Self, String> {
        let req = Self::deserialize(params).map_err(|_| INVALID)?;
        if !params.is_object()
            || !(1..=MAX_LENGTH).contains(&req.length)
            || req.offset.checked_add(req.length).is_none()
            || req.sha512.len() != 64
            || !req
                .sha512
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || req.inner_path.len() > 4096
            || !epix_content::verify::is_valid_relative_path(req.inner_path)
        {
            return Err(INVALID.into());
        }
        Ok(req)
    }

    fn range(&self) -> Range<u64> {
        self.offset..self.offset + self.length
    }

    async fn authorize(&self, s: &WsSession) -> Result<Target, String> {
        // Never let a Cors grant borrow the target's own merger permissions.
        let (address, path) = s.cors_target(self.inner_path).await?;
        let (address, path) = if let Some(merged) = s.state.resolve_merged(&address, &path).await? {
            if self.inner_path.starts_with("cors-") {
                return Err(INVALID.into());
            }
            merged
        } else {
            (address, path)
        };
        if path.starts_with("cors-")
            || path.starts_with("merged-")
            || epix_content::verify::is_vcs_control_path(&path)
            || s.state.siteblock_reason(&address).await.is_some()
        {
            return Err(UNAVAILABLE.into());
        }
        let Some((entry, _, true)) = s.state.declared_entry(&address, &path).await else {
            return Err("File has no signed optional declaration".into());
        };
        if entry.get("sha512").and_then(Value::as_str) != Some(self.sha512) {
            return Err(CHANGED.into());
        }
        let size = entry
            .get("size")
            .and_then(epix_content::verify::exact_nonnegative_size)
            .ok_or(UNAVAILABLE)? as u64;
        if self.range().end > size {
            return Err(INVALID.into());
        }
        let object = entry
            .get("b3")
            .map(|v| v.as_str().and_then(ObjId::from_hex).ok_or(UNAVAILABLE))
            .transpose()?;
        Ok(Target {
            address,
            path,
            size,
            object,
        })
    }
}

impl Target {
    async fn local(&self, s: &WsSession, req: &Request<'_>) -> Result<Option<Vec<u8>>, String> {
        let storage = s
            .state
            .xite_storage(&self.address)
            .await
            .ok_or(UNAVAILABLE)?;
        let store = s.state.edx_store().await;
        let object = self.object;
        let size = self.size;
        let path = self.path.clone();
        let hash = req.sha512.to_owned();
        let range = req.range();
        tokio::task::spawn_blocking(move || {
            if let (Some(store), Some(id)) = (store, object) {
                match store.read_verified_range(id, size, range.clone(), now_secs() as u64) {
                    Ok(bytes) => return Ok(Some(bytes)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(UNAVAILABLE),
                }
            }
            // The storage reader rejects partial mirrors on the opened
            // descriptor and checks the signed SHA-512 of any local file.
            storage
                .read_verified_range(&path, size, &hash, range)
                .map_err(|_| CHANGED)
        })
        .await
        .map_err(|_| UNAVAILABLE)?
        .map_err(str::to_owned)
    }

    async fn fetch(&self, s: &WsSession, req: &Request<'_>) -> Result<Vec<u8>, String> {
        let id = self.object.ok_or(UNAVAILABLE)?;
        if !s.state.is_serving(&self.address).await || (!s.trusted && s.state.ui_restrict().await) {
            return Err(UNAVAILABLE.into());
        }
        if !s.state.optional_fetch_allowed(&self.address).await {
            let asker = s.state.dialog_conn(s.id);
            s.state.prompt_optional_access(
                &self.address,
                &self.path,
                self.size as i64,
                asker,
                false,
            );
            return Err(s.state.optional_downloads_off(&self.address, asker).await);
        }
        let object = EdxObjectRef {
            id,
            size: self.size,
        };
        s.state
            .edx_fetch_exact_range(&self.address, &self.path, object, req.range())
            .await
            .map_err(|_| UNAVAILABLE.into())
    }
}

#[async_trait]
impl WsCommand for FileReadRange {
    fn name(&self) -> &'static str {
        "fileReadRange"
    }

    async fn handle(&self, s: &WsSession, params: &Value) -> Result<Value, String> {
        let req = Request::parse(params)?;
        let target = req.authorize(s).await?;
        let local = target.local(s, &req).await?;
        let cached = local.is_some();
        let bytes = match local {
            Some(bytes) => bytes,
            None if req.local_only => return Ok(Value::Null),
            None => {
                if req.authorize(s).await? != target {
                    return Err(CHANGED.into());
                }
                target.fetch(s, &req).await?
            }
        };
        if bytes.len() as u64 != req.length || req.authorize(s).await? != target {
            return Err(CHANGED.into());
        }
        if req.mirror && !req.local_only {
            if !s.trusted && s.state.ui_restrict().await {
                return Err(UNAVAILABLE.into());
            }
            if let Some(id) = target.object {
                let object = EdxObjectRef {
                    id,
                    size: target.size,
                };
                s.state
                    .mirror_verified_range(
                        &target.address,
                        &target.path,
                        req.sha512,
                        object,
                        req.offset,
                        &bytes,
                    )
                    .await?;
            }
            if req.authorize(s).await? != target {
                return Err(CHANGED.into());
            }
        }
        if let (true, Some(id)) = (cached, target.object) {
            let object = EdxObjectRef {
                id,
                size: target.size,
            };
            s.state
                .edx_note_cached_range(&target.address, &target.path, object, req.range())
                .await;
        }
        Ok(Value::String(b64_encode(&bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AppState, CommandRegistry, XiteEntry};
    use epix_xite::XiteStorage;
    use serde_json::json;

    fn request(path: &str) -> Value {
        json!({
            "inner_path": path, "offset": 1, "length": 3,
            "sha512": XiteStorage::hash_bytes(b"sample"), "local_only": true
        })
    }

    #[test]
    fn rejects_unbounded_or_ambiguous_requests_before_io() {
        let mut values = request("item.bin");
        values["length"] = json!(MAX_LENGTH);
        assert!(Request::parse(&values).is_ok());
        for (key, value) in [
            ("length", json!(0)),
            ("length", json!(MAX_LENGTH + 1)),
            ("offset", json!(u64::MAX)),
            ("offset", json!(-1)),
            ("inner_path", json!("../item.bin")),
            ("sha512", json!("invalid")),
            ("local_only", Value::Null),
            ("mirror", json!("false")),
        ] {
            let mut invalid = request("item.bin");
            invalid[key] = value;
            assert!(Request::parse(&invalid).is_err(), "{key}");
        }
    }

    #[tokio::test]
    async fn signed_local_ranges_require_direct_access_and_reject_changed_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let storage = XiteStorage::new(dir.path().join("target"));
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let entry = json!({ "size": 6, "sha512": XiteStorage::hash_bytes(b"sample") });
        let mut root = json!({
            "address": address, "modified": 1.0, "merged_type": "Media",
            "files": { "required.bin": entry },
            "files_optional": { "item.bin": entry, "missing.bin": entry },
        });
        epix_content::sign(&mut root, &key).unwrap();
        storage
            .write("content.json", &serde_json::to_vec(&root).unwrap())
            .unwrap();
        storage.write("item.bin", b"sample").unwrap();
        storage.write("required.bin", b"sample").unwrap();
        let state = AppState::new("test");
        state
            .add_xite(
                &address,
                XiteEntry {
                    storage: storage.clone(),
                    content: Some(root),
                },
            )
            .await;
        state.set_download_optional(&address, false, false).await;
        let registry = CommandRegistry::with_defaults();
        let session = WsSession::new(state.clone(), Some(address.clone()));
        let cmd = "fileReadRange";
        let params = request("item.bin");
        let expected = Value::String(b64_encode(b"amp"));
        assert_eq!(
            registry.dispatch(&session, cmd, &params, 1).await.unwrap(),
            expected
        );
        let missing = registry
            .dispatch(&session, cmd, &request("missing.bin"), 2)
            .await
            .unwrap();
        assert!(missing.is_null());
        assert!(registry
            .dispatch(&session, cmd, &request("required.bin"), 3)
            .await
            .is_err());
        let mut stale = params.clone();
        stale["sha512"] = json!("aa".repeat(32));
        assert!(registry.dispatch(&session, cmd, &stale, 4).await.is_err());
        let mut past_end = params.clone();
        past_end["offset"] = json!(4);
        assert!(registry
            .dispatch(&session, cmd, &past_end, 5)
            .await
            .is_err());

        let caller = "1Caller";
        state
            .add_xite(
                caller,
                XiteEntry {
                    storage: XiteStorage::new(dir.path().join("caller")),
                    content: None,
                },
            )
            .await;
        let other = WsSession::new(state.clone(), Some(caller.into()));
        for (prefix, grant) in [
            (format!("cors-{address}"), format!("Cors:{address}")),
            (format!("merged-Media/{address}"), "Merger:Media".into()),
        ] {
            let routed = request(&format!("{prefix}/item.bin"));
            assert!(registry.dispatch(&other, cmd, &routed, 6).await.is_err());
            state.add_permission(caller, &grant).await;
            assert_eq!(
                registry.dispatch(&other, cmd, &routed, 7).await.unwrap(),
                expected
            );
        }
        // Replacing even a byte outside the selected range invalidates a
        // raw local file. The returned interval alone cannot prove its hash.
        storage.write("item.bin", b"samplX").unwrap();
        assert!(registry.dispatch(&session, cmd, &params, 8).await.is_err());
    }
}
