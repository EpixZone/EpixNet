//! The node-private data file is deliberately outside every signing tree.
//! Only acknowledged bytes can be read. Data is flushed before its checkpoint,
//! so a crash leaves at most one unacknowledged suffix to truncate on retry.
use super::{file_join::Draft, sidebar_details::disk_free_bytes, AppState};
use base64::{engine::general_purpose::STANDARD, Engine};
use epix_xite::{storage::VerifiedPart, XiteStorage};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

const MISSING: &str = "Upload unavailable. Select the file again to resume.";
const DISK: &str = "Could not persist the upload. Check free space and retry.";
const OCCUPIED: &str = "A file already exists at the upload destination";
const STALE: &str = "Upload changed. Check the current offset before retrying.";
const IDLE: u64 = 7 * 24 * 60 * 60;

pub(crate) struct Upload {
    pub target: String,
    pub caller: String,
    pub path: String,
    pub id: String,
}

pub(crate) enum Operation {
    Begin { size: u64, metadata: String },
    Append { offset: u64, bytes: Vec<u8> },
    Read { offset: u64, length: u64 },
    Finish(String),
    Cancel,
}

#[derive(Serialize, Deserialize)]
struct Checkpoint {
    size: u64,
    offset: u64,
    touched: u64,
    sha512: Option<String>,
}

struct Session {
    private: XiteStorage,
    directory: String,
    key: String,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn valid_key(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

// At startup no sessions are active. Limit work on the startup path, then
// revisit the specific directory whenever its owner starts a new upload.
pub(super) fn prune_startup(root: &std::path::Path) {
    let uploads = root.join("uploads");
    if !uploads.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(uploads) else {
        return;
    };
    for entry in entries.take(256).flatten() {
        let name = entry.file_name();
        let Some(site) = name.to_str().filter(|s| valid_key(s)) else {
            continue;
        };
        if entry.file_type().is_ok_and(|ty| ty.is_dir()) {
            let _ = prune(&XiteStorage::new(root), &format!("uploads/{site}"));
        }
    }
}

// The Xite mutation guard serializes expiry and writes for this directory.
fn prune(private: &XiteStorage, directory: &str) -> Result<(), String> {
    let dir = private.path(directory).map_err(|_| DISK)?;
    if !dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Ok(());
    }
    let mut keys = std::collections::HashSet::new();
    for entry in std::fs::read_dir(dir)
        .map_err(|_| DISK)?
        .take(1024)
        .flatten()
    {
        let name = entry.file_name();
        let Some((key, ext)) = name.to_str().and_then(|s| s.split_once('.')) else {
            continue;
        };
        if valid_key(key)
            && matches!(ext, "json" | "part" | "meta")
            && entry.file_type().is_ok_and(|ty| ty.is_file())
        {
            keys.insert(key.to_owned());
        }
    }
    let mut live = 0;
    for key in keys {
        let other = Session {
            key,
            directory: directory.into(),
            private: private.clone(),
        };
        match other.load() {
            // No checkpoint means the process stopped during begin or cancel.
            Ok(None) => other.clear()?,
            _ => live += 1,
        }
    }
    if live >= 128 {
        return Err("Clear a previous upload session before starting another".into());
    }
    Ok(())
}

impl AppState {
    pub(crate) async fn file_upload(&self, upload: Upload, op: Operation) -> Result<Value, String> {
        let Upload {
            target,
            caller,
            path,
            id,
        } = upload;
        let draft = self.lock_optional_draft(&target, &caller, &path).await?;
        let user = self.user.read().await;
        let auth = user.identity_for(&caller).map(|i| &i.auth_address);
        let binding = json!([user.master_address, auth, caller, draft.site, path, id]);
        drop(user);
        let session = Session {
            private: XiteStorage::new(self.data_dir().ok_or(MISSING)?),
            directory: format!("uploads/{}", XiteStorage::hash_bytes(draft.site.as_bytes())),
            key: XiteStorage::hash_bytes(binding.to_string().as_bytes()),
        };
        let site = draft.site.clone();
        let finishing = matches!(op, Operation::Finish(_));
        let declared = matches!(op, Operation::Begin { .. } | Operation::Finish(_))
            && self.file_join_declared(&site, &path);
        let response =
            tokio::task::spawn_blocking(move || session.apply(&draft, &path, declared, op))
                .await
                .map_err(|_| DISK)??;
        if finishing {
            self.bump_db_source_epoch(&site);
        }
        Ok(response)
    }
}

impl Session {
    fn name(&self, ext: &str) -> String {
        format!("{}/{}.{}", self.directory, self.key, ext)
    }

    fn clear(&self) -> Result<(), String> {
        // Invalidate the receipt before unlinking its data.
        for suffix in ["json", "part", "meta"] {
            self.private
                .delete_durable(&self.name(suffix))
                .map_err(|_| DISK)?;
        }
        Ok(())
    }

    fn load(&self) -> Result<Option<Checkpoint>, String> {
        let state = self.name("json");
        if self
            .private
            .regular_file_size(&state)
            .map_err(|_| DISK)?
            .is_none()
        {
            return Ok(None);
        }
        let data = self.private.read_bounded(&state, 1024).map_err(|_| DISK)?;
        let check: Checkpoint = serde_json::from_slice(&data).map_err(|_| STALE)?;
        if check.touched.saturating_add(IDLE) <= now() {
            self.clear()?;
            return Ok(None);
        }
        Ok(Some(check))
    }

    fn save(&self, check: &mut Checkpoint) -> Result<(), String> {
        check.touched = now();
        let bytes = serde_json::to_vec(check).map_err(|_| DISK)?;
        self.private
            .write_atomic_durable(&self.name("json"), &bytes)
            .map_err(|_| DISK.into())
    }

    fn begin(
        &self,
        storage: &XiteStorage,
        path: &str,
        declared: bool,
        size: u64,
        metadata: String,
    ) -> Result<Value, String> {
        let occupied = storage.exists(path);
        let mut check = match self.load()? {
            Some(check) if check.size != size => return Err(STALE.into()),
            Some(mut check) => {
                if check.offset > size
                    || self
                        .private
                        .regular_file_size(&self.name("part"))
                        .map_err(|_| DISK)?
                        .is_none_or(|n| n < check.offset)
                {
                    return Err(STALE.into());
                }
                // Installation can succeed just before a crash. Recover the
                // receipt before a client offers to start this upload over.
                if occupied && check.sha512.is_none() {
                    if check.offset != size {
                        return Err(OCCUPIED.into());
                    }
                    let part = self
                        .private
                        .hash_file(&self.name("part"))
                        .map_err(|_| DISK)?;
                    if part.0 != size || storage.hash_file(path).map_err(|_| DISK)? != part {
                        return Err(OCCUPIED.into());
                    }
                    check.sha512 = Some(part.1);
                }
                check
            }
            None => {
                if occupied || declared {
                    return Err(OCCUPIED.into());
                }
                prune(&self.private, &self.directory)?;
                self.private
                    .write_atomic_durable(&self.name("meta"), metadata.as_bytes())
                    .map_err(|_| DISK)?;
                self.private
                    .write_atomic_durable(&self.name("part"), &[])
                    .map_err(|_| DISK)?;
                Checkpoint {
                    size,
                    offset: 0,
                    touched: now(),
                    sha512: None,
                }
            }
        };
        let meta = self
            .private
            .read_bounded(&self.name("meta"), 512 * 1024)
            .map_err(|_| DISK)?;
        let metadata = String::from_utf8(meta).map_err(|_| STALE)?;
        self.save(&mut check)?;
        let mut response = json!({"size":size,"offset":check.offset,"metadata":metadata});
        if let Some(digest) = check.sha512 {
            response["sha512"] = json!(digest);
        }
        Ok(response)
    }

    fn apply(
        &self,
        draft: &Draft,
        path: &str,
        declared: bool,
        op: Operation,
    ) -> Result<Value, String> {
        match op {
            Operation::Cancel => {
                self.clear()?;
                return Ok(json!("ok"));
            }
            Operation::Begin { size, metadata } => {
                return self.begin(&draft.storage, path, declared, size, metadata)
            }
            _ => {}
        }
        let mut check = self.load()?.ok_or(MISSING)?;
        match op {
            Operation::Read { offset, length } => {
                if offset
                    .checked_add(length)
                    .is_none_or(|end| end > check.offset)
                {
                    return Err(STALE.into());
                }
                let bytes = self
                    .private
                    .read_range(&self.name("part"), offset, length as usize)
                    .map_err(|_| DISK)?;
                if bytes.len() as u64 != length {
                    return Err(STALE.into());
                }
                return Ok(json!({"content_base64":STANDARD.encode(&bytes)}));
            }
            Operation::Append { offset, bytes } => {
                let end = offset.checked_add(bytes.len() as u64).ok_or(STALE)?;
                if offset != check.offset || end > check.size || check.sha512.is_some() {
                    return Err(STALE.into());
                }
                if disk_free_bytes(self.private.root())
                    .is_some_and(|free| free < (16 << 20) + bytes.len() as u64)
                {
                    return Err(DISK.into());
                }
                self.private
                    .append_upload(&self.name("part"), offset, &bytes)
                    .map_err(|_| DISK)?;
                check.offset = end;
            }
            Operation::Finish(digest) => {
                if check.offset != check.size
                    || check.sha512.as_ref().is_some_and(|hash| hash != &digest)
                {
                    return Err(STALE.into());
                }
                let part = VerifiedPart {
                    path: self.name("part"),
                    size: check.size,
                    sha512: digest.clone(),
                };
                if draft.storage.exists(path) {
                    // A restart can land between installation and acknowledgement.
                    let expected = (check.size, digest.clone());
                    if self.private.hash_file(&part.path).map_err(|_| DISK)? != expected
                        || draft.storage.hash_file(path).map_err(|_| DISK)? != expected
                    {
                        return Err(OCCUPIED.into());
                    }
                } else {
                    if declared {
                        return Err(OCCUPIED.into());
                    }
                    draft
                        .storage
                        .install_upload(path, &self.private, part)
                        .map_err(|_| "Could not verify and install the complete upload")?;
                }
                check.sha512 = Some(digest);
            }
            _ => unreachable!(),
        }
        self.save(&mut check)?;
        Ok(json!({"size":check.size, "offset":check.offset, "sha512":check.sha512}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upload(root: &std::path::Path, id: &str) -> Session {
        Session {
            private: XiteStorage::new(root),
            directory: format!("uploads/{}", XiteStorage::hash_bytes(b"site")),
            key: XiteStorage::hash_bytes(id.as_bytes()),
        }
    }

    #[test]
    fn startup_removes_abandoned_bytes_and_keeps_resumable_sessions() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let active = upload(dir, "open");
        let expired = upload(dir, "expired");
        let canceled = upload(dir, "removed");
        let storage = XiteStorage::new(dir.join("site"));
        for session in [&active, &expired, &canceled] {
            session
                .begin(&storage, "video/a.mp4", false, 42, "sealed".into())
                .unwrap();
        }
        let mut old = expired.load().unwrap().unwrap();
        old.touched = now() - IDLE;
        expired
            .private
            .write_atomic_durable(&expired.name("json"), &serde_json::to_vec(&old).unwrap())
            .unwrap();
        canceled
            .private
            .delete_durable(&canceled.name("json"))
            .unwrap();
        prune_startup(dir);
        for ext in ["part", "meta", "json"] {
            assert!(active.private.exists(&active.name(ext)));
            assert!(!expired.private.exists(&expired.name(ext)));
            assert!(!canceled.private.exists(&canceled.name(ext)));
        }
    }

    #[test]
    fn interrupted_install_reconciles_only_matching_bytes() {
        let root = tempfile::tempdir().unwrap();
        let session = upload(root.path(), "finish");
        let storage = XiteStorage::new(root.path().join("site"));
        let path = "video/a.mp4";
        let start = || session.begin(&storage, path, false, 3, String::new());
        start().unwrap();
        let mut check = session.load().unwrap().unwrap();
        check.offset = 3;
        session.save(&mut check).unwrap();
        assert_eq!(start().unwrap_err(), STALE);
        session
            .private
            .append_upload(&session.name("part"), 0, b"abc")
            .unwrap();
        storage.write(path, b"xyz").unwrap();
        assert_eq!(start().unwrap_err(), OCCUPIED);
        storage.write(path, b"abc").unwrap();
        assert_eq!(start().unwrap()["sha512"], XiteStorage::hash_bytes(b"abc"));
        session.clear().unwrap();
        assert_eq!(storage.read(path).unwrap(), b"abc");
    }
}
