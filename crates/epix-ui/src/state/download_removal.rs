//! A page can request eviction of a verified download, never a general file delete.
use super::{AppState, ManagedXite, StoreActivationGuard, VerifiedDeclarationSection};
use epix_user::User;
use epix_xite::Hashfield;
use std::collections::HashMap;

const PROTECTED: &str = "Download unavailable or protected";
const CHANGED: &str = "Downloads changed. Try again.";

/// Bind the prompt to both Xite registrations, one signed revision, and
/// the exact subset of chunks present when the user saw the prompt.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PreviewDownloads {
    pub(crate) count: usize,
    caller: String,
    caller_generation: u64,
    address: String,
    generation: u64,
    epoch: u64,
    governing: String,
    files: Vec<(String, String)>,
    local: Vec<(usize, i64)>,
}

impl PreviewDownloads {
    pub(crate) fn bytes(&self) -> i64 {
        self.local.iter().map(|(_, size)| size).sum()
    }
}

impl AppState {
    // A person may have uploaded their own files to a Xite they don't own.
    fn check_download_owner(
        &self,
        user: &User,
        address: &str,
        target: &ManagedXite,
        governing: &str,
    ) -> Result<(), String> {
        let docs = self
            .verified_manifest_contents
            .read()
            .map_err(|_| PROTECTED)?;
        let docs = docs.get(address).ok_or(PROTECTED)?;
        let root = docs.get("content.json").ok_or(PROTECTED)?;
        let manifest = docs.get(governing).ok_or(PROTECTED)?;
        let local_signature = manifest["signs"]
            .as_object()
            .is_some_and(|signs| signs.keys().any(|key| user.privatekey_for(key).is_some()));
        if local_signature
            || user.xite_privatekey(address).is_some()
            || root["address"] != address
            || target.content.as_ref() != Some(root)
        {
            return Err(PROTECTED.into());
        }
        Ok(())
    }

    // Peers advertise a 16-bit prefix. Retain a removed prefix if another
    // downloaded path still uses it, including under a different manifest.
    pub(super) fn restore_matching_hashes(
        &self,
        address: &str,
        target: &mut ManagedXite,
        removed: &Hashfield,
    ) {
        let docs = self
            .verified_manifest_contents
            .read()
            .expect("verified_manifest_contents");
        let Some(docs) = docs.get(address) else {
            return;
        };
        let mut pending = removed.clone();
        let storage = &target.storage;
        let stats = &target.settings.cache.optional_stats;
        let field = &mut target.hashfield;
        for (manifest, content) in docs {
            if pending.is_empty() {
                break;
            }
            super::visit_manifest_entries(
                storage,
                docs.get("content.json"),
                manifest,
                content,
                "files_optional",
                |prefix, name, entry| {
                    let Some(digest) = entry["sha512"].as_str() else {
                        return;
                    };
                    if !pending.has_hash(digest) || field.has_hash(digest) {
                        return;
                    }
                    let Some(size) = epix_content::verify::exact_nonnegative_size(&entry["size"])
                    else {
                        return;
                    };
                    let path = format!("{prefix}{name}");
                    if super::optional_file_present(
                        storage,
                        stats.get(&path),
                        &path,
                        size,
                        entry.get("piecemap").is_some(),
                    ) {
                        field.add_hash(digest);
                        pending.remove_hash(digest);
                    }
                },
            );
        }
    }

    fn download_snapshot(
        &self,
        xites: &HashMap<String, ManagedXite>,
        user: &User,
        caller: &str,
        address: &str,
        files: &[(String, String)],
    ) -> Result<PreviewDownloads, String> {
        let reader = xites
            .get(caller)
            .filter(|x| x.settings.serving)
            .ok_or(PROTECTED)?;
        if caller != address
            && !reader
                .settings
                .permissions
                .contains(&format!("Cors:{address}"))
        {
            return Err(PROTECTED.into());
        }
        let target = xites.get(address).ok_or(PROTECTED)?;
        if target.settings.own || target.registered_address.as_deref() != Some(address) {
            return Err(PROTECTED.into());
        }
        let mut governing = None;
        let mut local = Vec::new();
        // One arbitrarily large signed object is verified with a streaming
        // hash. Keep the existing aggregate work bound for bulk cleanup.
        let mut remaining = if files.len() == 1 {
            i64::MAX
        } else {
            256 * 1024 * 1024
        };
        for (index, (path, digest)) in files.iter().enumerate() {
            let local_folder =
                crate::page_path::user_folder(path)
                    .flatten()
                    .is_some_and(|folder| {
                        user.privatekey_for(folder).is_some()
                            || user
                                .identities()
                                .iter()
                                .any(|id| id.xid().eq_ignore_ascii_case(folder))
                    });
            if local_folder
                || !epix_content::verify::is_valid_relative_path(path)
                || path
                    .rsplit('/')
                    .next()
                    .is_some_and(Self::names_root_manifest)
                || target.pinned.contains(path)
            {
                return Err(PROTECTED.into());
            }
            let declaration = self
                .verified_file_declaration(address, path, VerifiedDeclarationSection::File)
                .filter(|file| file.optional && file.entry["sha512"] == *digest)
                .ok_or(PROTECTED)?;
            if governing.get_or_insert_with(|| declaration.governing.clone())
                != &declaration.governing
            {
                return Err(PROTECTED.into());
            }
            let size = epix_content::verify::exact_nonnegative_size(&declaration.entry["size"])
                .filter(|size| *size <= remaining)
                .ok_or(PROTECTED)?;
            remaining -= size;
            if let Some(actual) = target
                .storage
                .regular_file_size(path)
                .map_err(|_| PROTECTED)?
            {
                if actual != size as u64 {
                    return Err(CHANGED.into());
                }
                local.push((index, size));
            }
        }
        let governing = governing.ok_or(PROTECTED)?;
        self.check_download_owner(user, address, target, &governing)?;
        Ok(PreviewDownloads {
            count: local.len(),
            caller: caller.to_owned(),
            caller_generation: reader.membership_generation,
            address: address.to_owned(),
            generation: target.membership_generation,
            epoch: self.verified_index_epoch(address),
            governing,
            files: files.to_vec(),
            local,
        })
    }

    pub(crate) async fn preview_downloads(
        &self,
        caller: &str,
        address: &str,
        files: &[(String, String)],
    ) -> Result<PreviewDownloads, String> {
        let _activation = self.activation_read_fresh().await;
        let _tree = self.tree_mutation_lock(address).lock_owned().await;
        let xites = self.xites.read().await;
        let user = self.user.try_read().map_err(|_| PROTECTED)?;
        self.download_snapshot(&xites, &user, caller, address, files)
    }

    pub(crate) async fn remove_preview_downloads(
        &self,
        approved: &PreviewDownloads,
    ) -> Result<usize, String> {
        let authority = self
            .verified_signed_manifest_authority(&approved.address, &approved.governing)
            .await?;
        if authority.canonical != approved.address {
            return Err(CHANGED.into());
        }
        let activation = self.activation_read_fresh().await;
        let manifest = self
            .acquire_manifest_mutex(&approved.address, &approved.governing)
            .await?;
        let tree = self
            .tree_mutation_lock(&approved.address)
            .lock_owned()
            .await;
        let store = self.edx_store().await;
        let state = self.owned_state();
        let approved = approved.clone();
        // Keep the guards and Store settlement alive if the page disconnects.
        tokio::spawn(async move {
            let worker = state.clone();
            let (settlements, result) = tokio::task::spawn_blocking(move || {
                let _locks = (manifest, tree);
                let address = &approved.address;
                let storage = &authority.storage;
                let recheck = |xites: &HashMap<String, ManagedXite>, user: &User| {
                    let current = worker.download_snapshot(
                        xites,
                        user,
                        &approved.caller,
                        address,
                        &approved.files,
                    )?;
                    if current != approved || xites[address].storage.root() != storage.root() {
                        return Err(CHANGED.to_string());
                    }
                    Ok(())
                };
                {
                    let xites = worker.xites.blocking_read();
                    let user = worker.user.try_read().map_err(|_| PROTECTED)?;
                    recheck(&xites, &user)?;
                }
                // Reverify the complete set before unlinking anything. A same-size
                // edit is a local draft, even on a Xite owned by someone else.
                worker.verify_signed_manifest_authority_locked(&authority)?;
                for &(index, size) in &approved.local {
                    let (path, digest) = &approved.files[index];
                    let (actual, hash) = storage.hash_file(path).map_err(|_| CHANGED)?;
                    if actual != size as u64 || hash != *digest {
                        return Err(CHANGED.to_string());
                    }
                }
                let mut xites = worker.xites.blocking_write();
                let user = worker.user.try_read().map_err(|_| PROTECTED)?;
                recheck(&xites, &user)?;
                let target = xites.get_mut(address).ok_or(CHANGED)?;
                let mut removed = Hashfield::new();
                let mut settlements = Vec::new();
                let result = approved.local.iter().try_for_each(|&(index, size)| {
                    let (path, digest) = &approved.files[index];
                    worker.delete_optional_locked(
                        store.clone(),
                        address,
                        storage,
                        &approved.governing,
                        path,
                        &mut settlements,
                    )?;
                    Self::forget_optional_download(target, path, size);
                    if target.hashfield.remove_hash(digest) {
                        removed.add_hash(digest);
                    }
                    Ok::<_, String>(())
                });
                if !removed.is_empty() {
                    worker.restore_matching_hashes(address, target, &removed);
                }
                Ok((settlements, result.map(|()| approved.count)))
            })
            .await
            .map_err(|error| error.to_string())??;
            state
                .settle_local_store_mutations(settlements, StoreActivationGuard::Read(activation))
                .await?;
            result
        })
        .await
        .map_err(|error| error.to_string())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{XiteEntry, XiteStorage};
    use epix_blob::{
        store::{Store, StoreConfig},
        ObjId,
    };
    use serde_json::json;
    use std::{path::Path, sync::Arc};

    // Above the bundle cutoff so the Store serves this path directly.
    const PAYLOAD: &[u8] = &[0x21; 256 * 1024];
    const MANIFEST: &str = "child/content.json";
    const FIRST: &str = "child/first";
    const LAST: &str = "child/last";
    const ABSENT: &str = "child/absent";
    const REQUIRED: &str = "index.html";

    fn chunks() -> Vec<(String, String)> {
        vec![
            (FIRST.into(), XiteStorage::hash_bytes(b"a")),
            (ABSENT.into(), XiteStorage::hash_bytes(b"b")),
            (LAST.into(), XiteStorage::hash_bytes(PAYLOAD)),
        ]
    }

    async fn install(state: &AppState, dir: &Path) -> (String, XiteStorage) {
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let storage = XiteStorage::new(dir.join(&address));
        let entry = |bytes: &[u8]| {
            json!({
                "size": bytes.len(), "sha512": XiteStorage::hash_bytes(bytes),
                "b3": ObjId::of(bytes).to_string(),
            })
        };
        let mut child = json!({
            "address": address, "inner_path": MANIFEST, "modified": 1, "files": {},
            "files_optional": {"first": entry(b"a"), "absent": entry(b"b"), "last": entry(PAYLOAD)},
        });
        child["files_optional"]["large.bin"] = json!({
            "size": (4_i64 << 30) + 1, "sha512": XiteStorage::hash_bytes(b"large")
        });
        let mut root = json!({
            "address": address, "modified": 1, "includes": {(MANIFEST): {}},
            "files": {(REQUIRED): entry(b"r")},
            "files_optional": {"duplicate": entry(b"a")},
        });
        storage.write(REQUIRED, b"r").unwrap();
        storage.write(FIRST, b"a").unwrap();
        storage.write(LAST, PAYLOAD).unwrap();
        storage.write("duplicate", b"a").unwrap();
        for (path, content) in [(MANIFEST, &mut child), ("content.json", &mut root)] {
            epix_content::sign(content, &key).unwrap();
            storage
                .write(path, &serde_json::to_vec(content).unwrap())
                .unwrap();
        }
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

    #[tokio::test]
    async fn single_large_signed_download_does_not_expand_the_bulk_budget() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let (address, storage) = install(&state, dir.path()).await;
        let path = "child/large.bin";
        let file = (path.to_owned(), XiteStorage::hash_bytes(b"large"));
        let files = std::slice::from_ref(&file);
        let missing = state.preview_downloads(&address, &address, files).await.unwrap();
        assert_eq!(missing.count, 0);
        #[cfg(target_os = "linux")]
        {
            let disk = std::fs::File::create(storage.path(path).unwrap()).unwrap();
            let size = (4_i64 << 30) + 1;
            disk.set_len(size as u64).unwrap();
            let approved = state.preview_downloads(&address, &address, files).await.unwrap();
            assert_eq!(approved.bytes(), size);
            disk.set_len(1).unwrap();
            assert!(state.remove_preview_downloads(&approved).await.is_err());
            assert!(storage.exists(path));
            disk.set_len(size as u64).unwrap();
        }
        #[cfg(not(target_os = "linux"))]
        let _ = storage;
        let batch = [file, chunks()[0].clone()];
        assert!(state.preview_downloads(&address, &address, &batch).await.is_err());
    }

    #[tokio::test]
    async fn eviction_tracks_partial_download_without_editing_the_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let (address, storage) = install(&state, dir.path()).await;
        let original = storage.read(MANIFEST).unwrap();
        let store = Arc::new(
            Store::open_with(
                dir.path().join("store"),
                StoreConfig {
                    xite_root: Some(dir.path().to_owned()),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        state.set_edx_store(store.clone()).await.unwrap();
        assert!(store.contains(ObjId::of(PAYLOAD)).unwrap());
        let approved = state
            .preview_downloads(&address, &address, &chunks())
            .await
            .unwrap();
        assert_eq!(approved.count, 2);
        assert_eq!(state.remove_preview_downloads(&approved).await.unwrap(), 2);
        assert_eq!(storage.read(MANIFEST).unwrap(), original);
        assert_eq!(storage.read(REQUIRED).unwrap(), b"r");
        assert_eq!(storage.read("duplicate").unwrap(), b"a");
        for (path, _) in chunks() {
            assert_eq!(storage.regular_file_size(&path).unwrap(), None);
        }
        assert!(!store.contains(ObjId::of(PAYLOAD)).unwrap());
        let xites = state.xites.read().await;
        let target = &xites[&address];
        assert_eq!(target.settings.optional_downloaded, 1);
        assert!(target.hashfield.has_hash(&XiteStorage::hash_bytes(b"a")));
        assert!(!target.hashfield.has_hash(&XiteStorage::hash_bytes(PAYLOAD)));
    }

    #[tokio::test]
    async fn an_edit_pin_or_new_download_preserves_the_whole_selection() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let (address, storage) = install(&state, dir.path()).await;
        let required = [(REQUIRED.to_owned(), XiteStorage::hash_bytes(b"r"))];
        let wrong = [(FIRST.to_owned(), XiteStorage::hash_bytes(b"x"))];
        for files in [required, wrong] {
            assert!(state
                .preview_downloads(&address, &address, &files)
                .await
                .is_err());
        }
        let approved = state
            .preview_downloads(&address, &address, &chunks())
            .await
            .unwrap();
        state.set_pin(&address, LAST, true).await;
        assert!(state.remove_preview_downloads(&approved).await.is_err());
        state.set_pin(&address, LAST, false).await;
        storage.write(LAST, &vec![b'x'; PAYLOAD.len()]).unwrap();
        assert!(state.remove_preview_downloads(&approved).await.is_err());
        storage.write(LAST, PAYLOAD).unwrap();
        storage.write(ABSENT, b"b").unwrap();
        assert!(state.remove_preview_downloads(&approved).await.is_err());
        let approved = state
            .preview_downloads(&address, &address, &chunks())
            .await
            .unwrap();
        storage.write(MANIFEST, b"{}").unwrap();
        assert!(state.remove_preview_downloads(&approved).await.is_err());
        assert_eq!(storage.read(FIRST).unwrap(), b"a");
        assert_eq!(storage.read(ABSENT).unwrap(), b"b");
        assert_eq!(storage.read(LAST).unwrap(), PAYLOAD);
    }

    #[tokio::test]
    async fn approvals_require_the_same_grant_registrations_and_ownership() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let (address, storage) = install(&state, dir.path()).await;
        let (caller, _) = install(&state, dir.path()).await;
        let grant = format!("Cors:{address}");
        state.add_permission(&caller, &grant).await;
        let approved = state
            .preview_downloads(&caller, &address, &chunks())
            .await
            .unwrap();
        state.remove_permission(&caller, &grant).await;
        assert!(state.remove_preview_downloads(&approved).await.is_err());
        state.add_permission(&caller, &grant).await;
        for key in [&address, &caller] {
            let approved = state
                .preview_downloads(&caller, &address, &chunks())
                .await
                .unwrap();
            state
                .xites
                .write()
                .await
                .get_mut(key)
                .unwrap()
                .membership_generation += 1;
            assert!(state.remove_preview_downloads(&approved).await.is_err());
        }
        let approved = state
            .preview_downloads(&caller, &address, &chunks())
            .await
            .unwrap();
        state
            .xites
            .write()
            .await
            .get_mut(&address)
            .unwrap()
            .settings
            .own = true;
        assert!(state.remove_preview_downloads(&approved).await.is_err());
        assert_eq!(storage.read(FIRST).unwrap(), b"a");
    }
}
