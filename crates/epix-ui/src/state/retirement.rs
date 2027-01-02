//! Retire only payloads from a previously accepted optional listing. A changed
//! page pin withdraws authority immediately. Until its replacement verifies,
//! we cannot tell which siblings survived, so keep their bytes off the wire.
use super::{AppState, VerifiedDeclarationSection, XiteStorage};
use epix_blob::{manifest, store::Store, ObjId};
use epix_content::verify::exact_nonnegative_size;
use epix_xite::optional_page::{page_digest, MAX_PAGE};
use epix_xite::Hashfield;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(super) struct Revision {
    governing: String,
    path: String,
    sha512: String,
    size: u64,
    object: Option<ObjId>,
    bundle: Option<ObjId>,
    #[serde(default)]
    local_author: bool,
}

type Batch = BTreeSet<Revision>;

pub(super) fn changes(governing: &str, old: &Value, new: Option<&Value>) -> Batch {
    let mut changes = Batch::new();
    let Some(files) = old.get("files_optional").and_then(Value::as_object) else {
        return changes;
    };
    let Some(dir) = governing.strip_suffix("content.json") else {
        return changes;
    };
    for (relative, entry) in files {
        let (Some(sha512), Some(size)) = (
            entry["sha512"].as_str(),
            exact_nonnegative_size(&entry["size"]),
        ) else {
            continue;
        };
        if new.is_some_and(|doc| doc["files_optional"][relative] == *entry) {
            continue;
        }
        let file = manifest::edx_entry(old, relative);
        changes.insert(Revision {
            governing: governing.to_owned(),
            path: format!("{dir}{relative}"),
            sha512: sha512.to_owned(),
            size: size as u64,
            local_author: false,
            object: entry["b3"].as_str().and_then(ObjId::from_hex),
            bundle: file.and_then(|f| f.bundle.map(|bundle| bundle.id)),
        });
    }
    changes
}

// A replacement pin withdraws every old branch immediately. Only enqueue
// local payloads, including partial files, and wait for the corresponding
// new branch before deciding whether the same bytes are still authorized.
fn local_payloads(
    storage: &XiteStorage,
    store: Option<&Store>,
    root: &Value,
    governing: &str,
    old: &Value,
    batch: &mut Batch,
) {
    let Some(dir) = governing.strip_suffix("content.json") else {
        return;
    };
    epix_xite::file_tree::visit_local(root, governing, old, storage, |name, entry| {
        let path = format!("{dir}{name}");
        // A mirror marked incomplete is deliberately invisible to exists().
        // Some platforms keep uncommitted ranges only in the object store.
        let object = entry["b3"].as_str().and_then(ObjId::from_hex);
        let mirror = storage
            .path(&path)
            .ok()
            .and_then(|p| p.symlink_metadata().ok());
        if !mirror.is_some_and(|m| m.is_file())
            && !store
                .zip(object)
                .is_some_and(|(store, id)| store.contains(id).unwrap_or(true))
        {
            return;
        }
        if let (Some(hash), Some(size)) = (entry["sha512"].as_str(), entry["size"].as_u64()) {
            batch.insert(Revision {
                governing: governing.into(),
                path,
                sha512: hash.into(),
                size,
                object,
                bundle: None,
                local_author: false,
            });
        }
    });
}

fn missing_proof(storage: &XiteStorage, root: &Value, current: &Value, file: &Revision) -> bool {
    let Some(dir) = file.governing.strip_suffix("content.json") else {
        return false;
    };
    let Some(name) = file.path.strip_prefix(dir) else {
        return false;
    };
    if name.contains('/') || current["file_tree"] != 1 {
        return false;
    }
    let rules = &root["includes"][&file.governing];
    epix_xite::file_tree::lookup(rules, current, name, |page, info| {
        storage
            .read_bounded(&format!("{dir}{page}"), info.size)
            .map(Some)
            .map_err(|err| err.to_string())
    })
    .is_err()
}

pub(super) fn root_changes(
    storage: &XiteStorage,
    store: Option<&Store>,
    previous: &HashMap<String, Value>,
    current: &HashMap<String, Value>,
) -> Batch {
    let mut batch = Batch::new();
    let Some(root) = current.get("content.json") else {
        return batch;
    };
    let Some(prior) = previous.get("content.json") else {
        return batch;
    };
    for (path, old) in previous {
        let next = current.get(path);
        // An xID lookup outage or a failed verification is not a signed
        // removal. Require an explicit change to the governing root rule.
        if next.is_none()
            && !(prior["includes"].get(path).is_some()
                && (root["includes"].get(path).is_none()
                    || page_digest(root, path) != page_digest(prior, path)))
        {
            continue;
        }
        if next != Some(old) {
            batch.extend(changes(path, old, next));
            if old["file_tree"] == 1 {
                local_payloads(storage, store, prior, path, old, &mut batch);
            }
        }
    }
    batch
}

#[derive(Default)]
pub(super) struct Retirements(RwLock<HashMap<String, Pending>>);

struct Pending {
    files: Batch,
    ids: BTreeSet<ObjId>,
}

impl Pending {
    fn new(files: Batch) -> Self {
        let ids = files.iter().flat_map(Revision::ids).collect();
        Self { files, ids }
    }
}

impl Retirements {
    pub(super) fn contains(&self, id: &ObjId) -> bool {
        self.0
            .read()
            .expect("retirements")
            .values()
            .any(|pending| pending.ids.contains(id))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.read().expect("retirements").is_empty()
    }
}

impl Revision {
    fn ids(&self) -> impl Iterator<Item = ObjId> {
        self.object.into_iter().chain(self.bundle)
    }

    fn still_current(&self, state: &AppState, site: &str) -> bool {
        let declared = |section| state.verified_file_declaration(site, &self.path, section);
        declared(VerifiedDeclarationSection::File).is_some_and(|live| {
            !live.optional
                || (live.entry["sha512"] == self.sha512
                    && exact_nonnegative_size(&live.entry["size"]) == Some(self.size as i64))
        }) || declared(VerifiedDeclarationSection::Shard).is_some()
            || declared(VerifiedDeclarationSection::Merged).is_some()
    }

    /// Request just the missing proof. The signed replacement may have
    /// left this file unchanged even though its parent pin changed.
    fn pending_proof(
        &self,
        state: &AppState,
        site: &str,
        storage: &XiteStorage,
        root: &Value,
    ) -> Option<(String, String)> {
        if self.local_author {
            return None;
        }
        let digest = page_digest(root, &self.governing)?;
        let missing = state.with_verified_manifest(site, &self.governing, |unit| {
            missing_proof(storage, root, unit, self)
        });
        match missing {
            None => Some((self.governing.clone(), digest.to_string())),
            Some(true) => Some((self.path.clone(), String::new())),
            Some(false) => None,
        }
    }

    // Caller holds the Xite tree. Preserve shared objects before unlinking
    // their canonical backing file, including independently pinned copies.
    fn retire(
        &self,
        state: &AppState,
        site: &str,
        storage: &XiteStorage,
        store: Option<&Store>,
        owned: bool,
    ) -> Result<bool, String> {
        let keep_path = owned || self.local_author || self.still_current(state, site);
        if let Some(store) = store {
            for id in self.ids() {
                let _guard = state.manifest_ownership_lock.lock().unwrap();
                if state.edx_paths.read().expect("edx_paths").contains_key(&id) {
                    continue;
                }
                if store.manifest_claimed(id).map_err(|e| e.to_string())? {
                    store
                        .release_manifest_and_delete_unowned(id)
                        .map_err(|e| e.to_string())?;
                } else {
                    store.delete_unowned(id).map_err(|e| e.to_string())?;
                }
            }
            if !keep_path {
                let path = storage.path(&self.path).map_err(|e| e.to_string())?;
                if let Some(id) = self.object {
                    if store.is_extern_at(id, &path).map_err(|e| e.to_string())? {
                        store
                            .internalize_extern_at(id, &path)
                            .map_err(|e| e.to_string())?;
                    }
                }
            }
        }
        if keep_path {
            return Ok(false);
        }
        storage
            .remove_retired_optional(&self.path, &self.sha512, self.size)
            .map_err(|e| e.to_string())
    }
}

impl AppState {
    fn retirement_file(&self, site: &str) -> Option<std::path::PathBuf> {
        let dir = self.data_root.as_ref()?.join("private");
        Some(dir.join(format!("retiring-{}.json", ObjId::of(site.as_bytes()))))
    }

    fn save_retirements(&self, site: &str, files: &Batch) -> Result<(), String> {
        let Some(path) = self.retirement_file(site) else {
            return Ok(());
        };
        if files.is_empty() {
            return match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            };
        }
        Self::write_durable_private_file(
            &path,
            &serde_json::to_vec(files).map_err(|e| e.to_string())?,
        )
    }

    pub(super) fn restore_retirements(
        &self,
        site: &str,
        storage: &XiteStorage,
    ) -> Result<(), String> {
        let Some(path) = self.retirement_file(site) else {
            return Ok(());
        };
        if !path.try_exists().map_err(|e| e.to_string())? {
            return Ok(());
        }
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        let files = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        self.start_retirements(site, storage, files);
        Ok(())
    }

    // Preserve only exact pending extern mappings during Store activation.
    // Their final owner may need a copy before the backing path goes away.
    pub(super) fn protect_pending_externs(
        &self,
        site: &str,
        storage: &XiteStorage,
        authorized: &mut std::collections::HashSet<(ObjId, std::path::PathBuf)>,
    ) {
        if let Some(pending) = self.retirements.0.read().expect("retirements").get(site) {
            for file in &pending.files {
                if let (Some(id), Ok(path)) = (file.object, storage.path(&file.path)) {
                    authorized.insert((id, path));
                }
            }
        }
    }

    // Write ahead of promotion under the tree lock. The worker must acquire
    // that same lock and check the live declarations, so a rollback or a
    // crash before promotion leaves every still-declared file intact.
    pub(super) fn queue_retirements(
        &self,
        site: &str,
        storage: &XiteStorage,
        mut files: Batch,
    ) -> Result<(), String> {
        if files.is_empty() {
            return Ok(());
        }
        // A contributor can own an upload on somebody else's Xite. Check
        // authorship before the prior documents leave the verified index.
        let mut local = HashMap::new();
        let user = self.user.try_read().map_err(|_| "User settings are busy")?;
        files = files
            .into_iter()
            .map(|mut file| {
                file.local_author = *local.entry(file.governing.clone()).or_insert_with(|| {
                    self.with_verified_manifest(site, &file.governing, |doc| {
                        doc["signs"].as_object().is_some_and(|keys| {
                            keys.keys().any(|key| user.privatekey_for(key).is_some())
                        })
                    })
                    .unwrap_or(false)
                });
                file
            })
            .collect();
        drop(user);
        if let Some(previous) = self.retirements.0.read().expect("retirements").get(site) {
            files.extend(previous.files.iter().cloned());
        }
        self.save_retirements(site, &files)?;
        self.start_retirements(site, storage, files);
        Ok(())
    }

    // One worker per Xite. Never download a previously unseen page.
    fn start_retirements(&self, site: &str, storage: &XiteStorage, files: Batch) {
        let active = self
            .retirements
            .0
            .write()
            .expect("retirements")
            .insert(site.to_owned(), Pending::new(files))
            .is_some();
        if active {
            return;
        }
        let weak = Arc::downgrade(&self.owned_state());
        let site = site.to_owned();
        let storage = storage.clone();
        tokio::spawn(async move {
            let mut delay = Duration::from_millis(250);
            while let Some(state) = weak.upgrade() {
                let Some((address, pages)) = state.retire_pass(&site, &storage).await else {
                    break;
                };
                let mut progress = false;
                for (page, digest) in pages {
                    if !state.is_serving(&address).await
                        || !state.optional_fetch_allowed(&address).await
                    {
                        break;
                    }
                    if digest.is_empty() {
                        progress |= state.need_file_proof(&address, &page).await.is_ok();
                    } else if state
                        .pull_page(&address, &site, &page, &digest, MAX_PAGE)
                        .await
                        .is_ok()
                    {
                        progress = true;
                    }
                }
                drop(state);
                if !progress {
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(30));
                }
            }
        });
    }

    fn withdraw_retired_files(
        &self,
        canonical: &str,
        disk: &XiteStorage,
        removed: &[(Revision, bool)],
        affected: &Hashfield,
    ) {
        // Withdraw stale prefixes while waiting for a page or writer.
        // Restore live siblings and collisions after each page arrives.
        for xite in self
            .xites
            .blocking_write()
            .values_mut()
            .filter(|x| x.storage.root() == disk.root())
        {
            for (file, complete) in removed {
                let bytes = if *complete { file.size as i64 } else { 0 };
                Self::forget_optional_download(xite, &file.path, bytes);
            }
            xite.hashfield.remove_all(affected);
            self.restore_matching_hashes(canonical, xite, affected);
        }
    }

    async fn retire_pass(
        self: &Arc<Self>,
        site: &str,
        storage: &XiteStorage,
    ) -> Option<(String, BTreeMap<String, String>)> {
        let activation = self.activation_read_fresh().await;
        let tree = self.tree_mutation_lock(site).lock_owned().await;
        let mut address = None;
        let mut owned = self.user.read().await.xite_privatekey(site).is_some();
        for (key, xite) in self.xites.read().await.iter() {
            if xite.storage.root() == storage.root()
                && super::canonical_address(xite.content.as_ref(), key) == site
            {
                address = Some(key.clone());
                owned |= xite.settings.own;
            }
        }
        let Some(address) = address else {
            self.retirements
                .0
                .write()
                .expect("retirements")
                .remove(site);
            return None;
        };
        let Some(root) = self.verified_manifest_content_locked(site, "content.json") else {
            return Some((address, BTreeMap::new()));
        };
        let files = self
            .retirements
            .0
            .read()
            .expect("retirements")
            .get(site)?
            .files
            .clone();
        let store = self.edx_store().await;
        let state = self.clone();
        let canonical = site.to_owned();
        let disk = storage.clone();
        let result = tokio::task::spawn_blocking(move || {
            let mut retry = Batch::new();
            let mut removed = Vec::new();
            let mut affected = Hashfield::new();
            let mut pages = BTreeMap::new();
            let mut warning = None;
            let count = files.len();
            for file in files {
                affected.add_hash(&file.sha512);
                if !owned {
                    if let Some((path, digest)) =
                        file.pending_proof(&state, &canonical, &disk, &root)
                    {
                        pages.insert(path, digest);
                        retry.insert(file);
                        continue;
                    }
                }
                let complete = disk.present_at_size(&file.path, file.size);
                match file.retire(&state, &canonical, &disk, store.as_deref(), owned) {
                    Ok(true) => removed.push((file, complete)),
                    Ok(false) => (),
                    Err(error) => {
                        warning = Some(error);
                        retry.insert(file);
                    }
                }
            }
            if retry.len() != count {
                if let Err(error) = state.save_retirements(&canonical, &retry) {
                    warning = Some(error);
                }
            }
            if !removed.is_empty() {
                state.bump_db_source_epoch(&canonical);
            }
            state.withdraw_retired_files(&canonical, &disk, &removed, &affected);
            let mut pending = state.retirements.0.write().expect("retirements");
            let done = retry.is_empty();
            if done {
                pending.remove(&canonical);
            } else {
                pending.insert(canonical, Pending::new(retry));
            }
            (tree, activation, done, pages, warning)
        })
        .await
        .ok()?;
        let (_tree, _activation, done, pages, warning) = result;
        if let Some(error) = warning {
            self.log("WARN", format!("Optional file cleanup for {site}: {error}"))
                .await;
        }
        (!done).then_some((address, pages))
    }
}

#[cfg(test)]
mod tests;
