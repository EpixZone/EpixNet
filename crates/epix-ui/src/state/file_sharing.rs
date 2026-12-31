//! EDX addresses bytes. An opt-out follows an object through deduplication,
//! re-packing and restarts. Neither local bytes nor signed manifests change.
use super::{AppState, ManagedXite, VerifiedDeclarationSection, XiteStorage};
use epix_blob::{manifest, ObjId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

const FILE: &str = "file-sharing.json";
const MAX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PATHS: usize = 256;
const UNAVAILABLE: &str = "File sharing settings unavailable";
const UNVERIFIED: &str = "No verified file declaration";
const STALE: &str = "File or sharing settings changed. Try again.";

/// A bundle can outlive its manifest in the object store. Persist each
/// (bundle, member) pair while that member is withheld. Other members
/// remain individually available.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    disabled: BTreeSet<ObjId>,
    bundles: BTreeSet<(ObjId, ObjId)>,
}

impl Policy {
    fn allows(&self, id: &ObjId) -> bool {
        !self.disabled.contains(id)
            && self
                .bundles
                .range((*id, ObjId([0; 32]))..=(*id, ObjId([255; 32])))
                .next()
                .is_none()
    }

    fn include_bundles<'a>(&mut self, manifests: impl Iterator<Item = &'a Value>) {
        if self.disabled.is_empty() {
            return;
        }
        for content in manifests.filter(|doc| doc.get("bundles").is_some()) {
            for section in ["files", "files_optional"] {
                let Some(files) = content[section].as_object() else {
                    continue;
                };
                for (path, entry) in files {
                    if entry.get("bundle").is_none() {
                        continue;
                    }
                    let Some(file) = manifest::edx_entry(content, path) else {
                        continue;
                    };
                    if let Some(bundle) = file.bundle {
                        if self.disabled.contains(&file.b3) {
                            self.bundles.insert((bundle.id, file.b3));
                        }
                    }
                }
            }
        }
    }

    fn save(&self, root: Option<&Path>) -> Result<(), String> {
        let Some(root) = root else { return Ok(()) };
        let bytes = serde_json::to_vec(self).map_err(|_| UNAVAILABLE)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err("File sharing settings exceed the storage limit".into());
        }
        AppState::write_durable_private_file(&root.join("private").join(FILE), &bytes)
            .map_err(|_| "Could not save file sharing settings".into())
    }
}

/// Only a missing settings file means default-on. Fail closed on an unreadable
/// policy, including before any Xites are restored at startup.
pub(super) fn load(root: Option<&Path>) -> Option<Policy> {
    let Some(root) = root else {
        return Some(Policy::default());
    };
    let private = XiteStorage::new(root.join("private"));
    let result = match private.regular_file_size(FILE) {
        Ok(None) => Some(Policy::default()),
        Ok(Some(_)) => private
            .read_bounded(FILE, MAX_BYTES)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok()),
        Err(_) => None,
    };
    if result.is_none() {
        eprintln!("[ERROR] Unable to read {FILE}. Peer object uploads disabled.");
    }
    result
}

/// Bind a confirmation to both registrations, the precise signed revision
/// and the individual opt-outs, even when the summary stays mixed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FileSharing {
    pub(crate) sharing: bool,
    pub(crate) mixed: bool,
    pub(crate) serving: bool,
    caller: String,
    caller_generation: u64,
    admin_route: bool,
    address: String,
    generation: u64,
    epoch: u64,
    paths: Vec<String>,
    objects: BTreeSet<ObjId>,
    blocked: BTreeSet<ObjId>,
}

impl FileSharing {
    fn update(&mut self, policy: &Policy) {
        self.blocked = self
            .objects
            .iter()
            .copied()
            .filter(|id| !policy.allows(id))
            .collect();
        self.sharing = self.blocked.is_empty();
        self.mixed = !self.sharing && self.blocked.len() < self.objects.len();
    }
}

impl AppState {
    /// Legacy payloads without a content ID cannot be filtered selectively.
    pub fn object_sharing_unrestricted(&self) -> bool {
        self.seeding_unrestricted()
            && self.file_sharing.read().is_ok_and(|guard| {
                guard
                    .as_ref()
                    .is_some_and(|policy| policy.disabled.is_empty() && policy.bundles.is_empty())
            })
    }

    pub fn object_sharing_allowed(&self, id: &ObjId) -> bool {
        self.sharing_policy_allows(id) && self.sharing_permitted(id)
    }

    /// Check local opt-outs for both stored objects and virtual responses.
    /// A stored object must also pass the seeding and retirement checks above.
    pub(super) fn sharing_policy_allows(&self, id: &ObjId) -> bool {
        self.file_sharing
            .read()
            .is_ok_and(|policy| policy.as_ref().is_some_and(|policy| policy.allows(id)))
    }

    /// Called when installing a verified manifest. A later signed Xite
    /// may package an object the user already chose to withhold.
    pub(super) fn remember_sharing_bundles<'a>(&self, manifests: impl Iterator<Item = &'a Value>) {
        let Ok(mut guard) = self.file_sharing.write() else {
            return;
        };
        let Some(policy) = guard.as_mut() else { return };
        let before = policy.bundles.len();
        policy.include_bundles(manifests);
        if policy.bundles.len() != before && policy.save(self.data_root.as_deref()).is_err() {
            eprintln!(
                "[ERROR] Unable to save {FILE} bundle restrictions. Peer object uploads disabled."
            );
            *guard = None;
        }
    }

    /// Only accepted, signed entries supply object IDs. A page cannot pass
    /// raw IDs, a directory prefix, or a local unsigned draft.
    fn sharing_objects(&self, address: &str, paths: &[String]) -> Result<BTreeSet<ObjId>, String> {
        let mut ids = BTreeSet::new();
        for path in paths {
            if !epix_content::verify::is_valid_relative_path(path) {
                return Err(UNVERIFIED.into());
            }
            if let Some(file) =
                self.verified_file_declaration(address, path, VerifiedDeclarationSection::File)
            {
                let id = file.entry["b3"]
                    .as_str()
                    .and_then(ObjId::from_hex)
                    .ok_or(UNVERIFIED)?;
                ids.insert(id);
            } else {
                let file = self
                    .verified_file_declaration(address, path, VerifiedDeclarationSection::Shard)
                    .ok_or(UNVERIFIED)?;
                let docs = self
                    .verified_manifest_contents
                    .read()
                    .map_err(|_| UNVERIFIED)?;
                let content = docs
                    .get(address)
                    .and_then(|x| x.get(&file.governing))
                    .ok_or(UNVERIFIED)?;
                let shard = manifest::edx_shard_entry(content, &file.relative_path)
                    .filter(|shard| !shard.chunks.is_empty())
                    .ok_or(UNVERIFIED)?;
                ids.extend(shard.chunks.into_iter().map(|chunk| chunk.cipher_addr));
            }
        }
        Ok(ids)
    }

    fn sharing_snapshot(
        &self,
        xites: &HashMap<String, ManagedXite>,
        caller: &str,
        address: &str,
        paths: &[String],
        admin_route: bool,
    ) -> Result<FileSharing, String> {
        let reader = xites
            .get(caller)
            .filter(|x| x.settings.serving)
            .ok_or("Unknown requesting Xite")?;
        // Keep the route bound to the approval. A revoked dashboard grant
        // must not fall back to an unrelated cross-Xite read permission.
        let permissions = &reader.settings.permissions;
        let allowed = if admin_route {
            permissions.iter().any(|p| p == "ADMIN")
        } else {
            caller == address || permissions.contains(&format!("Cors:{address}"))
        };
        if !allowed {
            return Err("Permission denied".into());
        }
        let target = self.resolve_xite(xites, address).ok_or(UNVERIFIED)?;
        {
            let docs = self
                .verified_manifest_contents
                .read()
                .map_err(|_| UNVERIFIED)?;
            let root = docs
                .get(address)
                .and_then(|docs| docs.get("content.json"))
                .ok_or(UNVERIFIED)?;
            if target.registered_address.as_deref() != Some(address)
                || root["address"] != address
                || target.content.as_ref() != Some(root)
            {
                return Err(UNVERIFIED.into());
            }
        }
        Ok(FileSharing {
            caller: caller.to_owned(),
            caller_generation: reader.membership_generation,
            admin_route,
            address: address.to_owned(),
            generation: target.membership_generation,
            epoch: self.verified_index_epoch(address),
            paths: paths.to_vec(),
            objects: self.sharing_objects(address, paths)?,
            blocked: BTreeSet::new(),
            serving: target.settings.serving && !self.offline_by_policy(),
            sharing: true,
            mixed: false,
        })
    }

    pub(crate) async fn file_sharing(
        &self,
        caller: &str,
        address: &str,
        paths: &[String],
        admin_route: bool,
    ) -> Result<FileSharing, String> {
        if !(1..=MAX_PATHS).contains(&paths.len()) || !epix_crypt::is_xite_address(address) {
            return Err(UNVERIFIED.into());
        }
        let _activation = self.xite_activation_gate.clone().read_owned().await;
        let _tree = self.tree_mutation_lock(address).lock_owned().await;
        let xites = self.xites.read().await;
        let mut snapshot = self.sharing_snapshot(&xites, caller, address, paths, admin_route)?;
        let guard = self.file_sharing.read().map_err(|_| UNAVAILABLE)?;
        snapshot.update(guard.as_ref().ok_or(UNAVAILABLE)?);
        Ok(snapshot)
    }

    pub(crate) async fn set_file_sharing(
        &self,
        approved: &FileSharing,
        sharing: bool,
    ) -> Result<FileSharing, String> {
        let activation = self.xite_activation_gate.clone().read_owned().await;
        let tree = self
            .tree_mutation_lock(&approved.address)
            .lock_owned()
            .await;
        let approved = approved.clone();
        let state = self.owned_state();
        // The worker owns all guards through publication, even if the
        // connection closes during the durable write.
        tokio::task::spawn_blocking(move || {
            let _locks = (activation, tree);
            let xites = state.xites.blocking_read();
            let mut current = state.sharing_snapshot(
                &xites,
                &approved.caller,
                &approved.address,
                &approved.paths,
                approved.admin_route,
            )?;
            let docs = state
                .verified_manifest_contents
                .read()
                .map_err(|_| UNVERIFIED)?;
            let mut guard = state.file_sharing.write().map_err(|_| UNAVAILABLE)?;
            let policy = guard.as_mut().ok_or(UNAVAILABLE)?;
            current.update(policy);
            if approved != current {
                return Err(STALE.to_owned());
            }
            let mut next = policy.clone();
            if sharing {
                next.disabled.retain(|id| !current.objects.contains(id));
                next.bundles
                    .retain(|(_, member)| next.disabled.contains(member));
            } else {
                next.disabled.extend(current.objects.iter().copied());
                next.include_bundles(docs.values().flat_map(HashMap::values));
            }
            next.save(state.data_root.as_deref())?;
            current.update(&next);
            *policy = next;
            Ok(current)
        })
        .await
        .map_err(|_| UNAVAILABLE)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::XiteEntry;
    use serde_json::json;

    /// One required member, one optional member absent locally, and a
    /// two-shard file. The first member is shared by multiple Xites.
    async fn install(state: &AppState, dir: &Path, other: &[u8]) -> String {
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let storage = XiteStorage::new(dir.join("data").join(&address));
        let bundle = ObjId::of(&[b"a", other].concat()).to_string();
        let member = |data: &[u8], off| {
            json!({
                "size":data.len(), "sha512":XiteStorage::hash_bytes(data),
                "b3":ObjId::of(data).to_string(), "bundle":bundle, "off":off,
            })
        };
        let mut root = json!({
            "address":address, "modified":1, "edx":1,
            "bundles":{ (bundle.clone()):{"size":1+other.len(), "seq":0} },
            "files":{"a.bin":member(b"a", 0)},
            "files_optional":{"extra.bin":member(other, 1)},
            "files_shard":{"data.bin":{"size":2,"mode":0,"chunks":[
                {"ph":"11".repeat(32),"ca":"22".repeat(32),"len":1,"cs":17},
                {"ph":"33".repeat(32),"ca":"44".repeat(32),"len":1,"cs":17}
            ]}}
        });
        storage.write("a.bin", b"a").unwrap();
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
                    storage,
                    content: Some(root),
                },
            )
            .await;
        address
    }

    async fn selection(state: &AppState, address: &str, names: &[&str]) -> FileSharing {
        let paths: Vec<_> = names.iter().map(|s| s.to_string()).collect();
        state
            .file_sharing(address, address, &paths, false)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn opt_out_follows_duplicate_bytes_and_bundles_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        let address = install(&state, dir.path(), b"b").await;
        let also = install(&state, dir.path(), b"c").await;
        let first = selection(&state, &address, &["a.bin"]).await;
        assert!(first.sharing && !first.mixed);
        assert!(state.object_sharing_allowed(&ObjId::of(b"ab")));
        let withheld = state.set_file_sharing(&first, false).await.unwrap();
        assert!(!withheld.sharing && !withheld.mixed);
        assert!(!selection(&state, &also, &["a.bin"]).await.sharing);
        assert!(
            selection(&state, &address, &["a.bin", "extra.bin"])
                .await
                .mixed
        );
        assert!(state.object_sharing_allowed(&ObjId::of(b"b")));
        assert!(state.set_file_sharing(&first, true).await.is_err());

        // A new signed package of the same blocked bytes also stays private.
        install(&state, dir.path(), b"d").await;
        drop(state);
        let state = AppState::with_data_dir("test", dir.path());
        for bytes in [b"a".as_slice(), b"ab", b"ac", b"ad"] {
            assert!(!state.object_sharing_allowed(&ObjId::of(bytes)));
        }
        assert!(state.object_sharing_allowed(&ObjId::of(b"d")));
        state.restore_xites().await;
        let second = selection(&state, &address, &["extra.bin"]).await;
        let second = state.set_file_sharing(&second, false).await.unwrap();
        let first = selection(&state, &address, &["a.bin"]).await;
        state.set_file_sharing(&first, true).await.unwrap();
        assert!(state.object_sharing_allowed(&ObjId::of(b"a")));
        assert!(state.object_sharing_allowed(&ObjId::of(b"ac")));
        assert!(!state.object_sharing_allowed(&ObjId::of(b"ab")));
        assert!(!state.object_sharing_allowed(&ObjId::of(b"b")));
        state.set_file_sharing(&second, true).await.unwrap();
        assert!(state.object_sharing_allowed(&ObjId::of(b"ab")));
        assert_eq!(
            std::fs::read(dir.path().join("data").join(address).join("a.bin")).unwrap(),
            b"a"
        );
    }

    #[tokio::test]
    async fn signed_group_includes_all_ciphertext_and_rechecks_the_read_grant() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let target = install(&state, dir.path(), b"b").await;
        let caller = install(&state, dir.path(), b"c").await;
        let paths = ["extra.bin".into(), "data.bin".into()];
        assert!(state
            .file_sharing(&caller, &target, &paths, false)
            .await
            .is_err());
        let permission = format!("Cors:{target}");
        state.add_permission(&caller, &permission).await;
        let approved = state
            .file_sharing(&caller, &target, &paths, false)
            .await
            .unwrap();
        state.remove_permission(&caller, &permission).await;
        assert!(state.set_file_sharing(&approved, false).await.is_err());
        assert!(state.object_sharing_unrestricted());
        let approved = state
            .file_sharing(&target, &target, &paths, false)
            .await
            .unwrap();
        state.set_file_sharing(&approved, false).await.unwrap();
        assert!(!state.object_sharing_unrestricted());
        for id in [ObjId([0x22; 32]), ObjId([0x44; 32]), ObjId::of(b"b")] {
            assert!(!state.object_sharing_allowed(&id));
        }
        assert!(state.object_sharing_allowed(&ObjId::of(b"a")));
        let invalid = ["a.bin".into(), "undeclared".into()];
        assert!(state
            .file_sharing(&target, &target, &invalid, false)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn failed_save_never_enables_a_withheld_file_and_bad_settings_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        let address = install(&state, dir.path(), b"b").await;
        let first = selection(&state, &address, &["a.bin"]).await;
        let withheld = state.set_file_sharing(&first, false).await.unwrap();
        let settings = dir.path().join("private").join(FILE);
        std::fs::remove_file(&settings).unwrap();
        std::fs::create_dir(&settings).unwrap();
        assert!(state.set_file_sharing(&withheld, true).await.is_err());
        assert!(!state.object_sharing_allowed(&ObjId::of(b"a")));
        drop(state);
        std::fs::remove_dir(&settings).unwrap();
        std::fs::write(&settings, b"{truncated").unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        assert!(!state.object_sharing_unrestricted());
        assert!(!state.object_sharing_allowed(&ObjId::of(b"a")));
    }
}
