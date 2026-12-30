//! Assemble a fresh public draft under the same mutation locks as fileWrite.
//! Signing, publishing and removing source parts remain separate operations.

use super::{canonical_address, AppState, VerifiedDeclarationSection};
use epix_xite::{
    storage::VerifiedPart,
    xite::{ignores_paths, is_optional_path},
};

const DENIED: &str = "An owned Xite with a signed optional destination is required";
const CHANGED: &str = "The source no longer matches the signed public file";
const OCCUPIED: &str = "Choose a new destination for this file";

pub(super) struct Draft {
    pub(super) storage: epix_xite::XiteStorage,
    pub(super) site: String,
    _activation: tokio::sync::OwnedRwLockReadGuard<()>,
    _manifest: tokio::sync::OwnedMutexGuard<()>,
    _tree: tokio::sync::OwnedMutexGuard<()>,
}

impl AppState {
    pub(super) fn file_join_declared(&self, site: &str, path: &str) -> bool {
        use VerifiedDeclarationSection::{File, Merged, Shard};
        [File, Merged, Shard].into_iter().any(|section| {
            self.verified_file_declaration(site, path, section)
                .is_some()
        })
    }

    fn check_join_sources(&self, site: &str, parts: &[VerifiedPart]) -> Result<(), String> {
        if let [part] = parts {
            if part.path.starts_with("data/public/") {
                let file = self
                    .verified_file_declaration(site, &part.path, VerifiedDeclarationSection::File)
                    .ok_or(CHANGED)?;
                if !file.optional
                    || file.entry["sha512"] != part.sha512
                    || file.entry["size"].as_u64() != Some(part.size)
                    || file.entry.get("piecemap").is_some()
                {
                    return Err(CHANGED.into());
                }
                return Ok(());
            }
        }
        let root = self
            .verified_manifest_content_locked(site, "content.json")
            .ok_or(DENIED)?;
        if !ignores_paths(&root, parts.iter().map(|part| part.path.as_str()))
            || parts.iter().any(|part| {
                !part.path.starts_with("data/staging/")
                    || self.file_join_declared(site, &part.path)
                    || self.accepted_file_parent(site, &part.path).as_deref()
                        != Some("content.json")
            })
        {
            return Err("The Xite must exclude staged upload parts from signing".into());
        }
        Ok(())
    }

    pub(super) async fn lock_optional_draft(
        &self,
        address: &str,
        identity: &str,
        destination: &str,
    ) -> Result<Draft, String> {
        self.require_identity_for(address, identity, destination)
            .await?;
        let activation = self.activation_read_fresh().await;
        let (storage, site) = {
            let xites = self.xites.read().await;
            let xite = xites.get(address).ok_or(DENIED)?;
            (
                xite.storage.clone(),
                canonical_address(xite.content.as_ref(), address),
            )
        };
        let parent = self
            .accepted_file_parent(&site, destination)
            .ok_or(DENIED)?;
        let manifest = self.acquire_manifest_mutex(&site, &parent).await?;
        let tree = self.tree_mutation_lock(&site).lock_owned().await;
        let still_owned = self.xites.read().await.get(address).is_some_and(|xite| {
            xite.settings.own
                && xite.storage.root() == storage.root()
                && canonical_address(xite.content.as_ref(), address) == site
        });
        if !still_owned
            || self.xite_privatekey(address).await.is_none()
            || self.accepted_file_parent(&site, destination).as_ref() != Some(&parent)
        {
            return Err(DENIED.into());
        }
        // An upload rechecks policy for every block. Skip copying thousands
        // of sibling declarations while holding the manifest read locks.
        let policy = self
            .with_verified_manifest(&site, &parent, |root| {
                serde_json::json!({
                    "optional": root.get("optional"),
                    "ignore": root.get("ignore"),
                })
            })
            .ok_or(DENIED)?;
        let prefix = parent.strip_suffix("content.json").ok_or(DENIED)?;
        if !is_optional_path(&policy, destination.strip_prefix(prefix).ok_or(DENIED)?) {
            return Err(DENIED.into());
        }
        Ok(Draft {
            storage,
            site,
            _activation: activation,
            _manifest: manifest,
            _tree: tree,
        })
    }

    pub(crate) async fn join_public_file(
        &self,
        address: &str,
        identity: &str,
        destination: &str,
        parts: Vec<VerifiedPart>,
    ) -> Result<String, String> {
        let draft = self
            .lock_optional_draft(address, identity, destination)
            .await?;
        let site = draft.site.clone();
        // Even evicted files retain their signed names. Do not detach a Store
        // object or replace a signed declaration to make room for this draft.
        if self.file_join_declared(&site, destination) || draft.storage.exists(destination) {
            return Err(OCCUPIED.into());
        }
        self.check_join_sources(&site, &parts)?;
        let path = destination.to_string();
        let digest = tokio::task::spawn_blocking(move || {
            let locked = draft;
            locked
                .storage
                .join_new_verified(&path, &parts)
                .map_err(|_| "Could not join these exact parts into a new file".to_string())
        })
        .await
        .map_err(|_| "File join worker stopped")??;
        self.bump_db_source_epoch(&site);
        Ok(digest)
    }
}
