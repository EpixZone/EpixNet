//! Name-scoped xID directory access. An ordinary reader has no reason to
//! enumerate the population or advertise the names it has looked up.

use super::{
    canonical_address, read_regular_xite_file_bounded, AppState, XiteStorage, XID_XITE_ADDRESS,
};
use epix_content::xid::{self, manifest_name, valid_name, USERS};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

const RECENT_LIMIT: usize = 1024;
const RECHECK: Duration = Duration::from_secs(15);
const ROOT: &str = "content.json";

/// Directory work is shared by all channels. Only automatic first-contact
/// requests spend a retry budget. Explicit lookups can still retry offline
/// failures immediately. Neither map stores keys or verification decisions.
#[derive(Default)]
pub(super) struct Requests(Mutex<Recent>);

#[derive(Default)]
struct Recent {
    refreshed: HashMap<(u64, String), Instant>,
    attempts: HashMap<(u64, String), Instant>,
}

impl Recent {
    fn limit_sender_queries(&mut self, generation: u64, names: &mut Vec<String>) {
        // Bound requests even if many pool updates follow an unreachable
        // peer. Each private pending inbox can hold at most 256 openers.
        const PER_MINUTE: usize = 256;
        self.attempts
            .retain(|_, at| at.elapsed() < Duration::from_secs(60));
        let now = Instant::now();
        names.retain(|name| {
            let key = (generation, name.clone());
            if self.attempts.len() >= PER_MINUTE || self.attempts.contains_key(&key) {
                return false;
            }
            self.attempts.insert(key, now);
            true
        });
    }
}

#[derive(PartialEq)]
enum Lookup {
    Regular,
    UnknownSender,
}

pub(super) fn directory_address(address: &str) -> bool {
    static LAB: OnceLock<Option<String>> = OnceLock::new();
    let lab = LAB.get_or_init(|| {
        std::env::var("EPIX_LAB_DIRECTORY_XITE")
            .ok()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| epix_crypt::is_valid_address(value))
    });
    address == XID_XITE_ADDRESS || lab.as_deref() == Some(address)
}

impl AppState {
    pub async fn is_xid_directory(&self, address: &str) -> bool {
        if directory_address(address) {
            return true;
        }
        let xites = self.xites.read().await;
        self.resolve_xite(&xites, address).is_some_and(|entry| {
            directory_address(&canonical_address(entry.content.as_ref(), address))
        })
    }

    pub async fn sync_xid_names(&self, address: &str, names: &[String]) -> Result<(), String> {
        self.refresh_xid_names(address, names, Lookup::Regular)
            .await
    }

    pub async fn auto_verify_senders(&self) -> bool {
        self.config_bool("channel_auto_verify_senders", true).await
    }

    /// For names from decrypted, privately pending first messages only.
    /// A lookup never authorizes delivery. The channel verifies the result.
    pub async fn sync_unknown_senders(
        &self,
        address: &str,
        names: &[String],
    ) -> Result<(), String> {
        if !self.auto_verify_senders().await {
            return Ok(());
        }
        self.refresh_xid_names(address, names, Lookup::UnknownSender)
            .await
    }

    async fn refresh_xid_names(
        &self,
        address: &str,
        names: &[String],
        lookup: Lookup,
    ) -> Result<(), String> {
        if names.is_empty() {
            return Ok(());
        }
        if names.len() > xid::LOOKUP_LIMIT || names.iter().any(|name| !valid_name(name)) {
            return Err("Invalid xID directory lookup".into());
        }
        let (canonical, generation) = {
            let xites = self.xites.read().await;
            let entry = self
                .resolve_xite(&xites, address)
                .ok_or("xID directory unavailable")?;
            (
                canonical_address(entry.content.as_ref(), address),
                entry.membership_generation,
            )
        };
        if !directory_address(&canonical) {
            return Err("Not an xID directory".into());
        }
        let syncer = self
            .content_syncer
            .read()
            .await
            .clone()
            .ok_or("xID sync unavailable")?;
        let mut recent = self.xid_requests.0.lock().await;
        if self.xite_membership_generation(&canonical).await != Some(generation) {
            return Err("xID directory registration changed".into());
        }
        recent.refreshed.retain(|_, at| at.elapsed() < RECHECK);
        let mut missing: Vec<_> = names
            .iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|name| {
                !recent
                    .refreshed
                    .contains_key(&(generation, (*name).clone()))
            })
            .cloned()
            .collect();
        if lookup == Lookup::UnknownSender {
            // The operator may have disabled automatic checks while this
            // request waited behind an earlier directory refresh.
            if !self.auto_verify_senders().await || !self.private_channels_enabled().await {
                return Ok(());
            }
            recent.limit_sender_queries(generation, &mut missing);
        }
        if missing.is_empty() {
            return Ok(());
        }
        syncer.sync_xid_names(&canonical, &missing).await?;
        if recent.refreshed.len() + missing.len() > RECENT_LIMIT {
            recent.refreshed.clear();
        }
        let now = Instant::now();
        recent
            .refreshed
            .extend(missing.into_iter().map(|name| ((generation, name), now)));
        Ok(())
    }

    /// Read one installed signed slot, bounded by the directory's per-name
    /// quota. Never infer file names from a disk walk or the caller's payload.
    pub async fn xid_bundle_files(&self, directory: &str, name: &str) -> Vec<(String, Vec<u8>)> {
        if !valid_name(name) {
            return Vec::new();
        }
        let _activation = self.xite_activation_gate.clone().read_owned().await;
        let Some((canonical, storage)) = self.directory_storage(directory).await else {
            return Vec::new();
        };
        let _tree = self.tree_mutation_lock(&canonical).lock_owned().await;
        let prefix = format!("{USERS}{name}/");
        let path = format!("{prefix}{ROOT}");
        let Some(content) = self.verified_manifest_content_locked(&canonical, &path) else {
            return Vec::new();
        };
        read_bundles(&storage, &prefix, &content)
    }
}

fn read_bundles(storage: &XiteStorage, prefix: &str, content: &Value) -> Vec<(String, Vec<u8>)> {
    // Pin and enroll only from a complete signed set, even after disk damage.
    let Some(files) = content.get("files").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut remaining = xid::DIRECTORY_BYTES;
    files
        .iter()
        .map(|(file, info)| {
            if !xid::bundle_filename(file) {
                return None;
            }
            let size = info.get("size")?.as_u64().filter(|n| *n > 0)?;
            remaining = remaining.checked_sub(size)?;
            let path = format!("{prefix}{file}");
            let bytes = read_regular_xite_file_bounded(storage, &path, size).ok()?;
            (bytes.len() as u64 == size
                && info.get("sha512")?.as_str()? == XiteStorage::hash_bytes(&bytes))
            .then_some((path, bytes))
        })
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default()
}

/// Only the initial promotion of an empty slot is additive. Replacements and
/// changes to parent rules still need the normal revocation/ownership pass.
impl AppState {
    pub(super) fn new_xid_slot(&self, canonical: &str, path: &str) -> bool {
        if manifest_name(path).is_none() || !directory_address(canonical) {
            return false;
        }
        let prefix = path.trim_end_matches(ROOT);
        let installed = self
            .verified_manifest_chains
            .read()
            .expect("verified_manifest_chains");
        installed.get(canonical).is_some_and(|entries| {
            entries
                .range::<str, _>((Excluded(prefix), Unbounded))
                .next()
                .is_none_or(|(first, _)| !first.starts_with(prefix))
        })
    }

    /// Called under the same tree mutation lock as new_xid_slot.
    pub(super) fn insert_xid_slot(
        &self,
        canonical: &str,
        path: &str,
        chain: Vec<String>,
        content: &Value,
        declarations: &[super::ObjectDeclarationCandidate],
    ) {
        self.verified_manifest_contents
            .write()
            .expect("verified_manifest_contents")
            .entry(canonical.to_string())
            .or_default()
            .insert(path.to_string(), content.clone());
        self.verified_manifest_chains
            .write()
            .expect("verified_manifest_chains")
            .entry(canonical.to_string())
            .or_default()
            .insert(path.to_string(), chain);
        let mut paths = self.edx_paths.write().expect("edx_paths");
        for declaration in declarations {
            paths
                .entry(declaration.id)
                .or_default()
                .push(declaration.clone());
        }
        drop(paths);
        self.bump_verified_index_epoch(canonical);
    }

    /// A new slot has no old externs or pins to retire. Register only its
    /// verified objects, preserving the normal durable manifest claims.
    pub(super) async fn register_xid_slot(
        &self,
        lease: &super::ManifestLease,
        storage: &XiteStorage,
    ) {
        let Some(store) = self.edx_store().await else {
            return;
        };
        let Ok(address) = super::Address::parse(lease.canonical.clone()) else {
            return;
        };
        let _tree = self.tree_mutation_lock(&lease.canonical).lock_owned().await;
        let path = &lease.governing;
        let Some(content) = self.verified_manifest_content_locked(&lease.canonical, path) else {
            return;
        };
        if lease.storage_root != storage.root() || content != lease.content {
            return;
        }
        let path = path.clone();
        let storage = storage.clone();
        let result = tokio::task::spawn_blocking(move || {
            let bytes = read_regular_xite_file_bounded(&storage, &path, xid::DIRECTORY_BYTES)?;
            if serde_json::from_slice::<Value>(&bytes).ok().as_ref() != Some(&content) {
                return Err("xID manifest changed before registration".to_owned());
            }
            super::Xite::new(address, storage)
                .edx_register_verified_manifest(
                    &store,
                    &path,
                    &content,
                    super::now_secs().max(0) as u64,
                )
                .map_err(|e| e.to_string())
        })
        .await;
        if !matches!(result, Ok(Ok(_))) {
            self.log(
                "WARN",
                format!("Could not register xID objects: {result:?}"),
            )
            .await;
        }
    }

    pub(super) async fn notify_xid_file(
        &self,
        address: &str,
        canonical: &str,
        path: &str,
        origin: Option<u64>,
    ) {
        if manifest_name(path).is_some() {
            let Some(content) = self.verified_manifest_content_locked(canonical, path) else {
                return;
            };
            if let Some(modified) = content.get("modified").and_then(Value::as_f64) {
                self.bump_modified(address, modified).await;
            }
        } else if self
            .verified_file_declaration(canonical, path, super::VerifiedDeclarationSection::File)
            .is_none()
        {
            return;
        }
        self.push_xite_info_file_done(address, path, origin).await;
    }
}

#[cfg(test)]
mod tests;
