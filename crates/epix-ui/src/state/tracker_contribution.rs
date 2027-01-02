//! Atomic tracker contributions. An EVX grant can update precisely one file
//! under its selected identity. The owner key is never involved.

use super::{now_secs, AppState, UpdatePayload};
use epix_core::Address;
use epix_xite::{Xite, XiteStorage};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

const CHILD_LIMIT: u64 = 131_072;
const TRACKER_LIMIT: u64 = 65_536;

/// The exact signed bytes admitted by the child transaction. Keeping these
/// private prevents callers from constructing an unrelated publication.
pub struct TrackerContribution {
    xite: String,
    auth_address: String,
    manifest_path: String,
    signed: Vec<u8>,
    root: epix_blob::ObjId,
    root_size: u64,
}

fn read_optional(storage: &XiteStorage, path: &str, limit: u64) -> Result<Option<Vec<u8>>, String> {
    match storage.read_bounded(path, limit) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(epix_core::Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Could not read {path}: {e}")),
    }
}

fn verify_prior(
    signed: Option<&[u8]>,
    data: Option<&[u8]>,
    address: &str,
    auth: &str,
    manifest_path: &str,
) -> Result<(Value, u64), String> {
    match (signed, data) {
        (None, None) => Ok((json!({}), 0)),
        (Some(bytes), Some(data)) => {
            let prior: Value =
                serde_json::from_slice(bytes).map_err(|_| "Invalid prior user manifest")?;
            let files = prior["files"]
                .as_object()
                .ok_or("Missing signed file list")?;
            let tracker = &prior["files"]["trackers.txt"];
            if prior["address"] != address
                || prior["inner_path"] != manifest_path
                || !epix_content::verify_signer(&prior, auth)
                || files.len() != 1
                || tracker["size"].as_u64() != Some(data.len() as u64)
                || tracker["sha512"] != XiteStorage::hash_bytes(data)
                || [
                    "files_merged",
                    "files_optional",
                    "files_shard",
                    "includes",
                    "user_contents",
                ]
                .iter()
                .any(|field| prior.get(field).is_some())
            {
                return Err(
                    "User tracker manifest or file has other content or unsigned edits".into(),
                );
            }
            let version = prior["modified"]
                .as_u64()
                .ok_or("Invalid prior user tracker version")?;
            Ok((prior, version))
        }
        _ => Err("Incomplete or unsigned user tracker contribution".into()),
    }
}

pub(super) struct Contribution<'a> {
    pub xite: &'a str,
    pub addr: Address,
    pub storage: XiteStorage,
    pub manifest_path: &'a str,
    pub file: &'a str,
    pub child: Value,
    pub data: &'a [u8],
    /// Changed optional files only, keyed relative to this child.
    pub optional: &'a BTreeMap<String, Vec<u8>>,
    pub guard: super::ManifestGuard,
}

fn verify_direct(entry: &Value, bytes: &[u8]) -> Result<(), String> {
    if entry["size"].as_u64() != Some(bytes.len() as u64)
        || entry["sha512"] != XiteStorage::hash_bytes(bytes)
        || entry["b3"] != epix_blob::ObjId::of(bytes).to_string()
    {
        return Err("Contribution bytes differ from the signed file entry".into());
    }
    Ok(())
}

// Recovery binds locally staged bytes to their own digest. Also bind every
// destination and its exact bytes to the signed section before staging.
fn stage_plan<'a>(
    manifest: &str,
    child: &Value,
    file: &str,
    data: &'a [u8],
    optional: &'a BTreeMap<String, Vec<u8>>,
) -> Result<Vec<(String, &'a [u8])>, String> {
    use epix_content::verify;
    if !verify::is_child_manifest_path(manifest) || child["inner_path"] != manifest {
        return Err("Invalid contribution manifest".into());
    }
    let directory = manifest
        .strip_suffix("content.json")
        .ok_or("Missing child directory")?;
    let name = file
        .strip_prefix(directory)
        .ok_or("Contribution outside the signed child")?;
    let required = std::iter::once(("files", name, data));
    let changes = optional
        .iter()
        .map(|(path, bytes)| ("files_optional", path.as_str(), bytes.as_slice()));
    let mut plan = Vec::with_capacity(1 + optional.len());
    for (section, relative, bytes) in required.chain(changes) {
        if !verify::is_valid_relative_path(relative)
            || verify::is_vcs_control_path(relative)
            || verify::is_merge_manifest_alias(relative)
        {
            return Err("Invalid contribution file path".into());
        }
        if section == "files_optional" && child["optional_tree"] == 1 {
            epix_xite::optional_tree::verify_staged(child, optional, relative)?;
        } else {
            verify_direct(&child[section][relative], bytes)?;
        }
        plan.push((format!("{directory}{relative}"), bytes));
    }
    Ok(plan)
}

impl AppState {
    /// Commit one signed child, its required file and changed optional files. The
    /// caller verifies the prior revision under the same manifest guard.
    pub(super) async fn commit_contribution(
        &self,
        contribution: Contribution<'_>,
        check: &(dyn Fn() -> Result<(), String> + Send + Sync),
    ) -> Result<Vec<u8>, String> {
        let Contribution {
            xite,
            addr,
            storage,
            manifest_path,
            file,
            child,
            data,
            optional,
            guard,
        } = contribution;
        let plan = stage_plan(manifest_path, &child, file, data, optional)?;
        let signed = epix_content::dumps_content(&child).into_bytes();
        let transaction =
            Self::bind_manifest_transaction(&storage, xite, manifest_path, &signed, guard)?;
        let staging = XiteStorage::new(transaction.lease.stage_root.clone());
        for (path, bytes) in plan {
            let staged = transaction
                .lease
                .register_staged_bytes(&storage, &path, bytes)?;
            staging
                .write_atomic_durable(&staged, bytes)
                .map_err(|e| e.to_string())?;
        }
        let files = Self::signed_child_required_files(manifest_path, &child)?;
        self.commit_child_candidate_owned(
            super::ChildCandidate {
                key: xite,
                xite: &Xite::new(addr, storage.clone()),
                inner_path: manifest_path,
                bytes: &signed,
                files: &files,
                transaction: &transaction,
            },
            &mut UpdatePayload::default(),
            Some(check),
        )
        .await?;
        // The child promotion already registers all staged pages and retires
        // their previous objects. Only the tracker path needs the additional
        // full Store reconciliation. Revalidating every external file in the
        // node here can exhaust the EVX deadline for a one-page change.
        if optional.is_empty() {
            if let Err(e) = self
                .verify_current_store_xite_activated(xite, xite, &storage)
                .await
            {
                self.log(
                    "WARN",
                    format!("Signed contribution committed; Store refresh deferred: {e}"),
                )
                .await;
            }
        }
        transaction.lease.release_activation();
        self.ingest_file_from(xite, manifest_path, None).await;
        Ok(signed)
    }

    /// Sign only the supplied list, even if other locally edited files exist.
    /// The child verifier enforces the xite's signed user-content rules and
    /// the same store, journal and promotion path used by fileWriteSign.
    pub async fn commit_tracker_contribution(
        &self,
        xite: &str,
        auth: &str,
        expected_root: &[u8],
        data: &[u8],
        authorized: &(dyn Fn() -> Result<(), String> + Send + Sync),
    ) -> Result<TrackerContribution, String> {
        if data.is_empty() || data.len() as u64 > TRACKER_LIMIT {
            return Err("Tracker output exceeds the allowed range".into());
        }
        let identity = self
            .identity_for(xite)
            .await
            .filter(|identity| identity.auth_address == auth)
            .ok_or("The tracker contribution's selected identity changed")?;
        let addr = Address::parse(xite.to_owned()).map_err(|e| e.to_string())?;
        if !Address::parse(auth).is_ok_and(|address| address.is_account()) {
            return Err("Invalid tracker identity address".into());
        }
        let manifest_path = format!("data/users/{auth}/content.json");
        let tracker_path = format!("data/users/{auth}/trackers.txt");
        let guard = self.acquire_manifest_guard(xite, &manifest_path).await?;
        let storage = self.xite_storage(xite).await.ok_or("Xite is unavailable")?;
        let old_manifest = read_optional(&storage, &manifest_path, CHILD_LIMIT)?;
        let old_data = read_optional(&storage, &tracker_path, TRACKER_LIMIT)?;
        let (mut child, previous) = verify_prior(
            old_manifest.as_deref(),
            old_data.as_deref(),
            xite,
            auth,
            &manifest_path,
        )?;
        let modified = (now_secs().max(0) as u64).max(
            previous
                .checked_add(1)
                .ok_or("User tracker version overflow")?,
        );
        // Preserve metadata already signed by this contributor. The updater
        // cannot adopt new files or unpublished edits in the user directory.
        child["address"] = json!(xite);
        child["inner_path"] = json!(manifest_path);
        child["modified"] = json!(modified);
        child["cert_auth_type"] = json!(identity.cert_auth_type());
        child["cert_user_id"] = json!(identity.cert_user_id());
        child["cert_sign"] = json!(identity.cert_sign);
        child["files"] = json!({"trackers.txt": {
            "sha512": XiteStorage::hash_bytes(data), "size": data.len(),
            "b3": epix_blob::ObjId::of(data).to_string()
        }});
        let check = || -> Result<(), String> {
            let user = self.user.try_read().map_err(|_| "Identity is changing")?;
            if user
                .identity_for(xite)
                .is_none_or(|id| id.auth_address != auth)
                || storage
                    .read_bounded("content.json", expected_root.len() as u64)
                    .ok()
                    .as_deref()
                    != Some(expected_root)
                || read_optional(&storage, &manifest_path, CHILD_LIMIT)? != old_manifest
                || read_optional(&storage, &tracker_path, TRACKER_LIMIT)? != old_data
            {
                return Err(
                    "Tracker source, identity, or destination changed during refresh".into(),
                );
            }
            authorized()
        };
        check()?;
        let seed = self.record_seed(xite, auth).await;
        epix_content::user_proof::sign(&mut child, &identity.auth_privatekey, &seed, xite, &manifest_path)
            .map_err(|e| e.to_string())?;
        let signed = self
            .commit_contribution(
                Contribution {
                    xite,
                    addr,
                    storage: storage.clone(),
                    manifest_path: &manifest_path,
                    file: &tracker_path,
                    child,
                    data,
                    optional: &BTreeMap::new(),
                    guard,
                },
                &check,
            )
            .await?;
        Ok(TrackerContribution {
            xite: xite.to_owned(),
            auth_address: auth.to_owned(),
            manifest_path,
            signed,
            root: epix_blob::ObjId::of(expected_root),
            root_size: expected_root.len() as u64,
        })
    }

    pub async fn publish_tracker_contribution(
        self: &Arc<Self>,
        receipt: TrackerContribution,
        authorized: &(dyn Fn() -> Result<(), String> + Send + Sync),
    ) -> Result<usize, String> {
        if self.user_auth_address(&receipt.xite).await? != receipt.auth_address {
            return Err("Tracker signer changed before publication".into());
        }
        let storage = self
            .xite_storage(&receipt.xite)
            .await
            .ok_or("Xite is unavailable")?;
        let root = storage
            .read_bounded("content.json", receipt.root_size)
            .map_err(|e| e.to_string())?;
        if epix_blob::ObjId::of(&root) != receipt.root
            || read_optional(&storage, &receipt.manifest_path, CHILD_LIMIT)?.as_ref()
                != Some(&receipt.signed)
        {
            return Err("Signed configuration or contribution changed before publication".into());
        }
        authorized()?;
        self.publish_bytes_to(
            &receipt.xite,
            &receipt.manifest_path,
            receipt.signed,
            20,
            true,
            HashMap::new(),
            None,
        )
        .await
    }
}

#[cfg(test)]
#[path = "purchases/tests/stage.rs"]
mod stage_tests;

#[cfg(test)]
mod tests {
    use super::{json, now_secs, AppState, Value, XiteStorage};
    use crate::XiteEntry;
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn tracker_contributions_create_only_the_granted_child_and_preserve_drafts() {
        let directory = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("tracker-test", directory.path());
        let owner = epix_crypt::new_seed();
        let xite = epix_crypt::privatekey_to_address(&owner).unwrap();
        let storage = XiteStorage::new(directory.path().join("data").join(&xite));
        let mut governor = json!({
            "address": xite, "inner_path": "data/users/content.json", "modified": 1,
            "files": {}, "user_contents": {
                "permission_rules": {".*": {"files_allowed": "^trackers\\.txt$", "max_size": 131072}},
                "cert_signers": {"xid.epix": ["chain"]}
            }
        });
        epix_content::sign(&mut governor, &owner).unwrap();
        storage
            .write(
                "data/users/content.json",
                &serde_json::to_vec(&governor).unwrap(),
            )
            .unwrap();
        let mut root = json!({
            "address": xite, "inner_path":"content.json", "modified": 1, "files": {},
            "includes": {"data/users/content.json": {}}
        });
        epix_content::sign(&mut root, &owner).unwrap();
        let root_bytes = serde_json::to_vec(&root).unwrap();
        storage.write("content.json", &root_bytes).unwrap();
        state
            .add_xite(
                &xite,
                XiteEntry {
                    storage: storage.clone(),
                    content: Some(root),
                },
            )
            .await;
        assert!(!state.xite_owned(&xite).await);
        let auth = state.test_link_identity("zinctrackerfixture").await;
        let other = state.test_link_identity("zincsecondfixture").await;
        let tracker_path = format!("data/users/{auth}/trackers.txt");
        let manifest_path = format!("data/users/{auth}/content.json");
        let other_path = format!("data/users/{other}/trackers.txt");
        storage
            .write("trackers.txt", b"original publisher file")
            .unwrap();
        storage
            .write(&format!("data/users/{auth}/draft.txt"), b"unsigned draft")
            .unwrap();
        assert!(state
            .commit_tracker_contribution(&xite, &other, &root_bytes, b"wrong", &|| Ok(()))
            .await
            .is_err());
        assert!(state
            .commit_tracker_contribution(&xite, &auth, b"changed root", b"wrong", &|| Ok(()))
            .await
            .is_err());
        let checks = std::sync::atomic::AtomicUsize::new(0);
        let revoke = || {
            if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(())
            } else {
                Err("Revoked".into())
            }
        };
        assert!(state
            .commit_tracker_contribution(&xite, &auth, &root_bytes, b"revoked", &revoke)
            .await
            .is_err());
        assert!(!storage.exists(&tracker_path));
        assert!(!storage.exists(&manifest_path));
        let first = state
            .commit_tracker_contribution(&xite, &auth, &root_bytes, b"first", &|| Ok(()))
            .await
            .unwrap();
        assert_eq!(first.signed, storage.read(&manifest_path).unwrap());
        let signed: Value = serde_json::from_slice(&first.signed).unwrap();
        assert!(epix_content::verify_signer(&signed, &auth));
        assert_eq!(signed["files"].as_object().unwrap().len(), 1);
        state
            .commit_tracker_contribution(&xite, &auth, &root_bytes, b"second", &|| Ok(()))
            .await
            .unwrap();
        assert_eq!(storage.read(&tracker_path).unwrap(), b"second");
        assert_eq!(storage.read("content.json").unwrap(), root_bytes);
        assert_eq!(
            storage.read("trackers.txt").unwrap(),
            b"original publisher file"
        );
        assert!(!storage.exists(&other_path));
        let second_version: Value =
            serde_json::from_slice(&storage.read(&manifest_path).unwrap()).unwrap();
        let last_modified = second_version["modified"].as_i64().unwrap();
        // Signatures have one-second resolution. Give the second seeder a
        // provably newer signature regardless of auth-address tie breaking.
        while now_secs() <= last_modified {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        state.identity_select(&xite, Some(&other)).await.unwrap();
        state
            .commit_tracker_contribution(&xite, &other, &root_bytes, b"another seeder", &|| Ok(()))
            .await
            .unwrap();
        let parse = |bytes: &[u8]| Some(bytes.to_vec());
        assert_eq!(
            state.user_tracker_list(&xite, None, parse).await.as_deref(),
            Some(b"another seeder".as_slice())
        );
        assert_eq!(
            state
                .user_tracker_list(&xite, Some("zinctrackerfixture.epix"), parse)
                .await
                .as_deref(),
            Some(b"second".as_slice())
        );
        // A newer disk timestamp and a copied certificate cannot create a
        // third accepted signer or displace either verified contribution.
        let fake = "data/users/forged.epix";
        let mut bogus: Value = serde_json::from_slice(&first.signed).unwrap();
        let other_manifest = format!("data/users/{other}/content.json");
        let current: Value =
            serde_json::from_slice(&storage.read(&other_manifest).unwrap()).unwrap();
        while now_secs() <= current["modified"].as_i64().unwrap() {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        bogus["modified"] = json!(now_secs());
        bogus["inner_path"] = json!(format!("{fake}/content.json"));
        storage
            .write(
                &format!("{fake}/content.json"),
                &serde_json::to_vec(&bogus).unwrap(),
            )
            .unwrap();
        storage
            .write(&format!("{fake}/trackers.txt"), b"fake")
            .unwrap();
        assert_eq!(
            state.user_tracker_list(&xite, None, parse).await.as_deref(),
            Some(b"another seeder".as_slice())
        );
        storage.write(&other_path, b"changed bytes").unwrap();
        assert_eq!(
            state.user_tracker_list(&xite, None, parse).await.as_deref(),
            Some(b"second".as_slice())
        );
        assert!(state
            .user_tracker_list(&xite, Some("zincsecondfixture.epix"), parse)
            .await
            .is_none());
        state.identity_select(&xite, Some(&auth)).await.unwrap();
        storage.write(&tracker_path, b"local edits").unwrap();
        assert!(state
            .commit_tracker_contribution(&xite, &auth, &root_bytes, b"overwrite", &|| Ok(()))
            .await
            .is_err());
        assert_eq!(storage.read(&tracker_path).unwrap(), b"local edits");
    }
}
