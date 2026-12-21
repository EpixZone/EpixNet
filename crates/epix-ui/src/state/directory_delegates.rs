//! Local wrapper controls for static, owner-authorized directory publishers.
//! Only the public key crosses the socket. A confirmation always names the
//! exact signed root the user reviewed, including the individual grant IDs.
use super::{now_secs, xite_signers::SigningRoot, AppState};
use epix_content::{
    delegation::{self, POLICY},
    dumps_content, publisher,
};
use epix_crypt::hybrid;
use epix_xite::Xite;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    #[serde(rename = "siteDirectoryList")]
    List {},
    #[serde(rename = "siteDirectoryFingerprint")]
    Fingerprint { public_key: String },
    #[serde(rename = "siteDirectoryChange")]
    Change(Change),
    #[serde(rename = "siteDirectorySign")]
    Sign {
        directory: String,
        revision: String,
        #[serde(default)]
        as_owner: bool,
    },
}

#[derive(serde::Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
enum Change {
    Grant {
        directory: String,
        public_key: String,
        revision: String,
    },
    Revoke {
        directory: String,
        fingerprint: String,
        revision: String,
    },
}

pub(super) fn revision(root: &Value) -> String {
    hex::encode(Sha256::digest(dumps_content(root).as_bytes()))
}

/// Page-initiated ordinary signing can read an edited root from disk.
/// Never turn such an edit into an owner-approved grant or revocation.
pub(super) fn check_unchanged(current: Option<&Value>, draft: &Value) -> Result<(), String> {
    fn scopes(content: &Value) -> std::collections::BTreeMap<&String, &Value> {
        content["includes"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(_, rule)| rule.get(POLICY).is_some())
            .collect()
    }
    if scopes(current.unwrap_or(&Value::Null)) != scopes(draft) {
        return Err("Use Manage → Directory publishing to change directory permissions.".into());
    }
    Ok(())
}

fn fingerprint(public_key: &str) -> Result<String, String> {
    hybrid::fingerprint(public_key).ok_or_else(|| "Enter a valid ML-DSA-65 public key.".into())
}

fn manifest_path(directory: &str) -> Result<String, String> {
    let path = format!("{directory}/content.json");
    delegation::validate_path(&path)?;
    Ok(path)
}

fn describe(root: &Value, public_key: &str, can_manage: bool) -> Result<Value, String> {
    let local = fingerprint(public_key)?;
    let mut directories = Vec::new();
    for (path, rule) in root["includes"].as_object().into_iter().flatten() {
        let Some(grants) = rule[POLICY].as_object() else {
            continue;
        };
        let delegates: Vec<_> = grants
            .keys()
            .map(|id| json!({"fingerprint": id, "local": id == &local}))
            .collect();
        directories.push(json!({
            "directory":path.trim_end_matches("/content.json"),
            "delegates":delegates, "can_sign":grants.contains_key(&local)
        }));
    }
    Ok(
        json!({"available":true,"owner":root["address"],"can_manage":can_manage,
        "manage_error":Xite::require_single_signer(root).err(),
        "revision":revision(root),"public_key":public_key,"fingerprint":local,
        "directories":directories}),
    )
}

struct Owner {
    key: Zeroizing<String>,
    seed: Zeroizing<[u8; 32]>,
}

impl AppState {
    async fn directory_owner(&self, root: &Value) -> Result<Option<Owner>, String> {
        let canonical = root["address"].as_str().ok_or("Missing Xite address")?;
        let Some(key) = self.xite_privatekey(canonical).await.map(Zeroizing::new) else {
            return Ok(None);
        };
        let account = publisher::classical_owner(root)?;
        if epix_crypt::privatekey_to_address(&key)? != account {
            return Ok(None);
        }
        let seed = self.publisher_seed(canonical, &account).await;
        Ok(
            (publisher::public_key(root)? == Some(hybrid::public_key(&seed).as_str()))
                .then_some(Owner { key, seed }),
        )
    }

    pub(super) async fn directory_delegate_seed(&self, canonical: &str) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(
            self.derive_consumer_seed("epix/xite/directory-delegate/ml-dsa-65/v1", canonical)
                .await,
        )
    }

    pub(crate) async fn directory_command(
        &self,
        address: &str,
        name: &str,
        params: &Value,
    ) -> Result<Value, String> {
        let request: Request = serde_json::from_value(json!({(name):params}))
            .map_err(|_| "Invalid directory publishing parameters")?;
        match request {
            Request::Fingerprint { public_key } => fingerprint(&public_key).map(Value::String),
            Request::Sign {
                directory,
                revision,
                as_owner,
            } => {
                self.sign_directory_delegate(
                    address,
                    &manifest_path(&directory)?,
                    &revision,
                    as_owner,
                )
                .await?;
                Ok(json!("ok"))
            }
            Request::List {} => {
                let current = self.lock_signing_root(address).await?;
                let canonical = current.view.address.as_str();
                if !epix_crypt::is_pq_xite(canonical) {
                    return Ok(json!({"available":false}));
                }
                let can_manage = Xite::require_single_signer(&current.root).is_ok()
                    && self.directory_owner(&current.root).await?.is_some();
                let seed = self.directory_delegate_seed(canonical).await;
                describe(&current.root, &hybrid::public_key(&seed), can_manage)
            }
            Request::Change(change) => {
                // A socket disconnect must not interrupt promotion between
                // creating the protected include and committing its root.
                let state = self.owned_state();
                let bound = address.to_owned();
                tokio::spawn(async move { state.change_directory(&bound, change).await })
                    .await
                    .map_err(|e| format!("Directory update failed: {e}"))?
            }
        }
    }

    async fn change_directory(&self, address: &str, change: Change) -> Result<Value, String> {
        let current = self.lock_signing_root(address).await?;
        let canonical = current.view.address.as_str().to_owned();
        if !epix_crypt::is_pq_xite(&canonical) {
            return Err("Directory publishing requires a native dual-key Xite".into());
        }
        Xite::require_single_signer(&current.root)?;
        if self
            .pending_updates
            .lock()
            .unwrap()
            .contains_key(&canonical)
        {
            return Err("A root update is syncing. Refresh after it finishes.".into());
        }
        let owner = self
            .directory_owner(&current.root)
            .await?
            .ok_or("This node needs both Xite owner keys")?;
        let local = self.directory_delegate_seed(&canonical).await;
        let (current, initial) =
            tokio::task::spawn_blocking(move || prepare(current, change, owner))
                .await
                .map_err(|e| format!("Directory signing failed: {e}"))??;
        let SigningRoot {
            view,
            root,
            bytes,
            locks,
        } = current;
        let mut updated = describe(&root, &hybrid::public_key(&local), true)?;
        if let Some((path, child)) = &initial {
            updated["initial_path"] = json!(path);
            view.storage
                .write_atomic_durable(path, child)
                .map_err(|e| e.to_string())?;
        }
        let result = self
            .commit_signing_root(address, &canonical, &view.storage, root, &bytes, locks)
            .await;
        if let (Err(_), Some((path, child))) = (&result, initial) {
            // Never undo a successful root promotion if only the subsequent
            // Store refresh failed, or overwrite a newer child.
            let _tree = self.tree_mutation_lock(&canonical).lock_owned().await;
            if view
                .storage
                .read("content.json")
                .is_ok_and(|served| served != bytes)
                && view.storage.read(&path).is_ok_and(|stored| stored == child)
            {
                view.storage
                    .delete_durable(&path)
                    .map_err(|e| e.to_string())?;
            }
        }
        result.map(|()| updated)
    }
}

// A new boundary moves only previously signed declarations. Never adopt an
// untracked child manifest, unsigned edits, or a different signer's policy.
fn initialize(view: &Xite, root: &mut Value, path: &str) -> Result<Value, String> {
    if view.storage.exists(path) {
        return Err("This directory already has an unmanaged content.json".into());
    }
    let prefix = path.trim_end_matches("content.json");
    let mut child = json!({"address":root["address"],"inner_path":path,
        "modified":root["modified"],"files":{}});
    let mut moved = false;
    for field in ["files", "files_optional"] {
        let Some(entries) = root.get_mut(field).and_then(Value::as_object_mut) else {
            continue;
        };
        let paths: Vec<_> = entries
            .keys()
            .filter(|p| p.starts_with(prefix))
            .cloned()
            .collect();
        for name in paths {
            let mut info = entries.remove(&name).ok_or("Missing file declaration")?;
            let fields = info.as_object_mut().ok_or("Invalid file declaration")?;
            fields.remove("bundle");
            fields.remove("off");
            child[field][&name[prefix.len()..]] = info;
            moved = true;
        }
    }
    if moved && root.get("edx").is_some() {
        view.repack_root_files(root).map_err(|e| e.to_string())?;
    }
    root["includes"][path] = json!({"hybrid_owner":true,"includes_allowed":false});
    Ok(child)
}

impl Change {
    fn path(&self, root: &Value) -> Result<String, String> {
        let (dir, expected) = match self {
            Self::Grant {
                directory,
                revision,
                ..
            }
            | Self::Revoke {
                directory,
                revision,
                ..
            } => (directory, revision),
        };
        if expected != &revision(root) {
            return Err(
                "The signed root changed. Refresh directory permissions and try again.".into(),
            );
        }
        manifest_path(dir)
    }

    fn apply(self, rule: &mut Value) -> Result<(), String> {
        if rule["hybrid_owner"] != true {
            return Err("Only a new or owner-protected directory can be delegated.".into());
        }
        match self {
            Self::Grant { public_key, .. } => {
                let id = fingerprint(&public_key)?;
                if rule[POLICY].get(&id).is_some() {
                    return Err("This key already has access to this directory.".into());
                }
                rule[POLICY][id] = json!({"ml_dsa_65":public_key,"grant":epix_crypt::new_seed()});
            }
            Self::Revoke { fingerprint, .. } => {
                // Keep the empty grant map. Owner protection remains mandatory
                // and the UI can still offer recovery with the owner keys.
                rule[POLICY]
                    .as_object_mut()
                    .and_then(|m| m.remove(&fingerprint))
                    .ok_or("This key has no grant for this directory.")?;
            }
        }
        Ok(())
    }
}

type InitialChild = Option<(String, Vec<u8>)>;

fn prepare(
    mut current: SigningRoot,
    change: Change,
    owner: Owner,
) -> Result<(SigningRoot, InitialChild), String> {
    let SigningRoot {
        view, root, bytes, ..
    } = &mut current;
    let path = change.path(root)?;
    if view
        .storage
        .read("content.json")
        .map_err(|e| e.to_string())?
        != *bytes
    {
        return Err("The root changed. Refresh directory permissions and try again.".into());
    }
    if root.get("includes").is_some_and(|i| !i.is_object()) {
        return Err("Invalid root include rules".into());
    }
    let previous = root["modified"].as_f64().ok_or("Missing root time")?;
    root["modified"] = json!((now_secs() as f64).max(previous + 1.0) as i64);
    let initial = if root["includes"].get(&path).is_none() {
        if !matches!(change, Change::Grant { .. }) {
            return Err("No directory grant to revoke.".into());
        }
        Some(initialize(view, root, &path)?)
    } else {
        None
    };
    change.apply(&mut root["includes"][&path])?;
    publisher::sign(root, &owner.key, &owner.seed)?;
    *bytes = dumps_content(root).into_bytes();
    view.stage_content(bytes).map_err(|e| e.to_string())?;
    let initial = if let Some(mut child) = initial {
        publisher::sign_include(root, &mut child, &owner.key, &owner.seed)?;
        let signed = dumps_content(&child).into_bytes();
        verify_publication(root, &path, &signed)?;
        Some((path, signed))
    } else {
        None
    };
    Ok((current, initial))
}

/// Verify first grants against the staged signed root, and retries against
/// the active root. An edited disk root cannot resurrect a revoked grant.
pub(super) fn verify_publication(root: &Value, path: &str, bytes: &[u8]) -> Result<(), String> {
    if root["includes"][path].get(POLICY).is_none() {
        return Ok(());
    }
    let child: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let context = super::VerifiedAuthorityContext {
        canonical: root["address"].as_str().ok_or("Missing Xite address")?,
        contents: &std::collections::HashMap::from([("content.json".to_owned(), root.clone())]),
        storage: None,
        staged: None,
        xid_map: &Default::default(),
    };
    epix_content::verify_content_file(path, &child, bytes.len() as i64, &context)
        .map_err(|e| format!("Review and sign this directory again before publishing. {e}"))
}

#[cfg(test)]
mod tests;
