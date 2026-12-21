//! Sign the bound xite's root without disclosing keys to its page. The signer
//! list, file digests and signature all pass the normal root promotion checks.
mod approvals;

use super::{canonical_address, now_secs, AppState, ManifestGuard};
use epix_content::signers;
use epix_core::Address;
use epix_xite::Xite;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Mutex;

pub(crate) const COMMANDS: &[&str] = &[
    "siteDirectoryList",
    "siteDirectoryFingerprint",
    "siteDirectoryChange",
    "siteDirectorySign",
    "siteSignerList",
    "siteSignerReview",
    "siteSignerChange",
    "siteSignerSign",
    "siteSignerAddress",
    "siteSignerPrepare",
    "siteSignerComplete",
];

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    #[serde(rename = "siteSignerList")]
    List {},
    #[serde(rename = "siteSignerReview")]
    Review { revision: String, bundle: String },
    #[serde(rename = "siteSignerAddress")]
    Address { account: String },
    #[serde(rename = "siteSignerChange")]
    Change {
        action: String,
        #[serde(default)]
        signer: String,
        required: Option<u64>,
        revision: String,
    },
    #[serde(rename = "siteSignerSign")]
    Sign {
        bundle: Option<String>,
        identity: String,
        revision: String,
    },
    #[serde(rename = "siteSignerPrepare")]
    Prepare {
        bundle: Option<String>,
        account: String,
        revision: String,
    },
    #[serde(rename = "siteSignerComplete")]
    Complete {
        account: String,
        revision: String,
        modified: f64,
        signature: String,
    },
}

pub(crate) struct WalletPrompt {
    signer: String,
    revision: String,
    modified: f64,
    issued: std::time::Instant,
    digest: String,
    salt: Option<Value>,
    bundle: Option<String>,
}

impl WalletPrompt {
    // Consume a prompt even if the response is stale or mismatched.
    fn take(
        pending: &Mutex<Option<Self>>,
        signer: &str,
        revision: &str,
        modified: f64,
    ) -> Result<Self, String> {
        let prompt = pending
            .lock()
            .unwrap()
            .take()
            .ok_or("Prepare this xite in the wallet first")?;
        if prompt.signer != signer
            || prompt.modified != modified
            || prompt.revision != revision
            || prompt.issued.elapsed().as_secs() > 600
        {
            return Err("Wallet prompt expired or changed. Prepare again.".into());
        }
        Ok(prompt)
    }

    fn verify_signature(&self, payload: &str, signature: &str) -> Result<String, String> {
        if digest(payload.as_bytes()) != self.digest {
            return Err("Files changed during wallet confirmation. Review again.".into());
        }
        let signature = epix_crypt::normalize_wallet_signature(signature)?;
        if !epix_content::verify_wallet_root(payload, &self.signer, &signature) {
            return Err("The wallet signature does not match this root and signer".into());
        }
        Ok(signature)
    }
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn domain(owner: &str, content: &Value) -> String {
    epix_content::domain_signed_data(owner, &epix_content::signed_data(content))
}

enum Operation {
    Review,
    Change {
        action: String,
        required: Option<u64>,
        signer: String,
        key: String,
        pending_modified: f64,
    },
    Local {
        signer: String,
        key: String,
    },
    Prepare {
        signer: String,
    },
    Complete {
        prompt: WalletPrompt,
        signature: String,
    },
}

enum Outcome {
    Partial(Value),
    Prepared(WalletPrompt, String),
    Signed(Value, Vec<u8>),
}

fn unsigned_root(
    view: &mut Xite,
    root: &Value,
    op: &Operation,
    modified: f64,
    version: &str,
) -> Result<Value, String> {
    let mut source = root.clone();
    source["epixnet_version"] = json!(version);
    // Rebuild the exact root shown to the wallet, including its original salt.
    let time = if let Operation::Complete { prompt, .. } = op {
        if let Some(salt) = &prompt.salt {
            source["edx_salt"] = salt.clone();
        }
        prompt.modified
    } else {
        modified
    };
    view.content = Some(source);
    let mut fresh = view
        .prepare_external_root(time)
        .map_err(|e| e.to_string())?;
    fresh["signs"] = json!({});
    Ok(fresh)
}

fn check_candidate_signer(owner: &str, signer: &str, candidate: &Value) -> Result<(), String> {
    if signer != owner {
        if !signers::delegates(owner, candidate)?.iter().any(|id| id == signer) {
            return Err("This address is not authorized to sign this xite".into());
        }
        if candidate.get("evx").is_some() && candidate[signers::POLICY]["publish"] != true {
            return Err("The owner must remove and re-add legacy signers to grant EVX publishing access".into());
        }
    }
    if candidate["signs"].get(signer).is_some() {
        return Err(
            "This address already signed the update. Choose a different signer.".into(),
        );
    }
    Ok(())
}

// Retain the manifest and tree locks through the entire blocking preparation,
// including when the original WebSocket task is cancelled.
fn prepare(
    mut view: Xite,
    root: Value,
    op: Operation,
    bundle: Option<String>,
    revision: String,
    version: &str,
    publisher_seed: Option<&[u8; 32]>,
) -> Result<Outcome, String> {
    let bytes = view
        .storage
        .read("content.json")
        .map_err(|e| e.to_string())?;
    if digest(&bytes) != revision {
        return Err("The root changed. Refresh signers and try again.".into());
    }
    view.stage_content(&bytes).map_err(|e| e.to_string())?;
    if view.content.as_ref() != Some(&root) {
        return Err("The active root changed. Refresh signers and try again.".into());
    }
    let owner = view.address.as_str().to_owned();
    let previous = root["modified"].as_f64().unwrap_or(0.0);
    let modified = (now_secs() as f64).max(previous + 1.0);
    let mut content = match op {
        Operation::Change {
            action,
            required,
            signer,
            key,
            pending_modified,
        } => {
            // A policy edit only covers the committed files.
            approvals::check_published_files(&view)?;
            let mut next = root.clone();
            match (action.as_str(), required) {
                ("threshold", Some(n)) if signer.is_empty() => {
                    signers::set_required(&mut next, &key, n)?
                }
                ("add", Some(n)) => {
                    signers::change_with_required(&mut next, &key, true, &signer, n)?
                }
                ("add" | "remove", None) => {
                    signers::change(&mut next, &key, action == "add", &signer)?
                }
                _ => return Err("Choose a signer or a signature threshold".into()),
            }
            next["modified"] = json!(modified.max(pending_modified + 1.0) as i64);
            if let Some(seed) = publisher_seed {
                epix_content::publisher::sign(&mut next, &key, seed)?;
            } else {
                let signature = epix_crypt::sign_keccak(&domain(&owner, &next), &key)?;
                next["signs"] = json!({ (owner.clone()): signature });
            }
            next
        }
        op => {
            let mut candidate = if let Some(text) = &bundle {
                approvals::rebuild(&mut view, &root, &revision, text, version)?
            } else {
                unsigned_root(&mut view, &root, &op, modified, version)?
            };
            let signer = match &op {
                Operation::Review => {
                    return Ok(Outcome::Partial(approvals::describe(
                        &root, &candidate, &revision,
                    )?))
                }
                Operation::Local { signer, .. } | Operation::Prepare { signer } => signer.clone(),
                Operation::Complete { prompt, .. } => prompt.signer.clone(),
                Operation::Change { .. } => unreachable!(),
            };
            check_candidate_signer(&owner, &signer, &candidate)?;
            let payload = domain(&owner, &candidate);
            let signature = match op {
                Operation::Local { key, .. } => match publisher_seed.filter(|_| signer == owner) {
                    Some(seed) => epix_content::publisher::approve(&mut candidate, &key, seed)?,
                    None => epix_crypt::sign_keccak(&payload, &key)?,
                },
                Operation::Prepare { .. } => {
                    let message = epix_content::wallet_root_message(&payload, &signer)
                        .ok_or("Invalid Xite root for wallet signing")?;
                    return Ok(Outcome::Prepared(
                        WalletPrompt {
                            signer,
                            revision,
                            bundle,
                            modified: candidate["modified"]
                                .as_f64()
                                .ok_or("Missing modified time")?,
                            issued: std::time::Instant::now(),
                            salt: candidate.get("edx_salt").cloned(),
                            digest: digest(payload.as_bytes()),
                        },
                        message,
                    ));
                }
                Operation::Complete { prompt, signature } => {
                    prompt.verify_signature(&payload, &signature)?
                }
                _ => unreachable!(),
            };
            candidate["signs"][&signer] = json!(signature);
            candidate
        }
    };
    content
        .as_object_mut()
        .ok_or("Invalid root")?
        .remove("sign");
    let count = content["signs"]
        .as_object()
        .ok_or("Missing signatures")?
        .len() as u64;
    let missing_owner = publisher_seed.is_some() && content["signs"].get(&owner).is_none();
    if missing_owner || count < signers::required(&content)? {
        return Ok(Outcome::Partial(approvals::describe(
            &root, &content, &revision,
        )?));
    }
    let signed = epix_content::dumps_content(&content).into_bytes();
    view.stage_content(&signed).map_err(|e| e.to_string())?;
    Ok(Outcome::Signed(content, signed))
}

fn check_local_delegate(
    active: &Value,
    signer: &str,
    identity: Option<&str>,
    has_bundle: bool,
) -> Result<(), String> {
    // A bundle can grant a new signer. prepare checks the rebuilt policy before signing.
    if !has_bundle
        && active["legacy_evx"] == true
        && active["signers"]
            .as_array()
            .is_some_and(|list| list.iter().any(|id| id == signer))
    {
        return Err(
            "The owner must remove and re-add legacy signers to grant EVX publishing access".into(),
        );
    }
    if identity != Some(signer) || (!has_bundle && active["can_sign"] != true) {
        return Err("Select an authorized developer identity for this xite".into());
    }
    Ok(())
}

pub(super) struct SigningLocks {
    guard: ManifestGuard,
    tree: tokio::sync::OwnedMutexGuard<()>,
}

pub(super) struct SigningRoot {
    pub view: Xite,
    pub root: Value,
    pub bytes: Vec<u8>,
    pub locks: SigningLocks,
}

impl AppState {
    pub(super) async fn lock_signing_root(&self, address: &str) -> Result<SigningRoot, String> {
        let activation = self.activation_read_fresh().await;
        let (canonical, storage) = {
            let xites = self.xites.read().await;
            let xite = xites.get(address).ok_or("Unknown xite")?;
            (
                canonical_address(xite.content.as_ref(), address),
                xite.storage.clone(),
            )
        };
        let manifest = self
            .acquire_manifest_mutex(&canonical, "content.json")
            .await?;
        let guard = ManifestGuard {
            _activation: Some(activation),
            _manifest: Some(manifest),
        };
        let tree = self.tree_mutation_lock(&canonical).lock_owned().await;
        let root = {
            let xites = self.xites.read().await;
            let current = xites.get(address).ok_or("Unknown xite")?;
            if current.storage.root() != storage.root()
                || canonical_address(current.content.as_ref(), address) != canonical
            {
                return Err("Xite changed before signing".into());
            }
            current.content.clone().ok_or("No signed content.json")?
        };
        let mut view = Xite::new(
            Address::parse(canonical.clone()).map_err(|e| e.to_string())?,
            storage.clone(),
        );
        let bytes = storage.read("content.json").map_err(|e| e.to_string())?;
        view.stage_content(&bytes)
            .map_err(|e| format!("A verified root is required: {e}"))?;
        if view.content.as_ref() != Some(&root) {
            return Err("Sign or revert pending content.json edits before managing signers".into());
        }
        Ok(SigningRoot { view, root, bytes, locks: SigningLocks { guard, tree } })
    }

    pub(super) async fn commit_signing_root(
        &self,
        address: &str,
        canonical: &str,
        storage: &epix_xite::XiteStorage,
        content: Value,
        signed: &[u8],
        SigningLocks { guard, tree }: SigningLocks,
    ) -> Result<(), String> {
        let transaction =
            Self::bind_manifest_transaction(storage, canonical, "content.json", signed, guard)?;
        let aliases = self.alias_keys(canonical, address).await;
        drop(tree);
        if !self
            .commit_root_update(
                &aliases,
                canonical,
                storage,
                content,
                signed,
                &transaction,
            )
            .await
        {
            return Err("Could not commit the signed root".into());
        }
        // Delegated signing never adopts ownership or persists an owner key.
        self.verify_current_store_xite_activated(address, canonical, storage)
            .await?;
        self.push_xite_info(address).await;
        Ok(())
    }
}

impl AppState {
    pub(crate) async fn signer_command(
        &self,
        address: &str,
        name: &str,
        params: &Value,
        pending: &Mutex<Option<WalletPrompt>>,
    ) -> Result<Value, String> {
        let params = if name == "siteSignerList" && (params.is_null() || params == &json!([])) {
            json!({})
        } else {
            params.clone()
        };
        let request: Request = serde_json::from_value(json!({ (name): params }))
            .map_err(|_| "Invalid xite signer parameters")?;
        if let Request::Address { account } = request {
            return epix_crypt::signer_address(&account).map(Value::String);
        }
        let SigningRoot { view, root, bytes, locks } = self.lock_signing_root(address).await?;
        let canonical = view.address.as_str().to_owned();
        let storage = view.storage.clone();
        let revision = digest(&bytes);
        let classical_owner = epix_content::publisher::classical_owner(&root)?;
        let (identity, owner_key) = {
            let user = self.user.read().await;
            let key = user.xite_privatekey(&canonical).filter(|key| {
                epix_crypt::privatekey_to_address(key).ok().as_ref() == Some(&classical_owner)
            });
            (user.auth_address(address).ok(), key)
        };
        let describe = |content: &Value, revision: &str| -> Result<Value, String> {
            let list = signers::delegates(&canonical, content)?;
            let legacy = !list.is_empty() && content[signers::POLICY]["publish"] != true;
            let legacy_evx = legacy && content.get("evx").is_some();
            let can_sign = !legacy_evx && identity.as_ref().is_some_and(|id| list.contains(id));
            Ok(
                json!({"owner":canonical,"revision":revision,"signers":list,"identity":identity,
                   "legacy_evx":legacy_evx,"legacy":legacy,"can_sign":can_sign,"can_manage":owner_key.is_some(),
                   "signs_required":signers::required(content)?}),
            )
        };
        let mut active = describe(&root, &revision)?;
        let (expected, operation, bundle) = match request {
            Request::List {} => return Ok(active),
            Request::Review { revision, bundle } => (revision, Operation::Review, Some(bundle)),
            Request::Change {
                revision,
                signer,
                action,
                required,
            } => {
                let key = owner_key
                    .clone()
                    .ok_or("This node lacks the xite owner key")?;
                // A delegate may have announced a root whose files are
                // still in flight. Revoke against the last *committed* files,
                // with a timestamp after that staged candidate. Never roll
                // back another owner-authorized policy in the process.
                let pending_modified = {
                    let updates = self.pending_updates.lock().unwrap();
                    if let Some(staged) = updates.get(&canonical) {
                        signers::check_transition(&canonical, &staged.content, &root)?;
                        staged.modified()
                    } else {
                        0.0
                    }
                };
                (
                    revision,
                    Operation::Change {
                        action,
                        required,
                        signer,
                        key,
                        pending_modified,
                    },
                    None,
                )
            }
            Request::Sign {
                revision,
                identity: signer,
                bundle,
            } => {
                let key = if signer == canonical && (signers::required(&root)? > 1 || epix_content::publisher::public_key(&root)?.is_some()) {
                    owner_key
                        .clone()
                        .ok_or("This node lacks the xite owner key")?
                } else {
                    check_local_delegate(&active, &signer, identity.as_deref(), bundle.is_some())?;
                    self.user_cert_auth_privatekey(address).await?
                };
                let expected_key = if signer == canonical { &classical_owner } else { &signer };
                if epix_crypt::privatekey_to_address(&key)? != *expected_key {
                    return Err("Developer identity changed".into());
                }
                (revision, Operation::Local { signer, key }, bundle)
            }
            Request::Prepare {
                revision,
                account,
                bundle,
            } => {
                let signer = epix_crypt::signer_address(&account)?;
                (revision, Operation::Prepare { signer }, bundle)
            }
            Request::Complete {
                revision,
                account,
                modified,
                signature,
            } => {
                let signer = epix_crypt::signer_address(&account)?;
                let mut prompt = WalletPrompt::take(pending, &signer, &revision, modified)?;
                let bundle = prompt.bundle.take();
                (revision, Operation::Complete { prompt, signature }, bundle)
            }
            Request::Address { .. } => unreachable!(),
        };
        if expected != revision {
            return Err("This signer list is out of date. Refresh and try again.".into());
        }
        let version = self.version.clone();
        let seed = if epix_content::publisher::public_key(&root)?.is_some() {
            Some(self.publisher_seed(&canonical, &classical_owner).await)
        } else {
            None
        };
        let (outcome, locks) = tokio::task::spawn_blocking(move || {
            (
                prepare(view, root, operation, bundle, revision, &version, seed.as_deref()),
                locks,
            )
        })
        .await
        .map_err(|e| format!("Signer preparation failed: {e}"))?;
        let (content, signed) = match outcome? {
            Outcome::Partial(info) => {
                active["pending"] = info;
                return Ok(active);
            }
            Outcome::Prepared(prompt, payload) => {
                let answer = json!({"identity":prompt.signer, "modified":prompt.modified,
                    "revision":prompt.revision, "payload":payload});
                *pending.lock().unwrap() = Some(prompt);
                return Ok(answer);
            }
            Outcome::Signed(content, signed) => (content, signed),
        };
        let updated = describe(&content, &digest(&signed))?;
        self.commit_signing_root(address, &canonical, &storage, content, &signed, locks)
            .await?;
        Ok(updated)
    }
}

#[cfg(test)]
mod tests;
