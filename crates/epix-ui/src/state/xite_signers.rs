//! Sign the bound xite's root without disclosing keys to its page. The signer
//! list, file digests and signature all pass the normal root promotion checks.
use super::*;
use epix_content::signers;
use std::sync::Mutex;

pub(crate) const COMMANDS: &[&str] = &[
    "siteSignerList",
    "siteSignerChange",
    "siteSignerSign",
    "siteSignerAddress",
    "siteSignerPrepare",
    "siteSignerComplete",
    "siteSignerReview",
    "siteSignerApprove",
];

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum Request {
    SiteSignerList {},
    SiteSignerReview {
        revision: String,
        proposal: String,
    },
    SiteSignerApprove {
        revision: String,
        proposal: String,
        digest: String,
    },
    SiteSignerAddress {
        pubkey: String,
    },
    SiteSignerChange {
        action: String,
        signer: String,
        revision: String,
    },
    SiteSignerSign {
        identity: String,
        revision: String,
    },
    SiteSignerPrepare {
        pubkey: String,
        revision: String,
    },
    SiteSignerComplete {
        pubkey: String,
        revision: String,
        modified: f64,
        signature: String,
    },
}

pub(crate) enum Prompt {
    Wallet(WalletPrompt),
    Review {
        proof: String,
        digest: String,
        issued: std::time::Instant,
    },
}

pub(crate) struct WalletPrompt {
    signer: String,
    revision: String,
    modified: f64,
    issued: std::time::Instant,
    digest: String,
    salt: Option<Value>,
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn domain(owner: &str, content: &Value) -> String {
    epix_content::domain_signed_data(owner, &epix_content::signed_data(content))
}

// Share only a detached signature. Both nodes build the entire root locally.
// No owner signs a manifest supplied by the developer.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposal {
    identity: String,
    base: String,
    modified: f64,
    signature: String,
}

fn changed_paths(before: &Value, after: &Value) -> Vec<String> {
    let mut changed = std::collections::BTreeSet::new();
    for section in ["files", "files_optional", "files_shard"] {
        for map in [before, after]
            .iter()
            .filter_map(|v| v[section].as_object())
        {
            for path in map.keys() {
                if before[section].get(path) != after[section].get(path) {
                    changed.insert(path.clone());
                }
            }
        }
    }
    changed.into_iter().collect()
}

enum Operation {
    Change {
        add: bool,
        signer: String,
        key: String,
        pending_modified: f64,
    },
    Local {
        key: String,
    },
    Prepare {
        signer: String,
    },
    CheckProposal {
        text: String,
        // Only the explicit confirmation carries an owner key.
        approval: Option<(String, String)>,
    },
    Complete {
        prompt: WalletPrompt,
        signature: String,
    },
}

enum Outcome {
    Prepared(WalletPrompt, String),
    Review(Prompt, Value),
    Proposed(String),
    Signed(Value, Vec<u8>),
}

// Retain the manifest and tree locks through the entire blocking preparation,
// including when the original WebSocket task is cancelled.
fn prepare(
    mut view: Xite,
    root: Value,
    op: Operation,
    revision: String,
    version: &str,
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
    let owner_required = root.get("evx").is_some();
    let previous = root["modified"].as_f64().unwrap_or(0.0);
    let modified = (now_secs() as f64).max(previous + 1.0);
    let mut content = match op {
        Operation::Change {
            add,
            signer,
            key,
            pending_modified,
        } => {
            // Do not sweep unrelated edits or missing optional files into an
            // owner signature when all the operator reviewed was a delegation.
            let mut next = root;
            signers::change(&mut next, &key, add, &signer)?;
            next["modified"] = json!(modified.max(pending_modified + 1.0) as i64);
            epix_content::sign(&mut next, &key).map_err(|e| e.to_string())?;
            next
        }
        Operation::CheckProposal { text, approval } => {
            if !owner_required || text.len() > 4096 {
                return Err("A signed proposal requires a bound EVX root".into());
            }
            let proposal: Proposal =
                serde_json::from_str(&text).map_err(|_| "Invalid signed proposal")?;
            let sender = proposal.identity;
            if proposal.base != revision
                || !signers::delegates(&owner, &root)?.contains(&sender)
                || proposal.modified <= previous
                || proposal.modified > modified + 60.0
                || !epix_crypt::is_canonical_recoverable_signature(&proposal.signature)
            {
                return Err("Stale proposal or unauthorized developer".into());
            }
            let mut candidate = view
                .prepare_external_root(proposal.modified)
                .map_err(|e| e.to_string())?;
            candidate["epix_proposal_base"] = json!(revision);
            let payload = domain(&owner, &candidate);
            if !epix_crypt::verify(&payload, &sender, &proposal.signature) {
                return Err("The developer signature does not match the local files. Apply the matching edits before review.".into());
            }
            let hash = digest(payload.as_bytes());
            let Some((expected, key)) = approval else {
                let info = json!({"identity":sender,"modified":proposal.modified,
                    "changes": changed_paths(&root, &candidate),"digest":hash});
                return Ok(Outcome::Review(
                    Prompt::Review {
                        proof: digest(text.as_bytes()),
                        digest: hash,
                        issued: std::time::Instant::now(),
                    },
                    info,
                ));
            };
            if hash != expected {
                return Err("The reviewed files changed. Review again.".into());
            }
            epix_content::sign_domain(&mut candidate, &key, &owner).map_err(|e| e.to_string())?;
            candidate["signs"][&sender] = json!(proposal.signature);
            candidate
        }
        op => {
            let mut root = root;
            // The developer and owner may run different node versions.
            if !owner_required {
                root["epixnet_version"] = json!(version);
            }
            let modified = if let Operation::Complete { prompt, .. } = &op {
                // Sharded roots without an initial salt acquire one while
                // preparing. Reuse only the salt retained by this connection.
                if let Some(salt) = &prompt.salt {
                    root["edx_salt"] = salt.clone();
                }
                prompt.modified
            } else {
                modified
            };
            view.content = Some(root);
            let mut candidate = view
                .prepare_external_root(modified)
                .map_err(|e| e.to_string())?;
            if owner_required {
                candidate["epix_proposal_base"] = json!(revision);
            }
            match op {
                Operation::Local { key } => {
                    epix_content::sign_domain(&mut candidate, &key, &owner)
                        .map_err(|e| e.to_string())?;
                }
                Operation::Prepare { signer } => {
                    let payload = domain(&owner, &candidate);
                    return Ok(Outcome::Prepared(
                        WalletPrompt {
                            signer,
                            revision,
                            modified,
                            issued: std::time::Instant::now(),
                            salt: candidate.get("edx_salt").cloned(),
                            digest: digest(payload.as_bytes()),
                        },
                        payload,
                    ));
                }
                Operation::Complete { prompt, signature } => {
                    let payload = domain(&owner, &candidate);
                    if digest(payload.as_bytes()) != prompt.digest {
                        return Err(
                            "Files changed during wallet confirmation. Review again.".into()
                        );
                    }
                    let signature = epix_crypt::normalize_wallet_signature(&signature)?;
                    if !epix_crypt::verify(&payload, &prompt.signer, &signature) {
                        return Err(
                            "The wallet signature does not match this root and signer".into()
                        );
                    }
                    candidate["signs"] = json!({ (prompt.signer): signature });
                }
                Operation::Change { .. } | Operation::CheckProposal { .. } => unreachable!(),
            }
            if owner_required && !epix_content::verify_signer(&candidate, &owner) {
                let (identity, sig) = candidate["signs"]
                    .as_object()
                    .and_then(|signs| signs.iter().next())
                    .ok_or("Missing developer signature")?;
                let proposal = Proposal {
                    identity: identity.clone(),
                    base: revision,
                    modified,
                    signature: sig
                        .as_str()
                        .ok_or("Missing developer signature")?
                        .to_owned(),
                };
                return Ok(Outcome::Proposed(
                    serde_json::to_string(&proposal).map_err(|e| e.to_string())?,
                ));
            }
            candidate
        }
    };
    content
        .as_object_mut()
        .ok_or("Invalid root")?
        .remove("sign");
    let signed = epix_content::dumps_content(&content).into_bytes();
    view.stage_content(&signed).map_err(|e| e.to_string())?;
    Ok(Outcome::Signed(content, signed))
}

impl AppState {
    pub(crate) async fn signer_command(
        &self,
        address: &str,
        name: &str,
        params: &Value,
        pending: &Mutex<Option<Prompt>>,
    ) -> Result<Value, String> {
        let params = if name == "siteSignerList" && (params.is_null() || params == &json!([])) {
            json!({})
        } else {
            params.clone()
        };
        let request: Request = serde_json::from_value(json!({ (name): params }))
            .map_err(|_| "Invalid xite signer parameters")?;
        if let Request::SiteSignerAddress { pubkey } = request {
            return epix_crypt::signer_address(&pubkey).map(Value::String);
        }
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
        let revision = digest(&bytes);
        let list = signers::delegates(&canonical, &root)?;
        let owner_required = root.get("evx").is_some();
        let (identity, owner_key) = {
            let user = self.user.read().await;
            let key = user.xite_privatekey(&canonical).filter(|key| {
                epix_crypt::privatekey_to_address(key).ok().as_ref() == Some(&canonical)
            });
            (user.auth_address(address).ok(), key)
        };
        let describe = |list: Vec<String>, revision: String| {
            let can_sign = identity.as_ref().is_some_and(|id| list.contains(id));
            json!({"owner":canonical,"revision":revision,"signers":list,"identity":identity,
                   "can_sign":can_sign,"can_manage":owner_key.is_some(),"signs_required":1,"owner_required":owner_required})
        };
        let authorize = |id: &str| {
            if id != canonical && !list.iter().any(|v| v == id) {
                return Err("This address is not authorized to sign this xite");
            }
            Ok(())
        };
        let (expected, operation) = match request {
            Request::SiteSignerList {} => return Ok(describe(list, revision)),
            Request::SiteSignerChange {
                revision,
                signer,
                action,
            } => {
                let key = owner_key
                    .clone()
                    .ok_or("This node lacks the xite owner key")?;
                let add = match action.as_str() {
                    "add" => true,
                    "remove" => false,
                    _ => return Err("Choose add or remove".into()),
                };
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
                        add,
                        signer,
                        key,
                        pending_modified,
                    },
                )
            }
            Request::SiteSignerSign {
                revision,
                identity: signer,
            } => {
                if identity.as_ref() != Some(&signer) || !list.contains(&signer) {
                    return Err("Select an authorized developer identity for this xite".into());
                }
                let key = self.user_cert_auth_privatekey(address).await?;
                if epix_crypt::privatekey_to_address(&key)? != signer {
                    return Err("Developer identity changed".into());
                }
                (revision, Operation::Local { key })
            }
            Request::SiteSignerReview { revision, proposal } => {
                if owner_key.is_none() {
                    return Err("The owner key is required to review proposals".into());
                }
                (
                    revision,
                    Operation::CheckProposal {
                        text: proposal,
                        approval: None,
                    },
                )
            }
            Request::SiteSignerApprove {
                revision,
                proposal,
                digest: expected,
            } => {
                let key = owner_key
                    .clone()
                    .ok_or("The owner key is required to approve proposals")?;
                let Some(Prompt::Review {
                    proof,
                    digest: reviewed,
                    issued,
                }) = pending.lock().unwrap().take()
                else {
                    return Err("Review the proposal in this panel first".into());
                };
                if proof != digest(proposal.as_bytes())
                    || reviewed != expected
                    || issued.elapsed().as_secs() > 600
                {
                    return Err("Proposal changed or review expired. Review again.".into());
                }
                (
                    revision,
                    Operation::CheckProposal {
                        text: proposal,
                        approval: Some((reviewed, key)),
                    },
                )
            }
            Request::SiteSignerPrepare { revision, pubkey } => {
                let signer = epix_crypt::signer_address(&pubkey)?;
                authorize(&signer)?;
                (revision, Operation::Prepare { signer })
            }
            Request::SiteSignerComplete {
                revision,
                pubkey,
                modified,
                signature,
            } => {
                let signer = epix_crypt::signer_address(&pubkey)?;
                authorize(&signer)?;
                let Some(Prompt::Wallet(prompt)) = pending.lock().unwrap().take() else {
                    return Err("Prepare this xite in the wallet first".into());
                };
                if prompt.signer != signer
                    || prompt.modified != modified
                    || prompt.revision != revision
                    || prompt.issued.elapsed().as_secs() > 600
                {
                    return Err("Wallet prompt expired or changed. Prepare again.".into());
                }
                (revision, Operation::Complete { prompt, signature })
            }
            Request::SiteSignerAddress { .. } => unreachable!(),
        };
        if expected != revision {
            return Err("This signer list is out of date. Refresh and try again.".into());
        }
        let version = self.version.clone();
        let (outcome, guard, tree) = tokio::task::spawn_blocking(move || {
            (
                prepare(view, root, operation, revision, &version),
                guard,
                tree,
            )
        })
        .await
        .map_err(|e| format!("Signer preparation failed: {e}"))?;
        let (content, signed) = match outcome? {
            Outcome::Prepared(prompt, payload) => {
                let answer = json!({"identity":prompt.signer, "modified":prompt.modified,
                    "revision":prompt.revision, "payload":payload});
                *pending.lock().unwrap() = Some(Prompt::Wallet(prompt));
                return Ok(answer);
            }
            Outcome::Review(prompt, info) => {
                *pending.lock().unwrap() = Some(prompt);
                return Ok(info);
            }
            Outcome::Proposed(proposal) => {
                let mut answer = describe(list, digest(&bytes));
                answer["proposal"] = json!(proposal);
                return Ok(answer);
            }
            Outcome::Signed(content, signed) => (content, signed),
        };
        let updated = describe(signers::delegates(&canonical, &content)?, digest(&signed));
        let transaction =
            Self::bind_manifest_transaction(&storage, &canonical, "content.json", &signed, guard)?;
        let aliases = self.alias_keys(&canonical, address).await;
        drop(tree);
        if !self
            .commit_root_update(
                &aliases,
                &canonical,
                &storage,
                content,
                &signed,
                &transaction,
            )
            .await
        {
            return Err("Could not commit the signed root".into());
        }
        // Delegated signing never adopts ownership or persists an owner key.
        self.verify_current_store_xite_activated(address, &canonical, &storage)
            .await?;
        self.push_xite_info(address).await;
        Ok(updated)
    }
}

#[cfg(test)]
mod tests;
