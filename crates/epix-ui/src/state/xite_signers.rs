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
];

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum Request {
    SiteSignerList {},
    SiteSignerAddress {
        account: String,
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
        account: String,
        revision: String,
    },
    SiteSignerComplete {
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
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn domain(owner: &str, content: &Value) -> String {
    epix_content::domain_signed_data(owner, &epix_content::signed_data(content))
}

enum Operation {
    Change {
        add: bool,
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
    Prepared(WalletPrompt, String),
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
            let signature = epix_crypt::sign_keccak(&domain(&owner, &next), &key)?;
            next["signs"] = json!({ (owner): signature });
            next
        }
        op => {
            let mut root = root;
            root["epixnet_version"] = json!(version);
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
            match op {
                Operation::Local { signer, key } => {
                    let signature = epix_crypt::sign_keccak(&domain(&owner, &candidate), &key)?;
                    candidate["signs"] = json!({ (signer): signature });
                }
                Operation::Prepare { signer } => {
                    let payload = domain(&owner, &candidate);
                    let message = epix_content::wallet_root_message(&payload, &signer)
                        .ok_or("Invalid Xite root for wallet signing")?;
                    return Ok(Outcome::Prepared(
                        WalletPrompt {
                            signer,
                            revision,
                            modified,
                            issued: std::time::Instant::now(),
                            salt: candidate.get("edx_salt").cloned(),
                            digest: digest(payload.as_bytes()),
                        },
                        message,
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
                    if !epix_content::verify_wallet_root(&payload, &prompt.signer, &signature) {
                        return Err(
                            "The wallet signature does not match this root and signer".into()
                        );
                    }
                    candidate["signs"] = json!({ (prompt.signer): signature });
                }
                Operation::Change { .. } => unreachable!(),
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
        pending: &Mutex<Option<WalletPrompt>>,
    ) -> Result<Value, String> {
        let params = if name == "siteSignerList" && (params.is_null() || params == &json!([])) {
            json!({})
        } else {
            params.clone()
        };
        let request: Request = serde_json::from_value(json!({ (name): params }))
            .map_err(|_| "Invalid xite signer parameters")?;
        if let Request::SiteSignerAddress { account } = request {
            return epix_crypt::signer_address(&account).map(Value::String);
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
        let (identity, owner_key) = {
            let user = self.user.read().await;
            let key = user.xite_privatekey(&canonical).filter(|key| {
                epix_crypt::privatekey_to_address(key).ok().as_ref() == Some(&canonical)
            });
            (user.auth_address(address).ok(), key)
        };
        // Older delegations do not grant permission to publish EVX updates.
        let legacy = !list.is_empty()
            && root.get("evx").is_some()
            && root[signers::POLICY]["publish"] != true;
        let describe = |list: Vec<String>, revision: String| {
            let legacy_evx = legacy && !list.is_empty();
            let can_sign = !legacy_evx && identity.as_ref().is_some_and(|id| list.contains(id));
            json!({"owner":canonical,"revision":revision,"signers":list,"identity":identity,
                   "legacy_evx":legacy_evx,"can_sign":can_sign,"can_manage":owner_key.is_some(),"signs_required":1})
        };
        let authorize = |id: &str| {
            if id != canonical && !list.iter().any(|v| v == id) {
                return Err("This address is not authorized to sign this xite");
            }
            if id != canonical && legacy {
                return Err("The owner must remove and re-add legacy signers to grant EVX publishing access");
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
                authorize(&signer)?;
                let key = self.user_cert_auth_privatekey(address).await?;
                if epix_crypt::privatekey_to_address(&key)? != signer {
                    return Err("Developer identity changed".into());
                }
                (revision, Operation::Local { signer, key })
            }
            Request::SiteSignerPrepare { revision, account } => {
                let signer = epix_crypt::signer_address(&account)?;
                authorize(&signer)?;
                (revision, Operation::Prepare { signer })
            }
            Request::SiteSignerComplete {
                revision,
                account,
                modified,
                signature,
            } => {
                let signer = epix_crypt::signer_address(&account)?;
                authorize(&signer)?;
                let Some(prompt) = pending.lock().unwrap().take() else {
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
                *pending.lock().unwrap() = Some(prompt);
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
