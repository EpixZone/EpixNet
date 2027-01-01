//! A sales grant can only replace this child. Never sign the seller's
//! general working tree or pick up files dropped into the directory.
use super::{AppState, Offer, Permission, INVALID};
use crate::state::{now_secs, tracker_contribution::Contribution};
use epix_core::Address;
use epix_xite::XiteStorage;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use zeroize::Zeroizing;

pub(super) const CHILD: &str = "data/purchases/content.json";
const FILE: &str = "data/purchases/ledger.json";
const CHANGED: &str = "The signed purchase ledger changed or is incomplete";
const LIMIT: u64 = 64 << 20;
const MANIFEST_LIMIT: u64 = 256 << 10;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Listing {
    pub offer: Offer,
    pub next: u64,
    pub deliveries: BTreeMap<String, String>,
}

#[derive(Default)]
pub(super) struct Ledger {
    pub items: BTreeMap<String, Listing>,
    original: Option<String>,
    modified: u64,
    size: u64,
}

pub(super) async fn root(app: &AppState, site: &str) -> Result<Value, String> {
    let manifest = app.content(site).await.ok_or(INVALID)?;
    let rules = &manifest["includes"][CHILD];
    if manifest["address"] != site
        || rules["files_allowed"] != r"^ledger\.json$"
        || rules["includes_allowed"] != false
        || !epix_content::publisher::requires_owner(&manifest, CHILD)
    {
        return Err("This Xite needs a dedicated owner-signed sales directory".into());
    }
    Ok(manifest)
}

impl Ledger {
    pub async fn read(state: &AppState, site: &str) -> Result<Self, String> {
        let Some(text) = state
            .local_verified_manifest(site, CHILD, MANIFEST_LIMIT)
            .await
            .map_err(|_| CHANGED)?
        else {
            return Ok(Self::default());
        };
        let doc: Value = serde_json::from_str(&text).map_err(|_| CHANGED)?;
        let modified = doc["modified"].as_u64().ok_or(CHANGED)?;
        let signed = &doc["files"]["ledger.json"];
        if doc["address"] != site
            || doc["inner_path"] != CHILD
            || doc["files"].as_object().is_none_or(|m| m.len() != 1)
        {
            return Err(CHANGED.into());
        }
        let data = state.read_xite_file_bounded(site, FILE, LIMIT).await?;
        let digest = XiteStorage::hash_bytes(&data);
        if signed["size"] != data.len() || signed["sha512"] != digest {
            return Err(CHANGED.into());
        }
        let items = serde_json::from_slice(&data).map_err(|_| CHANGED)?;
        Ok(Self {
            items,
            original: Some(text),
            size: data.len() as u64,
            modified,
        })
    }

    // Leave room for outstanding payments and concurrently submitted orders.
    pub fn ensure_capacity(&self) -> Result<(), String> {
        if self.size >= LIMIT - (1 << 20) {
            return Err(
                "This Xite needs space for existing orders. New checkouts are paused.".into(),
            );
        }
        Ok(())
    }

    fn unchanged(&self, storage: &XiteStorage) -> Result<(), String> {
        if let Some(original) = &self.original {
            let live = storage
                .read_bounded(CHILD, MANIFEST_LIMIT)
                .map_err(|_| CHANGED)?;
            let prior: Value = serde_json::from_str(original).map_err(|_| CHANGED)?;
            let hash = prior["files"]["ledger.json"]["sha512"]
                .as_str()
                .ok_or(CHANGED)?;
            if live != original.as_bytes() || !storage.verify(FILE, hash) {
                return Err(CHANGED.into());
            }
        } else {
            for path in [CHILD, FILE] {
                if storage
                    .regular_file_size(path)
                    .map_err(|_| CHANGED)?
                    .is_some()
                {
                    return Err(CHANGED.into());
                }
            }
        }
        Ok(())
    }

    // A deadline or shutdown may fall between the atomic child commit and
    // the publisher's queue insertion. Only retry that exact signed child.
    pub async fn retry(
        &self,
        app: &Arc<AppState>,
        site: &str,
        authorized: Permission<'_>,
    ) -> Result<(), String> {
        let Some(raw) = &self.original else {
            return Ok(());
        };
        let queue = super::store(app, site)?;
        let name = outbox(raw);
        if queue
            .regular_file_size(&name)
            .map_err(|_| CHANGED)?
            .is_some()
        {
            self.unchanged(&app.xite_storage(site).await.ok_or(CHANGED)?)?;
            dispatch(app, site, authorized, &name).await?;
        }
        Ok(())
    }

    pub async fn commit(
        &self,
        app: &Arc<AppState>,
        site: &str,
        authorized: Permission<'_>,
    ) -> Result<(), String> {
        let data = serde_json::to_vec(&self.items).map_err(|_| INVALID)?;
        if data.len() as u64 > LIMIT {
            return Err("Purchase ledger exceeds the node's transfer limit".into());
        }
        let addr = Address::parse(site.to_string()).map_err(|_| INVALID)?;
        let guard = app.acquire_manifest_guard(site, CHILD).await?;
        let parent = root(app, site).await?;
        let storage = app.xite_storage(site).await.ok_or(INVALID)?;
        let private = Zeroizing::new(app.xite_privatekey(site).await.ok_or(INVALID)?);
        let account = epix_crypt::privatekey_to_address(&private)?;
        let seed = app.publisher_seed(site, &account).await;
        let modified = (now_secs().max(0) as u64).max(self.modified.checked_add(1).ok_or(INVALID)?);
        let mut child = json!({
            "address":site,"inner_path":CHILD,"modified":modified,
            "files":{"ledger.json":{"size":data.len(),"sha512":XiteStorage::hash_bytes(&data),
            "b3":epix_blob::ObjId::of(&data).to_string()}}
        });
        let verify = || {
            authorized()?;
            let user = app.user.try_read().map_err(|_| CHANGED)?;
            if user.xite_privatekey(site).as_deref() != Some(private.as_str()) {
                return Err(CHANGED.into());
            }
            self.unchanged(&storage)
        };
        verify()?;
        epix_content::publisher::sign_include(&parent, &mut child, &private, &seed)?;
        let pending = outbox(&epix_content::dumps_content(&child));
        super::store(app, site)?
            .write_atomic_durable(&pending, b"pending")
            .map_err(|_| CHANGED)?;
        app.commit_contribution(
            Contribution {
                xite: site,
                addr,
                storage: storage.clone(),
                manifest_path: CHILD,
                file: FILE,
                child,
                data: &data,
                guard,
            },
            &verify,
        )
        .await?;
        dispatch(app, site, authorized, &pending).await
    }
}

fn outbox(raw: &str) -> String {
    format!("publish-{}", XiteStorage::hash_bytes(raw.as_bytes()))
}

async fn dispatch(
    app: &Arc<AppState>,
    site: &str,
    authorized: Permission<'_>,
    pending: &str,
) -> Result<(), String> {
    authorized()?;
    app.publish(site, CHILD, None, true).await?;
    super::store(app, site)?
        .delete_durable(pending)
        .map_err(|_| CHANGED.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stop_new_payments_before_the_delivery_limit() {
        let mut ledger = Ledger::default();
        assert!(ledger.ensure_capacity().is_ok());
        ledger.size = LIMIT - 1024;
        assert!(ledger.ensure_capacity().is_err());
    }
}
