//! A sales grant can only replace this child. Never sign the seller's
//! general working tree or pick up files dropped into the directory.
use super::pages::{grant_id, Kind, Pages, PATTERN};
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
const MANIFEST_LIMIT: u64 = epix_edx::fetch::MAX_SIGNED_BYTES as u64;
// Bound legacy imports by what the previous writer could have created.
const LEGACY_IMPORT_BYTES: u64 = 64 << 20;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Listing {
    pub offer: Offer,
    pub next: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub deliveries: BTreeMap<String, String>,
}

#[derive(Default)]
pub(super) struct Ledger {
    pages: Pages,
    original: Option<String>,
    modified: u64,
}

pub(super) async fn root(app: &AppState, site: &str) -> Result<Value, String> {
    let manifest = app.content(site).await.ok_or(INVALID)?;
    let rules = &manifest["includes"][CHILD];
    if manifest["address"] != site
        || rules["files_allowed"] != r"^ledger\.json$"
        || rules["includes_allowed"] != false
        || rules.get("max_size_optional").is_some()
        || rules
            .get("files_allowed_optional")
            .is_some_and(|r| r != PATTERN)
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
        let bound = if doc["optional"] == PATTERN {
            MANIFEST_LIMIT
        } else {
            LEGACY_IMPORT_BYTES
        };
        let data = state.read_xite_file_bounded(site, FILE, bound).await?;
        let digest = XiteStorage::hash_bytes(&data);
        if signed["size"] != data.len() || signed["sha512"] != digest {
            return Err(CHANGED.into());
        }
        let pages = read_pages(&doc, &data, site)?;
        Ok(Self {
            pages,
            original: Some(text),
            modified,
        })
    }

    pub async fn listing(
        &self,
        app: &AppState,
        site: &str,
        item: &str,
    ) -> Result<Option<Listing>, String> {
        let Some(row) = self.pages.get(app, site, Kind::Offer, item).await? else {
            return Ok(None);
        };
        let listing: Listing = serde_json::from_value(row).map_err(|_| CHANGED)?;
        listing.offer.scope(site, item)?;
        if !listing.deliveries.is_empty() {
            return Err(CHANGED.into());
        }
        Ok(Some(listing))
    }

    pub async fn delivery(
        &self,
        app: &AppState,
        site: &str,
        id: &str,
        key: &str,
    ) -> Result<Option<Value>, String> {
        self.pages
            .get(app, site, Kind::Grant, &grant_id(id, key))
            .await
    }

    pub async fn record(
        &mut self,
        app: &AppState,
        site: &str,
        mut listing: Listing,
    ) -> Result<(), String> {
        for (recipient, packet) in std::mem::take(&mut listing.deliveries) {
            let key = grant_id(&listing.offer.id, &recipient);
            self.pages
                .put(app, site, Kind::Grant, key, Value::String(packet))
                .await?;
        }
        let key = super::text(&listing.offer.subject, "id")?.to_owned();
        let row = serde_json::to_value(listing).map_err(|_| INVALID)?;
        self.pages.put(app, site, Kind::Offer, key, row).await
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
        let data = serde_json::to_vec(&directory(&self.pages)).map_err(|_| INVALID)?;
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
            "optional_tree":1,"optional":PATTERN,"files_optional":self.pages.0.roots,
            "files":{"ledger.json":{"size":data.len(),"sha512":XiteStorage::hash_bytes(&data),
            "b3":epix_blob::ObjId::of(&data).to_string()}}
        });
        let verify = || {
            authorized()?;
            let user = app.user.try_read().map_err(|_| CHANGED)?;
            if user.xite_privatekey(site).as_deref() != Some(private.as_str()) {
                return Err(CHANGED.into());
            }
            self.unchanged(&storage)?;
            self.pages.unchanged(&storage)
        };
        verify()?;
        epix_content::publisher::sign_include(&parent, &mut child, &private, &seed)?;
        let signed = epix_content::dumps_content(&child);
        if signed.len() as u64 > MANIFEST_LIMIT {
            return Err("Purchase manifest exceeds the signed Xite metadata limit".into());
        }
        let pending = outbox(&signed);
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
                optional: &self.pages.0.writes,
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

fn read_pages(doc: &Value, data: &[u8], site: &str) -> Result<Pages, String> {
    if doc.get("optional").is_some_and(|v| v != PATTERN) {
        return Err(CHANGED.into());
    }
    let listing: Value = serde_json::from_slice(data).map_err(|_| CHANGED)?;
    let entries = doc.get("files_optional");
    if doc.get("optional_tree").is_some() {
        let pages = Pages::open(entries, None)?;
        if doc["optional_tree"] != 1 || doc["optional"] != PATTERN || listing != directory(&pages) {
            return Err(CHANGED.into());
        }
        return Ok(pages);
    }
    if listing["version"] == 2 {
        return Pages::open(entries, Some(&listing));
    }
    if entries.is_some_and(|v| v.as_object().is_none_or(|m| !m.is_empty())) {
        return Err(CHANGED.into());
    }
    import(data, site)
}

fn directory(pages: &Pages) -> Value {
    json!({"version":3,"offers":pages.offers()})
}

// The first successful write commits all legacy deliveries and their exact
// cursors together. Reading alone never publishes or changes the old files.
fn import(data: &[u8], site: &str) -> Result<Pages, String> {
    let listings: BTreeMap<String, Listing> = serde_json::from_slice(data).map_err(|_| CHANGED)?;
    let mut grants = BTreeMap::new();
    let mut offers = BTreeMap::new();
    for (item, mut listing) in listings {
        listing.offer.scope(site, &item)?;
        for (recipient, packet) in std::mem::take(&mut listing.deliveries) {
            grants.insert(
                grant_id(&listing.offer.id, &recipient),
                Value::String(packet),
            );
        }
        offers.insert(item, serde_json::to_value(listing).map_err(|_| INVALID)?);
    }
    let mut pages = Pages::default();
    pages.initialize(Kind::Offer, offers)?;
    pages.initialize(Kind::Grant, grants)?;
    Ok(pages)
}

#[cfg(test)]
#[path = "tests/ledger.rs"]
mod tests;
