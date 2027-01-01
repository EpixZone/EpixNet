//! Host-owned delivery. A guest cannot select recipients, credentials or endpoints.
mod chain;
mod ledger;
mod pages;
use super::AppState;
use base64::{engine::general_purpose::STANDARD, Engine};
use chain::{address, hash, Network};
use epix_crypt::sealed;
use epix_xite::XiteStorage;
use ledger::{Ledger, Listing};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use std::{collections::BTreeMap, sync::Arc};
use zeroize::Zeroizing;
type Permission<'a> = &'a (dyn Fn() -> Result<(), String> + Send + Sync);
const INVALID: &str = "Invalid purchase request";
const DENIED: &str = "Only the local owner can enable sales for this Xite";
const WRONG: &str = "The sale changed. Refresh before continuing.";
pub(super) const BOX_DOMAIN: &str = "epix-sale-v1/";
pub(super) const BOX_TARGET: &str = "paid-recipient";
const LOCAL: &str = "epix/purchases/permit/v1";

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Offer {
    id: String,
    chain: String,
    contract: String,
    seller: String,
    subject: Value,
    proof: Value,
    digest: String,
    price: String,
    payout: String,
    single: bool,
}

fn text<'a>(p: &'a Value, key: &str) -> Result<&'a str, String> {
    p[key].as_str().ok_or_else(|| INVALID.into())
}
fn item_id(item: &str) -> Result<&str, String> {
    if item.is_empty()
        || item.len() > 128
        || !item
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(INVALID.into());
    }
    Ok(item)
}
fn key_bytes(encoded: &str) -> Result<Vec<u8>, String> {
    if !sealed::valid_public_key(encoded) {
        return Err(INVALID.into());
    }
    STANDARD.decode(encoded).map_err(|_| INVALID.into())
}
impl Offer {
    fn commitment(&self) -> String {
        hash(
            json!([
                "epix-sale-v1",
                self.chain,
                self.contract,
                self.subject["source"],
                self.subject["scope"],
                self.subject["id"],
                self.subject["revision"],
                self.digest,
                self.proof["kind"],
                self.proof["signature"],
                self.price,
                self.payout,
                self.single
            ])
            .to_string()
            .as_bytes(),
        )
    }
    fn validate(&self, net: &Network) -> Result<(), String> {
        if self.contract != net.contract
            || self.chain != net.chain
            || self.id != self.identifier()?
        {
            return Err(WRONG.into());
        }
        Ok(())
    }
    fn scope(&self, site: &str, item: &str) -> Result<(), String> {
        if self.subject["source"] != site
            || self.subject["id"] != item
            || self.digest.len() != 64
            || !self.digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(INVALID.into());
        }
        Ok(())
    }
    fn context(&self) -> String {
        format!("{BOX_DOMAIN}{}", self.id)
    }

    fn new(net: &Network, params: &Value, seller: String) -> Result<Self, String> {
        let dest = text(params, "payout")?;
        let payout = if dest.is_empty() {
            seller.clone()
        } else {
            address(dest)?
        };
        let mut sale = Self {
            id: String::new(),
            chain: net.chain.clone(),
            contract: net.contract.clone(),
            seller,
            subject: params["subject"].clone(),
            proof: params["proof"].clone(),
            price: text(params, "price")?.to_owned(),
            single: params["single"].as_bool().ok_or(INVALID)?,
            digest: text(params, "digest")?.to_owned(),
            payout,
        };
        sale.id = sale.identifier()?;
        Ok(sale)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Permit {
    offer: Offer,
    wrapped: String,
}

fn store(app: &AppState, site: &str) -> Result<XiteStorage, String> {
    if !epix_crypt::is_xite_address(site) {
        return Err(INVALID.into());
    }
    let path = app
        .data_dir()
        .ok_or(DENIED)?
        .join("purchases")
        .join(hash(site.as_bytes()));
    Ok(XiteStorage::new(path))
}

async fn owner(app: &AppState, site: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    if !app.xite_owned(site).await || app.xite_privatekey(site).await.is_none() {
        return Err(DENIED.into());
    }
    ledger::root(app, site).await?;
    Ok(Zeroizing::new(app.derive_consumer_seed(LOCAL, site).await))
}

// Serialize competing approvals under the child manifest mutex. A wallet
// receipt may take several blocks, or arrive after the page has closed.
fn reserve(storage: &XiteStorage, item: &str, id: &str, register: bool) -> Result<(), String> {
    let file = format!("item-{}", hash(item.as_bytes()));
    if storage
        .regular_file_size(&file)
        .map_err(|_| DENIED)?
        .is_some()
    {
        if storage.read_bounded(&file, 66).map_err(|_| DENIED)? != id.as_bytes() {
            return Err("An offer is pending. Retry the same terms or use a new item.".into());
        }
    } else if register {
        storage
            .write_atomic_durable(&file, id.as_bytes())
            .map_err(|_| DENIED)?;
    }
    Ok(())
}

impl Permit {
    fn save(&self, app: &AppState, site: &str) -> Result<(), String> {
        let name = format!("{}.json", self.offer.id);
        let data = serde_json::to_vec(self).map_err(|_| INVALID)?;
        store(app, site)?
            .write_atomic_durable(&name, &data)
            .map_err(|_| "Could not save sale authorization".into())
    }
    fn open(&self, seed: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, String> {
        let wrapped = STANDARD.decode(&self.wrapped).map_err(|_| INVALID)?;
        let raw = sealed::open(seed, self.offer.id.as_bytes(), &wrapped)?;
        if raw.len() != 32 {
            return Err(INVALID.into());
        }
        Ok(Zeroizing::new(raw))
    }
}
fn permit(app: &AppState, site: &str, name: &str) -> Result<Permit, String> {
    let raw = store(app, site)?
        .read_bounded(name, 16 * 1024)
        .map_err(|_| INVALID)?;
    let approval: Permit = serde_json::from_slice(&raw).map_err(|_| INVALID)?;
    if format!("{}.json", approval.offer.id) != name || approval.offer.subject["source"] != site {
        return Err(INVALID.into());
    }
    Ok(approval)
}

async fn create(
    app: &AppState,
    site: &str,
    net: &Network,
    p: &Value,
    seller: String,
    register: bool,
) -> Result<Value, String> {
    let seed = owner(app, site).await?;
    let sale = Offer::new(net, p, seller)?;
    let item = item_id(text(&sale.subject, "id")?)?;
    sale.scope(site, item)?;
    let ledger = Ledger::read(app, site).await?;
    if ledger.listing(app, site, item).await?.is_some() {
        return Err("This item already has a sale".into());
    }
    let data = sale.create_data()?;
    let secret = Zeroizing::new(STANDARD.decode(text(p, "secret")?).map_err(|_| INVALID)?);
    if secret.len() != 32 {
        return Err(INVALID.into());
    }
    let response = json!({"sale":sale,"data":data,"value":"0x0"});
    if register && p["id"] != sale.id {
        return Err(WRONG.into());
    }
    let _guard = app.acquire_manifest_guard(site, ledger::CHILD).await?;
    reserve(&store(app, site)?, item, &sale.id, register)?;
    if register {
        let wrapped = STANDARD.encode(sealed::seal(
            &sealed::public_key(&seed),
            sale.id.as_bytes(),
            &secret,
        )?);
        Permit {
            offer: sale,
            wrapped,
        }
        .save(app, site)?;
    }
    Ok(response)
}

pub(crate) async fn info(app: &AppState, site: &str, params: &Value) -> Result<Value, String> {
    let item = item_id(text(params, "item")?)?;
    let ledger = Ledger::read(app, site).await?;
    let Some(listing) = ledger.listing(app, site, item).await? else {
        return Ok(Value::Null);
    };
    let sale = &listing.offer;
    sale.scope(site, item)?;
    let net = Network::connect().await?;
    let state = net.status(sale).await?;
    let mut view = serde_json::to_value(sale).map_err(|_| INVALID)?;
    view["closed"] = json!(state.closed);
    view["count"] = json!(state.count);
    if let Some(encoded) = params["recipient"].as_str() {
        let key = hash(&key_bytes(encoded)?);
        let paid = net.paid(sale, &key).await?;
        view["paid"] = json!(paid);
        view["delivery"] = Value::Null;
        // While the first payment awaits fulfillment this prefix can only
        // contain unrelated grants. Wait for a signed delivery checkpoint.
        if paid && listing.next > 0 {
            view["delivery"] = json!(ledger
                .delivery(app, site, &sale.id, &key)
                .await?
                .map(|b| json!({"context":sale.context(),"box":b})));
        }
    }
    Ok(view)
}
async fn check_recipient(app: &AppState, site: &str, encoded: &str) -> Result<Vec<u8>, String> {
    let account = app.identity_for(site).await.ok_or(INVALID)?;
    let seed = Zeroizing::new(
        app.derive_consumer_seed(sealed::XID_RECIPIENT_DOMAIN, &account.auth_address)
            .await,
    );
    if sealed::public_key(&seed) != encoded {
        return Err("Selected xID changed before checkout".into());
    }
    key_bytes(encoded)
}

pub(crate) async fn prepare(
    app: &AppState,
    site: &str,
    p: &Value,
    register: bool,
) -> Result<Value, String> {
    let action = text(p, "action")?;
    let wallet = address(text(p, "account")?)?;
    let net = Network::connect().await?;
    if action == "create" {
        return create(app, site, &net, p, wallet, register).await;
    }
    let item = item_id(text(p, "item")?)?;
    let ledger = Ledger::read(app, site).await?;
    let listing = ledger.listing(app, site, item).await?.ok_or(WRONG)?;
    let sale = &listing.offer;
    sale.scope(site, item)?;
    if register || p["id"] != sale.id || net.status(sale).await?.closed {
        return Err(WRONG.into());
    }
    if action == "close" && wallet == sale.seller {
        let data = format!("0x39c79e0c{}", &sale.id[2..]);
        return Ok(json!({"sale":sale,"data":data,"value":"0x0"}));
    }
    if action != "buy" {
        return Err(INVALID.into());
    }
    let key = check_recipient(app, site, text(p, "recipient")?).await?;
    if net.paid(sale, &hash(&key)).await? {
        return Err("This recipient already paid".into());
    }
    let price = sale.price.parse::<u128>().map_err(|_| INVALID)?;
    Ok(json!({"sale":sale,"data":sale.buy_data(&key)?,"value":format!("0x{price:x}")}))
}

impl Listing {
    fn deliver(&mut self, site: &str, recipient: &[u8], secret: &[u8]) -> Result<(), String> {
        let encoded = STANDARD.encode(recipient);
        // An invalid recipient from a direct payment must not block later orders.
        if sealed::valid_public_key(&encoded) {
            let packet =
                sealed::xid::seal(site, BOX_TARGET, &encoded, &self.offer.context(), secret)?;
            self.deliveries
                .insert(hash(recipient), STANDARD.encode(packet));
        }
        self.next = self.next.checked_add(1).ok_or(INVALID)?;
        Ok(())
    }
}
struct Pass<'a> {
    net: &'a Network,
    site: &'a str,
    seed: &'a [u8; 32],
    authorized: Permission<'a>,
    remaining: u64,
    deadline: Instant,
}
impl Pass<'_> {
    fn ready(&self) -> bool {
        // Allow five seconds for the last RPC and leave time to sign and
        // commit partial progress, even with a large queue of paid orders.
        self.remaining > 0 && has_time(self.deadline)
    }
    async fn apply(
        &mut self,
        old: Option<Listing>,
        permit: Permit,
    ) -> Result<Option<Listing>, String> {
        let offer = &permit.offer;
        let item = item_id(text(&offer.subject, "id")?)?.to_owned();
        offer.scope(self.site, &item)?;
        (self.authorized)()?;
        let state = self.net.status(offer).await?;
        (self.authorized)()?;
        let secret = permit.open(self.seed)?;
        let mut changed = old.is_none();
        let mut listing = old.unwrap_or_else(|| Listing {
            offer: offer.clone(),
            next: 0,
            deliveries: BTreeMap::new(),
        });
        if listing.offer.id != offer.id || listing.next > state.count {
            return Err(WRONG.into());
        }
        // A closed offer can still owe deliveries, including the sole buyer.
        while self.ready() && listing.next < state.count {
            (self.authorized)()?;
            let raw = self.net.order(offer, listing.next).await?;
            (self.authorized)()?;
            listing.deliver(self.site, &raw, &secret)?;
            self.remaining -= 1;
            changed = true;
        }
        Ok(changed.then_some(listing))
    }
}

pub(crate) async fn activate(app: &Arc<AppState>, site: &str, id: &str) -> Result<Value, String> {
    if id.len() != 66 || !id.starts_with("0x") || !id[2..].bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(INVALID.into());
    }
    let seed = owner(app, site).await?;
    let request = permit(app, site, &format!("{id}.json"))?;
    let mut ledger = Ledger::read(app, site).await?;
    let net = Network::connect().await?;
    // Manual checkout can publish a listing but cannot deliver any grants.
    let mut pass = Pass {
        net: &net,
        site,
        seed: &seed,
        authorized: &|| Ok(()),
        remaining: 0,
        deadline: Instant::now(),
    };
    let old = ledger
        .listing(app, site, text(&request.offer.subject, "id")?)
        .await?;
    if let Some(listing) = pass.apply(old, request).await? {
        ledger.record(app, site, listing).await?;
        ledger.commit(app, site, pass.authorized).await?;
    }
    Ok(Value::Bool(true))
}

fn has_time(deadline: Instant) -> bool {
    deadline.saturating_duration_since(Instant::now()) > Duration::from_secs(9)
}

fn work(storage: &XiteStorage) -> Result<Vec<String>, String> {
    if !storage.root().exists() {
        return Ok(Vec::new());
    }
    let mut list = storage.list_files().map_err(|_| INVALID)?;
    list.retain(|s| s.starts_with("0x") && s.ends_with(".json") && s.len() == 71);
    list.sort_unstable();
    if let Ok(marker) = storage.read_bounded("cursor", 128) {
        let start = list.partition_point(|name| name.as_bytes() <= marker.as_slice());
        list.rotate_left(start);
    }
    list.truncate(16);
    Ok(list)
}
impl AppState {
    /// Process a bounded slice and persist the cursor with each signed grant.
    pub async fn fulfill_purchases(
        self: &Arc<Self>,
        site: &str,
        authorized: Permission<'_>,
        deadline: Instant,
    ) -> Result<(), String> {
        authorized()?;
        let storage = store(self, site)?;
        let names = work(&storage)?;
        if names.is_empty() {
            return Ok(());
        }
        let seed = owner(self, site).await?;
        let mut ledger = Ledger::read(self, site).await?;
        ledger.retry(self, site, authorized).await?;
        authorized()?;
        let net = Network::connect().await?;
        let mut pass = Pass {
            net: &net,
            site,
            seed: &seed,
            authorized,
            remaining: 32,
            deadline,
        };
        let mut changed = false;
        let mut result = Ok(());
        for name in names {
            if !pass.ready() {
                break;
            }
            authorized()?;
            storage
                .write_atomic_durable("cursor", name.as_bytes())
                .map_err(|_| INVALID)?;
            let request = permit(self, site, &name)?;
            // A wallet may have declined an offer. Only report errors on published
            // offers and finish other deliveries before returning the error.
            let old = ledger
                .listing(self, site, text(&request.offer.subject, "id")?)
                .await?;
            let published = old.is_some();
            match pass.apply(old, request).await {
                Ok(Some(listing)) => {
                    authorized()?;
                    ledger.record(self, site, listing).await?;
                    changed = true;
                }
                Ok(None) => {}
                Err(error) if published => {
                    authorized()?;
                    result = Err(error);
                }
                Err(_) => authorized()?,
            }
        }
        if changed {
            ledger.commit(self, site, authorized).await?;
        }
        result
    }
}

#[cfg(test)]
#[path = "purchases/tests/grants.rs"]
mod tests;
