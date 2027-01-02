//! The signed Xite root opts in. Readers request specific user manifests,
//! mirrors exchange pages. All reads still use the installed authority index.

use super::{
    canonical_address, read_regular_xite_file_bounded, xid_directory::directory_address, AppState,
    PeerAddr, XiteStorage, PUBLIC_IMAGE_STORE,
};
use epix_content::{
    user_sync::{manifest_user, opted_in, valid_user, LOOKUP_LIMIT, MANIFEST_BYTES, RULES, USERS},
    xid,
};
use epix_edx::msg::USER_PAGE_LIMIT;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ROOT: &str = "content.json";
const PER_MINUTE: usize = 256;

type Queue = tokio::sync::Mutex<HashMap<String, Instant>>;

/// Separate from trusted channel lookups. A slow Xite cannot block other
/// Xites or private messages. No response bytes or trust decisions are cached.
#[derive(Default)]
pub(super) struct Requests(Mutex<HashMap<u64, Window>>);

struct Window {
    count: usize,
    started: Instant,
    queue: Arc<Queue>,
}

impl Requests {
    fn admit(&self, generation: u64, users: usize) -> Result<Arc<Queue>, String> {
        let mut windows = self.0.lock().unwrap();
        let minute = Duration::from_secs(60);
        windows.retain(|_, w| w.started.elapsed() < minute || Arc::strong_count(&w.queue) > 1);
        let window = windows.entry(generation).or_insert_with(|| Window {
            count: 0,
            started: Instant::now(),
            queue: Arc::default(),
        });
        if window.started.elapsed() >= minute {
            window.count = 0;
            window.started = Instant::now();
        }
        if window.count + users > PER_MINUTE {
            return Err("User sync limit reached. Retry in a minute.".into());
        }
        window.count += users;
        Ok(window.queue.clone())
    }
}

impl AppState {
    /// Registered content is the authenticated root. Never read a policy from
    /// a mutable child, lookup request or an unverified file on disk.
    async fn user_sync_target(&self, address: &str) -> Option<String> {
        if directory_address(address) {
            return Some(address.to_owned());
        }
        let xites = self.xites.read().await;
        let root = self.resolve_xite(&xites, address)?.content.as_ref()?;
        let canonical = root.get("address")?.as_str()?;
        (directory_address(canonical) || opted_in(root)).then(|| canonical.to_owned())
    }

    pub async fn uses_user_sync(&self, address: &str) -> bool {
        self.user_sync_target(address).await.is_some()
    }

    /// A publisher cannot commit the reader to mirroring. The xID toggle
    /// applies only to xID, even if another Xite uses the same layout.
    pub async fn selective_user_sync(&self, address: &str) -> bool {
        let Some(canonical) = self.user_sync_target(address).await else {
            return false;
        };
        if self.config_bool("full_retention", false).await {
            return false;
        }
        if directory_address(&canonical) {
            return !self.config_bool("xid_directory_replica", false).await;
        }
        !self
            .config_get("user_sync_mirrors")
            .await
            .and_then(|v| {
                v.as_str()
                    .map(|s| crate::config_schema::mirror_addresses(s).any(|a| a == canonical))
            })
            .unwrap_or(false)
    }

    /// xID keeps every locally linked name current. Other Xites refresh
    /// only their selected author's existing slots. An initial visit must
    /// not probe directory peers for all the reader's linked identities.
    pub async fn local_sync_users(&self, address: &str) -> Vec<String> {
        if self.is_xid_directory(address).await {
            return self
                .user
                .read()
                .await
                .identities()
                .iter()
                .map(|id| id.xid())
                .collect();
        }
        // Selecting an xID does not subscribe the reader to its picture.
        if self.user_sync_target(address).await.as_deref() == Some(PUBLIC_IMAGE_STORE) {
            return Vec::new();
        }
        let Some(id) = self.identity_for(address).await else {
            return Vec::new();
        };
        let chains = self
            .verified_manifest_chains
            .read()
            .expect("verified_manifest_chains");
        let Some(paths) = chains.get(address) else {
            return Vec::new();
        };
        [id.xid(), id.auth_address]
            .into_iter()
            .filter(|name| paths.contains_key(&format!("{USERS}{name}/content.json")))
            .collect()
    }

    /// Deny unsolicited updates and remote probes of cached users. A
    /// locally linked author can still serve and publish their own data.
    pub async fn accepts_user_manifest(&self, address: &str, path: &str) -> bool {
        if !path.starts_with(USERS) || path == RULES || !self.selective_user_sync(address).await {
            return true;
        }
        if self.is_xid_directory(address).await {
            let Some(name) = xid::manifest_name(path) else {
                return false;
            };
            return self
                .user
                .read()
                .await
                .identities()
                .iter()
                .any(|id| id.xid() == name);
        }
        // Serving a requested picture never opts in to pushes, including
        // from another device using the node's default identity.
        if self.user_sync_target(address).await.as_deref() == Some(PUBLIC_IMAGE_STORE) {
            return false;
        }
        let Some((user, _)) = path[USERS.len()..].split_once('/') else {
            return false;
        };
        self.identity_for(address)
            .await
            .is_some_and(|id| id.xid() == user || id.auth_address == user)
    }

    pub(crate) async fn public_file_root(&self, address: &str) -> Option<Value> {
        let _activation = self.xite_activation_gate.clone().read_owned().await;
        self.user_sync_generation(address).await.ok()?;
        self.verified_manifest_content_locked(address, ROOT)
    }

    /// Match an active registration by its signed address or local name.
    /// A copied tree under another raw address is not the public store.
    async fn image_seed(&self, address: &str) -> Option<(XiteStorage, bool)> {
        if self.user_sync_target(address).await.as_deref() != Some(PUBLIC_IMAGE_STORE) {
            return None;
        }
        let (key, generation) = self.live_registration(PUBLIC_IMAGE_STORE).await?;
        if address != PUBLIC_IMAGE_STORE && address != key {
            return None;
        }
        let xites = self.xites.read().await;
        let entry = xites.get(&key)?;
        let root = entry.content.as_ref()?;
        if !entry.settings.serving
            || entry.membership_generation != generation
            || root["address"] != PUBLIC_IMAGE_STORE
            || !opted_in(root)
            || root["public_file"]["filename"] != "avatar.png"
            || self
                .verified_manifest_content_locked(PUBLIC_IMAGE_STORE, ROOT)
                .as_ref()
                != Some(root)
        {
            return None;
        }
        Some((entry.storage.clone(), entry.settings.own))
    }

    fn holds_image(&self, storage: &XiteStorage, path: &str) -> bool {
        let Some(name) = xid::manifest_name(path) else {
            return false;
        };
        let Some(doc) = self.verified_manifest_content_locked(PUBLIC_IMAGE_STORE, path) else {
            return false;
        };
        let Some(size) = doc["files"]["avatar.png"]["size"].as_u64() else {
            return false;
        };
        let file = format!("{USERS}{name}/avatar.png");
        (1..=256 * 1024).contains(&size)
            && storage.regular_file_size(&file).ok().flatten() == Some(size)
    }

    /// GetSigned may serve a held picture's exact manifest. The normal
    /// signature check still runs and EDX serves the PNG by its object ID.
    pub async fn serves_user_manifest(&self, address: &str, path: &str) -> bool {
        if self.accepts_user_manifest(address, path).await {
            return true;
        }
        if xid::manifest_name(path).is_none() {
            return false;
        }
        self.image_seed(address)
            .await
            .is_some_and(|(storage, _)| self.holds_image(&storage, path))
    }

    /// Readers keep private directories out of discovery. The owner can
    /// bootstrap an empty picture store. A reader needs a held image.
    pub async fn advertise_user_store(&self, address: &str) -> bool {
        let selective = self.selective_user_sync(address).await;
        if !selective && address != PUBLIC_IMAGE_STORE {
            return true;
        }
        let Some((storage, owner)) = self.image_seed(address).await else {
            return false;
        };
        if owner || !selective {
            return true;
        }
        // Normally one lookup and one stat. Skip missing files without
        // holding the shared authority index across filesystem operations.
        let mut after = USERS.to_owned();
        loop {
            let next = {
                let index = self
                    .verified_manifest_chains
                    .read()
                    .expect("verified_manifest_chains");
                index.get(PUBLIC_IMAGE_STORE).and_then(|paths| {
                    paths
                        .range::<str, _>((Excluded(after.as_str()), Excluded("data/users0")))
                        .find(|(path, _)| xid::manifest_name(path).is_some())
                        .map(|(path, _)| path.clone())
                })
            };
            let Some(path) = next else { return false };
            if self.holds_image(&storage, &path) {
                return true;
            }
            after = path;
        }
    }

    async fn user_sync_generation(&self, address: &str) -> Result<u64, String> {
        let xites = self.xites.read().await;
        let entry = xites.get(address).ok_or("Unknown user sync Xite")?;
        let root = entry.content.as_ref().ok_or("Xite unavailable")?;
        if !entry.settings.serving
            || directory_address(address)
            || !opted_in(root)
            || root.get("address").and_then(Value::as_str) != Some(address)
            || !epix_crypt::is_xite_address(address)
        {
            return Err("Xite does not support userSync".into());
        }
        // A registration can outlive a failed index rebuild. Never let a
        // page start an outbound lookup without the same accepted root.
        let contents = self
            .verified_manifest_contents
            .read()
            .expect("verified_manifest_contents");
        if contents.get(address).and_then(|docs| docs.get(ROOT)) != Some(root) {
            return Err("User sync root is not verified".into());
        }
        Ok(entry.membership_generation)
    }

    /// Untrusted page API. xID lookups go through channel permissions instead.
    pub async fn sync_user_directories(
        &self,
        address: &str,
        users: &[String],
    ) -> Result<(), String> {
        if users.is_empty() || users.len() > LOOKUP_LIMIT || !users.iter().all(|u| valid_user(u)) {
            return Err("Invalid user sync request".into());
        }
        let generation = self.user_sync_generation(address).await?;
        let mut names: Vec<_> = users
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let queue = self.user_requests.admit(generation, names.len())?;
        let mut recent = queue.lock().await;
        if self.user_sync_generation(address).await? != generation {
            return Err("Xite registration changed".into());
        }
        recent.retain(|_, at| at.elapsed() < Duration::from_secs(15));
        names.retain(|name| !recent.contains_key(name));
        if names.is_empty() {
            return Ok(());
        }
        let syncer = self
            .content_syncer
            .read()
            .await
            .clone()
            .ok_or("User sync unavailable")?;
        syncer.sync_user_directories(address, &names).await?;
        // An answered request may still be a miss. Never delay a retry of
        // an absent user merely because a peer acknowledged the request.
        let paths = self
            .verified_manifest_chains
            .read()
            .expect("verified_manifest_chains");
        if let Some(paths) = paths.get(address) {
            for name in names {
                if paths.contains_key(&format!("{USERS}{name}/content.json")) {
                    recent.insert(name, Instant::now());
                }
            }
        }
        Ok(())
    }

    pub(super) async fn directory_storage(&self, address: &str) -> Option<(String, XiteStorage)> {
        let xites = self.xites.read().await;
        let entry = self.resolve_xite(&xites, address)?;
        Some((
            canonical_address(entry.content.as_ref(), address),
            entry.storage.clone(),
        ))
    }

    pub async fn edx_list_users(
        &self,
        peer: PeerAddr,
        address: &str,
        after: &str,
    ) -> Option<Result<Option<Vec<(String, u64, u64)>>, String>> {
        let fetcher = self.edx_fetcher.read().await.clone()?;
        Some(fetcher.list_users(peer, address, after).await)
    }

    /// Ordered range lookup over the installed verified index. The cursor is
    /// exclusive, so concurrent inserts cannot shift subsequent pages.
    pub async fn edx_user_page(
        &self,
        address: &str,
        after: &str,
        max_bytes: u64,
    ) -> Option<Vec<(String, u64, u64)>> {
        let xid = self.is_xid_directory(address).await;
        let valid = |path: &str| {
            if xid {
                xid::manifest_name(path).is_some()
            } else {
                manifest_user(path).is_some()
            }
        };
        if !after.is_empty() && !valid(after) {
            return None;
        }
        let _activation = self.xite_activation_gate.clone().read_owned().await;
        let (canonical, storage) = self.directory_storage(address).await?;
        if !self.uses_user_sync(&canonical).await || self.selective_user_sync(&canonical).await {
            return None;
        }
        let _tree = self.tree_mutation_lock(&canonical).lock_owned().await;
        self.user_listing_entry(&canonical, &storage, ROOT, max_bytes)?;
        self.user_listing_entry(&canonical, &storage, RULES, max_bytes)?;
        // Hints must advance even over a window of damaged local files.
        // GetSigned validates current bytes and authority at retrieval.
        let chains = self
            .verified_manifest_chains
            .read()
            .expect("verified_manifest_chains");
        let contents = self
            .verified_manifest_contents
            .read()
            .expect("verified_manifest_contents");
        let contents = contents.get(&canonical)?;
        Some(
            chains
                .get(&canonical)?
                .range::<str, _>((Excluded(after.max(USERS)), Unbounded))
                .take_while(|(path, _)| path.starts_with(USERS))
                .filter(|(path, _)| valid(path))
                .take(USER_PAGE_LIMIT)
                .filter_map(|(path, _)| {
                    let modified = contents.get(path)?.get("modified")?.as_f64()?;
                    Some((path.clone(), modified as u64, 0))
                })
                .collect(),
        )
    }

    fn user_listing_entry(
        &self,
        canonical: &str,
        storage: &XiteStorage,
        path: &str,
        max_bytes: u64,
    ) -> Option<(f64, u64)> {
        let content = self.verified_manifest_content_locked(canonical, path)?;
        let bytes = read_regular_xite_file_bounded(storage, path, max_bytes).ok()?;
        if serde_json::from_slice::<Value>(&bytes).ok()? != content {
            return None;
        }
        Some((content.get("modified")?.as_f64()?, bytes.len() as u64))
    }

    /// Legacy discovery stays bounded too. Readers list only public manifests.
    pub(super) async fn user_public_listing(
        &self,
        address: &str,
        since: f64,
        max_bytes: u64,
    ) -> Vec<(String, u64, u64)> {
        let mut listing = Vec::new();
        {
            let _activation = self.xite_activation_gate.clone().read_owned().await;
            let Some((canonical, storage)) = self.directory_storage(address).await else {
                return listing;
            };
            let _tree = self.tree_mutation_lock(&canonical).lock_owned().await;
            let paths = self.common_user_manifests(&canonical);
            for path in paths {
                let Some((modified, size)) =
                    self.user_listing_entry(&canonical, &storage, &path, max_bytes)
                else {
                    return listing;
                };
                if modified > since {
                    listing.push((path, modified as u64, size));
                }
            }
        }
        if let Some(page) = self.edx_user_page(address, "", max_bytes).await {
            let _activation = self.xite_activation_gate.clone().read_owned().await;
            let Some((canonical, storage)) = self.directory_storage(address).await else {
                return Vec::new();
            };
            let _tree = self.tree_mutation_lock(&canonical).lock_owned().await;
            for (path, _, _) in page {
                if let Some((modified, size)) = self.user_listing_entry(
                    &canonical,
                    &storage,
                    &path,
                    max_bytes.min(MANIFEST_BYTES),
                ) {
                    if modified > since {
                        listing.push((path, modified as u64, size));
                    }
                }
            }
        }
        listing
    }

    /// Two range scans skip the entire data/users/ subtree even on a large
    /// mirror. Other signed includes keep their normal visibility.
    fn common_user_manifests(&self, canonical: &str) -> Vec<String> {
        let chains = self
            .verified_manifest_chains
            .read()
            .expect("verified_manifest_chains");
        let Some(paths) = chains.get(canonical) else {
            return Vec::new();
        };
        // '0' immediately follows '/' in byte order.
        let mut public = paths
            .range::<str, _>((Unbounded, Excluded(USERS)))
            .chain(paths.range::<str, _>((std::ops::Bound::Included("data/users0"), Unbounded)))
            .map(|(path, _)| path.clone())
            .collect::<Vec<_>>();
        public.push(RULES.to_owned());
        public
    }
}

#[cfg(test)]
mod tests;
