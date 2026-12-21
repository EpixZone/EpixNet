//! Selective EDX user directories. A normal client never has to
//! discover its population, including users already cached on this device.

use super::{
    stage_child_manifest, sync_child_manifest_levels, sync_declared_child_data,
    sync_deferred_children, validated_xite_address, verify_current_child_manifests, AppState,
    ChildScope, OnDemand, PeerAddr, Xite, XiteStorage, CHILD_APPLY_CONCURRENCY,
};
use epix_content::user_sync::{opted_in, valid_user, LOOKUP_LIMIT, MANIFEST_BYTES, RULES, USERS};
use epix_ui::state::InboundUpdate;
use std::sync::Arc;
use std::time::Instant;
use tokio::task::JoinSet;

mod mirror;
pub(super) use mirror::Cursors;
const PEER_LIMIT: usize = 6;

impl OnDemand {
    pub(super) async fn pull_users(&self, address: &str, users: &[String]) -> Result<(), String> {
        if users.is_empty() {
            return Ok(());
        }
        if self.network_disabled {
            return Err("User lookup unavailable while offline".into());
        }
        let addr = validated_xite_address(address, "user lookup target")?;
        let xid = self.state.is_xid_directory(address).await;
        if users.len() > LOOKUP_LIMIT || !users.iter().all(|user| valid_slot(user, xid)) {
            return Err("Invalid user directory lookup".into());
        }
        let dir = self.data_root.join("data").join(addr.as_str());
        let mut xite = Xite::new(addr, XiteStorage::new(dir));
        if !self.state.uses_user_sync(address).await
            || !xite.load_content().map_err(|e| e.to_string())?
            || (!xid && !xite.content.as_ref().is_some_and(opted_in))
        {
            return Err("Selective user sync unavailable".into());
        }
        let peers = self.user_peers(address).await;
        pull(&self.state, &mut xite, users, &peers).await
    }

    pub(super) async fn refresh_users(&self, xite: &mut Xite) {
        let address = xite.address.as_str().to_owned();
        let peers = self.user_peers(&address).await;
        if peers.is_empty() {
            return;
        }
        let users = self.state.local_sync_users(&address).await;
        let _ = pull(&self.state, xite, &users, &peers).await;
        if !self.state.is_xid_directory(&address).await {
            refresh_public_includes(&self.state, xite, &address, &peers).await;
        }
        if self.state.uses_user_sync(&address).await
            && !self.state.selective_user_sync(&address).await
        {
            mirror::resume(self, xite, &peers).await;
        }
    }

    async fn user_peers(&self, address: &str) -> Vec<PeerAddr> {
        let mut peers = self.state.fetch_session_peers(address, PEER_LIMIT).await;
        if peers.is_empty() {
            peers = self.discover_content_peers(address).await;
        }
        for peer in self.state.nearby_profile_candidates(address).await {
            if !peers.contains(&peer) {
                peers.push(peer);
            }
        }
        peers.truncate(PEER_LIMIT);
        peers
    }
}

/// The ordinary recursive walk still handles every signed non-user include.
/// Start only at root-declared paths, never ListSigned or a disk-wide scan.
async fn refresh_public_includes(
    state: &Arc<AppState>,
    xite: &mut Xite,
    address: &str,
    peers: &[PeerAddr],
) {
    let paths: Vec<_> = xite
        .includes()
        .into_iter()
        .filter_map(|path| ChildScope::Public.include(path))
        .collect();
    if paths.is_empty() {
        return;
    }
    let _sync = state.begin_child_sync(address).await;
    let start = Instant::now();
    let (files, arrived, _) = sync_child_manifest_levels(
        xite,
        peers,
        Some(state),
        address,
        paths,
        start,
        ChildScope::Public,
    )
    .await;
    let (arrived, ()) = tokio::join!(
        sync_declared_child_data(xite, Some(state), address, peers, files, arrived),
        sync_deferred_children(Some(state), address, peers, start),
    );
    state.clear_bad_files(address, &arrived).await;
}

fn valid_slot(user: &str, xid: bool) -> bool {
    if xid {
        epix_content::xid::valid_name(user)
    } else {
        valid_user(user)
    }
}

fn user_paths(names: &[String], xid: bool) -> Vec<String> {
    let mut paths: Vec<_> = names
        .iter()
        .filter(|name| valid_slot(name, xid))
        .map(|name| format!("{USERS}{name}/content.json"))
        .collect();
    paths.sort_unstable();
    paths.dedup();
    paths
}

/// Fetch the signed directory rules first so a key rotation, rule change or
/// increased quota can authorize the requested children on this same pass.
pub(super) async fn pull(
    state: &Arc<AppState>,
    xite: &mut Xite,
    names: &[String],
    peers: &[PeerAddr],
) -> Result<(), String> {
    if peers.is_empty() {
        return Err("No user directory peers available".into());
    }
    let address = xite.address.as_str().to_owned();
    let _sync = state.begin_child_sync(&address).await;
    let mut paths = Vec::new();
    let xid = state.is_xid_directory(&address).await;
    // Only the built-in directory may reach its rules through an ancestor.
    // An opted-in Xite declares the rules directly in its signed root.
    if xid
        && xite
            .includes()
            .iter()
            .any(|path| path == "data/content.json")
    {
        paths.push("data/content.json".to_string());
    }
    paths.push(RULES.to_string());
    // A failed dial should cost at most one timeout per pass. A live peer
    // returning a miss remains eligible for the next slot.
    let mut live = peers.to_vec();
    for ancestor in &paths {
        fetch_page(state, &address, &mut live, std::slice::from_ref(ancestor)).await?;
    }
    let users = user_paths(names, xid);
    for page in users.chunks(CHILD_APPLY_CONCURRENCY) {
        fetch_page(state, &address, &mut live, page).await?;
    }
    // A previously committed, unchanged child can still have a missing data
    // file. Verify just these chains before repairing such files, never the
    // entire collection. Do not follow sibling includes returned by the walk.
    paths.extend(users);
    paths.retain(|path| xite.storage().exists(path));
    if let Some(mut walk) = xite
        .begin_verified_manifest_walk(Vec::new(), paths.len() + 1)
        .map_err(|e| e.to_string())?
    {
        let (files, _) = verify_current_child_manifests(xite, Some(state), paths, &mut walk).await;
        sync_declared_child_data(xite, Some(state), &address, peers, files, Vec::new()).await;
    }
    Ok(())
}

async fn fetch_page(
    state: &Arc<AppState>,
    address: &str,
    peers: &mut Vec<PeerAddr>,
    paths: &[String],
) -> Result<(), String> {
    let mut requests = JoinSet::new();
    for path in paths {
        let state = state.clone();
        let address = address.to_owned();
        let path = path.clone();
        let peers = peers.to_vec();
        requests.spawn(async move { fetch_path(&state, &address, &path, &peers).await });
    }
    let mut live = std::collections::HashSet::new();
    let mut deferred = false;
    while let Some(result) = requests.join_next().await {
        let (answered, staged) = result.map_err(|error| error.to_string())?;
        live.extend(answered);
        deferred |= staged;
    }
    if deferred {
        sync_deferred_children(Some(state), address, peers, Instant::now()).await;
    }
    peers.retain(|peer| live.contains(peer));
    if peers.is_empty() {
        return Err("No directory peer answered the lookup".into());
    }
    Ok(())
}

/// A nearby partial replica may answer first with an older copy or a miss.
/// Compare replies for this one path. A timestamp only orders verification
/// attempts; an invalid high timestamp cannot displace a valid sibling.
async fn fetch_path(
    state: &Arc<AppState>,
    address: &str,
    path: &str,
    peers: &[PeerAddr],
) -> (Vec<PeerAddr>, bool) {
    let mut requests = JoinSet::new();
    for peer in peers.iter().cloned() {
        let state = state.clone();
        let address = address.to_owned();
        let path = path.to_owned();
        requests.spawn(async move {
            let result = tokio::time::timeout(
                peer.connect_timeout(),
                state.edx_fetch_signed(peer.clone(), &address, &path),
            )
            .await;
            (peer, result)
        });
    }
    let mut reachable = Vec::new();
    let mut candidates = Vec::new();
    while let Some(reply) = requests.join_next().await {
        let Ok((peer, Ok(Some(Ok(bytes))))) = reply else {
            continue;
        };
        reachable.push(peer);
        let Some(bytes) = bytes else { continue };
        if bytes.len() as u64 > MANIFEST_BYTES {
            continue;
        }
        let Some(modified) = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|json| json["modified"].as_f64())
        else {
            continue;
        };
        candidates.push((modified, bytes));
    }
    candidates.sort_by(|a, b| b.0.total_cmp(&a.0));
    candidates.dedup();
    for (modified, bytes) in candidates {
        match stage_child_manifest(state, address, path, &bytes, Some(modified), peers).await {
            Ok(InboundUpdate::Deferred) => return (reachable, true),
            Ok(InboundUpdate::Applied | InboundUpdate::NotChanged) => break,
            Err(error) => {
                tracing::debug!(%error, "User manifest candidate rejected");
            }
        }
    }
    (reachable, false)
}
