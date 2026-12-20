//! An xID directory is addressed by name. A normal client never has to
//! discover its population, including users already cached on this device.

use super::{
    stage_child_manifest, sync_declared_child_data, sync_deferred_children, validated_xite_address,
    verify_current_child_manifests, AppState, OnDemand, PeerAddr, Xite, XiteStorage,
    CHILD_APPLY_CONCURRENCY,
};
use epix_content::xid::{valid_name, DIRECTORY_BYTES, LOOKUP_LIMIT, RULES, USERS};
use epix_ui::state::InboundUpdate;
use std::sync::Arc;
use std::time::Instant;
use tokio::task::JoinSet;

mod mirror;
pub(super) use mirror::Cursors;
const PEER_LIMIT: usize = 6;

impl OnDemand {
    pub(super) async fn pull_xid_names(
        &self,
        address: &str,
        names: &[String],
    ) -> Result<(), String> {
        if names.is_empty() {
            return Ok(());
        }
        if self.network_disabled {
            return Err("xID lookup unavailable while offline".into());
        }
        if names.len() > LOOKUP_LIMIT || names.iter().any(|name| !valid_name(name)) {
            return Err("Invalid xID lookup batch".into());
        }
        let addr = validated_xite_address(address, "xID lookup target")?;
        let dir = self.data_root.join("data").join(addr.as_str());
        let mut xite = Xite::new(addr, XiteStorage::new(dir));
        if !xite.load_content().map_err(|e| e.to_string())? {
            return Err("xID root manifest unavailable".into());
        }
        let peers = self.xid_peers(address).await;
        pull(&self.state, &mut xite, names, &peers).await
    }

    pub(super) async fn refresh_xid_directory(&self, xite: &mut Xite) {
        let peers = self.xid_peers(xite.address.as_str()).await;
        let names: Vec<_> = self
            .state
            .identities()
            .await
            .iter()
            .map(|id| id.xid())
            .collect();
        let _ = pull(&self.state, xite, &names, &peers).await;
        if !self.state.xid_selective(xite.address.as_str()).await {
            mirror::resume(self, xite, &peers).await;
        }
    }

    async fn xid_peers(&self, address: &str) -> Vec<PeerAddr> {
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

fn user_paths(names: &[String]) -> Vec<String> {
    let mut paths: Vec<_> = names
        .iter()
        .filter(|name| valid_name(name))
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
        return Err("No xID peers available".into());
    }
    let address = xite.address.as_str().to_owned();
    let _sync = state.begin_child_sync(&address).await;
    let mut paths = Vec::new();
    if xite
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
    let users = user_paths(names);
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
        return Err("No xID peer answered the lookup".into());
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
        if bytes.len() as u64 > DIRECTORY_BYTES {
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
                tracing::debug!(%error, "xID manifest candidate rejected");
            }
        }
    }
    (reachable, false)
}
