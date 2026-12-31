//! Sync the current signed record set, independent of manifest versions.
//! The virtual path never enters the Xite tree, object store or file lists.
//! A push offers a fingerprint. The receiver pulls the current export on
//! the same authenticated session, including from portless peers.

use super::{now_secs, shuffle_peers, AppState, InboundEdxSource, PeerAddr};
use epix_blob::ObjId;
use epix_edx::{fetch::MAX_SIGNED_BYTES, msg::COMMUNITY_INDEX_PATH};
use futures_util::{stream::FuturesUnordered, StreamExt};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

const UNAVAILABLE: &str = "Community index unavailable";
const INVALID: &str = "Invalid community index hint";
const MAX_HINTS: usize = 32;
const MAX_PEERS: usize = 3;
const PULL_TIMEOUT: Duration = Duration::from_secs(12);
const POLL_INTERVAL: Duration = Duration::from_secs(10);

// Separate admission for replies and reverse pulls prevents two peers
// pushing at the same time from occupying all slots needed to answer.
static SERVES: Semaphore = Semaphore::const_new(8);
static PULLS: Semaphore = Semaphore::const_new(4);

struct Window {
    start: Instant,
    hints: Mutex<usize>,
    last_scan: AsyncMutex<Option<(Instant, Result<(), String>)>>,
    publisher: Mutex<Publisher>,
}

// At most one task per registration. Changes during a broadcast schedule
// one more export. Keeping the bytes here would retain stale listings.
enum Publisher {
    Idle,
    Sending,
    Queued,
}

impl Publisher {
    fn request(&mut self) -> bool {
        let start = matches!(self, Self::Idle);
        *self = if start { Self::Sending } else { Self::Queued };
        start
    }

    fn finish(&mut self) -> bool {
        let repeat = matches!(self, Self::Queued);
        *self = if repeat { Self::Sending } else { Self::Idle };
        repeat
    }
}

#[derive(Default)]
pub(super) struct Syncs(Mutex<HashMap<u64, Arc<Window>>>);

impl Syncs {
    fn window(&self, generation: u64) -> Arc<Window> {
        let mut active = self.0.lock().unwrap();
        active
            .retain(|_, w| Arc::strong_count(w) > 1 || w.start.elapsed() < Duration::from_secs(60));
        active
            .entry(generation)
            .or_insert_with(|| {
                Arc::new(Window {
                    start: Instant::now(),
                    hints: Mutex::new(0),
                    last_scan: AsyncMutex::new(None),
                    publisher: Mutex::new(Publisher::Idle),
                })
            })
            .clone()
    }
}

impl Window {
    fn admit(&self) -> Result<(), String> {
        let mut used = self.hints.lock().unwrap();
        if *used >= MAX_HINTS {
            return Err(busy());
        }
        *used += 1;
        Ok(())
    }
}

fn busy() -> String {
    format!(
        "{}Community index busy",
        epix_edx::server::RETRYABLE_UPDATE_PREFIX
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hint {
    digest: String,
    #[serde(rename = "modified")]
    _modified: i64,
}

fn offered_digest(hint: &[u8]) -> Result<ObjId, String> {
    if hint.len() > 128 {
        return Err(INVALID.into());
    }
    let body: Hint = serde_json::from_slice(hint).map_err(|_| INVALID)?;
    ObjId::from_hex(&body.digest).ok_or_else(|| INVALID.into())
}

impl AppState {
    /// Only an exact registration can opt in. Check cheaply before looking
    /// up the signed root on disk. The export and import paths repeat the
    /// full policy, registration and authority checks under their locks.
    async fn community_generation(&self, address: &str) -> Option<u64> {
        let sites = self.xites.read().await;
        let site = sites.get(address)?;
        let root = site.content.as_ref()?;
        (site.settings.serving
            && site.registered_address.as_deref() == Some(address)
            && root["settings"]["communityIndex"]["version"].as_u64() == Some(1))
        .then_some(site.membership_generation)
    }

    /// Never fall back to the Xite filesystem if the virtual path is absent.
    pub async fn edx_community_index(&self, address: &str) -> Option<Vec<u8>> {
        let _permit = SERVES.try_acquire().ok()?;
        let generation = self.community_generation(address).await?;
        // The signed directory policy authorizes this live snapshot.
        // It has no file declaration or stored blob. Storing one would
        // make historical listings retrievable after removal.
        let bytes = self.community_export(address).await?;
        if bytes.is_empty()
            || bytes.len() > MAX_SIGNED_BYTES
            || !self.sharing_policy_allows(&ObjId::of(&bytes))
            || !self.xite_update_is_current(address, generation).await
        {
            return None;
        }
        Some(bytes)
    }

    /// A hint can trigger one bounded fetch, never an unchecked write. No
    /// sender-supplied dialback address, timestamp or file is trusted.
    pub async fn receive_community_hint(
        self: &Arc<Self>,
        address: &str,
        hint: &[u8],
        source: &dyn InboundEdxSource,
    ) -> Result<bool, String> {
        let offered = offered_digest(hint)?;
        let _permit = PULLS.try_acquire().map_err(|_| busy())?;
        let generation = self
            .community_generation(address)
            .await
            .ok_or(UNAVAILABLE)?;
        let window = self.community_syncs.window(generation);
        window.admit()?;
        let local = self.community_export(address).await.ok_or(UNAVAILABLE)?;
        if ObjId::of(&local) == offered {
            return Ok(false);
        }
        drop(local);
        let bytes = tokio::time::timeout(
            PULL_TIMEOUT,
            source.fetch_signed(address, COMMUNITY_INDEX_PATH),
        )
        .await
        .map_err(|_| UNAVAILABLE)?
        .map_err(|_| UNAVAILABLE)?
        .ok_or(UNAVAILABLE)?;
        if bytes.is_empty() || bytes.len() > MAX_SIGNED_BYTES || ObjId::of(&bytes) != offered {
            return Err(INVALID.into());
        }
        if !self.xite_update_is_current(address, generation).await {
            return Err(UNAVAILABLE.into());
        }
        let changed = self.community_import(address, &bytes).await?;
        if changed && self.xite_update_is_current(address, generation).await {
            self.community_publish(address).await;
        }
        Ok(changed)
    }

    /// Publish a hint after a durable change. Offline readers recover from
    /// missing notifications in the regular merge sweep.
    pub(crate) async fn community_publish(self: &Arc<Self>, address: &str) {
        let Some(generation) = self.community_generation(address).await else {
            return;
        };
        let window = self.community_syncs.window(generation);
        if !window.publisher.lock().unwrap().request() {
            return;
        }
        let state = self.clone();
        let key = address.to_owned();
        tokio::spawn(async move {
            loop {
                state.broadcast_community_hint(&key, generation).await;
                if !window.publisher.lock().unwrap().finish() {
                    break;
                }
            }
        });
    }

    async fn broadcast_community_hint(self: &Arc<Self>, address: &str, generation: u64) {
        let Some(bytes) = self.edx_community_index(address).await else {
            return;
        };
        if !self.xite_update_is_current(address, generation).await {
            return;
        }
        let hint = serde_json::json!({
            "digest": ObjId::of(&bytes).to_string(),
            "modified": now_secs(),
        });
        drop(bytes);
        let _ = self
            .publish_bytes_to(
                address,
                COMMUNITY_INDEX_PATH,
                hint.to_string().into_bytes(),
                MAX_PEERS,
                false,
                Default::default(),
                None,
            )
            .await;
    }

    pub(crate) async fn community_sync(self: &Arc<Self>, address: &str) -> Result<(), String> {
        let generation = self
            .community_generation(address)
            .await
            .ok_or(UNAVAILABLE)?;
        let mut peers = self
            .update_candidate_peers(address, super::MERGE_SWEEP_POOL)
            .await;
        shuffle_peers(&mut peers);
        let peers = self.merge_sweep_peers(peers, true).await;
        self.pull_community(address, generation, &peers)
            .await
            .map(|_| ())
    }

    pub(super) async fn community_sweep(
        self: &Arc<Self>,
        address: &str,
        generation: u64,
        peers: &[PeerAddr],
    ) -> bool {
        if self.community_generation(address).await != Some(generation) {
            return false;
        }
        self.pull_community(address, generation, peers)
            .await
            .unwrap_or(false)
    }

    async fn pull_community(
        self: &Arc<Self>,
        address: &str,
        generation: u64,
        peers: &[PeerAddr],
    ) -> Result<bool, String> {
        if peers.is_empty() {
            return Ok(false);
        }
        let window = self.community_syncs.window(generation);
        let mut last = window.last_scan.lock().await;
        if let Some((at, result)) = last.as_ref() {
            if at.elapsed() < POLL_INTERVAL {
                return result.clone().map(|_| false);
            }
        }
        if !self.xite_update_is_current(address, generation).await
            || !self.community_enabled(address).await
        {
            return Err(UNAVAILABLE.into());
        }
        let result = self.merge_community_peers(address, generation, peers).await;
        *last = Some((
            Instant::now(),
            result.as_ref().map(|_| ()).map_err(Clone::clone),
        ));
        result
    }

    /// Union several peers. Neither an empty answer nor an old root from the
    /// first responder can mask another peer's signed votes and removals.
    async fn merge_community_peers(
        self: &Arc<Self>,
        address: &str,
        generation: u64,
        peers: &[PeerAddr],
    ) -> Result<bool, String> {
        let mut pulls = FuturesUnordered::new();
        for peer in peers.iter().take(MAX_PEERS).cloned() {
            pulls.push(tokio::time::timeout(
                PULL_TIMEOUT,
                self.edx_fetch_signed(peer, address, COMMUNITY_INDEX_PATH),
            ));
        }
        let mut seen = HashSet::new();
        let mut replies = Vec::new();
        while let Some(answer) = pulls.next().await {
            let Ok(Some(Ok(Some(bytes)))) = answer else {
                continue;
            };
            if bytes.is_empty() || bytes.len() > MAX_SIGNED_BYTES || !seen.insert(ObjId::of(&bytes))
            {
                continue;
            }
            replies.push(bytes);
        }
        if replies.is_empty() {
            return Ok(false);
        }
        if !self.xite_update_is_current(address, generation).await {
            return Err(UNAVAILABLE.into());
        }
        let changed = self.community_import_batch(address, replies).await?;
        if changed && self.xite_update_is_current(address, generation).await {
            self.record_update_hint(address, now_secs()).await;
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn community_publisher_coalesces_without_losing_the_last_change() {
        let mut publisher = Publisher::Idle;
        assert!(publisher.request());
        for _ in 0..100 {
            assert!(!publisher.request());
        }
        assert!(
            publisher.finish(),
            "updates during the first send need a fresh export"
        );
        assert!(!publisher.request());
        assert!(
            publisher.finish(),
            "also preserve changes during a follow-up"
        );
        assert!(
            !publisher.finish(),
            "a completed burst should leave no backlog"
        );
        assert!(
            publisher.request(),
            "a later write must wake a new publisher"
        );
    }
}
