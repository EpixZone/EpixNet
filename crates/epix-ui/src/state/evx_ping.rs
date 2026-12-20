//! Authenticated liveness checks for an EVX host. Only the node can create
//! or answer a challenge. The guest names a xite and learns only the RTT.

use super::{AppState, EdxAnnounceSender, EdxFetcher, PeerAddr};
use futures_util::{stream, StreamExt};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const RESPONDER: &str = "evx.ping.responder";
const MAX_PEERS: usize = 8;

struct Responder {
    allows: Box<dyn Fn(&str) -> bool + Send + Sync>,
    reply_budget: Mutex<Option<Instant>>,
}

fn challenge(address: &str, nonce: &[u8; 32]) -> String {
    // Neither peer nor guest can select arbitrary bytes to be signed.
    format!("EpixNet/EDX/EVX-PING/v2\n{address}\n{}", hex::encode(nonce))
}

async fn probe(
    fetcher: Arc<dyn EdxFetcher>,
    peer: PeerAddr,
    address: String,
    expected: Option<&str>,
) -> Option<(Duration, String)> {
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).ok()?;
    let (bytes, elapsed) = fetcher.evx_ping(peer, &address, nonce).await?;
    let key = epix_edx::proof::verify(&challenge(&address, &nonce), &address, &bytes, expected)?;
    Some((elapsed, key.to_owned()))
}

impl AppState {
    /// Install the EVX plugin's live authorization check. A missing or
    /// disabled plugin, stopped guest or revoked grant always declines.
    pub fn set_evx_ping_responder(&self, allows: impl Fn(&str) -> bool + Send + Sync + 'static) {
        self.install_capability(
            RESPONDER,
            Arc::new(Responder {
                allows: Box::new(allows),
                reply_budget: Mutex::new(None),
            }),
        );
    }

    /// Answer an inbound challenge only for an owned, serving xite. The
    /// proof never exposes the signing key to the peer or to a guest.
    pub async fn answer_evx_ping(&self, address: &str, nonce: [u8; 32]) -> Option<Vec<u8>> {
        if self.offline_by_policy() {
            return None;
        }
        let responder = self.capability::<Responder>(RESPONDER)?;
        if address.len() != 43 || !epix_crypt::is_valid_address(address) {
            return None;
        }
        let xites = self.xites.read().await;
        let xite = self.resolve_xite(&xites, address)?;
        if !xite.settings.own || !xite.settings.serving {
            return None;
        }
        drop(xites);
        if !self.plugin_enabled("Evx").await {
            return None;
        }
        if !(responder.allows)(address) {
            return None;
        }
        // Allow a short burst for repeated echoes, then 20 per second
        // across all inbound links. Bound both key lookups and signatures.
        {
            let mut budget = responder.reply_budget.lock().ok()?;
            let now = Instant::now();
            let next = budget.unwrap_or(now).max(now);
            if next.duration_since(now) > Duration::from_millis(7 * 50) {
                return None;
            }
            *budget = Some(next + Duration::from_millis(50));
        }
        let key = self.xite_privatekey(address).await?;
        let seed = self.evx_owner_seed(address).await?;
        if !(responder.allows)(address) {
            return None;
        }
        epix_edx::proof::sign(&challenge(address, &nonce), &key, &seed).ok()
    }

    /// Find the owner via known peers, or via passive Epix tracker and DHT
    /// lookups. No registration, join or self-announcement is required.
    /// Dropping the future cancels the pending probes.
    pub async fn ping_evx_host(&self, address: &str) -> Result<Duration, String> {
        if address.len() != 43 || !epix_crypt::is_valid_address(address) {
            return Err("Invalid EpixNet host address".into());
        }
        let expected = self.evx_publisher_key(address).await?;
        let probes = self.find_evx_host(address, |fetcher, peer, target| {
            probe(fetcher, peer, target, expected.as_deref())
        });
        let (elapsed, key) = tokio::time::timeout(Duration::from_secs(5), probes)
            .await
            .ok()
            .flatten()
            .ok_or_else(|| "No authenticated reply from EpixNet host".to_string())?;
        self.require_evx_key(address, &key).await?;
        Ok(elapsed)
    }

    /// Only race probes. A caller with data to deliver must send it once,
    /// after the winning peer has authenticated its ownership.
    pub(super) async fn find_evx_host<T, F>(
        &self,
        address: &str,
        probe: impl Fn(Arc<dyn EdxFetcher>, PeerAddr, String) -> F,
    ) -> Option<T>
    where
        F: std::future::Future<Output = Option<T>>,
    {
        if self.offline_by_policy() {
            return None;
        }
        let fetcher = self.edx_fetcher.read().await.clone()?;
        let known = self.connectable_peers(address, MAX_PEERS).await;
        let nets = self.dialable_networks().await;
        let passive = epix_xite::SelfAdvert {
            want_clearnet: nets.clearnet,
            want_onion: nets.onion,
            want_i2p: nets.i2p,
            ..Default::default()
        };
        let sender = EdxAnnounceSender {
            fetcher: fetcher.clone(),
        };
        let discover = async {
            if !known.is_empty() {
                // A live registered peer can usually answer without involving discovery.
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let bootstrap = self.bootstrap_trackers.read().await.clone();
            let trackers = self.all_trackers(&bootstrap).await;
            let trackers = trackers
                .into_iter()
                .filter(|t| matches!(t, epix_xite::Tracker::Epix(_)))
                .take(3);
            let replies = stream::iter(trackers)
                .map(|tracker| async {
                    epix_xite::announce(&sender, address, &[tracker], &passive)
                        .await
                        .unwrap_or_default()
                })
                .buffer_unordered(3);
            let dht = stream::once(self.find_peers_dht(address));
            stream::select(dht, replies)
                .flat_map(stream::iter)
                .filter(|p| {
                    std::future::ready(Self::gossip_addr_allowed(p, false) && nets.can_dial(p))
                })
        };
        let candidates =
            stream::iter(known.iter().cloned()).chain(stream::once(discover).flatten());
        let mut seen = std::collections::HashSet::new();
        let mut replies = std::pin::pin!(candidates
            .filter(|peer| std::future::ready(seen.insert(peer.clone())))
            .take(MAX_PEERS)
            .map(|peer| probe(fetcher.clone(), peer, address.to_string()))
            .buffer_unordered(4));
        while let Some(reply) = replies.next().await {
            if reply.is_some() {
                return reply;
            }
        }
        None
    }
}
