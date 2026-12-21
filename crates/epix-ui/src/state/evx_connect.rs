//! One-use EVX peer exchanges. Only anonymous preflights are raced. After
//! a request goes out, a missing reply can mean that the remote application
//! already processed it, so the caller must never retry automatically.

use super::{AppState, EdxFetcher, PeerAddr};
use epix_edx::evx::{Dial, Inbound, Outbound, Packet, MAX_DATA};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const RESPONDER: &str = "evx.connect.responder";
const CALL_TIMEOUT: Duration = Duration::from_millis(4750);
const REPLY_TIMEOUT: Duration = Duration::from_millis(2500);
const MAX_PENDING: usize = 64;

type Response = Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send>>;
type Handler = dyn Fn(String, String, Vec<u8>) -> Response + Send + Sync;
type Allows = dyn Fn(&str, &str) -> bool + Send + Sync;

struct Pending {
    target: String,
    channel: Inbound,
    opened: Instant,
}

struct Responder {
    allows: Box<Allows>,
    handle: Box<Handler>,
    pending: Mutex<HashMap<[u8; 32], Pending>>,
    handlers: Semaphore,
    incoming: Budget,
    outgoing: Budget,
}

/// Bound anonymous preflight cost and outgoing discovery independently.
/// Eight immediately, then eight per second per node in each direction.
#[derive(Default)]
struct Budget(Mutex<Option<Instant>>);

impl Budget {
    fn acquire(&self) -> Option<()> {
        let mut budget = self.0.lock().ok()?;
        let now = Instant::now();
        let next = budget.unwrap_or(now).max(now);
        if next.duration_since(now) > Duration::from_millis(7 * 125) {
            return None;
        }
        *budget = Some(next + Duration::from_millis(125));
        Some(())
    }
}

fn valid(address: &str) -> bool {
    epix_crypt::is_xite_address(address)
}

async fn preflight(
    fetcher: Arc<dyn EdxFetcher>,
    peer: PeerAddr,
    target: String,
    expected: Option<&str>,
) -> Option<(Arc<dyn EdxFetcher>, PeerAddr, Outbound)> {
    let (dial, hello) = Dial::start(&target)?;
    let proof = fetcher.evx_exchange(peer.clone(), hello).await?;
    Some((fetcher, peer, dial.verify(&proof, expected)?))
}

impl AppState {
    /// Native addresses already bind both keys in the possession proof.
    /// A locally accepted root also enforces the publisher pin on legacy Xites.
    pub(super) async fn evx_publisher_key(&self, address: &str) -> Result<Option<String>, String> {
        let xites = self.xites.read().await;
        let Some(entry) = self.resolve_xite(&xites, address) else {
            return Ok(None);
        };
        let mut expected = None;
        // A direct placeholder and an enrolled .epix alias may coexist.
        // Check every matching registration rather than trusting map order.
        for item in xites.values() {
            let Some(root) = item.content.as_ref() else { continue };
            if !std::ptr::eq(item, entry) && root["address"] != address {
                continue;
            }
            let Some(key) = epix_content::publisher::public_key(root)? else { continue };
            if root["address"] != address || expected.is_some_and(|old| old != key) {
                return Err("Conflicting EpixNet publisher registrations".into());
            }
            expected = Some(key);
        }
        Ok(expected.map(str::to_owned))
    }

    pub(super) async fn require_evx_key(&self, name: &str, verified: &str) -> Result<(), &'static str> {
        if self
            .evx_publisher_key(name)
            .await
            .map_err(|_| "invalid publisher")?
            .is_some_and(|pin| pin != verified)
        {
            return Err("EpixNet publisher changed");
        }
        Ok(())
    }

    pub(super) async fn evx_owner_seed(
        &self,
        address: &str,
        privatekey: &str,
    ) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        let account = epix_crypt::privatekey_to_address(privatekey).ok()?;
        let seed = self.publisher_seed(address, &account).await;
        let expected = self.evx_publisher_key(address).await.ok()?;
        if expected.is_some_and(|key| key != epix_crypt::hybrid::public_key(&seed)) {
            return None;
        }
        Some(seed)
    }

    /// Install the plugin's live policy and guest mailbox. The policy takes
    /// the local xite followed by its peer, in either direction. An empty
    /// peer asks whether the target is listening, before authentication.
    /// Delivery always includes the authenticated source and a fresh check.
    pub fn set_evx_connect_responder<Fut>(
        &self,
        allows: impl Fn(&str, &str) -> bool + Send + Sync + 'static,
        handler: impl Fn(String, String, Vec<u8>) -> Fut + Send + Sync + 'static,
    ) where
        Fut: Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        self.install_capability(
            RESPONDER,
            Arc::new(Responder {
                allows: Box::new(allows),
                handle: Box::new(move |to, from, data| Box::pin(handler(to, from, data))),
                pending: Mutex::default(),
                handlers: Semaphore::new(8),
                incoming: Budget::default(),
                outgoing: Budget::default(),
            }),
        );
    }

    async fn evx_owner_active(&self, address: &str) -> bool {
        if self.offline_by_policy() || !self.plugin_enabled("Evx").await {
            return false;
        }
        let xites = self.xites.read().await;
        self.resolve_xite(&xites, address)
            .is_some_and(|x| x.settings.own && x.settings.serving)
    }

    /// Send a broker-authorized message. The source is the broker's bound
    /// xite. Only a matching live owner can complete the exchange.
    pub async fn evx_connect(
        &self,
        from: &str,
        to: &str,
        data: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        if !valid(from) || !valid(to) || from == to || data.len() > MAX_DATA {
            return Err("invalid EpixNet exchange".into());
        }
        tokio::time::timeout(CALL_TIMEOUT, async {
            let responder = self
                .capability::<Responder>(RESPONDER)
                .ok_or("EVX is unavailable")?;
            if !(responder.allows)(from, to) {
                return Err("EpixNet peer not authorized");
            }
            if !self.evx_owner_active(from).await || self.xite_privatekey(from).await.is_none() {
                return Err("a serving, owned xite with a saved key is required");
            }
            responder
                .outgoing
                .acquire()
                .ok_or("EpixNet exchange rate limit")?;
            let expected = self
                .evx_publisher_key(to)
                .await
                .map_err(|_| "invalid target publisher")?;
            let (fetcher, peer, channel) = self
                .find_evx_host(to, |fetcher, peer, target| {
                    preflight(fetcher, peer, target, expected.as_deref())
                })
                .await
                .ok_or("no authenticated EpixNet listener")?;
            let key = self
                .xite_privatekey(from)
                .await
                .ok_or("no saved source key")?;
            let seed = self
                .evx_owner_seed(from, &key)
                .await
                .ok_or("EpixNet source unavailable")?;
            if !self.evx_owner_active(from).await || !(responder.allows)(from, to) {
                return Err("EpixNet source unavailable");
            }
            // Discovery can race an enrollment. Recheck before disclosure.
            let target_key = channel.target_key().to_owned();
            self.require_evx_key(to, &target_key).await?;
            let (reply, packet) = channel
                .request(from, &key, &seed, &data)
                .ok_or("EpixNet request failed")?;
            let ciphertext = fetcher
                .evx_exchange(peer, packet)
                .await
                .ok_or("EpixNet reply unavailable")?;
            if !self.evx_owner_active(from).await || !(responder.allows)(from, to) {
                return Err("EpixNet source unavailable");
            }
            self.require_evx_key(to, &target_key).await?;
            reply.read(&ciphertext).ok_or("invalid EpixNet reply")
        })
        .await
        .map_err(|_| "EpixNet exchange timed out".to_string())?
        .map_err(String::from)
    }

    /// Handle a single EDX packet. Externally all refusals look alike.
    pub async fn answer_evx_connect(&self, packet: Packet) -> Option<Vec<u8>> {
        let responder = self.capability::<Responder>(RESPONDER)?;
        match packet {
            Packet::Open { target, hello } => {
                if !valid(&target)
                    || !(responder.allows)(&target, "")
                    || !self.evx_owner_active(&target).await
                {
                    return None;
                }
                responder.incoming.acquire()?;
                let key = self.xite_privatekey(&target).await?;
                let seed = self.evx_owner_seed(&target, &key).await?;
                if !(responder.allows)(&target, "") {
                    return None;
                }
                let (channel, proof) = Inbound::open(&target, &key, &seed, &hello)?;
                let mut pending = responder.pending.lock().ok()?;
                pending.retain(|_, item| item.opened.elapsed() < CALL_TIMEOUT);
                if pending.len() >= MAX_PENDING {
                    return None;
                }
                pending.insert(
                    channel.id(),
                    Pending {
                        target,
                        channel,
                        opened: Instant::now(),
                    },
                );
                Some(proof)
            }
            Packet::Request { id, ciphertext } => {
                // Consume before decrypt or await, including on failed
                // requests. Concurrent duplicates can never reach the guest.
                let pending = responder.pending.lock().ok()?.remove(&id)?;
                let _slot = responder.handlers.try_acquire().ok()?;
                if pending.opened.elapsed() >= CALL_TIMEOUT {
                    return None;
                }
                let target = pending.target;
                let (reply, source, data) = pending.channel.read(&ciphertext)?;
                self.require_evx_key(&source, reply.source_key())
                    .await
                    .ok()?;
                if source == target
                    || !self.evx_owner_active(&target).await
                    || !(responder.allows)(&target, &source)
                {
                    return None;
                }
                let response = tokio::time::timeout(
                    REPLY_TIMEOUT,
                    (responder.handle)(target.clone(), source.clone(), data),
                )
                .await
                .ok()??;
                if !self.evx_owner_active(&target).await || !(responder.allows)(&target, &source) {
                    return None;
                }
                self.require_evx_key(&source, reply.source_key())
                    .await
                    .ok()?;
                reply.send(&response)
            }
        }
    }
}
