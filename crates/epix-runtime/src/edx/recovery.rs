//! Recover open pages without waiting for the full liveness deadline before
//! starting a replacement. Only a previously authenticated control link can
//! take this path. Discovery and ordinary failed dials keep their own policy.

use super::{LinkPool, OpenedLink, PeerAddr, PooledLink};
use std::future::Future;
use std::time::Duration;

fn probe_delay(overlay: bool, last_ping_ms: Option<u64>) -> Duration {
    let minimum = if overlay { 1200 } else { 350 };
    Duration::from_millis(minimum.max(last_ping_ms.unwrap_or(0).saturating_mul(2)))
}

impl LinkPool {
    /// True requests a fresh catch-up pass for the pages using this peer.
    pub(super) async fn recover_with<F, Fut>(&self, peer: &PeerAddr, dial: F) -> bool
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<OpenedLink, String>>,
    {
        let Some((conn, _, reg, _)) = self.live(peer, 0) else {
            // The initial foreground dial may fail while Android is still
            // switching routes. Let that dial finish, then allow one retry.
            tokio::time::sleep(Duration::from_secs(1)).await;
            let gate = self.dial_gate(peer, 0);
            let Ok(_held) = tokio::time::timeout(peer.connect_timeout(), gate.lock()).await else {
                return false;
            };
            // Android may close the old socket before it reports the wake.
            // A regular foreground request can then win the dial gate. Give
            // that replacement the same early reads as a probe-led dial.
            if self.live(peer, 0).is_some() {
                return true;
            }
            return self
                .failed
                .lock()
                .expect("link pool")
                .remove(&(peer.clone(), 0))
                .is_some();
        };

        let overlay = peer.is_overlay() || epix_core::route_all_via_overlay();
        let grace = Duration::from_secs(if overlay { 8 } else { 2 });
        let delay = probe_delay(overlay, reg.last_ping_ms()).min(grace);
        let before = reg.bytes_received();
        let progressed = || !conn.is_closed() && reg.bytes_received() != before;
        let probe = async {
            match tokio::time::timeout(grace, conn.ping()).await {
                Ok(Ok(rtt)) => {
                    reg.set_ping_ms(rtt.as_millis() as i64);
                    true
                }
                // A large frame can precede the pong. Only inbound traffic
                // counts, never writes or cache lookups by the local node.
                Err(_) => progressed(),
                Ok(Err(_)) => false,
            }
        };
        let finish = |alive: bool| {
            if !alive {
                conn.shutdown();
                self.evict_connection(peer, &conn);
            }
            !alive
        };
        if !matches!(peer, PeerAddr::Ip(_) | PeerAddr::Onion { .. }) || delay >= grace {
            return finish(probe.await);
        }
        tokio::pin!(probe);
        tokio::select! {
            biased;
            alive = &mut probe => return finish(alive),
            _ = tokio::time::sleep(delay) => {}
        }
        if progressed() {
            return finish(probe.await);
        }
        // Never race a second physical mesh or I2P route. Use the same
        // per-lane gate that serializes all other dials, including PEX.
        let gate = self.dial_gate(peer, 0);
        let Ok(held) = gate.try_lock() else {
            return finish(probe.await);
        };
        if !self
            .live(peer, 0)
            .is_some_and(|link| link.0.same_connection(&conn))
        {
            drop(held);
            return finish(probe.await);
        }

        let install = |opened: OpenedLink| {
            let fresh = PooledLink::from(opened);
            let mut map = self.conns.lock().expect("link pool");
            let key = (peer.clone(), 0);
            if fresh.conn.is_closed()
                || fresh
                    .reverse_serve
                    .as_ref()
                    .is_some_and(|task| task.is_finished())
                || progressed()
                || map
                    .get(&key)
                    .is_some_and(|l| !l.conn.same_connection(&conn))
            {
                drop(map);
                fresh.conn.shutdown();
                return false;
            }
            // Publish before releasing waiters. Late errors only evict
            // their own socket, never the new connection.
            map.insert(key, fresh);
            drop(map);
            conn.shutdown();
            true
        };

        let replacement = dial();
        tokio::pin!(replacement);
        tokio::select! {
            biased;
            alive = &mut probe => {
                if alive {
                    // Drop the speculative dial. No failure is scored.
                    return false;
                }
                finish(false);
                // Finish the bounded dial under the same gate so queued
                // requests reuse it instead of starting another circuit.
                if let Ok(link) = replacement.await {
                    install(link);
                }
                true
            }
            result = &mut replacement => {
                if result.is_ok_and(install) {
                    return true;
                }
                // An early failure says nothing about the original link.
                drop(held);
                finish(probe.await)
            }
        }
    }

    #[cfg(test)]
    pub(super) async fn recover_live_link(&self, peer: &PeerAddr) -> bool {
        self.recover_with(peer, || async { Err("no replacement".into()) })
            .await
    }
}

/// Holds the link's activity lease for the burst. A failed speculative read
/// must not trigger a dial, evict the session, or penalize the serving peer.
pub(super) struct RecoveredSource {
    pub(super) link: super::Link,
    pub(super) peer: PeerAddr,
    pub(super) pool: std::sync::Arc<LinkPool>,
    pub(super) state: std::sync::Arc<super::AppState>,
}

impl RecoveredSource {
    async fn reserve(&self, xite: &str) -> Option<super::peer_budget::XitePermit> {
        let (canonical, limit) = self.state.xite_peer_limit(xite).await;
        let permit = self.pool.reserve_xite(&canonical, &self.peer, limit)?;
        permit.commit(&self.link);
        Some(permit)
    }
}

#[async_trait::async_trait]
impl epix_ui::state::LiveRecordSource for RecoveredSource {
    async fn listing(&self, xite: &str, since: u64) -> Vec<(String, u64, u64)> {
        let Some(_permit) = self.reserve(xite).await else { return Vec::new() };
        let (conn, _, reg, _) = &self.link;
        reg.note_cmd_sent("ListSigned", Some(xite));
        epix_edx::fetch::recent_signed(conn, xite, since)
            .await
            .unwrap_or_default()
    }

    async fn read(&self, xite: &str, path: &str, limit: usize) -> Option<Vec<u8>> {
        let _permit = self.reserve(xite).await?;
        let (conn, _, reg, _) = &self.link;
        reg.note_cmd_sent("GetSigned", Some(xite));
        epix_edx::fetch::fetch_signed_bounded(conn, xite, path, limit)
            .await
            .ok()
    }
}
