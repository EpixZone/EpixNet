//! Short-lived wire encoding hints for authenticated overlay control links.
//! Evicting the socket must not also forget how to talk to that endpoint.

use epix_core::PeerAddr;
use epix_edx::server::HelloHint;
use std::collections::HashMap;
use std::sync::Mutex;
use tokio::time::{Duration, Instant};

// A full sweep of 100 Xites at eight Tor and eight I2P endpoints each
// fits even with no shared hosts. At most 3.82 MiB of public key bytes.
const CAPACITY: usize = 2048;
const LIFETIME: Duration = Duration::from_secs(600);

#[derive(Default)]
pub(super) struct Reconnects(Mutex<HashMap<PeerAddr, (Instant, HelloHint)>>);

fn eligible(peer: &PeerAddr, lane: u8) -> bool {
    lane == 0 && matches!(peer, PeerAddr::Onion { .. } | PeerAddr::I2p { .. })
}

impl Reconnects {
    pub(super) fn authenticated(&self, peer: &PeerAddr, lane: u8, hint: HelloHint) {
        if !eligible(peer, lane) {
            return;
        }
        let mut recent = self.0.lock().expect("overlay reconnects");
        if recent.len() == CAPACITY && !recent.contains_key(peer) {
            if let Some(oldest) = recent
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(p, _)| p.clone())
            {
                recent.remove(&oldest);
            }
        }
        recent.insert(peer.clone(), (Instant::now(), hint));
    }

    /// Consume only after the transport opens. A failed or cancelled
    /// handshake leaves the next attempt on the first-contact path.
    pub(super) fn take(&self, peer: &PeerAddr, lane: u8) -> Option<HelloHint> {
        if !eligible(peer, lane) {
            return None;
        }
        let (at, hint) = self.0.lock().expect("overlay reconnects").remove(peer)?;
        (at.elapsed() < LIFETIME).then_some(hint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(port: u16) -> PeerAddr {
        PeerAddr::Onion {
            host: "a".repeat(56),
            port,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn hints_are_local_short_lived_and_consumed_once() {
        let hints = Reconnects::default();
        let peer = endpoint(26552);
        let i2p = PeerAddr::I2p {
            dest: "a".repeat(52),
            port: 26552,
        };
        assert!(hints.take(&peer, 0).is_none());
        hints.authenticated(&peer, 0, HelloHint::default());
        hints.authenticated(&peer, 0, HelloHint::default());
        assert!(Reconnects::default().take(&peer, 0).is_none());
        assert!(hints.take(&endpoint(26553), 0).is_none());
        assert!(hints
            .take(
                &PeerAddr::Onion {
                    host: "b".repeat(56),
                    port: 26552
                },
                0
            )
            .is_none());
        assert!(hints.take(&i2p, 0).is_none());
        hints.authenticated(&i2p, 0, HelloHint::default());
        tokio::time::advance(Duration::from_secs(305)).await;
        for addr in [&peer, &i2p] {
            assert!(hints.take(addr, 1).is_none());
            assert!(hints.take(addr, 0).is_some());
            assert!(hints.take(addr, 0).is_none());
            hints.authenticated(addr, 0, HelloHint::default());
        }
        tokio::time::advance(LIFETIME).await;
        assert!(hints.take(&peer, 0).is_none());
        assert!(hints.take(&i2p, 0).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn bounded_to_recent_overlay_control_endpoints() {
        let hints = Reconnects::default();
        let ip = PeerAddr::parse("127.0.0.1:26552").unwrap();
        hints.authenticated(&ip, 0, HelloHint::default());
        hints.authenticated(&endpoint(1), 1, HelloHint::default());
        assert!(hints.0.lock().unwrap().is_empty());
        for port in 1..=CAPACITY + 1 {
            hints.authenticated(&endpoint(port as u16), 0, HelloHint::default());
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        assert_eq!(hints.0.lock().unwrap().len(), CAPACITY);
        assert!(hints.take(&endpoint(1), 0).is_none());
        assert!(hints.take(&endpoint(2), 0).is_some());
    }
}
