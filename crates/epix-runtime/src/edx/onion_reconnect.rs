//! A short-lived hint about EDX framing on a specific onion service port.
//! It conveys no identity or trust. Every dial still authenticates the peer.

use epix_core::PeerAddr;
use std::collections::VecDeque;
use std::sync::Mutex;
use tokio::time::{Duration, Instant};

const CAPACITY: usize = 128;
const LIFETIME: Duration = Duration::from_secs(600);

#[derive(Default)]
pub(super) struct OnionReconnects(Mutex<VecDeque<(PeerAddr, Instant)>>);

impl OnionReconnects {
    /// Remember only successful control connections. Once a new stream is
    /// open the hint is consumed, even if the handshake fails or is cancelled.
    pub(super) fn authenticated(&self, peer: &PeerAddr, lane: u8) {
        if lane != 0 || !matches!(peer, PeerAddr::Onion { .. }) {
            return;
        }
        let mut recent = self.0.lock().expect("onion reconnects");
        recent.retain(|(addr, at)| addr != peer && at.elapsed() < LIFETIME);
        if recent.len() >= CAPACITY {
            recent.pop_front();
        }
        recent.push_back((peer.clone(), Instant::now()));
    }

    pub(super) fn take(&self, peer: &PeerAddr, lane: u8) -> bool {
        if lane != 0 || !matches!(peer, PeerAddr::Onion { .. }) {
            return false;
        }
        let mut recent = self.0.lock().expect("onion reconnects");
        let Some(i) = recent.iter().position(|(addr, _)| addr == peer) else {
            return false;
        };
        recent
            .remove(i)
            .is_some_and(|(_, at)| at.elapsed() < LIFETIME)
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
        let hints = OnionReconnects::default();
        let peer = endpoint(26552);
        assert!(!hints.take(&peer, 0));
        hints.authenticated(&peer, 0);
        hints.authenticated(&peer, 0);
        assert!(!OnionReconnects::default().take(&peer, 0));
        assert!(!hints.take(&endpoint(26553), 0));
        assert!(!hints.take(
            &PeerAddr::Onion {
                host: "b".repeat(56),
                port: 26552
            },
            0
        ));
        assert!(!hints.take(&peer, 1));
        assert!(hints.take(&peer, 0));
        assert!(!hints.take(&peer, 0));
        hints.authenticated(&peer, 0);
        tokio::time::advance(LIFETIME).await;
        assert!(!hints.take(&peer, 0));
    }

    #[test]
    fn only_recent_onion_control_endpoints_qualify() {
        let hints = OnionReconnects::default();
        let ip = PeerAddr::parse("127.0.0.1:26552").unwrap();
        hints.authenticated(&ip, 0);
        hints.authenticated(&endpoint(1), 1);
        assert!(!hints.take(&ip, 0));
        assert!(!hints.take(&endpoint(1), 0));
        for port in 1..=CAPACITY + 1 {
            hints.authenticated(&endpoint(port as u16), 0);
        }
        assert!(!hints.take(&endpoint(1), 0));
        assert!(hints.take(&endpoint(2), 0));
    }
}
