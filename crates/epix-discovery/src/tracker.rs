//! Epix tracker (`epix://`) announce: query a tracker peer for xite peers.
//!
//! The announce rides the EDX `Req::Announce` message as an opaque postcard
//! payload ([`crate::tracker_pc`]). This crate owns the payload but not the
//! link: the caller injects an [`AnnounceSender`], so `epix-discovery` needs no
//! transport or runtime dependency (the same seam the DHT uses for `Kad`).

use crate::tracker_pc;
use epix_core::{AttemptError, Error, PeerAddr, Result};

/// Signs a tracker's onion-ownership challenge with the onion identity key.
///
/// Bootstrapper-lineage trackers don't take an onion self-advert at face
/// value: the first announce comes back with an `onion_sign_this` nonce, and
/// the onion is only registered once a re-announce proves key ownership with
/// `onion_signs` (`{identity pubkey: ed25519 signature over the nonce}`).
/// Without that second step the tracker silently drops the onion - the
/// announce "succeeds" but no other node can ever discover us.
pub trait OnionSigner: Send + Sync {
    /// The onion's 32-byte ed25519 identity public key (the key encoded in
    /// the `.onion` address itself).
    fn public_key(&self) -> [u8; 32];
    /// A standard Ed25519 signature over `msg` by the identity key.
    fn sign(&self, msg: &[u8]) -> [u8; 64];
}

/// Carries one announce payload to a tracker and returns its reply payload.
/// Implemented by whoever owns the EDX client (the runtime), so this crate
/// stays transport-free. Every failure - unreachable tracker, dead link,
/// timeout, tracker-side error - is `Err`; the caller moves to the next
/// tracker either way.
#[async_trait::async_trait]
pub trait AnnounceSender: Send + Sync {
    async fn send(
        &self,
        tracker: &PeerAddr,
        payload: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, String>;

    /// Preserve local dial suppression without interpreting error text.
    /// Legacy senders report every error as a genuine failed attempt.
    async fn send_attempt(
        &self,
        tracker: &PeerAddr,
        payload: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, AttemptError<String>> {
        self.send(tracker, payload)
            .await
            .map_err(AttemptError::Failed)
    }

    /// Send the announce over a link that leaves through a Tor exit, so the
    /// tracker sees the exit, never our IP, and the link presents nothing of
    /// our clearnet identity. Used to register our onion and i2p addresses
    /// with a clearnet tracker without tying them to our IP.
    /// Senders without a Tor route refuse.
    async fn send_via_tor(
        &self,
        _tracker: &PeerAddr,
        _payload: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, String> {
        Err("no Tor exit route".into())
    }
}

/// An [`AnnounceSender`] whose every send leaves through a Tor exit
/// ([`AnnounceSender::send_via_tor`]).
pub struct ViaTor<'a>(pub &'a dyn AnnounceSender);

#[async_trait::async_trait]
impl AnnounceSender for ViaTor<'_> {
    async fn send(&self, tracker: &PeerAddr, payload: Vec<u8>) -> std::result::Result<Vec<u8>, String> {
        self.0.send_via_tor(tracker, payload).await
    }
}

/// Parameters for an `announce` request.
pub struct AnnounceParams<'a> {
    /// Xite tracker hashes (`sha256(address)`) to query.
    pub hashes: &'a [[u8; 32]],
    /// Our fileserver port (0 if not accepting inbound).
    pub port: u16,
    /// IP types we want back, e.g. `["ipv4", "ipv6", "onion", "i2p"]`.
    pub need_types: &'a [&'a str],
    /// Max peers per xite.
    pub need_num: i64,
    /// Types the tracker should record us under (`onion`/`i2p`/`ipv4`...).
    pub add: &'a [&'a str],
    /// Our onion self-addresses (b32 host, no `.onion`), one per hash or shared,
    /// so onion-capable trackers advertise us.
    pub onions: &'a [String],
    /// Our i2p self-addresses (b32 host, no `.i2p`, e.g. `<b32>.b32`), so i2p
    /// trackers advertise us.
    pub i2p: &'a [String],
    /// Answers the tracker's `onion_sign_this` challenge, proving we own the
    /// onions in `onions`. Without it the tracker never registers them.
    pub onion_signer: Option<&'a dyn OnionSigner>,
}

/// Announce to an Epix tracker and return the peers it knows.
///
/// Two calls when the tracker challenges our onion advert: the first returns
/// the peers plus an `onion_sign_this` nonce, the second proves onion
/// ownership so the tracker actually registers us. The second call asks for no
/// peers and its failure never costs us the ones the first already handed back.
pub async fn discover_via_epix_tracker(
    sender: &dyn AnnounceSender,
    tracker: &PeerAddr,
    params: &AnnounceParams<'_>,
) -> Result<Vec<PeerAddr>> {
    discover_via_epix_tracker_attempt(sender, tracker, params)
        .await
        .map_err(|error| match error {
            AttemptError::Failed(error) => error,
            AttemptError::Deferred(reason) => Error::Protocol(reason.to_string()),
        })
}

/// Discover peers while preserving whether a local dial was deferred.
/// A registration-only second call never changes a successful first result.
pub async fn discover_via_epix_tracker_attempt(
    sender: &dyn AnnounceSender,
    tracker: &PeerAddr,
    params: &AnnounceParams<'_>,
) -> std::result::Result<Vec<PeerAddr>, AttemptError<Error>> {
    let req = tracker_pc::encode_request(&tracker_pc::build_request(params))
        .map_err(AttemptError::Failed)?;
    let reply = sender
        .send_attempt(tracker, req)
        .await
        .map_err(|error| error.map_failure(Error::Protocol))?;
    let parsed = tracker_pc::parse_reply(&reply).map_err(AttemptError::Failed)?;

    if let Some(challenge) = &parsed.onion_sign_this {
        if let Some(signed) = tracker_pc::build_signed_request(params, challenge) {
            if let Ok(bytes) = tracker_pc::encode_request(&signed) {
                // Registration only: a failure here shouldn't cost us the peers
                // the first reply handed back.
                let _ = sender.send_attempt(tracker, bytes).await;
            }
        }
    }
    Ok(parsed.peers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracker_pc::{AnnounceResp, PeerBuckets};
    use epix_core::DeferredAttempt;
    use std::sync::Mutex;

    struct FakeSigner;
    impl OnionSigner for FakeSigner {
        fn public_key(&self) -> [u8; 32] {
            [7; 32]
        }
        fn sign(&self, _msg: &[u8]) -> [u8; 64] {
            [8; 64]
        }
    }

    /// A tracker that challenges the onion advert on the first call and
    /// records every payload it was sent.
    struct ChallengingTracker {
        seen: Mutex<Vec<tracker_pc::AnnounceReq>>,
    }

    #[async_trait::async_trait]
    impl AnnounceSender for ChallengingTracker {
        async fn send(
            &self,
            _tracker: &PeerAddr,
            payload: Vec<u8>,
        ) -> std::result::Result<Vec<u8>, String> {
            let req = tracker_pc::decode_request(&payload).map_err(|e| e.to_string())?;
            let first = {
                let mut seen = self.seen.lock().unwrap();
                seen.push(req);
                seen.len() == 1
            };
            let resp = AnnounceResp {
                peers: vec![PeerBuckets {
                    ipv4: vec![vec![1, 2, 3, 4, 0x67, 0x2B]],
                    ..Default::default()
                }],
                onion_sign_this: if first {
                    "prove-it".into()
                } else {
                    String::new()
                },
                error: String::new(),
            };
            tracker_pc::encode_reply(&resp).map_err(|e| e.to_string())
        }
    }

    fn params<'a>(
        hashes: &'a [[u8; 32]],
        onions: &'a [String],
        signer: Option<&'a dyn OnionSigner>,
    ) -> AnnounceParams<'a> {
        AnnounceParams {
            hashes,
            port: 26552,
            need_types: &["ipv4", "onion"],
            need_num: 20,
            add: &["onion"],
            onions,
            i2p: &[],
            onion_signer: signer,
        }
    }

    /// The challenge-sign flow is two calls: peers come back on the first, the
    /// second only proves onion ownership. Losing it means the tracker never
    /// registers our onion and nobody can find us.
    #[tokio::test]
    async fn a_challenge_triggers_a_second_signed_announce() {
        let signer = FakeSigner;
        let hashes = [[5u8; 32]];
        let onions = ["aaaabbbbccccdddd".to_string()];
        let tracker = ChallengingTracker {
            seen: Mutex::new(Vec::new()),
        };
        let addr = PeerAddr::parse("127.0.0.1:26552").unwrap();

        let peers =
            discover_via_epix_tracker(&tracker, &addr, &params(&hashes, &onions, Some(&signer)))
                .await
                .unwrap();
        assert_eq!(peers, vec![PeerAddr::parse("1.2.3.4:11111").unwrap()]);

        let seen = tracker.seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "challenge answered with a second announce");
        assert!(seen[0].onion_signs.is_empty());
        assert_eq!(seen[0].need_num, 20);
        assert_eq!(seen[1].onion_sign_this, "prove-it");
        assert_eq!(seen[1].onion_signs[0].0, [7u8; 32].to_vec());
        assert_eq!(seen[1].need_num, 0, "the second call asks for no peers");
    }

    /// No signer (or no onions) means nothing to prove: exactly one call.
    #[tokio::test]
    async fn no_signer_means_a_single_announce() {
        let hashes = [[5u8; 32]];
        let tracker = ChallengingTracker {
            seen: Mutex::new(Vec::new()),
        };
        let addr = PeerAddr::parse("127.0.0.1:26552").unwrap();
        discover_via_epix_tracker(&tracker, &addr, &params(&hashes, &[], None))
            .await
            .unwrap();
        assert_eq!(tracker.seen.lock().unwrap().len(), 1);
    }

    /// An unreachable tracker fails the call rather than reporting zero peers,
    /// so the announcer can back it off.
    #[tokio::test]
    async fn a_dead_tracker_is_an_error() {
        struct Dead;
        #[async_trait::async_trait]
        impl AnnounceSender for Dead {
            async fn send(
                &self,
                _t: &PeerAddr,
                _p: Vec<u8>,
            ) -> std::result::Result<Vec<u8>, String> {
                Err("EDX dial timed out".into())
            }
        }
        let hashes = [[5u8; 32]];
        let addr = PeerAddr::parse("127.0.0.1:26552").unwrap();
        let err = discover_via_epix_tracker(&Dead, &addr, &params(&hashes, &[], None))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("EDX dial timed out"));
    }

    struct DeferredSender(DeferredAttempt);

    #[async_trait::async_trait]
    impl AnnounceSender for DeferredSender {
        async fn send(
            &self,
            _tracker: &PeerAddr,
            _payload: Vec<u8>,
        ) -> std::result::Result<Vec<u8>, String> {
            panic!("typed discovery must not discard the deferral marker");
        }

        async fn send_attempt(
            &self,
            _tracker: &PeerAddr,
            _payload: Vec<u8>,
        ) -> std::result::Result<Vec<u8>, AttemptError<String>> {
            Err(AttemptError::Deferred(self.0))
        }
    }

    #[tokio::test]
    async fn local_deferrals_survive_discovery_and_legacy_diagnostics() {
        let addr = PeerAddr::parse("127.0.0.1:26552").unwrap();
        let hashes = [[5u8; 32]];
        for reason in [
            DeferredAttempt::NegativeDialCache,
            DeferredAttempt::FailedDialFollower,
        ] {
            let sender = DeferredSender(reason);
            let error =
                discover_via_epix_tracker_attempt(&sender, &addr, &params(&hashes, &[], None))
                    .await
                    .unwrap_err();
            assert!(matches!(error, AttemptError::Deferred(actual) if actual == reason));
            let legacy = discover_via_epix_tracker(&sender, &addr, &params(&hashes, &[], None))
                .await
                .unwrap_err();
            assert!(matches!(legacy, Error::Protocol(text) if text == reason.to_string()));
        }
    }

    #[tokio::test]
    async fn legacy_and_remote_error_text_cannot_claim_a_deferral() {
        struct TextError {
            text: String,
            remote: bool,
        }
        #[async_trait::async_trait]
        impl AnnounceSender for TextError {
            async fn send(
                &self,
                _tracker: &PeerAddr,
                _payload: Vec<u8>,
            ) -> std::result::Result<Vec<u8>, String> {
                if self.remote {
                    tracker_pc::encode_reply(&AnnounceResp {
                        peers: Vec::new(),
                        onion_sign_this: String::new(),
                        error: self.text.clone(),
                    })
                    .map_err(|error| error.to_string())
                } else {
                    Err(self.text.clone())
                }
            }
        }
        let addr = PeerAddr::parse("127.0.0.1:26552").unwrap();
        let hashes = [[5u8; 32]];
        for reason in [
            DeferredAttempt::NegativeDialCache,
            DeferredAttempt::FailedDialFollower,
        ] {
            for remote in [false, true] {
                let sender = TextError {
                    text: reason.to_string(),
                    remote,
                };
                let error =
                    discover_via_epix_tracker_attempt(&sender, &addr, &params(&hashes, &[], None))
                        .await
                        .unwrap_err();
                let expected = if remote {
                    format!("announce: {reason}")
                } else {
                    reason.to_string()
                };
                assert!(
                    matches!(error, AttemptError::Failed(Error::Protocol(text)) if text == expected)
                );
            }
        }
    }

    #[tokio::test]
    async fn a_malformed_reply_is_a_failed_attempt() {
        struct Malformed;
        #[async_trait::async_trait]
        impl AnnounceSender for Malformed {
            async fn send(
                &self,
                _tracker: &PeerAddr,
                _payload: Vec<u8>,
            ) -> std::result::Result<Vec<u8>, String> {
                Ok(Vec::new())
            }
        }
        let addr = PeerAddr::parse("127.0.0.1:26552").unwrap();
        let hashes = [[5u8; 32]];
        let error =
            discover_via_epix_tracker_attempt(&Malformed, &addr, &params(&hashes, &[], None))
                .await
                .unwrap_err();
        assert!(
            matches!(error, AttemptError::Failed(Error::Protocol(text)) if text.starts_with("announce reply decode:"))
        );
    }

    #[tokio::test]
    async fn registration_only_deferral_preserves_discovered_peers() {
        struct RegistrationDeferred {
            first: ChallengingTracker,
            reason: DeferredAttempt,
        }
        #[async_trait::async_trait]
        impl AnnounceSender for RegistrationDeferred {
            async fn send(
                &self,
                _tracker: &PeerAddr,
                _payload: Vec<u8>,
            ) -> std::result::Result<Vec<u8>, String> {
                panic!("registration must use the typed sender too");
            }

            async fn send_attempt(
                &self,
                tracker: &PeerAddr,
                payload: Vec<u8>,
            ) -> std::result::Result<Vec<u8>, AttemptError<String>> {
                let request = tracker_pc::decode_request(&payload)
                    .map_err(AttemptError::Failed)
                    .map_err(|error| error.map_failure(|error| error.to_string()))?;
                if request.need_num == 0 {
                    assert_eq!(request.onion_sign_this, "prove-it");
                    assert_eq!(request.onion_signs[0].0, vec![7; 32]);
                    self.first.seen.lock().unwrap().push(request);
                    Err(AttemptError::Deferred(self.reason))
                } else {
                    self.first
                        .send(tracker, payload)
                        .await
                        .map_err(AttemptError::Failed)
                }
            }
        }
        let addr = PeerAddr::parse("127.0.0.1:26552").unwrap();
        let hashes = [[5u8; 32]];
        let onions = ["aaaabbbbccccdddd".to_string()];
        for reason in [
            DeferredAttempt::NegativeDialCache,
            DeferredAttempt::FailedDialFollower,
        ] {
            let sender = RegistrationDeferred {
                first: ChallengingTracker {
                    seen: Mutex::new(Vec::new()),
                },
                reason,
            };
            let peers = discover_via_epix_tracker_attempt(
                &sender,
                &addr,
                &params(&hashes, &onions, Some(&FakeSigner)),
            )
            .await
            .unwrap();
            assert_eq!(peers, vec![PeerAddr::parse("1.2.3.4:11111").unwrap()]);
            assert_eq!(sender.first.seen.lock().unwrap().len(), 2);
        }
    }
}
