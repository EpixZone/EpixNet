//! `epix-pairwise-engine`: the pairwise channel crypto engine.
//!
//! Implements [`epix_envelope::Engine`]. A first contact is a hybrid
//! handshake, X3DH over X25519 together with ML-KEM-1024 ([`session`]), to a
//! prekey generation the recipient published in its key bundle ([`bundle`]).
//! A Triple Ratchet combines the Double Ratchet with ML-KEM Braid. Each
//! post-quantum epoch also refreshes header keys and detection tags. All
//! slots have the same width of 1888 bytes.
//!
//! The protocol is in `docs/channel-crypto-spec.md`. No outside
//! cryptographer has reviewed it. Elligator2 comes from the alpha release of
//! `curve25519-elligator2`, ML-KEM from `libcrux-ml-kem` and ML-DSA from
//! RustCrypto's `ml-dsa`. Kemeleon is written here ([`kemeleon`]).

mod braid;
pub mod bundle;
pub mod crypto;
pub mod curve;
pub mod kemeleon;
pub mod pq;
pub mod session;
mod triple;

use epix_envelope::{
    Begun, BundleInfo, Engine, EngineError, FirstContactScan, HeldPrekey, IdentitySecret,
    OpenedFirst, OpenedSlot, PrekeySecret, SealedSlot, SessionFacts,
};
use serde_json::Value;

const _: () = assert!(session::SLOT_LEN == epix_envelope::SLOT_LEN);
const _: () = assert!(session::SLOT_PAYLOAD == epix_envelope::SLOT_PAYLOAD);

/// The pairwise channel engine. Stateless: every piece of state is passed in
/// and handed back as an opaque blob the node stores.
#[derive(Default, Clone)]
pub struct PairwiseEngine;

/// A stored prekey secret is the X25519 prekey followed by the ML-KEM seed.
const PREKEY_SECRET_LEN: usize = 32 + pq::SEED_LEN;

fn encode_prekey(secret: &bundle::PrekeySecret) -> PrekeySecret {
    let mut bytes = Vec::with_capacity(PREKEY_SECRET_LEN);
    bytes.extend_from_slice(&secret.spk_priv);
    bytes.extend_from_slice(&secret.pq_seed);
    PrekeySecret { secret: bytes }
}

fn decode_prekey(stored: &PrekeySecret) -> Option<bundle::PrekeySecret> {
    if stored.secret.len() != PREKEY_SECRET_LEN {
        return None;
    }
    let mut secret = bundle::PrekeySecret {
        spk_priv: [0u8; 32],
        pq_seed: [0u8; pq::SEED_LEN],
    };
    secret.spk_priv.copy_from_slice(&stored.secret[..32]);
    secret.pq_seed.copy_from_slice(&stored.secret[32..]);
    Some(secret)
}

/// One identity's side of a pool scan: its identity key and its generations,
/// expanded once.
struct Scan {
    receiver: session::Receiver,
    prekeys: Vec<session::Prekey>,
}

impl FirstContactScan for Scan {
    fn open(
        &self,
        channel: &str,
        tag: &[u8; 32],
        slot: &[u8],
        generations: &[u32],
    ) -> Option<OpenedFirst> {
        if generations.is_empty() {
            return None;
        }
        let probe = self.receiver.probe(tag, slot)?;
        for pk_idx in generations {
            let Some(prekey) = self.prekeys.iter().find(|p| p.pk_idx == *pk_idx) else {
                continue;
            };
            if let Some(opened) = session::open_first(prekey, channel, tag, slot, &probe) {
                return Some(OpenedFirst {
                    pk_idx: *pk_idx,
                    session: opened.session,
                    ik_a: opened.ik_a,
                    hs_ms: opened.hs_ms,
                    sender_incarnation: opened.it_a,
                    payload: opened.payload,
                    next_recv_tags: opened.next_recv_tags,
                });
            }
        }
        None
    }
}

impl Engine for PairwiseEngine {
    fn new_prekey(&self, id: &IdentitySecret, random: &[u8; 32], pk_idx: u32) -> PrekeySecret {
        encode_prekey(&bundle::PrekeySecret::generate(&id.seed, random, pk_idx))
    }

    fn build_bundle(
        &self,
        id: &IdentitySecret,
        xid: &str,
        prekey: &PrekeySecret,
        pk_idx: u32,
        exp: i64,
        inst: &[u8; 16],
    ) -> Value {
        match decode_prekey(prekey) {
            Some(secret) => bundle::build_bundle(&id.seed, xid, &secret, pk_idx, exp, inst),
            None => Value::Null,
        }
    }

    fn sign_bundle(
        &self,
        id: &IdentitySecret,
        bundle: &mut Value,
        auth_privatekey: &str,
    ) -> Result<(), EngineError> {
        bundle::sign_bundle(&id.seed, bundle, auth_privatekey).ok_or(EngineError::Malformed)
    }

    fn bundle_auth_payload(&self, bundle: &Value) -> Option<String> {
        bundle::bundle_auth_payload(bundle)
    }

    fn verify_bundle(&self, bundle: &Value) -> bool {
        bundle::verify_bundle(bundle)
    }

    fn bundle_info(&self, bundle: &Value) -> Option<BundleInfo> {
        let keys = bundle::bundle_keys(bundle)?;
        Some(BundleInfo {
            ik: keys.ik,
            signing_key_hash: keys.signing_key_hash,
            pk_idx: keys.pk_idx,
            exp: keys.exp,
            inst: keys.inst,
            incarnation: bundle::incarnation_tag(&keys.inst),
            hash: keys.hash,
        })
    }

    fn identity_key(&self, id: &IdentitySecret) -> [u8; 32] {
        curve::public_key(&bundle::ik_priv(&id.seed))
    }

    fn incarnation_tag(&self, inst: &[u8; 16]) -> [u8; 8] {
        bundle::incarnation_tag(inst)
    }

    fn begin_session(
        &self,
        id: &IdentitySecret,
        my_inst: &[u8; 16],
        peer_bundle: &Value,
        channel: &str,
        hs_ms: i64,
    ) -> Result<Begun, EngineError> {
        let keys = bundle::verified_keys(peer_bundle).ok_or(EngineError::Malformed)?;
        let begun = session::begin(&id.seed, my_inst, &keys, channel, hs_ms)
            .ok_or(EngineError::Malformed)?;
        Ok(Begun {
            session: begun.session,
            recv_tags: begun.recv_tags,
        })
    }

    fn session_facts(&self, session: &[u8]) -> Result<SessionFacts, EngineError> {
        let facts = session::facts(session).ok_or(EngineError::BadState)?;
        Ok(SessionFacts {
            initiator: facts.initiator,
            hs_ms: facts.hs_ms,
            initiator_ik: facts.initiator_ik,
            peer_incarnation: facts.peer_it,
        })
    }

    fn seal_slot(&self, session: &[u8], payload: &[u8]) -> Result<SealedSlot, EngineError> {
        if payload.len() > session::SLOT_PAYLOAD {
            return Err(EngineError::TooBig);
        }
        let sealed = session::seal(session, payload).ok_or(EngineError::BadState)?;
        Ok(SealedSlot {
            tag: sealed.tag,
            recv_tags: sealed.recv_tags,
            slot: sealed.slot,
            session_after: sealed.session_after,
            first_contact: sealed.first_contact,
        })
    }

    fn first_contact_scan(
        &self,
        id: &IdentitySecret,
        prekeys: &[HeldPrekey],
    ) -> Box<dyn FirstContactScan> {
        Box::new(Scan {
            receiver: session::Receiver::new(&id.seed),
            prekeys: prekeys
                .iter()
                .filter_map(|held| {
                    let secret = decode_prekey(&held.secret)?;
                    Some(session::Prekey::new(held.pk_idx, &secret, held.bundle_hash))
                })
                .collect(),
        })
    }

    fn open_slot(
        &self,
        session: &[u8],
        n: u32,
        tag: &[u8; 32],
        slot: &[u8],
    ) -> Result<OpenedSlot, EngineError> {
        let opened = session::open(session, n, tag, slot).ok_or(EngineError::NotForMe)?;
        Ok(OpenedSlot {
            session_after: opened.session_after,
            payload: opened.payload,
            next_recv_tags: opened.next_recv_tags,
            pending: opened.pending,
            peer_holds_session: opened.peer_holds_session,
        })
    }
}
