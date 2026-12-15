//! One record for many recipient devices: the count-hiding envelope.
//!
//! A send that posted one pool record per recipient device would show the
//! number of devices a name has linked. So a send is packed into ONE record
//! with a fixed number of slots ([`SLOTS`]), whatever it really reaches:
//!
//! ```text
//! ct      = SLOTS x 32-byte tags | SLOTS x 1888-byte slots | body_ct
//! body_ct = AEAD(K_msg, len_le32(json) | json | zeros)      fills the bucket
//! ```
//!
//! - The record's public `tag` field is a fresh random routing value (it only
//!   places the record in a shard). The detection tags are inside `ct`.
//! - A real slot is sealed by the engine on that device's pairwise session and
//!   carries the message key and a hash of the shared body. A dummy slot is
//!   random bytes. Every slot has one width, so any of them can carry a
//!   handshake, and none can be told from another.
//! - The body is sealed once, under a fresh key, and padded inside the AEAD to
//!   fill the record's pad bucket exactly. There is no clear length field and
//!   no random tail: the size class (one of the pool's buckets) is all that
//!   shows.
//!
//! An established control uses version 2, kind 2, a one-byte reply budget,
//! the 32-byte hash of a cover body and zero padding. It never carries mail.
//! The 114 used bytes of a mail slot follow this layout.
//!
//! | Bytes | Contents |
//! |---|---|
//! | 0 | version, 2 |
//! | 1 | kind: 0 a message, 1 a copy of this identity's own sent mail for a sibling device |
//! | 2 to 33 | `K_msg` |
//! | 34 to 65 | BLAKE3 of `body_ct` |
//! | 66 to 81 | conversation id |
//! | 82 to 113 | sent-copy origin (zeros for a message) |

use crate::engine::{Engine, IdentitySecret, SLOT_LEN, SLOT_PAYLOAD};
use crate::indexer::SendResult;
use crate::store::EnvelopeStore;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use epix_content::pool::{self, PoolRule};
use epix_core::{Error, Result};
use serde_json::{json, Value};

/// Slots in every record. A send to more devices spans several records.
pub const SLOTS: usize = 8;

const TAG_LEN: usize = 32;

/// Bytes of `ct` before the shared body: the tags and the slots.
pub const FIXED_LEN: usize = SLOTS * TAG_LEN + SLOTS * SLOT_LEN;

const BODY_AEAD_TAG: usize = 16;

/// What a record needs beyond the body's JSON: the fixed part, the body's
/// 4-byte length and its AEAD tag. A bucket holds `bucket - BODY_OVERHEAD`
/// bytes of JSON.
pub const BODY_OVERHEAD: usize = FIXED_LEN + 4 + BODY_AEAD_TAG;

const _: () = assert!(FIXED_LEN == 15_360 && BODY_OVERHEAD == 15_380);

const PAYLOAD_V: u8 = 2;
const KIND_CONTROL: u8 = 2;
const KIND_MESSAGE: u8 = 0;
const KIND_SENT_COPY: u8 = 1;
/// Bytes of a slot payload that carry something. The rest is zero.
const PAYLOAD_USED: usize = 114;
const _: () = assert!(PAYLOAD_USED <= SLOT_PAYLOAD);

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// 32 fresh random bytes. Panics when the operating system has none to give:
/// a predictable message key would be worse than no send.
fn rand32() -> [u8; 32] {
    let v = hex::decode(epix_crypt::new_seed()).expect("crypt RNG returned invalid hex");
    let mut o = [0u8; 32];
    o.copy_from_slice(&v[..32]);
    o
}

fn rand_bytes(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    while out.len() < len {
        out.extend_from_slice(&rand32());
    }
    out.truncate(len);
    out
}

/// Shuffle the (tag, slot) pairs, so that the real slots are not a prefix.
/// Hiding the count rests on real and dummy slots looking alike; this only
/// keeps their positions from saying anything.
fn shuffle_pairs(tags: &mut [[u8; 32]], slots: &mut [Vec<u8>]) {
    let r = rand32();
    let n = tags.len();
    for i in (1..n).rev() {
        let j = (r[i % 32] as usize) % (i + 1);
        tags.swap(i, j);
        slots.swap(i, j);
    }
}

// --- the shared body ----------------------------------------------------------

/// The decrypted shared body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyPlain {
    /// The sender's name as the sender wrote it. It is trusted only after the
    /// node has matched the sender's identity key to a published bundle.
    pub sender_xid: String,
    pub members: Vec<String>,
    pub subject: String,
    pub body: String,
    pub sent_ms: i64,
}

fn encode_body(
    sender_xid: &str,
    members: &[String],
    subject: &str,
    body: &str,
    sent_ms: i64,
) -> Vec<u8> {
    json!({ "f": sender_xid, "m": members, "s": subject, "b": body, "t": sent_ms })
        .to_string()
        .into_bytes()
}

fn decode_body(bytes: &[u8]) -> Option<BodyPlain> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    Some(BodyPlain {
        sender_xid: v
            .get("f")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        members: v
            .get("m")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|m| m.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        subject: v
            .get("s")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        body: v
            .get("b")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        sent_ms: v.get("t").and_then(|x| x.as_i64()).unwrap_or(0),
    })
}

/// The smallest pad bucket that holds a body of `json_len` bytes.
pub fn bucket_for(json_len: usize, buckets: &[usize]) -> Option<usize> {
    buckets
        .iter()
        .copied()
        .filter(|&b| b >= BODY_OVERHEAD + json_len)
        .min()
}

/// The most JSON bytes a pool's largest bucket holds.
pub fn body_capacity(buckets: &[usize]) -> usize {
    buckets
        .iter()
        .copied()
        .max()
        .map_or(0, |b| b.saturating_sub(BODY_OVERHEAD))
}

/// Seal the body so that the whole `ct` is exactly `bucket` bytes. `K_msg` is
/// used once, so the nonce is zero. The body is bound to its slots by the hash
/// each slot carries.
fn seal_body(k_msg: &[u8; 32], json: &[u8], bucket: usize) -> Result<Vec<u8>> {
    let plain_len = bucket
        .checked_sub(FIXED_LEN + BODY_AEAD_TAG)
        .filter(|&room| room >= 4 + json.len())
        .ok_or_else(|| Error::Protocol("message does not fit the pad bucket".into()))?;
    let mut plain = vec![0u8; plain_len];
    plain[..4].copy_from_slice(&(json.len() as u32).to_le_bytes());
    plain[4..4 + json.len()].copy_from_slice(json);
    let cipher = ChaCha20Poly1305::new(&Key::from(*k_msg));
    cipher
        .encrypt(
            &Nonce::from([0u8; 12]),
            Payload {
                msg: &plain,
                aad: &[],
            },
        )
        .map_err(|_| Error::Protocol("body seal failed".into()))
}

/// Check a slot's body hash against the body that is really there, then open
/// and unpad it.
pub fn open_shared_body(
    k_msg: &[u8; 32],
    body_hash: &[u8; 32],
    body_ct: &[u8],
) -> Option<BodyPlain> {
    if blake3::hash(body_ct).as_bytes() != body_hash {
        return None;
    }
    let cipher = ChaCha20Poly1305::new(&Key::from(*k_msg));
    let plain = cipher
        .decrypt(
            &Nonce::from([0u8; 12]),
            Payload {
                msg: body_ct,
                aad: &[],
            },
        )
        .ok()?;
    let len = u32::from_le_bytes(plain.get(..4)?.try_into().ok()?) as usize;
    decode_body(plain.get(4..4usize.checked_add(len)?)?)
}

// --- the slot payload -----------------------------------------------------------

/// Stable id and authoring time shared by every copy of one sent Mail row.
#[derive(Clone, Debug)]
pub struct MailOrigin {
    pub source_id: String,
    pub sent_ms: i64,
}

/// What one slot tells the device it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotPayload {
    pub k_msg: [u8; 32],
    pub body_hash: [u8; 32],
    pub conv_id: [u8; 16],
    /// Present on a copy of the sender's own sent mail: the id of the
    /// original.
    pub sent_copy_id: Option<String>,
}

impl SlotPayload {
    fn encode(&self) -> Result<[u8; SLOT_PAYLOAD]> {
        let mut out = [0u8; SLOT_PAYLOAD];
        out[0] = PAYLOAD_V;
        out[2..34].copy_from_slice(&self.k_msg);
        out[34..66].copy_from_slice(&self.body_hash);
        out[66..82].copy_from_slice(&self.conv_id);
        if let Some(source_id) = &self.sent_copy_id {
            let origin: [u8; 32] = hex::decode(source_id)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .filter(|origin: &[u8; 32]| hex::encode(origin) == *source_id)
                .ok_or_else(|| Error::Protocol("invalid Mail source ID".into()))?;
            out[1] = KIND_SENT_COPY;
            out[82..114].copy_from_slice(&origin);
        }
        Ok(out)
    }

    /// `None` for another version, an unknown kind, or bytes set where the
    /// layout has none.
    pub fn decode(bytes: &[u8; SLOT_PAYLOAD]) -> Option<Self> {
        if bytes[0] != PAYLOAD_V || bytes[PAYLOAD_USED..].iter().any(|&b| b != 0) {
            return None;
        }
        let sent_copy_id = match bytes[1] {
            KIND_MESSAGE if bytes[82..114].iter().all(|&b| b == 0) => None,
            KIND_SENT_COPY => Some(hex::encode(&bytes[82..114])),
            _ => return None,
        };
        Some(SlotPayload {
            k_msg: bytes[2..34].try_into().ok()?,
            body_hash: bytes[34..66].try_into().ok()?,
            conv_id: bytes[66..82].try_into().ok()?,
            sent_copy_id,
        })
    }
}

// --- ct framing -----------------------------------------------------------------

/// The public structure of a `ct`.
pub struct Unpacked {
    pub tags: Vec<[u8; 32]>,
    pub slots: Vec<Vec<u8>>,
    pub body_ct: Vec<u8>,
}

fn pack_ct(tags: &[[u8; 32]], slots: &[Vec<u8>], body_ct: &[u8]) -> Vec<u8> {
    let mut ct = Vec::with_capacity(FIXED_LEN + body_ct.len());
    for t in tags {
        ct.extend_from_slice(t);
    }
    for s in slots {
        ct.extend_from_slice(s);
    }
    ct.extend_from_slice(body_ct);
    ct
}

/// Split a `ct` into its tags, its slots and its body. `None` when it is too
/// short to hold all three: such a record is nobody's.
pub fn unpack_ct(ct: &[u8]) -> Option<Unpacked> {
    if ct.len() < BODY_OVERHEAD {
        return None;
    }
    let tags_end = SLOTS * TAG_LEN;
    let mut tags = Vec::with_capacity(SLOTS);
    for i in 0..SLOTS {
        let mut t = [0u8; 32];
        t.copy_from_slice(&ct[i * TAG_LEN..(i + 1) * TAG_LEN]);
        tags.push(t);
    }
    let mut slots = Vec::with_capacity(SLOTS);
    for i in 0..SLOTS {
        let off = tags_end + i * SLOT_LEN;
        slots.push(ct[off..off + SLOT_LEN].to_vec());
    }
    Some(Unpacked {
        tags,
        slots,
        body_ct: ct[FIXED_LEN..].to_vec(),
    })
}

// --- sending --------------------------------------------------------------------

/// One recipient device of a send.
#[derive(Debug, Clone)]
pub struct Dest {
    /// The device's verified, published bundle.
    pub bundle: Value,
    /// The incarnation tag of the bundle the sender has pinned for this
    /// device. A session may send only while its peer incarnation equals it:
    /// a session made with another incarnation belongs to state the device
    /// has lost.
    pub incarnation: [u8; 8],
    /// Whether the sender rules allow a new thread to be opened with this
    /// bundle now. A device that already has a session that may send is
    /// written to either way.
    pub may_open: bool,
}

impl Dest {
    /// A device whose published bundle is the one to open a thread with: no
    /// newer bundle is pinned and it has not expired.
    pub fn open<E: Engine + ?Sized>(engine: &E, bundle: &Value) -> Option<Self> {
        Some(Dest {
            incarnation: engine.bundle_info(bundle)?.incarnation,
            bundle: bundle.clone(),
            may_open: true,
        })
    }
}

/// A sealed record whose session changes have not been stored yet. A caller
/// that splits one message over several records commits them together, after
/// every chunk has been sealed.
#[derive(Debug, Clone)]
pub struct PreparedSend {
    pub commit: crate::store::OutboundCommit,
    pub epoch: i64,
}

/// Proof bytes and the allowance range they were made from.
pub struct RlnProofMaterial {
    pub proof: Vec<u8>,
    pub reservation: Option<crate::store::RlnReservation>,
}

/// Makes the proof material for a sealed record and its epoch.
pub type RlnProver<'a> = dyn Fn(&[u8], i64) -> std::result::Result<RlnProofMaterial, String> + 'a;

/// Everything one record of a send needs.
pub struct SendRequest<'a> {
    pub identity_id: i64,
    pub id_secret: &'a IdentitySecret,
    pub my_xid: &'a str,
    /// The `inst` of this device's own published bundle.
    pub my_inst: &'a [u8; 16],
    pub members: &'a [String],
    /// The recipient devices: at most [`SLOTS`].
    pub dests: &'a [Dest],
    pub conv_id: [u8; 16],
    pub subject: &'a str,
    pub body: &'a str,
    pub now_ms: i64,
    /// The earliest time the record may be offered to a peer.
    pub next_attempt_ms: i64,
    /// The pool the record is for. Its channel address is bound into every
    /// handshake this send starts and into the record itself.
    pub rule: &'a PoolRule,
    /// Whether to store the sender's own copy of the message.
    pub record_own: bool,
    /// Set when this record is a copy of the sender's own sent mail for a
    /// sibling device.
    pub mail_origin: Option<&'a MailOrigin>,
    pub rln_prover: Option<&'a RlnProver<'a>>,
}

/// Seal a message to many recipient devices as one record, without storing
/// anything.
///
/// Each destination becomes one real slot. A device with a session that may
/// send gets the next slot of that session; a device without one gets a first
/// contact, if its bundle may open a thread. The rest of the slots are random.
pub fn prepare_send<E: Engine + ?Sized, S: EnvelopeStore>(
    store: &S,
    engine: &E,
    req: &SendRequest<'_>,
) -> Result<PreparedSend> {
    let rule = req.rule;
    if !rule.is_class_2() || !rule.is_bound() {
        return Err(Error::Protocol(
            "this pool is not bound to a channel address".into(),
        ));
    }
    if req.dests.is_empty() || req.dests.len() > SLOTS {
        return Err(Error::Protocol(format!(
            "send: {} destinations, must be 1..={SLOTS}",
            req.dests.len()
        )));
    }

    // Read every destination before any session is begun or any slot sealed:
    // dropping one malformed bundle would turn a send to several devices into
    // a partial one without saying so.
    let infos = req
        .dests
        .iter()
        .enumerate()
        .map(|(index, dest)| {
            engine.bundle_info(&dest.bundle).ok_or_else(|| {
                Error::Protocol(format!("send: destination {index} has no usable bundle"))
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let conv_hex = hex::encode(req.conv_id);

    let sent_ms = req.mail_origin.map_or(req.now_ms, |origin| origin.sent_ms);
    let body_json = encode_body(req.my_xid, req.members, req.subject, req.body, sent_ms);
    let bucket = bucket_for(body_json.len(), &rule.pad_buckets).ok_or_else(|| {
        Error::Protocol(format!(
            "message of {} bytes exceeds every pad bucket",
            body_json.len()
        ))
    })?;
    let k_msg = rand32();
    let body_ct = seal_body(&k_msg, &body_json, bucket)?;
    let body_hash = *blake3::hash(&body_ct).as_bytes();
    let message_payload = SlotPayload {
        k_msg,
        body_hash,
        conv_id: req.conv_id,
        sent_copy_id: None,
    }
    .encode()?;
    let sent_copy_payload = req
        .mail_origin
        .map(|origin| {
            SlotPayload {
                k_msg,
                body_hash,
                conv_id: req.conv_id,
                sent_copy_id: Some(origin.source_id.clone()),
            }
            .encode()
        })
        .transpose()?;

    let mut tags: Vec<[u8; 32]> = Vec::with_capacity(SLOTS);
    let mut slots: Vec<Vec<u8>> = Vec::with_capacity(SLOTS);
    let mut sessions: Vec<crate::store::OutboundSession> = Vec::with_capacity(req.dests.len());
    for (dest, info) in req.dests.iter().zip(&infos) {
        let text = |name: &str| {
            dest.bundle
                .get(name)
                .and_then(|v| v.as_str())
                .map(String::from)
        };
        let peer_xid = text("xid");
        let peer_ik = hex::encode(info.ik);
        // A sent copy goes to this name's own other devices, on its own leg.
        let sent_copy = sent_copy_payload
            .as_ref()
            .filter(|_| peer_xid.as_deref() == Some(req.my_xid));
        let session_conv = if sent_copy.is_some() {
            format!("{}{conv_hex}", crate::store::SENT_COPY_OUT)
        } else {
            conv_hex.clone()
        };
        let existing =
            store.sending_session(req.identity_id, &session_conv, &peer_ik, &dest.incarnation)?;
        let (session_id, session_blob, facts) = match existing {
            Some(sid) => (Some(sid), store.session_ratchet(sid)?, None),
            None => {
                if !dest.may_open {
                    return Err(Error::Protocol(
                        "send: a destination has no session and its bundle may not open a thread"
                            .into(),
                    ));
                }
                let begun = engine
                    .begin_session(
                        req.id_secret,
                        req.my_inst,
                        &dest.bundle,
                        &rule.channel,
                        req.now_ms,
                    )
                    .map_err(crate::indexer::eng_err)?;
                let facts = engine
                    .session_facts(&begun.session)
                    .map_err(crate::indexer::eng_err)?;
                (None, begun.session, Some(facts))
            }
        };
        let payload = sent_copy.unwrap_or(&message_payload);
        let sealed = engine
            .seal_slot(&session_blob, payload)
            .map_err(crate::indexer::eng_err)?;
        if sealed.slot.len() != SLOT_LEN {
            return Err(Error::Protocol(format!(
                "slot sealed to {} bytes, expected {SLOT_LEN}",
                sealed.slot.len()
            )));
        }
        // Nothing is stored yet. The signed record and every session change
        // are committed together by the caller, after the rest of the work
        // that can fail (the proof, the proof of work, the signature).
        sessions.push(crate::store::OutboundSession {
            sent_copy: sent_copy.is_some(),
            session_id,
            identity_id: req.identity_id,
            conv_id: session_conv,
            peer_xid,
            peer_ik,
            peer_auth: text("auth"),
            ratchet_before: session_id.map(|_| session_blob),
            ratchet_after: sealed.session_after,
            established_ms: req.now_ms,
            recv_tags: crate::indexer::to_tag_vecs(&sealed.recv_tags),
            facts,
            first_contact: sealed.first_contact,
            opener_exp: sealed.first_contact.then_some(info.exp),
        });
        tags.push(sealed.tag);
        slots.push(sealed.slot);
    }

    let sent = req.record_own.then(|| crate::store::OutboundMessage {
        source_id: req.mail_origin.map(|origin| origin.source_id.clone()),
        identity_id: req.identity_id,
        conv_id: conv_hex,
        peer_xid: None,
        members: req.members.to_vec(),
        sender_xid: req.my_xid.to_string(),
        subject: req.subject.to_string(),
        body: req.body.to_string(),
        sent_ms,
    });
    finish_record(
        rule,
        req.now_ms,
        req.next_attempt_ms,
        req.rln_prover,
        RecordParts {
            tags,
            slots,
            sessions,
            body_ct,
            bucket,
            sent,
        },
    )
}

/// Automatic replies cannot reserve RLN units or bid above the ordinary
/// 20-bit, 20 KiB budget, even when prepared outside the Mail worker.
pub fn control_bucket(rule: &PoolRule) -> Option<usize> {
    if !rule.is_class_2() || !rule.is_bound() || rule.rln_required || rule.pow_bits > 20 {
        return None;
    }
    bucket_for(0, &rule.pad_buckets).filter(|&size| size <= 20_480)
}

fn control_payload(remaining: u8, body: &[u8]) -> Result<[u8; SLOT_PAYLOAD]> {
    if !(1..=crate::MAX_CONTROL_HOPS).contains(&remaining) {
        return Err(Error::Protocol("invalid ratchet reply budget".into()));
    }
    let mut payload = [0u8; SLOT_PAYLOAD];
    payload[..3].copy_from_slice(&[PAYLOAD_V, KIND_CONTROL, remaining - 1]);
    payload[3..35].copy_from_slice(blake3::hash(body).as_bytes());
    Ok(payload)
}

/// Send one authenticated control on an established leg, including the
/// reverse direction of a sibling leg. The body is cover bytes. Its digest
/// inside the slot prevents moving this slot to a different body.
pub fn prepare_control<E: Engine + ?Sized>(
    engine: &E,
    session: &crate::SessionMatch,
    remaining: u8,
    rule: &PoolRule,
    now_ms: i64,
    next_attempt_ms: i64,
    rln_prover: Option<&RlnProver<'_>>,
) -> Result<PreparedSend> {
    let bucket = control_bucket(rule)
        .ok_or_else(|| Error::Protocol("pool outside ratchet control budget".into()))?;
    let body_ct = rand_bytes(bucket - FIXED_LEN);
    let payload = control_payload(remaining, &body_ct)?;
    let sealed = engine
        .seal_slot(&session.ratchet, &payload)
        .map_err(crate::indexer::eng_err)?;
    if sealed.first_contact || sealed.slot.len() != SLOT_LEN {
        return Err(Error::Protocol(
            "ratchet control requires an established session".into(),
        ));
    }
    let change = crate::store::OutboundSession {
        session_id: Some(session.session_id),
        identity_id: session.identity_id,
        conv_id: session.conv_id.clone(),
        peer_xid: session.peer_xid.clone(),
        peer_ik: session.peer_ik.clone(),
        peer_auth: session.peer_auth.clone(),
        sent_copy: false,
        ratchet_before: Some(session.ratchet.clone()),
        ratchet_after: sealed.session_after,
        established_ms: now_ms,
        recv_tags: crate::indexer::to_tag_vecs(&sealed.recv_tags),
        facts: None,
        first_contact: false,
        opener_exp: None,
    };
    finish_record(
        rule,
        now_ms,
        next_attempt_ms,
        rln_prover,
        RecordParts {
            tags: vec![sealed.tag],
            slots: vec![sealed.slot],
            sessions: vec![change],
            body_ct,
            bucket,
            sent: None,
        },
    )
}

pub(crate) fn control_remaining(payload: &[u8; SLOT_PAYLOAD], body: &[u8]) -> Option<u8> {
    (payload[..2] == [PAYLOAD_V, KIND_CONTROL]
        && payload[2] < crate::MAX_CONTROL_HOPS
        && payload[35..].iter().all(|&b| b == 0)
        && payload[3..35] == blake3::hash(body).as_bytes()[..])
        .then_some(payload[2])
}

struct RecordParts {
    tags: Vec<[u8; 32]>,
    slots: Vec<Vec<u8>>,
    sessions: Vec<crate::store::OutboundSession>,
    body_ct: Vec<u8>,
    bucket: usize,
    sent: Option<crate::store::OutboundMessage>,
}

fn finish_record(
    rule: &PoolRule,
    now_ms: i64,
    next_attempt_ms: i64,
    rln_prover: Option<&RlnProver<'_>>,
    parts: RecordParts,
) -> Result<PreparedSend> {
    let RecordParts {
        mut tags,
        mut slots,
        sessions,
        body_ct,
        bucket,
        sent,
    } = parts;
    while tags.len() < SLOTS {
        tags.push(rand32());
        slots.push(rand_bytes(SLOT_LEN));
    }
    shuffle_pairs(&mut tags, &mut slots);

    let ct = pack_ct(&tags, &slots, &body_ct);
    if ct.len() != bucket {
        return Err(Error::Protocol(format!(
            "record body is {} bytes, expected the {bucket}-byte bucket",
            ct.len()
        )));
    }

    // The public record: a fresh random routing tag under a fresh throwaway
    // author.
    let epoch = pool::epoch_now(now_ms);
    let route_tag = rand32();
    let author_pk = epix_crypt::new_seed();
    let author = epix_crypt::privatekey_to_address(&author_pk).map_err(Error::Crypt)?;
    let mut record = json!({
        "v": 1,
        "epoch": epoch,
        "tag": b64(&route_tag),
        "ct": b64(&ct),
        "pow": 0,
        "author": author,
    });
    // Where the pool asks for one, the rate-limit proof is attached before
    // the proof of work and the signature, so that both cover it.
    let mut rln_reservation = None;
    if rule.rln_required {
        let prove = rln_prover.ok_or_else(|| {
            Error::Protocol("pool requires an RLN proof but no prover was supplied".into())
        })?;
        let material = prove(&ct, epoch)
            .map_err(|e| Error::Protocol(format!("rln proof generation failed: {e}")))?;
        record["rln"] = json!(b64(&material.proof));
        rln_reservation = material.reservation;
    }

    pool::solve_pow(&mut record, rule, rule.pow_bits);
    let sig =
        epix_crypt::sign(&pool::signed_data(&record, rule), &author_pk).map_err(Error::Crypt)?;
    record["sign"] = json!(sig);

    let shard_path = pool::shard_path(rule, epoch, &route_tag);
    let commit = crate::store::OutboundCommit {
        sessions,
        record,
        shard_path,
        created_ms: now_ms,
        next_attempt_ms,
        recovery: crate::store::OutboundRecovery {
            author_private_key: author_pk,
            rln: rln_reservation,
        },
        sent,
    };
    Ok(PreparedSend { commit, epoch })
}

/// [`prepare_send`], then store the record and its session changes in one
/// transaction.
pub fn send<E: Engine + ?Sized, S: EnvelopeStore>(
    store: &S,
    engine: &E,
    req: &SendRequest<'_>,
) -> Result<SendResult> {
    let prepared = prepare_send(store, engine, req)?;
    let record = prepared.commit.record.clone();
    let shard_path = prepared.commit.shard_path.clone();
    let (outbox_id, msg_id) = store.commit_outbound(&prepared.commit)?;
    Ok(SendResult {
        record,
        shard_path,
        epoch: prepared.epoch,
        msg_id,
        outbox_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUCKETS: &[usize] = &[20_480, 40_960, 131_072];

    #[test]
    fn the_capacities_are_the_ones_the_design_states() {
        assert_eq!(bucket_for(5_100, BUCKETS), Some(20_480));
        assert_eq!(bucket_for(5_101, BUCKETS), Some(40_960));
        assert_eq!(bucket_for(25_580, BUCKETS), Some(40_960));
        assert_eq!(bucket_for(25_581, BUCKETS), Some(131_072));
        assert_eq!(bucket_for(115_692, BUCKETS), Some(131_072));
        assert_eq!(bucket_for(115_693, BUCKETS), None);
        assert_eq!(body_capacity(BUCKETS), 115_692);
        assert_eq!(body_capacity(&[]), 0);
    }

    #[test]
    fn a_body_fills_its_bucket_exactly_whatever_its_length() {
        let k = [7u8; 32];
        for len in [0usize, 1, 100, 5_100] {
            let json = encode_body("alice.epix", &[], "s", &"b".repeat(len), 9);
            let bucket = bucket_for(json.len(), BUCKETS).unwrap();
            let body_ct = seal_body(&k, &json, bucket).unwrap();
            assert_eq!(FIXED_LEN + body_ct.len(), bucket, "length {len}");
            let hash = *blake3::hash(&body_ct).as_bytes();
            let opened = open_shared_body(&k, &hash, &body_ct).unwrap();
            assert_eq!(opened.body.len(), len);
            assert_eq!(
                (opened.sender_xid.as_str(), opened.sent_ms),
                ("alice.epix", 9)
            );
        }
        // Two bodies of different length in one bucket have the same length
        // on the wire.
        let short = seal_body(&k, &encode_body("a", &[], "", "x", 1), 20_480).unwrap();
        let long = seal_body(
            &k,
            &encode_body("a", &[], "", &"x".repeat(4_000), 1),
            20_480,
        )
        .unwrap();
        assert_eq!(short.len(), long.len());
        // A body that does not fit is refused, not truncated.
        assert!(seal_body(&k, &vec![b'x'; 5_101], 20_480).is_err());
    }

    #[test]
    fn a_body_opens_only_under_its_key_and_its_hash() {
        let k = [7u8; 32];
        let body_ct = seal_body(&k, &encode_body("a", &[], "s", "b", 1), 20_480).unwrap();
        let hash = *blake3::hash(&body_ct).as_bytes();
        assert!(open_shared_body(&k, &hash, &body_ct).is_some());
        assert!(open_shared_body(&[8u8; 32], &hash, &body_ct).is_none());
        assert!(open_shared_body(&k, &[0u8; 32], &body_ct).is_none());
        // A substituted body, with its own correct hash, does not open under
        // this key.
        let other = seal_body(&[9u8; 32], &encode_body("a", &[], "s", "b", 1), 20_480).unwrap();
        assert!(open_shared_body(&k, blake3::hash(&other).as_bytes(), &other).is_none());
        // A length that points outside the plaintext.
        let plain_len = 20_480 - FIXED_LEN - BODY_AEAD_TAG;
        let mut plain = vec![0u8; plain_len];
        plain[..4].copy_from_slice(&(plain_len as u32).to_le_bytes());
        let forged = ChaCha20Poly1305::new(&Key::from(k))
            .encrypt(
                &Nonce::from([0u8; 12]),
                Payload {
                    msg: &plain,
                    aad: &[],
                },
            )
            .unwrap();
        assert!(open_shared_body(&k, blake3::hash(&forged).as_bytes(), &forged).is_none());
    }

    #[test]
    fn a_slot_payload_round_trips_and_refuses_what_it_does_not_know() {
        let message = SlotPayload {
            k_msg: [1u8; 32],
            body_hash: [2u8; 32],
            conv_id: [3u8; 16],
            sent_copy_id: None,
        };
        let bytes = message.encode().unwrap();
        assert_eq!(bytes[PAYLOAD_USED..], [0u8; SLOT_PAYLOAD - PAYLOAD_USED]);
        assert_eq!(SlotPayload::decode(&bytes), Some(message.clone()));

        let copy = SlotPayload {
            sent_copy_id: Some("ab".repeat(32)),
            ..message.clone()
        };
        assert_eq!(SlotPayload::decode(&copy.encode().unwrap()), Some(copy));
        // A source id that is not 32 bytes of lower-case hex.
        for bad in ["zz", &"AB".repeat(32), &"ab".repeat(31)] {
            let copy = SlotPayload {
                sent_copy_id: Some(bad.to_string()),
                ..message.clone()
            };
            assert!(copy.encode().is_err(), "{bad}");
        }

        let mut other_version = bytes;
        other_version[0] = 1;
        assert_eq!(SlotPayload::decode(&other_version), None);
        let mut unknown_kind = bytes;
        unknown_kind[1] = 2;
        assert_eq!(SlotPayload::decode(&unknown_kind), None);
        let mut spare_set = bytes;
        spare_set[SLOT_PAYLOAD - 1] = 1;
        assert_eq!(SlotPayload::decode(&spare_set), None);
        // A message that carries an origin is not a message.
        let mut origin_on_message = bytes;
        origin_on_message[90] = 1;
        assert_eq!(SlotPayload::decode(&origin_on_message), None);
    }

    #[test]
    fn control_budgets_decrement_exactly_once_and_never_decode_as_mail() {
        let body = b"cover";
        // Pin the wire cap independently of the implementation constant.
        for budget in 0..=u8::MAX {
            let result = control_payload(budget, body);
            if !(1..=10).contains(&budget) {
                assert!(result.is_err());
                continue;
            }
            let payload = result.unwrap();
            assert_eq!(payload[..3], [2, 2, budget - 1]);
            assert_eq!(control_remaining(&payload, body), Some(budget - 1));
            assert!(SlotPayload::decode(&payload).is_none());
        }
    }

    #[test]
    fn only_canonical_body_bound_controls_can_schedule_an_answer() {
        let body = b"cover";
        let payload = control_payload(10, body).unwrap();
        assert!(control_remaining(&payload, b"different").is_none());
        for budget in 0..=u8::MAX {
            let mut wire = payload;
            wire[2] = budget;
            assert_eq!(
                control_remaining(&wire, body),
                (budget < 10).then_some(budget)
            );
        }
        for index in 0..SLOT_PAYLOAD {
            if index != 2 {
                let mut changed = payload;
                changed[index] ^= 1;
                assert!(control_remaining(&changed, body).is_none());
            }
        }
    }

    #[test]
    fn a_ct_splits_back_into_its_parts() {
        let tags: Vec<[u8; 32]> = (0..SLOTS as u8).map(|i| [i; 32]).collect();
        let slots: Vec<Vec<u8>> = (0..SLOTS as u8).map(|i| vec![i + 100; SLOT_LEN]).collect();
        let body_ct = vec![0xEE; 20_480 - FIXED_LEN];
        let ct = pack_ct(&tags, &slots, &body_ct);
        assert_eq!(ct.len(), 20_480);
        let unpacked = unpack_ct(&ct).unwrap();
        assert_eq!(unpacked.tags, tags);
        assert_eq!(unpacked.slots, slots);
        assert_eq!(unpacked.body_ct, body_ct);
        assert!(unpack_ct(&ct[..BODY_OVERHEAD - 1]).is_none());
    }
}
