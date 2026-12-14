//! The receive path: try one inbound pool record against every local
//! identity, and store what opens.
//!
//! A record carries [`crate::multislot::SLOTS`] slots. Each is tried in two
//! tiers:
//!
//! 1. **Sessions.** A slot whose detection tag is one this node expects opens
//!    on that session. This is a hash lookup per slot.
//! 2. **First contact.** For an identity that got nothing in tier 1, every
//!    slot is tried as a thread opener with each prekey generation that covers
//!    the record's week. There is no cheap pre-check: a test that worked
//!    without the post-quantum secret would work for an attacker too. So the
//!    result is remembered: a record whose slots were all tried and did not
//!    open gets a "no first contact for me" mark and is never probed again.
//!
//! A thread opener is single use. Before its session is stored it is claimed
//! in the consumed-opener set ([`OpenerLedger`]), which lives outside the
//! channel's file, so that an opener can never create two sessions, whatever
//! happens to that file.

use crate::engine::{Engine, EngineError, FirstContactScan, HeldPrekey, IdentitySecret};
use crate::multislot::{BodyPlain, SlotPayload, Unpacked};
use crate::store::{
    EnvelopeStore, InboundCommit, InboundSession, OpenerClaim, OpenerLedger, SessionMatch,
};
use base64::Engine as _;
use epix_content::pool;
use epix_core::{Error, Result};
use serde_json::Value;

const MS_PER_DAY: i64 = 86_400_000;

/// A generation is tried on a record only when the record's week lies in the
/// 18 weeks up to and including the generation's `exp`: a sender refuses a
/// bundle whose `exp` is more than 17 weeks ahead and never opens after it.
pub const GENERATION_SPAN_WEEKS: i64 = 17;

/// An opener whose handshake time is further than this past the end of its
/// record's day is rejected.
const MAX_HS_AHEAD_MS: i64 = 2 * MS_PER_DAY;

/// The outcome of trying one record for one identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessOutcome {
    /// A sent-copy slot from a sibling whose chain status is not known yet.
    /// It is left for a retry.
    DeferredSentCopy,
    /// The record was settled for this identity before.
    AlreadyProcessed,
    /// Nothing in the record is for a local identity.
    NoMatch,
    /// A message was stored.
    Indexed {
        msg_id: i64,
        identity_id: i64,
        conv_id: String,
        sender_xid: Option<String>,
        subject: String,
        snippet: String,
        unread: i64,
        first_contact: bool,
        sent_copy: bool,
        pending: u32,
    },
}

/// A stored record and where it goes.
#[derive(Debug, Clone)]
pub struct SendResult {
    pub record: Value,
    pub shard_path: String,
    pub epoch: i64,
    pub msg_id: i64,
    pub outbox_id: i64,
}

pub(crate) fn eng_err(e: EngineError) -> Error {
    Error::Protocol(format!("envelope engine: {e:?}"))
}

fn b64d(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

/// The 16-byte key of a record in the private index.
pub fn record_id(sign: &str) -> [u8; 16] {
    let mut id = [0u8; 16];
    id.copy_from_slice(&blake3::hash(sign.as_bytes()).as_bytes()[..16]);
    id
}

pub(crate) fn to_tag_vecs(tags: &[(u32, [u8; 32])]) -> Vec<(u32, Vec<u8>)> {
    tags.iter().map(|(n, t)| (*n, t.to_vec())).collect()
}

/// One prekey generation a local identity holds, as the scan sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Generation {
    pub pk_idx: u32,
    /// The last week in which a sender may open a thread with it.
    pub exp_week: i64,
}

impl Generation {
    /// Whether an honest opener in a record of `week` can be sealed to this
    /// generation.
    pub fn covers(&self, week: i64) -> bool {
        week <= self.exp_week && self.exp_week - week <= GENERATION_SPAN_WEEKS
    }
}

/// A local identity the indexer tries records against.
pub struct LocalIdentity {
    pub identity_id: i64,
    pub secret: IdentitySecret,
    pub xid: String,
    /// The generations it holds.
    pub generations: Vec<Generation>,
    /// Its identity key and those generations, kept ready.
    pub scan: Box<dyn FirstContactScan>,
}

impl LocalIdentity {
    /// Prepare an identity for scanning. `prekeys` are the generations it
    /// holds, each with its `exp` week.
    pub fn new<E: Engine + ?Sized>(
        engine: &E,
        identity_id: i64,
        secret: IdentitySecret,
        xid: &str,
        prekeys: &[(HeldPrekey, i64)],
    ) -> Self {
        let held: Vec<HeldPrekey> = prekeys.iter().map(|(held, _)| held.clone()).collect();
        LocalIdentity {
            identity_id,
            scan: engine.first_contact_scan(&secret, &held),
            secret,
            xid: xid.to_string(),
            generations: prekeys
                .iter()
                .map(|(held, exp_week)| Generation {
                    pk_idx: held.pk_idx,
                    exp_week: *exp_week,
                })
                .collect(),
        }
    }
}

/// What the receive path needs to know about the world outside the record.
pub struct ProcessContext<'a, R, A> {
    /// The channel address of the pool the record arrived in.
    pub channel: &'a str,
    pub now_ms: i64,
    /// Every verified bundle currently published for a name, one per device.
    /// An empty list means none has synced yet. A first contact is trusted
    /// only when the sender's transcript-bound identity key is the key of one
    /// of them.
    pub resolve_bundle: R,
    /// Whether a peer device (name, identity key in hex) is known to be
    /// active (`Some(true)`), known to be revoked (`Some(false)`), or not
    /// known (`None`).
    pub peer_active: A,
}

struct Record<'a> {
    unpacked: &'a Unpacked,
    id: [u8; 16],
    epoch: i64,
}

/// Try one inbound pool record against every local identity. The record has
/// already passed `pool::verify_pool_record` at the node's ingest seam; this
/// only opens and stores.
///
/// One record can carry slots for several local identities, so the result has
/// one outcome per identity that got something. An empty result means nothing
/// was delivered.
pub fn process_record<E, S, L, R, A>(
    store: &S,
    ledger: &L,
    engine: &E,
    identities: &[LocalIdentity],
    record: &Value,
    ctx: &ProcessContext<'_, R, A>,
) -> Result<Vec<ProcessOutcome>>
where
    E: Engine + ?Sized,
    S: EnvelopeStore,
    L: OpenerLedger + ?Sized,
    R: Fn(&str) -> Vec<Value>,
    A: Fn(&str, &str) -> Option<bool>,
{
    let Some(sign) = record.get("sign").and_then(|v| v.as_str()) else {
        return Ok(Vec::new());
    };
    // A record whose `ct` is not a well-formed set of slots is nobody's. It
    // gets no mark: a truncated copy may be replaced by a whole one.
    let Some(ct) = record.get("ct").and_then(|v| v.as_str()).and_then(b64d) else {
        return Ok(Vec::new());
    };
    let Some(unpacked) = crate::multislot::unpack_ct(&ct) else {
        return Ok(Vec::new());
    };
    let rec = Record {
        unpacked: &unpacked,
        id: record_id(sign),
        epoch: record.get("epoch").and_then(|v| v.as_i64()).unwrap_or(0),
    };

    let mut outcomes = Vec::new();
    let mut delivered: std::collections::HashSet<i64> = std::collections::HashSet::new();
    scan_sessions(
        store,
        engine,
        identities,
        &rec,
        ctx,
        &mut outcomes,
        &mut delivered,
    )?;
    for identity in identities {
        if delivered.contains(&identity.identity_id) {
            continue;
        }
        if let Some(outcome) = scan_first_contact(store, ledger, engine, identity, &rec, ctx)? {
            outcomes.push(outcome);
        }
    }
    Ok(outcomes)
}

/// [`process_record`] for a caller that expects at most one local identity to
/// get something: the first outcome, or [`ProcessOutcome::NoMatch`].
pub fn process_record_one<E, S, L, R, A>(
    store: &S,
    ledger: &L,
    engine: &E,
    identities: &[LocalIdentity],
    record: &Value,
    ctx: &ProcessContext<'_, R, A>,
) -> Result<ProcessOutcome>
where
    E: Engine + ?Sized,
    S: EnvelopeStore,
    L: OpenerLedger + ?Sized,
    R: Fn(&str) -> Vec<Value>,
    A: Fn(&str, &str) -> Option<bool>,
{
    Ok(
        process_record(store, ledger, engine, identities, record, ctx)?
            .into_iter()
            .next()
            .unwrap_or(ProcessOutcome::NoMatch),
    )
}

/// Whether this node's own device and the sibling that sent a copy are both
/// known to be active devices of `xid`.
fn linked_device_status<E: Engine + ?Sized>(
    engine: &E,
    secret: &IdentitySecret,
    xid: &str,
    sender_status: Option<bool>,
    peer_active: &impl Fn(&str, &str) -> Option<bool>,
) -> Option<bool> {
    if sender_status == Some(false) {
        return Some(false);
    }
    let local_ik = hex::encode(engine.identity_key(secret));
    match (sender_status, peer_active(xid, &local_ik)) {
        (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}

fn snippet_of(body: &str) -> String {
    body.chars().take(120).collect()
}

/// Open the shared body with what a slot carried.
fn open_body(
    payload: &[u8; crate::engine::SLOT_PAYLOAD],
    body_ct: &[u8],
) -> Option<(SlotPayload, BodyPlain)> {
    let slot = SlotPayload::decode(payload)?;
    let body = crate::multislot::open_shared_body(&slot.k_msg, &slot.body_hash, body_ct)?;
    Some((slot, body))
}

/// Tier 1: slots whose tag belongs to a session this node holds.
fn scan_sessions<E, S, R, A>(
    store: &S,
    engine: &E,
    identities: &[LocalIdentity],
    rec: &Record<'_>,
    ctx: &ProcessContext<'_, R, A>,
    outcomes: &mut Vec<ProcessOutcome>,
    delivered: &mut std::collections::HashSet<i64>,
) -> Result<()>
where
    E: Engine + ?Sized,
    S: EnvelopeStore,
    R: Fn(&str) -> Vec<Value>,
    A: Fn(&str, &str) -> Option<bool>,
{
    for (j, tag) in rec.unpacked.tags.iter().enumerate() {
        let Some(sm) = store.session_for_tag(tag)? else {
            continue;
        };
        if delivered.contains(&sm.identity_id) || store.is_processed(&rec.id, sm.identity_id)? {
            continue;
        }
        let status = sm
            .peer_xid
            .as_deref()
            .and_then(|xid| (ctx.peer_active)(xid, &sm.peer_ik));
        if status == Some(false) {
            // The tag proves the record is for a session whose peer device
            // was revoked. Drop it for good, without advancing the ratchet.
            store.mark_processed(&rec.id, sm.identity_id)?;
            delivered.insert(sm.identity_id);
            continue;
        }
        let sibling_status = || {
            let Some(identity) = identities.iter().find(|i| i.identity_id == sm.identity_id) else {
                return Some(false);
            };
            if sm.peer_xid.as_deref() != Some(identity.xid.as_str()) {
                return Some(false);
            }
            linked_device_status(
                engine,
                &identity.secret,
                &identity.xid,
                status,
                &ctx.peer_active,
            )
        };
        if let Some(out) = open_on_session(
            store,
            engine,
            &sm,
            tag,
            &rec.unpacked.slots[j],
            rec,
            ctx.now_ms,
            sibling_status,
        )? {
            if out != ProcessOutcome::DeferredSentCopy {
                delivered.insert(sm.identity_id);
            }
            outcomes.push(out);
        }
    }
    Ok(())
}

/// Open one slot on the session its tag matched, and store the result.
/// `Ok(None)` means the tag matched but the slot did not open (a dummy tag
/// that collides, or a slot of another kind): the identity is still open for
/// the first-contact tier.
#[allow(clippy::too_many_arguments)]
fn open_on_session<E: Engine + ?Sized, S: EnvelopeStore>(
    store: &S,
    engine: &E,
    sm: &SessionMatch,
    tag: &[u8; 32],
    slot: &[u8],
    rec: &Record<'_>,
    now_ms: i64,
    sibling_status: impl FnOnce() -> Option<bool>,
) -> Result<Option<ProcessOutcome>> {
    let Ok(opened) = engine.open_slot(&sm.ratchet, sm.n, tag, slot) else {
        return Ok(None);
    };
    let Some((payload, body)) = open_body(&opened.payload, &rec.unpacked.body_ct) else {
        return Ok(None);
    };
    let sent_copy = payload.sent_copy_id.is_some();
    if sent_copy {
        match sibling_status() {
            Some(true) => {}
            None => return Ok(Some(ProcessOutcome::DeferredSentCopy)),
            Some(false) => return Ok(None),
        }
    }
    // A sent copy travels on its own leg, and only there.
    let conv_id = match (
        sent_copy,
        sm.conv_id.strip_prefix(crate::store::SENT_COPY_IN),
    ) {
        (true, Some(original)) => original,
        (false, None) if !sm.conv_id.starts_with(crate::store::SENT_COPY_OUT) => &sm.conv_id,
        _ => return Ok(None),
    };
    if conv_id != hex::encode(payload.conv_id) {
        return Ok(None);
    }
    // The sender is the session's peer, which the handshake authenticated,
    // never the name written in the body.
    let sender = sm.peer_xid.clone();
    let commit = InboundCommit {
        sent_copy_id: payload.sent_copy_id,
        identity_id: sm.identity_id,
        session_id: Some(sm.session_id),
        new_session: None,
        conv_id: conv_id.to_string(),
        peer_xid: sm.peer_xid.clone(),
        sender_xid: sender.clone(),
        members: body.members,
        subject: body.subject.clone(),
        body: body.body.clone(),
        sent_ms: body.sent_ms,
        received_ms: now_ms,
        epoch: rec.epoch,
        record_id: rec.id.to_vec(),
        ratchet_after: opened.session_after,
        consumed_tag: tag.to_vec(),
        new_tags: to_tag_vecs(&opened.next_recv_tags),
        peer_holds_session: opened.peer_holds_session,
    };
    let Some(msg_id) = store.commit_inbound(&commit)? else {
        return Ok(Some(ProcessOutcome::AlreadyProcessed));
    };
    let unread = store.unread_count(sm.identity_id)?;
    Ok(Some(ProcessOutcome::Indexed {
        msg_id,
        identity_id: sm.identity_id,
        conv_id: conv_id.to_string(),
        sender_xid: sender,
        subject: body.subject,
        snippet: snippet_of(&body.body),
        unread,
        first_contact: false,
        sent_copy,
        pending: opened.pending,
    }))
}

/// What trying one slot as a thread opener came to.
enum SlotResult {
    /// Not an opener for this identity.
    No,
    /// It opened, but it cannot be accepted or refused yet: the sender's
    /// bundle has not synced, a sibling's status is unknown, or another pass
    /// holds the claim. The record gets no mark.
    Later(Option<ProcessOutcome>),
    /// It is settled for this identity.
    Settled(ProcessOutcome),
}

/// Tier 2: try every slot of the record as a thread opener to one identity.
fn scan_first_contact<E, S, L, R, A>(
    store: &S,
    ledger: &L,
    engine: &E,
    identity: &LocalIdentity,
    rec: &Record<'_>,
    ctx: &ProcessContext<'_, R, A>,
) -> Result<Option<ProcessOutcome>>
where
    E: Engine + ?Sized,
    S: EnvelopeStore,
    L: OpenerLedger + ?Sized,
    R: Fn(&str) -> Vec<Value>,
    A: Fn(&str, &str) -> Option<bool>,
{
    let id = identity.identity_id;
    if store.is_processed(&rec.id, id)? || store.no_first_contact(&rec.id, id)? {
        return Ok(None);
    }
    let week = pool::week_of(rec.epoch);
    let generations: Vec<u32> = identity
        .generations
        .iter()
        .filter(|g| g.covers(week))
        .map(|g| g.pk_idx)
        .collect();
    if generations.is_empty() {
        // No held generation covers the record's week: no key this identity
        // has could open an opener in it. It is settled without a probe.
        store.mark_no_first_contact(&rec.id, id)?;
        return Ok(None);
    }

    let mut later = None;
    let mut unsettled = false;
    for (j, tag) in rec.unpacked.tags.iter().enumerate() {
        let slot = &rec.unpacked.slots[j];
        match try_opener(
            store,
            ledger,
            engine,
            identity,
            &generations,
            tag,
            slot,
            rec,
            ctx,
        )? {
            SlotResult::No => {}
            SlotResult::Later(outcome) => {
                unsettled = true;
                later = later.or(outcome);
            }
            SlotResult::Settled(outcome) => return Ok(Some(outcome)),
        }
    }
    if !unsettled {
        store.mark_no_first_contact(&rec.id, id)?;
    }
    Ok(later)
}

/// Try one slot as a thread opener to one identity, and store it when it is
/// authentic and was never accepted before.
#[allow(clippy::too_many_arguments)]
fn try_opener<E, S, L, R, A>(
    store: &S,
    ledger: &L,
    engine: &E,
    identity: &LocalIdentity,
    generations: &[u32],
    tag: &[u8; 32],
    slot: &[u8],
    rec: &Record<'_>,
    ctx: &ProcessContext<'_, R, A>,
) -> Result<SlotResult>
where
    E: Engine + ?Sized,
    S: EnvelopeStore,
    L: OpenerLedger + ?Sized,
    R: Fn(&str) -> Vec<Value>,
    A: Fn(&str, &str) -> Option<bool>,
{
    let id = identity.identity_id;
    let my_xid = identity.xid.as_str();
    let Some(opened) = identity.scan.open(ctx.channel, tag, slot, generations) else {
        return Ok(SlotResult::No);
    };
    // The handshake time only orders sessions, but a time far ahead of the
    // record's own day would let a sender outrank every later session.
    if opened.hs_ms > (rec.epoch + 1) * MS_PER_DAY + MAX_HS_AHEAD_MS {
        return Ok(SlotResult::No);
    }
    let Some((payload, body)) = open_body(&opened.payload, &rec.unpacked.body_ct) else {
        return Ok(SlotResult::No);
    };

    // The body names its sender, and anyone can write any name there. The
    // handshake binds the sender's identity key. The name is trusted only
    // when a bundle published for it carries that key.
    let peer_ik = hex::encode(opened.ik_a);
    let sent_copy = payload.sent_copy_id.is_some();
    if sent_copy {
        if body.sender_xid != my_xid {
            return Ok(SlotResult::No);
        }
        let status = (ctx.peer_active)(my_xid, &peer_ik);
        match linked_device_status(engine, &identity.secret, my_xid, status, &ctx.peer_active) {
            Some(true) => {}
            Some(false) => return Ok(SlotResult::No),
            // Waiting re-arms a retry until the record is accepted, so only a
            // sibling that has already published this identity key earns it.
            None if (ctx.resolve_bundle)(my_xid)
                .iter()
                .any(|b| engine.bundle_info(b).map(|i| i.ik) == Some(opened.ik_a)) =>
            {
                return Ok(SlotResult::Later(Some(ProcessOutcome::DeferredSentCopy)))
            }
            None => return Ok(SlotResult::Later(None)),
        }
    }
    let bundles = (ctx.resolve_bundle)(&body.sender_xid);
    let matched = bundles
        .iter()
        .find(|b| engine.bundle_info(b).map(|i| i.ik) == Some(opened.ik_a));
    let Some(matched) = matched else {
        // A forgery, or a real message from a device whose bundle has not
        // synced here yet. The two cannot be told apart now, so the record is
        // left without a mark and tried again later.
        return Ok(SlotResult::Later(
            sent_copy.then_some(ProcessOutcome::DeferredSentCopy),
        ));
    };
    let peer_auth = matched
        .get("auth")
        .and_then(|a| a.as_str())
        .map(String::from);
    // The name that is stored is the one the bundle was published under.
    let sender = Some(
        matched
            .get("xid")
            .and_then(Value::as_str)
            .unwrap_or(&body.sender_xid)
            .to_string(),
    );
    if sent_copy && sender.as_deref() != Some(my_xid) {
        return Ok(SlotResult::No);
    }
    let conv_hex = hex::encode(payload.conv_id);
    let session_conv = if sent_copy {
        format!("{}{conv_hex}", crate::store::SENT_COPY_IN)
    } else {
        conv_hex.clone()
    };

    // Step 1 of 3: claim the opener.
    match ledger.claim(tag, id, opened.pk_idx, ctx.channel, &rec.id)? {
        OpenerClaim::Claimed => {}
        OpenerClaim::Done => {
            store.mark_processed(&rec.id, id)?;
            return Ok(SlotResult::Settled(ProcessOutcome::AlreadyProcessed));
        }
        OpenerClaim::Pending => return Ok(SlotResult::Later(None)),
    }

    // Step 2 of 3: the session, the message and the processed mark, in one
    // transaction of the channel's file.
    let facts = engine.session_facts(&opened.session).map_err(eng_err)?;
    let commit = InboundCommit {
        sent_copy_id: payload.sent_copy_id,
        identity_id: id,
        session_id: None,
        new_session: Some(InboundSession {
            conv_id: session_conv,
            peer_xid: sender.clone(),
            peer_ik,
            peer_auth,
            ratchet: opened.session.clone(),
            established_ms: ctx.now_ms,
            recv_tags: to_tag_vecs(&opened.next_recv_tags),
            facts,
        }),
        conv_id: conv_hex.clone(),
        peer_xid: sender.clone(),
        sender_xid: sender.clone(),
        members: body.members,
        subject: body.subject.clone(),
        body: body.body.clone(),
        sent_ms: body.sent_ms,
        received_ms: ctx.now_ms,
        epoch: rec.epoch,
        record_id: rec.id.to_vec(),
        ratchet_after: opened.session,
        consumed_tag: Vec::new(),
        new_tags: Vec::new(),
        peer_holds_session: false,
    };
    let stored = match store.commit_inbound(&commit) {
        Ok(stored) => stored,
        Err(error) => {
            // Nothing was stored, so the session derived here never sealed
            // anything: free the claim, and the opener stays eligible.
            ledger.release(tag)?;
            return Err(error);
        }
    };

    // Step 3 of 3.
    ledger.finish(tag)?;
    let Some(msg_id) = stored else {
        return Ok(SlotResult::Settled(ProcessOutcome::AlreadyProcessed));
    };
    let unread = store.unread_count(id)?;
    Ok(SlotResult::Settled(ProcessOutcome::Indexed {
        msg_id,
        identity_id: id,
        conv_id: conv_hex,
        sender_xid: sender,
        subject: body.subject,
        snippet: snippet_of(&body.body),
        unread,
        first_contact: true,
        sent_copy,
        pending: 0,
    }))
}

/// A fresh random 16-byte conversation id.
pub fn new_conv_id() -> [u8; 16] {
    let v = hex::decode(epix_crypt::new_seed()).expect("crypt RNG returned invalid hex");
    let mut c = [0u8; 16];
    c.copy_from_slice(&v[..16]);
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generation_covers_the_eighteen_weeks_up_to_its_expiry() {
        let g = Generation {
            pk_idx: 1,
            exp_week: 3000,
        };
        assert!(g.covers(3000));
        assert!(g.covers(2983));
        assert!(!g.covers(2982));
        assert!(!g.covers(3001));
    }

    #[test]
    fn a_record_id_is_sixteen_bytes_of_its_signature() {
        assert_eq!(record_id("a"), record_id("a"));
        assert_ne!(record_id("a"), record_id("b"));
    }
}
