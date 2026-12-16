//! What the envelope layer needs from the private index.
//!
//! The indexer ([`crate::indexer`]) opens sealed pool records and the send
//! path ([`crate::multislot`]) seals them; neither knows what schema the
//! results land in. A channel's private file implements [`EnvelopeStore`]
//! (`epix_channel::ChannelDb`), and the shared identity file implements
//! [`OpenerLedger`] (`epix_channel::IdentityDb`).
//!
//! A session is the local crypto state of one pairwise leg: one conversation,
//! one local identity, one peer device. A leg can hold several sessions,
//! because both sides may open a thread at once and a device that lost its
//! state opens again. They are ranked by (`hs_ms`, initiator identity key),
//! which both sides read from the handshake, so both rank alike.

use crate::engine::SessionFacts;
use epix_core::Result;
use serde_json::Value;

/// Conversation prefix of the leg on which this device receives copies of
/// sent mail from a sibling device.
pub const SENT_COPY_IN: &str = "mail-copy-in:";
/// Conversation prefix of the leg on which this device sends them.
pub const SENT_COPY_OUT: &str = "mail-copy-out:";

/// A session matched by a detection tag.
#[derive(Debug, Clone)]
pub struct SessionMatch {
    pub session_id: i64,
    pub identity_id: i64,
    pub conv_id: String,
    pub peer_xid: Option<String>,
    /// The peer device's identity key, hex.
    pub peer_ik: String,
    pub peer_auth: Option<String>,
    pub ratchet: Vec<u8>,
    /// The receive index the tag belongs to.
    pub n: u32,
}

/// A session a first contact created on this node.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct InboundSession {
    /// The leg's conversation key: the conversation id, or it with the
    /// sent-copy prefix.
    pub conv_id: String,
    pub peer_xid: Option<String>,
    pub peer_ik: String,
    pub peer_auth: Option<String>,
    pub ratchet: Vec<u8>,
    pub established_ms: i64,
    pub recv_tags: Vec<(u32, Vec<u8>)>,
    pub facts: SessionFacts,
}

/// Everything to store for one opened slot, in one transaction: the session
/// change, the thread and message, and the record's processed mark.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct InboundCommit {
    /// Set on a copy of this identity's own sent mail: the id of the original.
    pub sent_copy_id: Option<String>,
    pub identity_id: i64,
    /// The session the slot opened on, or `None` for a first contact.
    pub session_id: Option<i64>,
    /// The session a first contact created.
    pub new_session: Option<InboundSession>,
    pub conv_id: String,
    pub peer_xid: Option<String>,
    pub sender_xid: Option<String>,
    pub members: Vec<String>,
    pub subject: String,
    pub body: String,
    pub sent_ms: i64,
    pub received_ms: i64,
    pub epoch: i64,
    /// The 16-byte key of the record.
    pub record_id: Vec<u8>,
    pub ratchet_after: Vec<u8>,
    pub consumed_tag: Vec<u8>,
    pub new_tags: Vec<(u32, Vec<u8>)>,
    /// Whether this record proves that the peer holds the session and has
    /// read one of this node's records on it.
    pub peer_holds_session: bool,
}

/// One session a send touches: an existing one that advances, or a new one a
/// first contact begins.
#[derive(Debug, Clone)]
pub struct OutboundSession {
    pub sent_copy: bool,
    pub session_id: Option<i64>,
    pub identity_id: i64,
    pub conv_id: String,
    pub peer_xid: Option<String>,
    pub peer_ik: String,
    pub peer_auth: Option<String>,
    /// The state the slot was sealed from: the commit refuses when the stored
    /// session has moved on since.
    pub ratchet_before: Option<Vec<u8>>,
    pub ratchet_after: Vec<u8>,
    pub established_ms: i64,
    pub recv_tags: Vec<(u32, Vec<u8>)>,
    /// For a session this send begins.
    pub facts: Option<SessionFacts>,
    /// Whether the slot carries the handshake. No later slot of the session
    /// can open unless this one was received.
    pub first_contact: bool,
    /// For a first contact: the `exp` of the bundle it was sealed to. Once
    /// that week has passed the opener is not published any more.
    pub opener_exp: Option<i64>,
}

/// The sender's own copy of a message.
#[derive(Debug, Clone)]
pub struct OutboundMessage {
    pub source_id: Option<String>,
    pub identity_id: i64,
    pub conv_id: String,
    pub peer_xid: Option<String>,
    pub members: Vec<String>,
    pub sender_xid: String,
    pub subject: String,
    pub body: String,
    pub sent_ms: i64,
}

/// A range of the rate-limit allowance reserved for one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RlnReservation {
    pub first_unit: u32,
    pub weight: u32,
    pub root: Option<[u8; 32]>,
}

/// What is needed to give a queued record a new proof of work or a new proof
/// without sealing it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundRecovery {
    pub author_private_key: String,
    pub rln: Option<RlnReservation>,
}

/// One sealed record and every session change it implies, stored together.
#[derive(Debug, Clone)]
pub struct OutboundCommit {
    pub sessions: Vec<OutboundSession>,
    pub record: Value,
    pub shard_path: String,
    pub created_ms: i64,
    pub next_attempt_ms: i64,
    pub recovery: OutboundRecovery,
    pub sent: Option<OutboundMessage>,
}

/// A queued record.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingOutbound {
    pub outbox_id: i64,
    pub identity_id: i64,
    pub record: Value,
    pub shard_path: String,
    pub created_ms: i64,
    pub next_attempt_ms: i64,
    pub recovery: OutboundRecovery,
    pub last_error: Option<String>,
}

/// The private file of one channel.
pub trait EnvelopeStore {
    /// Whether this record was already settled for this identity.
    fn is_processed(&self, record_id: &[u8], identity_id: i64) -> Result<bool>;
    fn mark_processed(&self, record_id: &[u8], identity_id: i64) -> Result<()>;

    /// Whether every slot of this record was already probed for a first
    /// contact to this identity and none opened. The mark is final and names
    /// no generation.
    fn no_first_contact(&self, record_id: &[u8], identity_id: i64) -> Result<bool>;
    fn mark_no_first_contact(&self, record_id: &[u8], identity_id: i64) -> Result<()>;
    /// [`Self::mark_no_first_contact`] for many records at once, as
    /// (record id, identity). A scan rules out nearly every record it reads,
    /// so a store that can writes them in one transaction.
    fn mark_no_first_contact_many(&self, marks: &[([u8; 16], i64)]) -> Result<()> {
        for (record_id, identity_id) in marks {
            self.mark_no_first_contact(record_id, *identity_id)?;
        }
        Ok(())
    }

    fn session_for_tag(&self, tag: &[u8]) -> Result<Option<SessionMatch>>;

    /// Whether a revocation of this peer device is on record: of its name's
    /// address `peer_auth`, or of its identity key. A record of a session
    /// with such a device is dropped for good. A device that is only blocked
    /// for now has none, and its records wait.
    fn peer_revoked(&self, xid: &str, peer_auth: Option<&str>, peer_ik: &str) -> Result<bool>;

    /// Probe all slots without loading ratchets when the store can check
    /// membership directly. A record may be settled for only one identity.
    fn has_unprocessed_tag(&self, record_id: &[u8], tags: &[[u8; 32]]) -> Result<bool> {
        for tag in tags {
            if let Some(session) = self.session_for_tag(tag)? {
                if !self.is_processed(record_id, session.identity_id)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn session_ratchet(&self, session_id: i64) -> Result<Vec<u8>>;

    /// The session of a leg to send on. Only a session whose peer incarnation
    /// equals `incarnation` (the pinned bundle's) may send. Among those, the
    /// highest-ranked one the peer holds for certain, or, while there is none,
    /// the newest one this node began. `None` when no session of the leg may
    /// send: the next send opens a first contact.
    fn sending_session(
        &self,
        identity_id: i64,
        conv_id: &str,
        peer_ik: &str,
        incarnation: &[u8; 8],
    ) -> Result<Option<i64>>;

    fn commit_outbound(&self, commit: &OutboundCommit) -> Result<(i64, i64)>;
    fn commit_outbound_batch(&self, commits: &[OutboundCommit]) -> Result<Vec<(i64, i64)>>;

    /// Store one opened slot. `None` when the record was already processed
    /// for this identity.
    fn commit_inbound(&self, c: &InboundCommit) -> Result<Option<i64>>;

    /// Refuse a stale open if another worker advanced this exact session
    /// during decryption. Serialized stores can use the default.
    fn commit_inbound_checked(&self, c: &InboundCommit, _before: &[u8]) -> Result<Option<i64>> {
        self.commit_inbound(c)
    }

    /// Consume a control only on the exact session state that opened it.
    /// Commit the replacement tag snapshot and processed mark without mail.
    /// A store must independently check whether a reply is permitted.
    fn commit_control(&self, _c: &InboundCommit, _before: &[u8], _remaining: u8) -> Result<bool> {
        Err(epix_core::Error::Protocol(
            "store does not support ratchet controls".into(),
        ))
    }

    /// Store the opened material and its processed witness together. A separate
    /// ledger holds the claim which protects the opener against replay.
    fn stage_pending<L: OpenerLedger + ?Sized>(
        &self,
        ledger: &L,
        tag: &[u8; 32],
        commit: &InboundCommit,
    ) -> Result<()>
    where
        Self: Sized;
    fn pending_opener_tags(&self, now_ms: i64) -> Result<Vec<[u8; 32]>>;
    fn pending_opener(&self, tag: &[u8; 32]) -> Result<Option<InboundCommit>>;
    /// Promote this exact row or discard it, keeping its processed mark.
    fn settle_pending(&self, tag: &[u8; 32], commit: Option<&InboundCommit>)
        -> Result<Option<i64>>;

    fn unread_count(&self, identity_id: i64) -> Result<i64>;
}

/// The result of claiming a thread opener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenerClaim {
    /// The tag was not in the set. It is now, as claimed.
    Claimed,
    /// The opener was accepted before: deliver nothing, mark the record
    /// processed.
    Done,
    /// Another pass claimed it and has not finished: leave the record for a
    /// later pass, with no mark.
    Pending,
}

/// Result of reserving a pending opener for eviction from its channel file.
pub enum PendingEviction {
    /// The opener was done and is now claimed. Its generation still exists.
    Reclaimed,
    /// Another operation already owns the claim.
    Busy,
    /// The generation and its consumed row were deleted.
    GenerationGone,
}

/// The consumed-opener set, which makes every thread opener single use. It
/// lives beside the prekey generations, outside any channel's file, so that
/// losing a channel file never lets an opener be accepted twice.
///
/// Accepting an opener is three steps over two files: [`claim`], then the
/// channel file's commit (whose processed mark is the witness that it
/// happened), then [`finish`].
///
/// [`claim`]: OpenerLedger::claim
/// [`finish`]: OpenerLedger::finish
pub trait OpenerLedger {
    fn claim(
        &self,
        tag: &[u8; 32],
        identity_id: i64,
        pk_idx: u32,
        channel: &str,
        record_id: &[u8; 16],
    ) -> Result<OpenerClaim>;

    /// The session is stored.
    fn finish(&self, tag: &[u8; 32]) -> Result<()>;

    fn reclaim_for_eviction(&self, tag: &[u8; 32]) -> Result<PendingEviction>;

    /// The session was not stored: free the claim, so that the opener can be
    /// accepted on a later pass.
    fn release(&self, tag: &[u8; 32]) -> Result<()>;
}
