//! `epix-envelope` — generic sealed-envelope messaging over the anonymous pool.
//!
//! This is the app-neutral middle layer between the generic pool
//! ([`epix_content::pool`] / `epix_ui::pool`) and a concrete encrypted app:
//!
//! - [`engine`] — the crypto [`Engine`](engine::Engine) trait: key bundles, the
//!   handshake of a first contact and the ratchet of a session, one slot at a
//!   time. The implementation is the separate `epix-pairwise-engine` crate.
//! - [`store`] — the [`EnvelopeStore`](store::EnvelopeStore) trait a consuming
//!   app implements over its own private index, and the value types that cross
//!   the boundary.
//! - [`indexer`] — the app-agnostic trial-decrypt receive path and the
//!   seal-and-post send path, generic over `EnvelopeStore`.
//!
//! ## Vocabulary
//! An **envelope** (the sealed record) travels through the **pool** (transport)
//! addressed to a **channel** — its encrypted audience and permission context —
//! and carries **messages** (decrypted units). A channel is the unifier: a 1:1
//! mail thread is a 2-member channel; a forum category is an N-member channel
//! with post/read permissions. So "mail" and "forum" are channel *types* / UI
//! surfaces, not separate architectures.
//!
//! Mail (`epix-channel` + `epix-plugins::channel`) is the first channel surface; an
//! encrypted forum or DM app is another — each brings its own store schema and
//! WS commands, and (for group vs pairwise channels) its own `Engine` impl,
//! while reusing this layer and the pool unchanged. See
//! `docs/channels.md` for the full envelope/pool/channel/message model.

pub mod engine;
pub mod indexer;
pub mod multislot;
pub mod store;

pub use engine::{
    Begun, BundleInfo, Engine, EngineError, FirstContactScan, HeldPrekey, IdentitySecret,
    OpenedFirst, OpenedSlot, PrekeySecret, SealedSlot, SessionFacts, SLOT_LEN, SLOT_PAYLOAD,
};
pub use indexer::{
    new_conv_id, probe_record, process_record, process_record_one, record_id,
    retry_pending_openers, scan_batch, Generation, LocalIdentity, ProcessContext, ProcessOutcome,
    SendResult, GENERATION_SPAN_WEEKS,
};
pub use multislot::{
    body_capacity, bucket_for, prepare_control, prepare_send, send, BodyPlain, Dest, MailOrigin,
    PreparedSend, RlnProofMaterial, RlnProver, SendRequest, SlotPayload, BODY_OVERHEAD, FIXED_LEN,
    SLOTS,
};
pub use store::{
    EnvelopeStore, InboundCommit, InboundSession, OpenerClaim, OpenerLedger, OutboundCommit,
    OutboundMessage, OutboundRecovery, OutboundSession, PendingOutbound, RlnReservation,
    SessionMatch, SENT_COPY_IN, SENT_COPY_OUT,
};

/// One eligible mail delivery can fund ten automatic sends across both
/// endpoints. Each honest control consumes one hop before going on the wire.
pub const MAX_CONTROL_HOPS: u8 = 10;
