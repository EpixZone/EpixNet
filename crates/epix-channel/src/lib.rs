//! `epix-channel` — the channel app's private index.
//!
//! This crate is the *channel-specific* half: [`ChannelDb`], one private,
//! never-shared SQLite file per channel xite
//! (`<data_root>/private/channels/<address>.db`) holding decrypted
//! threads/messages, an FTS5 search index, ratchet sessions, and the detection-
//! tag set; [`IdentityDb`], the one file beside them for what belongs to an
//! identity and not to a channel; and the [`cutover`] from the single file of
//! earlier releases. It implements [`epix_envelope::EnvelopeStore`], so the app-agnostic
//! sealed-envelope engine + trial-decrypt indexer live in `epix-envelope` and a
//! future encrypted forum/DM app can reuse them over its own store.
//!
//! The web page never touches any of this — it goes through the node's `channel*`
//! WebSocket commands, and no key material crosses that boundary.

pub mod cutover;
pub mod db;
pub mod enc;
pub mod identity_db;
mod identity_rows;

pub use cutover::{
    delete_unclaimed, forget_unclaimed_identity, migrate_private_files, unclaimed_apps,
    CutoverReport, UnclaimedApp,
    SUPERSEDED_COPY,
};
pub use db::{
    ChannelDb, FailedOpeners, IdentityRow, IdentitySetup, OutboxSummary, RevokedDevice,
    SendMarks, SentHistoryRow, SessionPeer, StoredMessage,
};
pub use identity_db::{ConsumedOpener, CutoverStep, IdentityDb, PeerPin, PrekeyRow};
