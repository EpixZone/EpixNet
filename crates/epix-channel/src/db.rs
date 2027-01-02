//! The private channel index: a file-backed SQLite database that lives OUTSIDE
//! every xite directory (in `<data_root>/private/channels.db`), so it is never
//! served to peers and survives xite-db rebuilds. It holds the decrypted result
//! of trial-decrypting the anonymous envelope pool — threads, messages (with an
//! FTS5 full-text index), the per-conversation ratchet sessions, and the durable
//! set of expected detection tags that make inbound matching O(1).
//!
//! Nothing here is ever published. The plaintext bodies and the ratchet blobs
//! are the sensitive at-rest data; Phase 1 stores them in a 0600 file (the same
//! posture as `private/users.json`, which already holds the master seed in the
//! clear). The schema carries `enc` discriminators so a later phase can seal
//! bodies + ratchets with XChaCha20-Poly1305 under a seed-derived key.

use epix_core::{Error, Result};
use epix_db::Database;
use epix_envelope::{
    EnvelopeStore, InboundCommit, OutboundCommit, OutboundMessage, OutboundRecovery,
    OutboundSession, PendingOutbound, RlnReservation, SessionFacts, SessionMatch,
};
use rusqlite::OptionalExtension;
use serde_json::Value;

/// Every thread of a channel file belongs to that channel. The `app` column
/// predates one file per channel and always holds this value now.
const MAIL_APP: &str = "mail";

#[path = "control.rs"]
mod control;
#[path = "sent_history.rs"]
mod sent_history;
#[path = "outbox_fail.rs"]
mod outbox_fail;
pub use outbox_fail::FailedOpeners;
#[path = "pending.rs"]
mod pending;
#[path = "waiting.rs"]
mod waiting;
pub use waiting::{OutboxSummary, SendMarks, StoredMessage};
use crate::identity_rows::{self, canonical_xid};
pub use sent_history::SentHistoryRow;

const SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS identity (
    identity_id   INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    xid           TEXT NOT NULL,
    auth_address  TEXT NOT NULL,
    derive_index  INTEGER NOT NULL,
    bundle_json   TEXT,
    scan_cursor   INTEGER NOT NULL DEFAULT 0,
    -- Per-identity channel setup: the node publishes one key bundle per
    -- linked identity and tracks that job here (see the plugin's setup worker).
    enabled       INTEGER NOT NULL DEFAULT 1,
    setup_state   TEXT NOT NULL DEFAULT 'keys',
    setup_error   TEXT,
    setup_attempts INTEGER NOT NULL DEFAULT 0,
    setup_next_ms INTEGER NOT NULL DEFAULT 0,
    published_path TEXT,
    published_ms  INTEGER NOT NULL DEFAULT 0,
    published_peers INTEGER NOT NULL DEFAULT 0,
    UNIQUE(auth_address, derive_index));

-- When one historical copy cannot be staged, the next sweep starts after it
-- and wraps. This position never acknowledges or discards an original.
CREATE TABLE IF NOT EXISTS mail_sync_retry_position (
    identity_id INTEGER NOT NULL REFERENCES identity(identity_id) ON DELETE CASCADE,
    xid TEXT NOT NULL, peer_ik TEXT NOT NULL, after_msg_id INTEGER NOT NULL,
    PRIMARY KEY(identity_id, xid, peer_ik));

-- This cursor belongs only to the local node. It is never served or synced.
CREATE TABLE IF NOT EXISTS mobile_mail_cursor (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    through_msg_id INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS session (
    session_id    INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    identity_id   INTEGER NOT NULL REFERENCES identity(identity_id),
    conv_id       TEXT NOT NULL,
    peer_xid      TEXT,
    -- The peer DEVICE's identity key (leg key). One name may have several
    -- devices, each with its own pairwise sessions.
    peer_ik       TEXT NOT NULL DEFAULT '',
    -- Linked-identity address that published peer_ik. Kept even if the bundle
    -- file is later removed, so device revocation stays enforceable.
    peer_auth     TEXT,
    ratchet       BLOB NOT NULL,
    enc           INTEGER NOT NULL DEFAULT 0,
    established_ms INTEGER NOT NULL,
    -- What sessions of one leg are ranked by: the initiator's handshake time
    -- and identity key. Both come from the handshake, so both sides rank
    -- alike.
    hs_ms         INTEGER NOT NULL DEFAULT 0,
    initiator_ik  TEXT NOT NULL DEFAULT '',
    -- The peer's incarnation tag when the session was made. A session may
    -- send only while this equals the tag of the peer's pinned bundle.
    peer_it       BLOB NOT NULL DEFAULT x'',
    -- Whether this node opened the session.
    mine          INTEGER NOT NULL DEFAULT 0,
    -- Whether the peer holds the session for certain: it opened it, or a
    -- record of the peer has arrived on it.
    usable        INTEGER NOT NULL DEFAULT 0,
    -- When both sides became known to hold it, or NULL.
    settled_ms    INTEGER,
    -- When a record last arrived on it.
    last_recv_ms  INTEGER NOT NULL DEFAULT 0);
-- A leg (identity, conversation, peer device) may hold several sessions.
CREATE INDEX IF NOT EXISTS session_leg ON session(identity_id, conv_id, peer_ik);

-- Private scheduling for encrypted ratchet replies. A normal send on this
-- exact session establishes participation, even when the peer initiated it.
CREATE TABLE IF NOT EXISTS ratchet_control (
    session_id INTEGER PRIMARY KEY NOT NULL REFERENCES session(session_id) ON DELETE CASCADE,
    participated INTEGER NOT NULL DEFAULT 0,
    due_ms INTEGER,
    lease_ms INTEGER NOT NULL DEFAULT 0,
    last_sent_ms INTEGER,
    remaining INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ratchet_control_due ON ratchet_control(due_ms) WHERE due_ms IS NOT NULL;

CREATE TABLE IF NOT EXISTS expected_tag (
    tag           BLOB PRIMARY KEY NOT NULL,
    session_id    INTEGER NOT NULL REFERENCES session(session_id) ON DELETE CASCADE,
    n             INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS expected_tag_session ON expected_tag(session_id);

CREATE TABLE IF NOT EXISTS thread (
    thread_id     INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    identity_id   INTEGER NOT NULL REFERENCES identity(identity_id),
    conv_id       TEXT NOT NULL,
    peer_xid      TEXT,
    members       TEXT,          -- JSON array of all participants (reply-all)
    subject       TEXT,
    snippet       TEXT,
    last_ms       INTEGER NOT NULL DEFAULT 0,
    msg_count     INTEGER NOT NULL DEFAULT 0,
    unread        INTEGER NOT NULL DEFAULT 0,
    starred       INTEGER NOT NULL DEFAULT 0,
    archived      INTEGER NOT NULL DEFAULT 0,
    enc           INTEGER NOT NULL DEFAULT 0,
    -- The client app a thread belongs to ('mail' by default); a xite that
    -- holds a scoped channel grant only sees its own app's threads.
    app           TEXT NOT NULL DEFAULT 'mail',
    UNIQUE(identity_id, conv_id));
CREATE INDEX IF NOT EXISTS thread_identity_last ON thread(identity_id, last_ms);

CREATE TABLE IF NOT EXISTS msg (
    msg_id        INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    identity_id   INTEGER NOT NULL REFERENCES identity(identity_id),
    thread_id     INTEGER NOT NULL REFERENCES thread(thread_id),
    conv_id       TEXT NOT NULL,
    dir           TEXT NOT NULL,            -- 'in' | 'out'
    sender_xid    TEXT,
    subject       TEXT,
    body          TEXT,
    enc           INTEGER NOT NULL DEFAULT 0,
    sent_ms       INTEGER NOT NULL DEFAULT 0,
    received_ms   INTEGER NOT NULL DEFAULT 0,
    epoch         INTEGER NOT NULL DEFAULT 0,
    read          INTEGER NOT NULL DEFAULT 0,
    sign_h        BLOB,                    -- 16B blake3 prefix of the pool sig (null for own sent)
    -- Idempotency is PER IDENTITY: one count-hiding record legitimately carries a
    -- slot for several recipients, so a node hosting more than one channel identity
    -- can index the SAME record once per addressed identity (not once per record).
    UNIQUE(sign_h, identity_id));
CREATE INDEX IF NOT EXISTS msg_conv ON msg(identity_id, conv_id, sent_ms);

CREATE VIRTUAL TABLE IF NOT EXISTS msg_fts USING fts5(
    subject, body, content='msg', content_rowid='msg_id');

CREATE TRIGGER IF NOT EXISTS msg_ai AFTER INSERT ON msg BEGIN
    INSERT INTO msg_fts(rowid, subject, body) VALUES (new.msg_id, new.subject, new.body);
END;
CREATE TRIGGER IF NOT EXISTS msg_ad AFTER DELETE ON msg BEGIN
    INSERT INTO msg_fts(msg_fts, rowid, subject, body) VALUES('delete', old.msg_id, old.subject, old.body);
END;
CREATE TRIGGER IF NOT EXISTS msg_au AFTER UPDATE ON msg BEGIN
    INSERT INTO msg_fts(msg_fts, rowid, subject, body) VALUES('delete', old.msg_id, old.subject, old.body);
    INSERT INTO msg_fts(rowid, subject, body) VALUES (new.msg_id, new.subject, new.body);
END;

-- Per-identity so a deferred/undelivered slot for one identity is re-checked
-- independently of another identity's delivered slot in the same record.
CREATE TABLE IF NOT EXISTS processed (
    sign_h        BLOB NOT NULL,
    identity_id   INTEGER NOT NULL,
    PRIMARY KEY(sign_h, identity_id));

-- A record whose slots were all tried as a thread opener to an identity and
-- did not open. The mark is final and names no prekey generation.
CREATE TABLE IF NOT EXISTS no_first_contact (
    record_id     BLOB NOT NULL,
    identity_id   INTEGER NOT NULL,
    PRIMARY KEY(record_id, identity_id));

-- The derived session and message of a first contact waiting for its sender's
-- verified directory bundle. The payload uses the channel's at-rest key.
CREATE TABLE IF NOT EXISTS pending_opener (
    tag BLOB PRIMARY KEY NOT NULL, identity_id INTEGER NOT NULL, record_id BLOB NOT NULL,
    opened_ms INTEGER NOT NULL, material BLOB NOT NULL, enc INTEGER NOT NULL,
    UNIQUE(identity_id,record_id));

-- An own message that did not reach a recipient name: it is shown as not
-- sent to that name, never as sent.
CREATE TABLE IF NOT EXISTS unsent (
    msg_id        INTEGER NOT NULL,
    peer_xid      TEXT NOT NULL,
    PRIMARY KEY(msg_id, peer_xid));

-- An own message kept for a recipient name that has no device a thread can be
-- opened with right now. It is sealed for the name when such a bundle appears.
CREATE TABLE IF NOT EXISTS waiting (
    msg_id        INTEGER NOT NULL,
    peer_xid      TEXT NOT NULL,
    created_ms    INTEGER NOT NULL,
    PRIMARY KEY(msg_id, peer_xid));

-- Exact signed records awaiting successful pool append. Session advances and
-- the corresponding row are inserted in one transaction, so a crash can only
-- leave an appendable record, never a stranded ratchet advance.
CREATE TABLE IF NOT EXISTS outbound (
    outbox_id     INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    -- The local identity that sealed the record (0 = written before v7).
    identity_id   INTEGER NOT NULL DEFAULT 0,
    record_json  TEXT NOT NULL,
    shard_path   TEXT NOT NULL,
    created_ms   INTEGER NOT NULL,
    next_attempt_ms INTEGER NOT NULL,
    -- Throwaway pool-record author key, private and deleted on ack. It permits
    -- re-PoW/re-sign without touching the already-advanced pairwise ratchet.
    author_key    TEXT,
    key_enc       INTEGER NOT NULL DEFAULT 0,
    rln_first_unit INTEGER,
    rln_weight    INTEGER,
    rln_root      BLOB,
    last_error    TEXT,
    -- queued, parked, failed or waiting_bundle.
    state         TEXT NOT NULL DEFAULT 'queued',
    -- For a record that carries a thread opener: the lowest `exp` week of the
    -- bundles it was sealed to. After that week it is not published any more.
    opener_exp    INTEGER,
    -- The sender's own copy of the message this record carries, or NULL.
    msg_id        INTEGER);
CREATE INDEX IF NOT EXISTS outbound_due ON outbound(next_attempt_ms, outbox_id);

-- Controls use ordinary outbox records. A private marker lets recovery
-- enforce their smaller budget without guessing from message IDs or bytes.
CREATE TABLE IF NOT EXISTS outbound_control (
    outbox_id INTEGER PRIMARY KEY NOT NULL REFERENCES outbound(outbox_id) ON DELETE CASCADE);

-- Ordering is scoped to the ratchet legs touched by a row. A multi-recipient
-- record owns several keys, and every chunk of one conversation also owns its
-- conversation key. Independent conversations may therefore make progress
-- while an unrelated row is backed off, without allowing same-leg overtaking.
CREATE TABLE IF NOT EXISTS outbound_dependency (
    outbox_id     INTEGER NOT NULL REFERENCES outbound(outbox_id) ON DELETE CASCADE,
    dep_key       TEXT NOT NULL,
    PRIMARY KEY(outbox_id, dep_key));
CREATE INDEX IF NOT EXISTS outbound_dependency_key
    ON outbound_dependency(dep_key, outbox_id);

-- Route changes are two-phase. The current representation is first written to
-- its new shard, then every prior durable shard copy is stripped by logical id.
-- Keeping all old paths makes repeated descriptor changes crash-recoverable.
CREATE TABLE IF NOT EXISTS outbound_route_cleanup (
    outbox_id     INTEGER NOT NULL REFERENCES outbound(outbox_id) ON DELETE CASCADE,
    shard_path    TEXT NOT NULL,
    PRIMARY KEY(outbox_id, shard_path));

-- Finalized device/session revocations are monotonic locally. A later resolver
-- outage must never reopen the exact auth/IK tuple already observed as revoked.
CREATE TABLE IF NOT EXISTS revoked_device (
    xid           TEXT NOT NULL,
    auth_address  TEXT NOT NULL DEFAULT '',
    peer_ik       TEXT NOT NULL DEFAULT '',
    observed_ms   INTEGER NOT NULL,
    PRIMARY KEY(xid, auth_address, peer_ik));

CREATE TABLE IF NOT EXISTS shard_cursor (
    shard_path    TEXT PRIMARY KEY NOT NULL,
    records       INTEGER NOT NULL DEFAULT 0,
    sealed        INTEGER NOT NULL DEFAULT 0,
    updated_ms    INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS pool_sync (
    xite          TEXT PRIMARY KEY NOT NULL,
    last_ms       INTEGER NOT NULL DEFAULT 0);
";

/// A stored identity row.
#[derive(Debug, Clone)]
pub struct IdentityRow {
    pub identity_id: i64,
    pub xid: String,
    pub auth_address: String,
    pub derive_index: i64,
    pub bundle_json: Option<String>,
    /// Whether channels are on for this identity (off = not indexed, not
    /// published, not counted).
    pub enabled: bool,
    pub setup: IdentitySetup,
}

/// The persisted state of one identity's channel setup job.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IdentitySetup {
    /// `keys` (derived, not yet published), `pending` (publish scheduled or
    /// retrying), `published`, `failed`, or `off`.
    pub state: String,
    pub error: Option<String>,
    pub attempts: i64,
    /// Unix ms before which no publish attempt is made (backoff).
    pub next_ms: i64,
    /// The bundle path this device holds in the hub (`data/users/<xid>/data.json`
    /// or its per-device slot).
    pub published_path: Option<String>,
    pub published_ms: i64,
    pub published_peers: i64,
}

/// Current peer-device metadata retained by an established session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPeer {
    pub xid: String,
    pub peer_ik: String,
    pub peer_auth: Option<String>,
}

/// A durable, device-scoped finalized revocation observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedDevice {
    pub xid: String,
    pub auth_address: String,
    pub peer_ik: String,
}

/// The private channel index.
#[derive(Clone)]
pub struct ChannelDb {
    db: Database,
    /// When set, message content and ratchet blobs are sealed at rest under this
    /// key (see [`crate::enc`]); `None` = plaintext at rest.
    enc_key: Option<[u8; 32]>,
    upgrade_notice: Option<String>,
}

fn db_err(e: rusqlite::Error) -> Error {
    Error::Db(e.to_string())
}

/// How long a higher-ranked session must have been settled, with nothing
/// arriving on a lower one, before the lower one is deleted.
pub const SESSION_KEEP_MS: i64 = 4 * 7 * 86_400_000;
/// The most sessions one leg keeps.
pub const MAX_SESSIONS_PER_LEG: usize = 4;

/// What choosing the session to send on reads of one session: its id, whether
/// this node opened it, whether the peer holds it for certain, and its rank
/// (handshake time, initiator identity key).
type SendCandidate = (i64, bool, bool, i64, String);

/// Among sessions that may send, the highest-ranked one the peer holds for
/// certain, or while there is none the newest one this node opened.
fn choose_sending(sessions: &[SendCandidate]) -> Option<i64> {
    let usable = sessions
        .iter()
        .filter(|s| s.2)
        .max_by(|a, b| (a.3, &a.4).cmp(&(b.3, &b.4)));
    let newest_mine = sessions
        .iter()
        .filter(|s| s.1)
        .max_by(|a, b| (a.3, a.0).cmp(&(b.3, b.0)));
    usable.or(newest_mine).map(|s| s.0)
}

/// One session of a leg, as the deletion rule reads it.
struct LegSession {
    peer_xid: String,
    candidate: SendCandidate,
    /// The peer's incarnation tag when the session was made.
    peer_it: Vec<u8>,
    settled_ms: Option<i64>,
    /// When a record last arrived on it, or when it was made if none has.
    last_ms: i64,
}

/// The sessions of one leg that the deletion rule lets go. `incarnation` is
/// the tag of the peer device's pinned bundle.
fn sessions_to_prune(
    sessions: &mut [LegSession],
    incarnation: Option<[u8; 8]>,
    now_ms: i64,
) -> Vec<i64> {
    let current = |session: &LegSession| {
        incarnation.is_some_and(|tag| session.peer_it.as_slice() == tag.as_slice())
    };
    let may_send: Vec<SendCandidate> = sessions
        .iter()
        .filter(|session| current(session))
        .map(|session| session.candidate.clone())
        .collect();
    let sending = choose_sending(&may_send);
    // Lowest rank first.
    sessions.sort_by(|a, b| (a.candidate.3, &a.candidate.4).cmp(&(b.candidate.3, &b.candidate.4)));
    let old_enough = now_ms - SESSION_KEEP_MS;
    let mut doomed = Vec::new();
    for (position, session) in sessions.iter().enumerate() {
        let id = session.candidate.0;
        if Some(id) == sending || session.last_ms > old_enough {
            continue;
        }
        let higher_settled = sessions[position + 1..]
            .iter()
            .any(|higher| higher.settled_ms.is_some_and(|at| at <= old_enough));
        if higher_settled {
            doomed.push(id);
        }
    }
    let mut left: Vec<&LegSession> = sessions
        .iter()
        .filter(|session| !doomed.contains(&session.candidate.0))
        .collect();
    // Beyond the limit: an old incarnation's sessions first, then by rank.
    left.sort_by_key(|session| current(session));
    let mut excess = left.len().saturating_sub(MAX_SESSIONS_PER_LEG);
    for session in left {
        if excess == 0 {
            break;
        }
        if Some(session.candidate.0) != sending {
            doomed.push(session.candidate.0);
            excess -= 1;
        }
    }
    doomed
}

fn decode_rln_reservation(
    first_unit: Option<i64>,
    weight: Option<i64>,
    root: Option<Vec<u8>>,
) -> Result<Option<RlnReservation>> {
    let (Some(first_unit), Some(weight)) = (first_unit, weight) else {
        if first_unit.is_some() || weight.is_some() || root.is_some() {
            return Err(Error::Db("outbox has an incomplete RLN reservation".into()));
        }
        return Ok(None);
    };
    let first_unit = u32::try_from(first_unit)
        .map_err(|_| Error::Db("outbox RLN first unit is out of range".into()))?;
    let weight =
        u32::try_from(weight).map_err(|_| Error::Db("outbox RLN weight is out of range".into()))?;
    let root = root
        .map(|bytes| {
            bytes
                .try_into()
                .map_err(|_| Error::Db("outbox RLN root is not 32 bytes".into()))
        })
        .transpose()?;
    Ok(Some(RlnReservation {
        first_unit,
        weight,
        root,
    }))
}

fn conversation_in_other_app(
    tx: &rusqlite::Transaction<'_>,
    identity: i64,
    conv: &str,
    app: &str,
) -> Result<bool> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM thread WHERE identity_id=?1 AND conv_id=?2 AND app<>?3)",
        rusqlite::params![identity, conv, app],
        |row| row.get(0),
    )
    .map_err(db_err)
}

fn outbound_dependency_keys(commit: &OutboundCommit) -> Result<std::collections::BTreeSet<String>> {
    let mut keys = std::collections::BTreeSet::new();
    let mut scopes = std::collections::BTreeSet::new();
    if let Some(sent) = &commit.sent {
        scopes.insert((sent.identity_id, sent.conv_id.clone()));
    }
    for session in &commit.sessions {
        let conversation = if session.sent_copy {
            session.conv_id.strip_prefix(epix_envelope::store::SENT_COPY_OUT)
                .ok_or_else(|| Error::Db("invalid sent-copy session conversation".into()))?
        } else {
            &session.conv_id
        };
        scopes.insert((session.identity_id, conversation.to_string()));
        keys.insert(serde_json::to_string(&(
            "leg",
            session.identity_id,
            &session.conv_id,
            &session.peer_ik,
        ))?);
    }
    if scopes.len() > 1 {
        return Err(Error::Db(
            "one outbound record spans more than one local conversation".into(),
        ));
    }
    if let Some((identity_id, conv_id)) = scopes.into_iter().next() {
        keys.insert(serde_json::to_string(&(
            "conversation",
            identity_id,
            conv_id,
        ))?);
    }
    Ok(keys)
}

pub(crate) fn prepare_channel_db_path(path: &std::path::Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(Error::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                .map_err(Error::Io)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn harden_channel_db_files(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        let file = std::path::PathBuf::from(name);
        if file.exists() {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
                .map_err(Error::Io)?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn harden_channel_db_files(_path: &std::path::Path) -> Result<()> {
    Ok(())
}

fn device_revoked_conn(
    conn: &rusqlite::Connection,
    xid: &str,
    auth_address: Option<&str>,
    peer_ik: &str,
) -> Result<bool> {
    let xid = canonical_xid(xid);
    let auth = auth_address.unwrap_or("");
    let found = conn
        .query_row(
            "SELECT 1 FROM revoked_device
             WHERE xid=?1 AND (
                (auth_address != '' AND auth_address=?2) OR
                (peer_ik != '' AND peer_ik=?3)
             ) LIMIT 1",
            rusqlite::params![xid, auth, peer_ik],
            |_| Ok(()),
        )
        .optional()
        .map_err(db_err)?;
    Ok(found.is_some())
}

fn reject_revoked_peer(
    conn: &rusqlite::Connection,
    xid: Option<&str>,
    auth_address: Option<&str>,
    peer_ik: &str,
) -> Result<()> {
    let Some(xid) = xid else { return Ok(()) };
    if device_revoked_conn(conn, &canonical_xid(xid), auth_address, peer_ik)? {
        return Err(Error::Db(format!("channel peer {xid} is revoked")));
    }
    Ok(())
}

fn local_identity_revoked(conn: &rusqlite::Connection, identity_id: i64) -> Result<bool> {
    let row = conn
        .query_row(
            "SELECT xid, auth_address FROM identity WHERE identity_id=?1",
            [identity_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(db_err)?;
    let Some((xid, auth)) = row else {
        return Err(Error::Db(format!(
            "channel identity {identity_id} disappeared"
        )));
    };
    device_revoked_conn(conn, &xid, Some(&auth), "")
}

fn reject_revoked_local_identity(conn: &rusqlite::Connection, identity_id: i64) -> Result<()> {
    if local_identity_revoked(conn, identity_id)? {
        return Err(Error::Db(format!(
            "local channel identity {identity_id} is revoked"
        )));
    }
    Ok(())
}

impl ChannelDb {
    /// Open (creating if needed) the file-backed index, plaintext at rest.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let path = path.as_ref();
        Self::initialize_file(path, Self::prepare_file(path)?, None)
    }

    /// Open the file-backed index with at-rest encryption under `key`.
    pub fn open_encrypted(path: impl AsRef<std::path::Path>, key: [u8; 32]) -> Result<Self> {
        let path = path.as_ref();
        Self::initialize_file(path, Self::prepare_file(path)?, Some(key))
    }

    fn prepare_file(path: &std::path::Path) -> Result<Database> {
        prepare_channel_db_path(path)?;
        let db = Database::open(path)?;
        harden_channel_db_files(path)?;
        Ok(db)
    }

    fn initialize_file(path: &std::path::Path, db: Database, key: Option<[u8; 32]>) -> Result<Self> {
        let opened = Self::open_inner(db, key)?;
        harden_channel_db_files(path)?;
        Ok(opened)
    }

    /// Open the node's channel index and reconcile the identity ledger.
    /// Returns whether a lost index required a new device incarnation.
    pub fn open_tracked(
        path: &std::path::Path,
        key: Option<[u8; 32]>,
        identities: &crate::IdentityDb,
        channel: &str,
        now_ms: i64,
    ) -> Result<(Self, bool)> {
        // Record a missing file before creating it, even across a crash.
        let existed = path.try_exists()?;
        let mut lost = !existed && identities.begin_channel_file(channel, now_ms)?;
        let db = Self::prepare_file(path)?;
        // A delayed SQLite open can leave a valid but empty replacement.
        // Inspect the actual database before creating any missing tables.
        let initialized = existed
            && db
                .conn()?
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='session')",
                    [],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(db_err)?;
        if existed && !initialized {
            lost = identities.begin_channel_file(channel, now_ms)?;
        }
        let opened = Self::initialize_file(path, db, key)?;
        if initialized {
            // `identity.db` gives out the ids this file's rows refer to. One
            // that was lost takes them back before it gives any out again, so
            // that no identity is handed the id of another. The keys went with
            // the lost file: each identity sets up again.
            for row in opened.identities()? {
                if identities.identity_by_auth(&row.auth_address)?.is_some() {
                    continue;
                }
                let state = if row.enabled { "keys" } else { "off" };
                identities.adopt_identity(&IdentityRow {
                    bundle_json: None,
                    setup: IdentitySetup {
                        state: state.into(),
                        ..Default::default()
                    },
                    ..row
                })?;
            }
            // Only an intact index can tell which claimed sessions were stored.
            identities.settle_claimed_openers(channel, |opener| {
                opened.is_processed(&opener.record_id, opener.identity_id)
            })?;
            identities.note_channel_file(channel, now_ms)?;
        }
        Ok((opened, lost))
    }

    /// An in-memory index (tests, and nodes with no data dir).
    pub fn memory() -> Result<Self> {
        Self::open_inner(Database::open_in_memory()?, None)
    }

    /// An in-memory index with at-rest encryption (tests).
    pub fn memory_encrypted(key: [u8; 32]) -> Result<Self> {
        Self::open_inner(Database::open_in_memory()?, Some(key))
    }

    /// Bump on any change that a pre-existing db must be MIGRATED for (not just a
    /// new `CREATE TABLE IF NOT EXISTS`). v2 = per-identity idempotency on `msg`
    /// (drop the record-wide `sign_h UNIQUE`) + `processed`. v3 = per-DEVICE
    /// sessions (`session.peer_ik` leg key; UNIQUE moved off the human `peer_xid`).
    /// v4 = retain the peer device's linked-identity address for revocation.
    /// v5/v6 = durable outbox recovery and per-leg ordering. v7 = per-identity
    /// setup columns, `outbound.identity_id`, `thread.app`.
    /// v8 = stable sent-message IDs and per-device mail delivery progress.
    /// v9 = the cutover to the hybrid handshake: several sessions per leg with
    /// their ranking columns, the first-contact and unsent marks, outbox
    /// states. Old sessions and queued records cannot be used any more and are
    /// removed (see [`ChannelDb::migrate_to_v9`]).
    /// v10 = a queued record names the own message it carries.
    /// v11 = only Triple Ratchet sessions, their tag snapshots and their records.
    const SCHEMA_VERSION: i64 = 11;

    /// A one-time operator warning when this open had to retire old traffic.
    pub fn upgrade_notice(&self) -> Option<&str> {
        self.upgrade_notice.as_deref()
    }

    fn open_inner(db: Database, enc_key: Option<[u8; 32]>) -> Result<Self> {
        let mut me = Self { db, enc_key, upgrade_notice: None };
        let prior = me.user_version()?;
        if prior > Self::SCHEMA_VERSION {
            return Err(Error::Db(format!("unsupported channel schema {prior}")));
        }
        me.db.execute_batch(SCHEMA)?; // creates anything missing (fresh db → done)
        if prior < 2 {
            me.migrate_to_v2()?; // rebuild the two tables whose constraints changed
        }
        if prior < 3 {
            me.migrate_to_v3()?; // rebuild session for the per-device leg key
        }
        if prior < 4 {
            me.migrate_to_v4()?; // add the peer device's linked-identity address
        }
        if prior < 5 {
            me.migrate_to_v5()?; // durable record recovery material and status
        }
        if prior < 6 {
            me.migrate_to_v6()?; // per-leg ordering and recoverable route cleanup
        }
        if prior < 7 {
            me.migrate_to_v7()?; // per-identity setup, outbound identity, thread app
        }
        if prior < 8 {
            me.migrate_sent_history()?;
        }
        if prior < 9 {
            me.migrate_to_v9()?;
        }
        if prior < 10 {
            me.migrate_to_v10()?;
        }
        // Check the at-rest key before deleting any v2 ratchet or pending
        // opener, even if it is the only encrypted material in this file.
        me.ensure_encryption_compatible()?;
        if prior < 11 {
            me.upgrade_notice = me.migrate_to_v11()?;
        }
        me.expire_pending(epix_core::time::now_ms())?;
        Ok(me)
    }

    fn ensure_encryption_compatible(&self) -> Result<()> {
        let mut conn = self.db.conn()?;
        if self.enc_key.is_none() {
            return Self::reject_encrypted_rows_without_key(&conn);
        }

        self.authenticate_encrypted_rows(&conn)?;
        self.encrypt_plaintext_rows(&mut conn)
    }

    fn reject_encrypted_rows_without_key(conn: &rusqlite::Connection) -> Result<()> {
        let has_encrypted: i64 = conn
            .query_row(
                "SELECT EXISTS(
                SELECT 1 FROM msg WHERE enc=1
                UNION ALL
                SELECT 1 FROM session WHERE enc=1
                UNION ALL
                SELECT 1 FROM thread WHERE enc=1
                UNION ALL
                SELECT 1 FROM outbound WHERE key_enc=1
                UNION ALL
                SELECT 1 FROM pending_opener WHERE enc=1
             )",
                [],
                |row| row.get(0),
            )
            .map_err(db_err)?;
        if has_encrypted != 0 {
            return Err(Error::Db(
                "channels.db contains encrypted rows; enable channel_encrypt_at_rest to open it"
                    .into(),
            ));
        }
        Ok(())
    }

    fn authenticate_encrypted_rows(&self, conn: &rusqlite::Connection) -> Result<()> {
        // Authenticate every encrypted field before touching plaintext rows.
        // Sampling one row would let a later corrupt or differently-keyed row
        // survive startup and fail only after the index was already in use.
        {
            let mut stmt = conn
                .prepare(
                    "SELECT ratchet FROM session WHERE enc=1 UNION ALL
                          SELECT material FROM pending_opener WHERE enc=1",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |row| row.get::<_, Vec<u8>>(0))
                .map_err(db_err)?;
            for row in rows {
                self.dec_blob(&row.map_err(db_err)?, 1)?;
            }
        }
        for (table, fields) in [
            ("msg", ["subject", "body"]),
            ("thread", ["subject", "snippet"]),
        ] {
            let sql = format!(
                "SELECT {}, {} FROM {table} WHERE enc=1",
                fields[0], fields[1]
            );
            let mut stmt = conn.prepare(&sql).map_err(db_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, Option<String>>(1)?,
                    ))
                })
                .map_err(db_err)?;
            for row in rows {
                let (left, right) = row.map_err(db_err)?;
                if let Some(value) = left {
                    self.dec_text(&value, 1)?;
                }
                if let Some(value) = right {
                    self.dec_text(&value, 1)?;
                }
            }
        }
        {
            let mut stmt = conn
                .prepare("SELECT author_key FROM outbound WHERE key_enc=1")
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(db_err)?;
            for row in rows {
                self.dec_text(&row.map_err(db_err)?, 1)?;
            }
        }
        Ok(())
    }

    fn encrypt_plaintext_rows(&self, conn: &mut rusqlite::Connection) -> Result<()> {
        // Enabling encryption on an existing plaintext index is an all-or-none
        // migration. No successful open may leave sensitive enc=0 rows behind.
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        for (table, field) in [("session", "ratchet"), ("pending_opener", "material")] {
            let rows: Vec<(i64, Vec<u8>)> = {
                let mut stmt = tx
                    .prepare(&format!("SELECT rowid, {field} FROM {table} WHERE enc=0"))
                    .map_err(db_err)?;
                let rows = stmt
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                    .map_err(db_err)?;
                rows.collect::<rusqlite::Result<_>>().map_err(db_err)?
            };
            for (rowid, plaintext) in rows {
                let (stored, enc) = self.enc_blob(&plaintext);
                tx.execute(
                    &format!("UPDATE {table} SET {field}=?1, enc=?2 WHERE rowid=?3"),
                    rusqlite::params![stored, enc, rowid],
                )
                .map_err(db_err)?;
            }
        }
        let messages: Vec<(i64, Option<String>, Option<String>)> = {
            let mut stmt = tx
                .prepare("SELECT msg_id, subject, body FROM msg WHERE enc=0")
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .map_err(db_err)?;
            rows.map(|row| row.map_err(db_err)).collect::<Result<_>>()?
        };
        for (msg_id, subject, body) in messages {
            let subject = subject.map(|value| self.enc_text(&value).0);
            let body = body.map(|value| self.enc_text(&value).0);
            tx.execute(
                "UPDATE msg SET subject=?1, body=?2, enc=1 WHERE msg_id=?3",
                rusqlite::params![subject, body, msg_id],
            )
            .map_err(db_err)?;
        }
        let threads: Vec<(i64, Option<String>, Option<String>)> = {
            let mut stmt = tx
                .prepare("SELECT thread_id, subject, snippet FROM thread WHERE enc=0")
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .map_err(db_err)?;
            rows.map(|row| row.map_err(db_err)).collect::<Result<_>>()?
        };
        for (thread_id, subject, snippet) in threads {
            let subject = subject.map(|value| self.enc_text(&value).0);
            let snippet = snippet.map(|value| self.enc_text(&value).0);
            tx.execute(
                "UPDATE thread SET subject=?1, snippet=?2, enc=1 WHERE thread_id=?3",
                rusqlite::params![subject, snippet, thread_id],
            )
            .map_err(db_err)?;
        }
        let outbox_keys: Vec<(i64, String)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT outbox_id, author_key FROM outbound
                     WHERE key_enc=0 AND COALESCE(author_key, '') != ''",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .map_err(db_err)?;
            rows.map(|row| row.map_err(db_err)).collect::<Result<_>>()?
        };
        for (outbox_id, author_key) in outbox_keys {
            let (stored, enc) = self.enc_text(&author_key);
            tx.execute(
                "UPDATE outbound SET author_key=?1, key_enc=?2 WHERE outbox_id=?3",
                rusqlite::params![stored, enc, outbox_id],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    fn user_version(&self) -> Result<i64> {
        let conn = self.db.conn()?;
        conn.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(db_err)
    }

    /// The version observed before schema creation can already be stale.
    /// A concurrent first open must not rerun any earlier table rebuild or
    /// stamp its old version over a database whose new keys are in use.
    fn begin_migration(
        conn: &mut rusqlite::Connection,
        target: i64,
    ) -> Result<Option<rusqlite::Transaction<'_>>> {
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(db_err)?;
        if version > Self::SCHEMA_VERSION {
            return Err(Error::Db(format!("unsupported channel schema {version}")));
        }
        Ok((version < target).then_some(tx))
    }

    /// Migrate a pre-v2 db in place, PRESERVING all messages and ratchet sessions.
    /// Only `msg` (its record-wide `sign_h UNIQUE` had to become
    /// `UNIQUE(sign_h, identity_id)`, which SQLite can only change by rebuilding the
    /// table) and `processed` (record-wide → per-identity; its old rows carry no
    /// identity so they are dropped — harmless, a re-processed record is idempotent
    /// via the msg uniqueness) are rebuilt. Runs once (guarded by user_version);
    /// on a fresh db the tables are already new-shaped so the copy is a no-op.
    fn migrate_to_v2(&self) -> Result<()> {
        let mut conn = self.db.conn()?;
        let Some(tx) = Self::begin_migration(&mut conn, 2)? else {
            return Ok(());
        };
        tx.execute_batch(
            "\
            DROP TRIGGER IF EXISTS msg_ai;
            DROP TRIGGER IF EXISTS msg_ad;
            DROP TRIGGER IF EXISTS msg_au;
            ALTER TABLE msg RENAME TO msg_old_v1;
            CREATE TABLE msg (
                msg_id        INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                identity_id   INTEGER NOT NULL REFERENCES identity(identity_id),
                thread_id     INTEGER NOT NULL REFERENCES thread(thread_id),
                conv_id       TEXT NOT NULL,
                dir           TEXT NOT NULL,
                sender_xid    TEXT,
                subject       TEXT,
                body          TEXT,
                enc           INTEGER NOT NULL DEFAULT 0,
                sent_ms       INTEGER NOT NULL DEFAULT 0,
                received_ms   INTEGER NOT NULL DEFAULT 0,
                epoch         INTEGER NOT NULL DEFAULT 0,
                read          INTEGER NOT NULL DEFAULT 0,
                sign_h        BLOB,
                UNIQUE(sign_h, identity_id));
            INSERT INTO msg
                (msg_id, identity_id, thread_id, conv_id, dir, sender_xid, subject, body, enc,
                 sent_ms, received_ms, epoch, read, sign_h)
                SELECT msg_id, identity_id, thread_id, conv_id, dir, sender_xid, subject, body, enc,
                 sent_ms, received_ms, epoch, read, sign_h FROM msg_old_v1;
            DROP TABLE msg_old_v1;
            CREATE INDEX IF NOT EXISTS msg_conv ON msg(identity_id, conv_id, sent_ms);
            DROP TABLE IF EXISTS msg_fts;
            CREATE VIRTUAL TABLE msg_fts USING fts5(subject, body, content='msg', content_rowid='msg_id');
            INSERT INTO msg_fts(msg_fts) VALUES('rebuild');
            CREATE TRIGGER msg_ai AFTER INSERT ON msg BEGIN
                INSERT INTO msg_fts(rowid, subject, body) VALUES (new.msg_id, new.subject, new.body);
            END;
            CREATE TRIGGER msg_ad AFTER DELETE ON msg BEGIN
                INSERT INTO msg_fts(msg_fts, rowid, subject, body) VALUES('delete', old.msg_id, old.subject, old.body);
            END;
            CREATE TRIGGER msg_au AFTER UPDATE ON msg BEGIN
                INSERT INTO msg_fts(msg_fts, rowid, subject, body) VALUES('delete', old.msg_id, old.subject, old.body);
                INSERT INTO msg_fts(rowid, subject, body) VALUES (new.msg_id, new.subject, new.body);
            END;
            DROP TABLE IF EXISTS processed;
            CREATE TABLE processed (
                sign_h        BLOB NOT NULL,
                identity_id   INTEGER NOT NULL,
                PRIMARY KEY(sign_h, identity_id));
            PRAGMA user_version = 2;
            ",
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Migrate a v2 db to v3: give `session` a `peer_ik` leg column and move its
    /// UNIQUE off the human `peer_xid` onto `(identity_id, conv_id, peer_ik)`, so a
    /// peer's multiple devices get distinct pairwise ratchets instead of colliding.
    ///
    /// Legacy v2 sessions are DROPPED rather than migrated: their leg was keyed by
    /// the human name, but every live path now keys by the device identity key
    /// (`hex(ik)`), and no legacy row carries that key. Migrating them with a
    /// name-derived `peer_ik` would leave every pre-v3 session unreachable by
    /// `session_id_for_leg` — a continued conversation would fork a new session on
    /// the next reply, orphan the old row, and fire a spurious first-contact event.
    /// A clean drop makes conversations re-establish via a single X3DH handshake.
    /// (channels.db is new in this release cycle, so this only touches dev data.)
    fn migrate_to_v3(&self) -> Result<()> {
        let mut conn = self.db.conn()?;
        // Both toggles must be set OUTSIDE a transaction. `foreign_keys=OFF` lets us
        // drop the `session` table that `expected_tag` references; `legacy_alter_table
        // =ON` stops SQLite's "smart rename" from rewriting `expected_tag`'s FK to
        // the temp name. Recipe: create the new table under a temp name, DROP the
        // old, RENAME the new into place, then clear `expected_tag` (its rows point
        // at the now-gone legacy sessions).
        conn.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA legacy_alter_table=ON;")
            .map_err(db_err)?;
        if let Some(tx) = Self::begin_migration(&mut conn, 3)? {
            tx.execute_batch(
                "\
                CREATE TABLE session_v3 (
                    session_id    INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    identity_id   INTEGER NOT NULL REFERENCES identity(identity_id),
                    conv_id       TEXT NOT NULL,
                    peer_xid      TEXT,
                    peer_ik       TEXT NOT NULL DEFAULT '',
                    role          TEXT NOT NULL,
                    ratchet       BLOB NOT NULL,
                    enc           INTEGER NOT NULL DEFAULT 0,
                    established_ms INTEGER NOT NULL,
                    UNIQUE(identity_id, conv_id, peer_ik));
                DROP TABLE session;
                ALTER TABLE session_v3 RENAME TO session;
                DELETE FROM expected_tag;
                PRAGMA user_version = 3;
                ",
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
        }
        conn.execute_batch("PRAGMA legacy_alter_table=OFF; PRAGMA foreign_keys=ON;")
            .map_err(db_err)?;
        Ok(())
    }

    fn migrate_to_v4(&self) -> Result<()> {
        let mut conn = self.db.conn()?;
        let Some(tx) = Self::begin_migration(&mut conn, 4)? else {
            return Ok(());
        };
        let has_peer_auth = Self::table_columns(&tx, "session")?.contains("peer_auth");
        if !has_peer_auth {
            tx.execute_batch("ALTER TABLE session ADD COLUMN peer_auth TEXT")
                .map_err(db_err)?;
        }
        tx.execute_batch("PRAGMA user_version = 4")
            .map_err(db_err)?;
        tx.commit().map_err(db_err)
    }

    fn migrate_to_v5(&self) -> Result<()> {
        let mut conn = self.db.conn()?;
        let Some(tx) = Self::begin_migration(&mut conn, 5)? else {
            return Ok(());
        };
        let columns = Self::table_columns(&tx, "outbound")?;
        for (name, sql) in [
            (
                "author_key",
                "ALTER TABLE outbound ADD COLUMN author_key TEXT",
            ),
            (
                "key_enc",
                "ALTER TABLE outbound ADD COLUMN key_enc INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "rln_first_unit",
                "ALTER TABLE outbound ADD COLUMN rln_first_unit INTEGER",
            ),
            (
                "rln_weight",
                "ALTER TABLE outbound ADD COLUMN rln_weight INTEGER",
            ),
            ("rln_root", "ALTER TABLE outbound ADD COLUMN rln_root BLOB"),
            (
                "last_error",
                "ALTER TABLE outbound ADD COLUMN last_error TEXT",
            ),
        ] {
            if !columns.contains(name) {
                tx.execute_batch(sql).map_err(db_err)?;
            }
        }
        tx.execute_batch("PRAGMA user_version = 5")
            .map_err(db_err)?;
        tx.commit().map_err(db_err)
    }

    fn migrate_to_v6(&self) -> Result<()> {
        let mut conn = self.db.conn()?;
        let Some(tx) = Self::begin_migration(&mut conn, 6)? else {
            return Ok(());
        };
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS outbound_dependency (
                outbox_id INTEGER NOT NULL REFERENCES outbound(outbox_id) ON DELETE CASCADE,
                dep_key TEXT NOT NULL,
                PRIMARY KEY(outbox_id, dep_key));
             CREATE INDEX IF NOT EXISTS outbound_dependency_key
                ON outbound_dependency(dep_key, outbox_id);
             CREATE TABLE IF NOT EXISTS outbound_route_cleanup (
                outbox_id INTEGER NOT NULL REFERENCES outbound(outbox_id) ON DELETE CASCADE,
                shard_path TEXT NOT NULL,
                PRIMARY KEY(outbox_id, shard_path));
             INSERT OR IGNORE INTO outbound_dependency(outbox_id, dep_key)
                SELECT outbox_id, 'legacy-global' FROM outbound;
             PRAGMA user_version = 6;",
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)
    }

    fn table_columns(
        conn: &rusqlite::Connection,
        table: &str,
    ) -> Result<std::collections::HashSet<String>> {
        let mut stmt = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(db_err)?;
        rows.map(|row| row.map_err(db_err)).collect()
    }

    /// The cutover to the hybrid handshake. Old sessions rest on classical
    /// keys only and old queued records are sealed in a format nothing can
    /// open any more, so both go. Messages and threads stay.
    ///
    /// A queued record that never left this node must not leave its message
    /// looking sent. Before the rows are deleted, each one leaves an `unsent`
    /// mark for every recipient name it had a slot for: the conversation comes
    /// from the row's `conversation` dependency key, the names from the
    /// sessions of its `leg` keys, and the message is the newest own message
    /// of that conversation written no later than the row. A row that only
    /// carried copies for this identity's own other devices leaves no mark.
    ///
    /// Sent-copy progress is cleared, so every device sends its sent history
    /// to its sibling devices again; duplicates are dropped by source id.
    ///
    /// This runs when a file of schema 8 is opened, which the node only does
    /// in the cutover, after its last pass over the old pool.
    fn migrate_to_v9(&self) -> Result<()> {
        let mut conn = self.db.conn()?;
        let Some(tx) = Self::begin_migration(&mut conn, 9)? else {
            return Ok(());
        };
        let queued: Vec<(i64, i64)> = {
            let mut stmt = tx
                .prepare("SELECT outbox_id, created_ms FROM outbound")
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .map_err(db_err)?;
            rows.collect::<std::result::Result<_, _>>().map_err(db_err)?
        };
        for (outbox_id, created_ms) in queued {
            let keys: Vec<String> = {
                let mut stmt = tx
                    .prepare("SELECT dep_key FROM outbound_dependency WHERE outbox_id=?1")
                    .map_err(db_err)?;
                let rows = stmt
                    .query_map([outbox_id], |row| row.get(0))
                    .map_err(db_err)?;
                rows.collect::<std::result::Result<_, _>>().map_err(db_err)?
            };
            let mut conversation: Option<(i64, String)> = None;
            let mut names = std::collections::BTreeSet::new();
            for key in &keys {
                let Ok(Value::Array(parts)) = serde_json::from_str::<Value>(key) else {
                    continue;
                };
                match parts.as_slice() {
                    [kind, identity, conv] if kind == "conversation" => {
                        if let (Some(identity), Some(conv)) = (identity.as_i64(), conv.as_str()) {
                            conversation = Some((identity, conv.to_string()));
                        }
                    }
                    [kind, identity, conv, peer_ik] if kind == "leg" => {
                        let (Some(identity), Some(conv), Some(peer_ik)) =
                            (identity.as_i64(), conv.as_str(), peer_ik.as_str())
                        else {
                            continue;
                        };
                        if conv.starts_with(epix_envelope::SENT_COPY_OUT) {
                            continue;
                        }
                        let name: Option<String> = tx
                            .query_row(
                                "SELECT peer_xid FROM session
                                 WHERE identity_id=?1 AND conv_id=?2 AND peer_ik=?3",
                                rusqlite::params![identity, conv, peer_ik],
                                |row| row.get(0),
                            )
                            .optional()
                            .map_err(db_err)?
                            .flatten();
                        if let Some(name) = name.filter(|n| !n.is_empty()) {
                            names.insert(name);
                        }
                    }
                    _ => {}
                }
            }
            let Some((identity, conv)) = conversation else {
                continue;
            };
            if names.is_empty() {
                continue;
            }
            let msg_id: Option<i64> = tx
                .query_row(
                    "SELECT msg_id FROM msg
                     WHERE identity_id=?1 AND conv_id=?2 AND dir='out' AND sign_h IS NULL
                       AND sent_ms<=?3
                     ORDER BY sent_ms DESC, msg_id DESC LIMIT 1",
                    rusqlite::params![identity, conv, created_ms],
                    |row| row.get(0),
                )
                .optional()
                .map_err(db_err)?;
            let Some(msg_id) = msg_id else {
                continue;
            };
            for name in names {
                tx.execute(
                    "INSERT OR IGNORE INTO unsent (msg_id, peer_xid) VALUES (?1, ?2)",
                    rusqlite::params![msg_id, name],
                )
                .map_err(db_err)?;
            }
        }

        tx.execute_batch(
            "DELETE FROM outbound_dependency;
             DELETE FROM outbound_route_cleanup;
             DELETE FROM outbound;
             DROP TABLE IF EXISTS expected_tag;
             DROP TABLE IF EXISTS session;
             DELETE FROM mail_sync_retry_position;",
        )
        .map_err(db_err)?;
        for table in ["mail_sync_cursor", "mail_sync_staged"] {
            if !Self::table_columns(&tx, table)?.is_empty() {
                tx.execute_batch(&format!("DELETE FROM {table};"))
                    .map_err(db_err)?;
            }
        }
        let outbound = Self::table_columns(&tx, "outbound")?;
        for (column, sql) in [
            (
                "state",
                "ALTER TABLE outbound ADD COLUMN state TEXT NOT NULL DEFAULT 'queued'",
            ),
            ("opener_exp", "ALTER TABLE outbound ADD COLUMN opener_exp INTEGER"),
        ] {
            if !outbound.contains(column) {
                tx.execute_batch(sql).map_err(db_err)?;
            }
        }
        // The session tables come back in their new shape.
        tx.execute_batch(SCHEMA).map_err(db_err)?;
        tx.execute_batch("PRAGMA user_version = 9").map_err(db_err)?;
        tx.commit().map_err(db_err)
    }

    /// A queued record names the own message it carries, so that a record
    /// that fails can mark that message and no other.
    fn migrate_to_v10(&self) -> Result<()> {
        let mut conn = self.db.conn()?;
        let Some(tx) = Self::begin_migration(&mut conn, 10)? else {
            return Ok(());
        };
        if !Self::table_columns(&tx, "outbound")?.contains("msg_id") {
            tx.execute_batch("ALTER TABLE outbound ADD COLUMN msg_id INTEGER")
                .map_err(db_err)?;
        }
        tx.execute_batch("PRAGMA user_version = 10").map_err(db_err)?;
        tx.commit().map_err(db_err)
    }

    fn migrate_to_v7(&self) -> Result<()> {
        let mut conn = self.db.conn()?;
        let Some(tx) = Self::begin_migration(&mut conn, 7)? else {
            return Ok(());
        };
        let identity_columns = Self::table_columns(&tx, "identity")?;
        let outbound_columns = Self::table_columns(&tx, "outbound")?;
        let thread_columns = Self::table_columns(&tx, "thread")?;
        for (name, sql) in [
            ("enabled", "ALTER TABLE identity ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1"),
            ("setup_state", "ALTER TABLE identity ADD COLUMN setup_state TEXT NOT NULL DEFAULT 'keys'"),
            ("setup_error", "ALTER TABLE identity ADD COLUMN setup_error TEXT"),
            ("setup_attempts", "ALTER TABLE identity ADD COLUMN setup_attempts INTEGER NOT NULL DEFAULT 0"),
            ("setup_next_ms", "ALTER TABLE identity ADD COLUMN setup_next_ms INTEGER NOT NULL DEFAULT 0"),
            ("published_path", "ALTER TABLE identity ADD COLUMN published_path TEXT"),
            ("published_ms", "ALTER TABLE identity ADD COLUMN published_ms INTEGER NOT NULL DEFAULT 0"),
            ("published_peers", "ALTER TABLE identity ADD COLUMN published_peers INTEGER NOT NULL DEFAULT 0"),
        ] {
            if !identity_columns.contains(name) {
                tx.execute_batch(sql).map_err(db_err)?;
            }
        }
        if !outbound_columns.contains("identity_id") {
            tx.execute_batch(
                "ALTER TABLE outbound ADD COLUMN identity_id INTEGER NOT NULL DEFAULT 0",
            )
            .map_err(db_err)?;
            // A node that held exactly one identity owns every queued row.
            tx.execute_batch(
                "UPDATE outbound SET identity_id =
                    (SELECT identity_id FROM identity)
                 WHERE (SELECT COUNT(*) FROM identity) = 1",
            )
            .map_err(db_err)?;
        }
        if !thread_columns.contains("app") {
            tx.execute_batch("ALTER TABLE thread ADD COLUMN app TEXT NOT NULL DEFAULT 'mail'")
                .map_err(db_err)?;
        }
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS thread_identity_app_last ON thread(identity_id, app, last_ms);
             PRAGMA user_version = 7;",
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)
    }

    /// Whether content is sealed at rest (drives the search fallback).
    pub fn is_encrypted(&self) -> bool {
        self.enc_key.is_some()
    }

    // --- at-rest sealing helpers ------------------------------------------
    // `enc_*` turn plaintext into what is stored (+ the row's `enc` flag);
    // `dec_*` reverse it based on that flag, so a db can hold a mix during an
    // enable/disable transition.

    /// Plaintext text → (stored text, enc flag). Stored form is base64 of the
    /// sealed bytes when encryption is on, so it still fits a TEXT column.
    fn enc_text(&self, s: &str) -> (String, i64) {
        use base64::Engine as _;
        match &self.enc_key {
            Some(k) => {
                let b = base64::engine::general_purpose::STANDARD.encode(crate::enc::seal(k, s.as_bytes()));
                (b, 1)
            }
            None => (s.to_string(), 0),
        }
    }

    /// Stored text + enc flag → plaintext. Authentication failures are surfaced;
    /// callers must never render ciphertext as an empty message or ratchet.
    fn dec_text(&self, stored: &str, enc: i64) -> Result<String> {
        use base64::Engine as _;
        if enc == 0 {
            return Ok(stored.to_string());
        }
        let k = self.enc_key.as_ref().ok_or_else(|| {
            Error::Db("encrypted channel text cannot be opened without its key".into())
        })?;
        let plaintext = base64::engine::general_purpose::STANDARD
            .decode(stored)
            .map_err(|_| Error::Db("encrypted channel text is not valid base64".into()))
            .and_then(|b| {
                crate::enc::open(k, &b)
                    .ok_or_else(|| Error::Db("encrypted channel text failed authentication".into()))
            })?;
        String::from_utf8(plaintext)
            .map_err(|_| Error::Db("decrypted channel text is not UTF-8".into()))
    }

    /// Plaintext blob → (stored blob, enc flag). Used for the ratchet session state.
    fn enc_blob(&self, b: &[u8]) -> (Vec<u8>, i64) {
        match &self.enc_key {
            Some(k) => (crate::enc::seal(k, b), 1),
            None => (b.to_vec(), 0),
        }
    }

    /// Stored blob + enc flag → plaintext blob.
    fn dec_blob(&self, b: &[u8], enc: i64) -> Result<Vec<u8>> {
        if enc == 0 {
            return Ok(b.to_vec());
        }
        let k = self.enc_key.as_ref().ok_or_else(|| {
            Error::Db("encrypted channel ratchet cannot be opened without its key".into())
        })?;
        crate::enc::open(k, b)
            .ok_or_else(|| Error::Db("encrypted channel ratchet failed authentication".into()))
    }

    /// Seal a message's `(subject, body)` for storage → `(subject_stored,
    /// body_stored, snippet_stored, enc)`. The snippet is a preview of the
    /// PLAINTEXT body, sealed too so the thread list leaks nothing at rest.
    fn seal_content(&self, subject: &str, body: &str) -> (String, String, String, i64) {
        let snippet: String = body.chars().take(140).collect();
        let (subject_stored, enc) = self.enc_text(subject);
        let (body_stored, _) = self.enc_text(body);
        let (snippet_stored, _) = self.enc_text(&snippet);
        (subject_stored, body_stored, snippet_stored, enc)
    }

    /// Decrypt the named text `fields` in each result row per its `enc` marker,
    /// then drop the marker from the output. A no-op on plaintext rows.
    fn decrypt_rows(&self, mut rows: Vec<Value>, fields: &[&str]) -> Result<Vec<Value>> {
        for row in rows.iter_mut() {
            let enc = row.get("enc").and_then(|v| v.as_i64()).unwrap_or(0);
            if enc != 0 {
                for f in fields {
                    if let Some(s) = row.get(*f).and_then(|v| v.as_str()) {
                        let dec = self.dec_text(s, enc)?;
                        row[*f] = Value::from(dec);
                    }
                }
            }
            if let Some(obj) = row.as_object_mut() {
                obj.remove("enc");
            }
        }
        Ok(rows)
    }

    /// The underlying pool (read queries go straight through it).
    pub fn database(&self) -> &Database {
        &self.db
    }

    // --- identities -------------------------------------------------------

    /// Insert or fetch an identity by `(auth_address, derive_index)`.
    pub fn upsert_identity(
        &self,
        xid: &str,
        auth_address: &str,
        derive_index: i64,
        bundle_json: Option<&str>,
    ) -> Result<i64> {
        identity_rows::upsert(&self.db, xid, auth_address, derive_index, bundle_json)
    }

    /// How many threads and messages the file holds.
    pub fn thread_and_message_counts(&self) -> Result<(i64, i64)> {
        let conn = self.db.conn()?;
        let count = |table: &str| -> Result<i64> {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row.get(0))
                .map_err(db_err)
        };
        Ok((count("thread")?, count("msg")?))
    }

    /// Remove every thread that is not `app`'s, with its messages. The
    /// cutover calls this on Mail's file once those threads are in
    /// `unclaimed.db`. Returns the threads removed.
    pub fn delete_threads_outside_app(&self, app: &str) -> Result<usize> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        tx.execute(
            "DELETE FROM unsent WHERE msg_id IN (SELECT msg_id FROM msg WHERE thread_id IN
                 (SELECT thread_id FROM thread WHERE app<>?1))",
            rusqlite::params![app],
        )
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM waiting WHERE msg_id IN (SELECT msg_id FROM msg WHERE thread_id IN
                 (SELECT thread_id FROM thread WHERE app<>?1))",
            rusqlite::params![app],
        )
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM msg WHERE thread_id IN (SELECT thread_id FROM thread WHERE app<>?1)",
            rusqlite::params![app],
        )
        .map_err(db_err)?;
        let removed = tx
            .execute("DELETE FROM thread WHERE app<>?1", rusqlite::params![app])
            .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(removed)
    }

    /// Keep this file's copy of an identity that `identity.db` holds: the same
    /// id, its name and linked address, and whether its channels are on. The
    /// rows of this file refer to the identity by that id. An address that is
    /// already here under another id is an error, never a merge.
    pub fn mirror_identity(
        &self,
        identity_id: i64,
        xid: &str,
        auth_address: &str,
        enabled: bool,
    ) -> Result<()> {
        self.db.execute(
            "INSERT INTO identity (identity_id, xid, auth_address, derive_index, enabled)
             VALUES (?, ?, ?, 0, ?)
             ON CONFLICT(identity_id)
             DO UPDATE SET xid=excluded.xid, enabled=excluded.enabled
             WHERE identity.auth_address=excluded.auth_address",
            &[
                Value::from(identity_id),
                Value::from(xid),
                Value::from(auth_address),
                Value::from(enabled as i64),
            ],
        )?;
        let rows = self.db.query(
            "SELECT auth_address FROM identity WHERE identity_id=?",
            &[Value::from(identity_id)],
        )?;
        let stored = rows
            .first()
            .and_then(|r| r.get("auth_address").and_then(|v| v.as_str().map(str::to_string)));
        if stored.as_deref() != Some(auth_address) {
            return Err(Error::Db(format!(
                "identity {identity_id} belongs to another address in this channel file"
            )));
        }
        Ok(())
    }

    /// The identities this file keeps a copy of.
    pub fn identities(&self) -> Result<Vec<IdentityRow>> {
        identity_rows::select(&self.db, "", &[])
    }

    /// One identity by its row id.
    pub fn identity_by_id(&self, identity_id: i64) -> Result<Option<IdentityRow>> {
        identity_rows::by_id(&self.db, identity_id)
    }

    /// One identity by its linked address (any derive index; the first wins).
    pub fn identity_by_auth(&self, auth_address: &str) -> Result<Option<IdentityRow>> {
        identity_rows::by_auth(&self.db, auth_address)
    }

    /// Turn channels on or off for one identity.
    pub fn set_identity_enabled(&self, identity_id: i64, enabled: bool) -> Result<()> {
        identity_rows::set_enabled(&self.db, identity_id, enabled)
    }

    /// Persist one identity's setup-job state.
    pub fn set_identity_setup(&self, identity_id: i64, setup: &IdentitySetup) -> Result<()> {
        identity_rows::set_setup(&self.db, identity_id, setup)
    }

    /// Forget an identity and everything indexed for it: its queued outbound
    /// rows with their dependencies and route cleanup, messages (the FTS
    /// triggers follow), threads, sessions with their expected tags, the
    /// per-identity `processed` marks, and the row itself. Every child is
    /// deleted explicitly rather than through foreign-key cascades, which are
    /// only enforced when the connection has them on. Peer revocation
    /// observations are shared and stay.
    pub fn delete_identity(&self, identity_id: i64) -> Result<()> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        for sql in [
            "DELETE FROM outbound_control WHERE outbox_id IN (SELECT outbox_id FROM outbound WHERE identity_id=?1)",
            "DELETE FROM outbound_dependency WHERE outbox_id IN (SELECT outbox_id FROM outbound WHERE identity_id=?1)",
            "DELETE FROM outbound_route_cleanup WHERE outbox_id IN (SELECT outbox_id FROM outbound WHERE identity_id=?1)",
            "DELETE FROM outbound WHERE identity_id=?1",
            "DELETE FROM unsent WHERE msg_id IN (SELECT msg_id FROM msg WHERE identity_id=?1)",
            "DELETE FROM waiting WHERE msg_id IN (SELECT msg_id FROM msg WHERE identity_id=?1)",
            "DELETE FROM msg WHERE identity_id=?1",
            "DELETE FROM thread WHERE identity_id=?1",
            "DELETE FROM ratchet_control WHERE session_id IN (SELECT session_id FROM session WHERE identity_id=?1)",
            "DELETE FROM expected_tag WHERE session_id IN (SELECT session_id FROM session WHERE identity_id=?1)",
            "DELETE FROM session WHERE identity_id=?1",
            "DELETE FROM pending_opener WHERE identity_id=?1",
            "DELETE FROM processed WHERE identity_id=?1",
            "DELETE FROM no_first_contact WHERE identity_id=?1",
            "DELETE FROM identity WHERE identity_id=?1",
        ] {
            tx.execute(sql, rusqlite::params![identity_id]).map_err(db_err)?;
        }
        tx.commit().map_err(db_err)
    }

    /// Distinct established peers, including devices whose published bundle
    /// file has since disappeared. Revocation refresh uses this union with the
    /// current bundle directory so deletion cannot erase the revocation link.
    pub fn session_peers(&self) -> Result<Vec<SessionPeer>> {
        let conn = self.db.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT peer_xid, peer_ik, peer_auth
                 FROM session WHERE peer_xid IS NOT NULL AND peer_xid != ''",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok(SessionPeer {
                    xid: row.get(0)?,
                    peer_ik: row.get(1)?,
                    peer_auth: row.get(2)?,
                })
            })
            .map_err(db_err)?;
        rows.map(|row| row.map_err(db_err)).collect()
    }

    /// Persist a finalized device revocation. Either linked auth address or
    /// identity key is sufficient to match the same device later.
    pub fn remember_revoked_device(
        &self,
        xid: &str,
        auth_address: Option<&str>,
        peer_ik: &str,
        observed_ms: i64,
    ) -> Result<()> {
        self.remember_revoked_devices(
            &[RevokedDevice {
                xid: xid.to_string(),
                auth_address: auth_address.unwrap_or("").to_string(),
                peer_ik: peer_ik.to_string(),
            }],
            observed_ms,
        )
    }

    /// Persist one finalized status snapshot atomically. A partial tombstone
    /// set must never become visible if any row in the snapshot fails.
    pub fn remember_revoked_devices(
        &self,
        devices: &[RevokedDevice],
        observed_ms: i64,
    ) -> Result<()> {
        identity_rows::remember_revoked(&self.db, devices, observed_ms)
    }

    /// Bind upgraded v3 sessions to authenticated v3 bundles before a bundle
    /// disappears. Only NULL/empty legacy values are filled and conflicting
    /// authenticated claims for one `(xid, ik)` are rejected.
    pub fn backfill_session_peer_auth(&self, bindings: &[(String, String, String)]) -> Result<()> {
        let mut by_leg = std::collections::HashMap::new();
        for (xid, peer_ik, auth) in bindings {
            let key = (canonical_xid(xid), peer_ik.clone());
            if by_leg
                .insert(key.clone(), auth.clone())
                .is_some_and(|old| old != *auth)
            {
                return Err(Error::Db(format!(
                    "conflicting authenticated bundle owners for {}/{}",
                    key.0, key.1
                )));
            }
        }
        if by_leg.is_empty() {
            return Ok(());
        }
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        let sessions: Vec<(i64, String, String)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT session_id, peer_xid, peer_ik FROM session
                     WHERE peer_xid IS NOT NULL AND COALESCE(peer_auth, '')=''",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .map_err(db_err)?;
            rows.map(|row| row.map_err(db_err)).collect::<Result<_>>()?
        };
        for (session_id, xid, peer_ik) in sessions {
            if let Some(auth) = by_leg.get(&(canonical_xid(&xid), peer_ik)) {
                tx.execute(
                    "UPDATE session SET peer_auth=?1
                     WHERE session_id=?2 AND COALESCE(peer_auth, '')=''",
                    rusqlite::params![auth, session_id],
                )
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)
    }

    pub fn is_device_revoked(
        &self,
        xid: &str,
        auth_address: Option<&str>,
        peer_ik: &str,
    ) -> Result<bool> {
        let conn = self.db.conn()?;
        device_revoked_conn(&conn, xid, auth_address, peer_ik)
    }

    pub fn revoked_devices(&self) -> Result<Vec<RevokedDevice>> {
        identity_rows::revoked(&self.db)
    }

    // --- processed set ----------------------------------------------------

    /// Whether a pool signature (16-byte prefix) has already been indexed. BLOB
    /// columns must be bound with typed rusqlite params (the generic `Value`
    /// path would encode the bytes as a JSON array, never matching the BLOB).
    pub fn is_processed(&self, sign_h: &[u8], identity_id: i64) -> Result<bool> {
        let conn = self.db.conn()?;
        let found = conn
            .query_row(
                "SELECT 1 FROM processed WHERE sign_h=?1 AND identity_id=?2",
                rusqlite::params![sign_h, identity_id],
                |_| Ok(()),
            )
            .optional()
            .map_err(db_err)?;
        Ok(found.is_some())
    }

    /// Mark a pool signature processed FOR ONE IDENTITY (a record carries slots for
    /// several recipients, so "processed" is per addressed identity — another
    /// identity's undelivered slot in the same record is re-checked independently).
    pub fn mark_processed(&self, sign_h: &[u8], identity_id: i64) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute(
            "INSERT OR IGNORE INTO processed (sign_h, identity_id) VALUES (?1, ?2)",
            rusqlite::params![sign_h, identity_id],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Whether every slot of this record was already tried as a thread
    /// opener to this identity and none opened.
    pub fn no_first_contact(&self, record_id: &[u8], identity_id: i64) -> Result<bool> {
        let conn = self.db.conn()?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM no_first_contact WHERE record_id=?1 AND identity_id=?2)",
            rusqlite::params![record_id, identity_id],
            |row| row.get(0),
        )
        .map_err(db_err)
    }

    pub fn mark_no_first_contact(&self, record_id: &[u8], identity_id: i64) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute(
            "INSERT OR IGNORE INTO no_first_contact (record_id, identity_id) VALUES (?1, ?2)",
            rusqlite::params![record_id, identity_id],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// [`Self::mark_no_first_contact`] for many records in one transaction:
    /// one write to disk for a whole shard instead of one for each record.
    pub fn mark_no_first_contact_many(&self, marks: &[([u8; 16], i64)]) -> Result<()> {
        if marks.is_empty() {
            return Ok(());
        }
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        {
            let mut insert = tx
                .prepare(
                    "INSERT OR IGNORE INTO no_first_contact (record_id, identity_id) \
                     VALUES (?1, ?2)",
                )
                .map_err(db_err)?;
            for (record_id, identity_id) in marks {
                insert
                    .execute(rusqlite::params![&record_id[..], identity_id])
                    .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)
    }

    /// The recipient names an own message did not reach.
    pub fn unsent_to(&self, msg_id: i64) -> Result<Vec<String>> {
        let conn = self.db.conn()?;
        let mut stmt = conn
            .prepare("SELECT peer_xid FROM unsent WHERE msg_id=?1 ORDER BY peer_xid")
            .map_err(db_err)?;
        let rows = stmt.query_map([msg_id], |row| row.get(0)).map_err(db_err)?;
        rows.map(|row| row.map_err(db_err)).collect()
    }

    // --- tag matching -----------------------------------------------------

    /// Find the session an inbound `tag` is expected by (Tier-1 O(1) lookup).
    pub fn session_for_tag(&self, tag: &[u8]) -> Result<Option<SessionMatch>> {
        let conn = self.db.conn()?;
        let row = conn
            .query_row(
                "SELECT s.session_id, s.identity_id, s.conv_id, s.peer_xid, s.peer_ik,
                        s.peer_auth, s.ratchet, e.n, s.enc
                 FROM expected_tag e JOIN session s ON s.session_id = e.session_id
                 WHERE e.tag = ?1",
                rusqlite::params![tag],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(db_err)?;
        row.map(
            |(session_id, identity_id, conv_id, peer_xid, peer_ik, peer_auth, ratchet, n, enc)| {
                Ok(SessionMatch {
            session_id,
            identity_id,
            conv_id,
            peer_xid,
                    peer_ik,
                    peer_auth,
                    ratchet: self.dec_blob(&ratchet, enc)?,
            n: n as u32,
                })
            },
        )
        .transpose()
    }

    /// The ratchet blob for a session (decrypted if sealed at rest).
    pub fn session_ratchet(&self, session_id: i64) -> Result<Vec<u8>> {
        let conn = self.db.conn()?;
        let (blob, enc) = conn
            .query_row(
                "SELECT ratchet, enc FROM session WHERE session_id=?",
                [session_id],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
            )
            .map_err(db_err)?;
        self.dec_blob(&blob, enc)
    }

    // --- choosing the session of a leg to send on --------------------------

    /// The session of a leg to send on, or `None` when the next send must
    /// open a first contact.
    ///
    /// Only a session whose peer incarnation equals `incarnation` may send: a
    /// session made with another incarnation of the peer device belongs to
    /// state that device has lost. Among those, the highest-ranked one the
    /// peer holds for certain is chosen, by (handshake time, initiator
    /// identity key). While there is none, the newest one this node opened is.
    pub fn sending_session(
        &self,
        identity_id: i64,
        conv_id: &str,
        peer_ik: &str,
        incarnation: &[u8; 8],
    ) -> Result<Option<i64>> {
        let conn = self.db.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT session_id, mine, usable, hs_ms, initiator_ik FROM session
                 WHERE identity_id=?1 AND conv_id=?2 AND peer_ik=?3 AND peer_it=?4",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(
                rusqlite::params![identity_id, conv_id, peer_ik, incarnation.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)? != 0,
                        row.get::<_, i64>(2)? != 0,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )
            .map_err(db_err)?;
        let sessions: Vec<SendCandidate> =
            rows.collect::<std::result::Result<_, _>>().map_err(db_err)?;
        Ok(choose_sending(&sessions))
    }

    /// Delete the sessions the rule of section 14.7 lets go, in every leg, and
    /// return how many went.
    ///
    /// A session that is not the one its leg sends on is deleted when a
    /// higher-ranked session of the leg has been settled for
    /// [`SESSION_KEEP_MS`] and nothing arrived on it during that time. A leg
    /// keeps at most [`MAX_SESSIONS_PER_LEG`]: beyond that the lowest-ranked
    /// ones go, those of an old incarnation of the peer first, and never the
    /// one the leg sends on.
    ///
    /// `pinned` gives the incarnation tag of the bundle pinned for a peer
    /// device (its name and identity key), or `None` when no bundle of it was
    /// ever seen: then no session of the leg may send.
    pub fn prune_sessions(
        &self,
        now_ms: i64,
        pinned: &dyn Fn(&str, &str) -> Option<[u8; 8]>,
    ) -> Result<usize> {
        let mut conn = self.db.conn()?;
        let mut legs: std::collections::BTreeMap<(i64, String, String), Vec<LegSession>> =
            std::collections::BTreeMap::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT session_id, identity_id, conv_id, peer_ik, COALESCE(peer_xid, ''),
                            mine, usable, hs_ms, initiator_ik, peer_it, settled_ms,
                            MAX(last_recv_ms, established_ms)
                     FROM session",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        (row.get::<_, i64>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?),
                        LegSession {
                            peer_xid: row.get(4)?,
                            candidate: (
                                row.get(0)?,
                                row.get::<_, i64>(5)? != 0,
                                row.get::<_, i64>(6)? != 0,
                                row.get(7)?,
                                row.get(8)?,
                            ),
                            peer_it: row.get(9)?,
                            settled_ms: row.get(10)?,
                            last_ms: row.get(11)?,
                        },
                    ))
                })
                .map_err(db_err)?;
            for row in rows {
                let (leg, session) = row.map_err(db_err)?;
                legs.entry(leg).or_default().push(session);
            }
        }
        let mut doomed = Vec::new();
        for ((_, _, peer_ik), sessions) in &mut legs {
            if sessions.len() < 2 {
                continue;
            }
            let incarnation = sessions
                .first()
                .and_then(|session| pinned(&session.peer_xid, peer_ik));
            doomed.extend(sessions_to_prune(sessions, incarnation, now_ms));
        }
        if doomed.is_empty() {
            return Ok(0);
        }
        let tx = conn.transaction().map_err(db_err)?;
        for session_id in &doomed {
            tx.execute("DELETE FROM ratchet_control WHERE session_id=?1", [session_id])
                .map_err(db_err)?;
            tx.execute("DELETE FROM expected_tag WHERE session_id=?1", rusqlite::params![session_id])
                .map_err(db_err)?;
            tx.execute("DELETE FROM session WHERE session_id=?1", rusqlite::params![session_id])
                .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(doomed.len())
    }

    /// Atomically advance all sessions used by one sealed record, insert the
    /// optional own-message copy, and retain that exact record in the outbox.
    /// The transport acknowledges the row only after a successful pool append.
    pub fn commit_outbound(&self, commit: &OutboundCommit) -> Result<(i64, i64)> {
        Ok(self.commit_outbound_batch(std::slice::from_ref(commit))?[0])
    }

    /// Atomically stage every chunk of one logical message. No earlier chunk is
    /// visible if a later chunk fails validation, proof generation, or storage.
    pub fn commit_outbound_batch(&self, commits: &[OutboundCommit]) -> Result<Vec<(i64, i64)>> {
        self.commit_outbound_batch_marked(commits, SendMarks::default())
    }

    /// [`Self::commit_outbound_batch`], with what the send changes about the
    /// names its message waits for in the same transaction.
    pub fn commit_outbound_batch_marked(
        &self,
        commits: &[OutboundCommit],
        marks: SendMarks<'_>,
    ) -> Result<Vec<(i64, i64)>> {
        if commits.is_empty() {
            return Ok(Vec::new());
        }
        Self::validate_outbound_batch(commits)?;
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        let mut results = Vec::with_capacity(commits.len());
        for commit in commits {
            results.push(self.commit_outbound_tx(&tx, commit)?);
        }
        // Every chunk of the message names the one own copy: the stored
        // message that is sent again, else the copy the first chunk wrote.
        let own = marks
            .stored
            .or_else(|| results.iter().map(|(_, msg_id)| *msg_id).find(|id| *id > 0));
        if let Some(msg_id) = own {
            for (outbox_id, _) in &results {
                tx.execute(
                    "UPDATE outbound SET msg_id=?1 WHERE outbox_id=?2",
                    rusqlite::params![msg_id, outbox_id],
                )
                .map_err(db_err)?;
            }
            marks.write(&tx, msg_id)?;
        }
        sent_history::record_live_sibling_slots(&tx, commits, &results)?;
        tx.commit().map_err(db_err)?;
        Ok(results)
    }

    fn validate_outbound_batch(commits: &[OutboundCommit]) -> Result<()> {
        let mut session_ids = std::collections::HashSet::new();
        let mut legs = std::collections::HashSet::new();
        let mut sent_rows = 0usize;
        for commit in commits {
            sent_rows += usize::from(commit.sent.is_some());
            for session in &commit.sessions {
                Self::validate_outbound_session(session, &mut session_ids, &mut legs)?;
            }
        }
        if sent_rows > 1 {
            return Err(Error::Db(
                "outbound batch contains more than one logical sent message".into(),
            ));
        }
        Ok(())
    }

    fn validate_outbound_session(
        session: &OutboundSession,
        session_ids: &mut std::collections::HashSet<i64>,
        legs: &mut std::collections::HashSet<(i64, String, String)>,
    ) -> Result<()> {
        if let Some(session_id) = session.session_id {
            if !session_ids.insert(session_id) {
                return Err(Error::Db(format!(
                    "outbound batch advances session {session_id} more than once"
                )));
            }
            if session.ratchet_before.is_none() {
                return Err(Error::Db(format!(
                    "outbound session {session_id} is missing its compare-and-swap state"
                )));
            }
        } else if session.ratchet_before.is_some() {
            return Err(Error::Db(
                "new outbound session unexpectedly has prior ratchet state".into(),
            ));
        }

        let leg = (
            session.identity_id,
            session.conv_id.clone(),
            session.peer_ik.clone(),
        );
        if !legs.insert(leg) {
            return Err(Error::Db(format!(
                "outbound batch advances leg {}/{}/{} more than once",
                session.identity_id, session.conv_id, session.peer_ik
            )));
        }
        Ok(())
    }

    fn commit_outbound_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        commit: &OutboundCommit,
    ) -> Result<(i64, i64)> {
        let record_json = serde_json::to_string(&commit.record)?;

        if let Some(sent) = &commit.sent {
            reject_revoked_local_identity(tx, sent.identity_id)?;
        } else if let Some(session) = commit.sessions.first() {
            // Tail chunks do not repeat the own-message copy, but they still use
            // the same local identity and must pass the commit-time tombstone.
            reject_revoked_local_identity(tx, session.identity_id)?;
        }

        for session in &commit.sessions {
            let session_id = self.commit_outbound_session_tx(tx, session)?;
            control::sent(tx, session_id)?;
        }

        let msg_id = self.insert_outbound_message_tx(tx, commit.sent.as_ref())?;
        let (author_key, key_enc) = self.enc_text(&commit.recovery.author_private_key);
        let (rln_first_unit, rln_weight, rln_root) = commit
            .recovery
            .rln
            .as_ref()
            .map(|reservation| {
                (
                    Some(reservation.first_unit as i64),
                    Some(reservation.weight as i64),
                    reservation.root.map(|root| root.to_vec()),
                )
            })
            .unwrap_or((None, None, None));
        // The sealing identity: the own-copy message's, else the first leg's.
        let identity_id = commit
            .sent
            .as_ref()
            .map(|sent| sent.identity_id)
            .or_else(|| commit.sessions.first().map(|session| session.identity_id))
            .unwrap_or(0);
        // A record that carries thread openers is not published after the
        // first of their bundles has expired.
        let opener_exp = commit
            .sessions
            .iter()
            .filter_map(|session| session.opener_exp)
            .min();
        tx.execute(
            "INSERT INTO outbound
                (record_json, shard_path, created_ms, next_attempt_ms,
                 author_key, key_enc, rln_first_unit, rln_weight, rln_root, last_error,
                 identity_id, opener_exp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11)",
            rusqlite::params![
                record_json,
                commit.shard_path,
                commit.created_ms,
                commit.next_attempt_ms,
                author_key,
                key_enc,
                rln_first_unit,
                rln_weight,
                rln_root,
                identity_id,
                opener_exp,
            ],
        )
        .map_err(db_err)?;
        let outbox_id = tx.last_insert_rowid();
        for dependency in outbound_dependency_keys(commit)? {
            tx.execute(
                "INSERT INTO outbound_dependency(outbox_id, dep_key) VALUES (?1, ?2)",
                rusqlite::params![outbox_id, dependency],
            )
            .map_err(db_err)?;
        }
        Ok((outbox_id, msg_id))
    }

    fn commit_outbound_session_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        session: &OutboundSession,
    ) -> Result<i64> {
        reject_revoked_peer(
            tx,
            session.peer_xid.as_deref(),
            session.peer_auth.as_deref(),
            &session.peer_ik,
        )?;
        let (ratchet_stored, enc) = self.enc_blob(&session.ratchet_after);
        let Some(session_id) = session.session_id else {
            let facts = session.facts.as_ref().ok_or_else(|| {
                Error::Db("a new outbound session is missing its handshake facts".into())
            })?;
            return Self::insert_session_tx(
                tx,
                session.identity_id,
                &session.conv_id,
                session.peer_xid.as_deref(),
                &session.peer_ik,
                session.peer_auth.as_deref(),
                ratchet_stored,
                enc,
                session.established_ms,
                facts,
                &session.recv_tags,
            );
        };

        let current = tx
            .query_row(
                "SELECT identity_id, conv_id, peer_ik, ratchet, enc
                 FROM session WHERE session_id=?1",
                [session_id],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| {
                Error::Db(format!(
                    "outbound session {session_id} disappeared before commit"
                ))
            })?;
        if current.0 != session.identity_id
            || current.1 != session.conv_id
            || current.2 != session.peer_ik
        {
            return Err(Error::Db(format!(
                "outbound session {session_id} does not match its staged leg"
            )));
        }
        let before = session.ratchet_before.as_deref().ok_or_else(|| {
            Error::Db(format!(
                "outbound session {session_id} is missing its compare-and-swap state"
            ))
        })?;
        if self.dec_blob(&current.3, current.4)? != before {
            return Err(Error::Db(format!(
                "outbound session {session_id} advanced after it was sealed"
            )));
        }
        let changed = tx
            .execute(
                "UPDATE session SET ratchet=?1, enc=?2,
                    peer_auth=COALESCE(?3, peer_auth)
                 WHERE session_id=?4",
                rusqlite::params![ratchet_stored, enc, session.peer_auth, session_id],
            )
            .map_err(db_err)?;
        if changed != 1 {
            return Err(Error::Db(format!(
                "outbound session {session_id} disappeared before commit"
            )));
        }
        if !session.recv_tags.is_empty() {
            Self::replace_expected_tags(tx, session_id, &session.recv_tags)?;
        }
        Ok(session_id)
    }

    /// A ratchet step in either direction can retire a header key. Keep
    /// exactly the engine's window, including the tags of skipped messages.
    /// A collision with a different session must roll back the entire step.
    fn replace_expected_tags(
        tx: &rusqlite::Transaction<'_>,
        session_id: i64,
        tags: &[(u32, Vec<u8>)],
    ) -> Result<()> {
        tx.execute("DELETE FROM expected_tag WHERE session_id=?1", [session_id])
            .map_err(db_err)?;
        Self::insert_expected_tags(tx, session_id, tags)
    }

    fn insert_expected_tags(
        tx: &rusqlite::Transaction<'_>,
        session_id: i64,
        tags: &[(u32, Vec<u8>)],
    ) -> Result<()> {
        let mut insert = tx
            .prepare_cached("INSERT INTO expected_tag (tag, session_id, n) VALUES (?1, ?2, ?3)")
            .map_err(db_err)?;
        for (n, tag) in tags {
            insert.execute(rusqlite::params![tag, session_id, n]).map_err(db_err)?;
        }
        Ok(())
    }

    /// Insert a session row with its expected receive tags. Returns the new
    /// `session_id`.
    #[allow(clippy::too_many_arguments)]
    fn insert_session_tx(
        tx: &rusqlite::Transaction<'_>,
        identity_id: i64,
        conv_id: &str,
        peer_xid: Option<&str>,
        peer_ik: &str,
        peer_auth: Option<&str>,
        ratchet_stored: Vec<u8>,
        enc: i64,
        established_ms: i64,
        facts: &SessionFacts,
        recv_tags: &[(u32, Vec<u8>)],
    ) -> Result<i64> {
        // A session the peer opened is one the peer holds for certain.
        let usable = !facts.initiator;
        tx.execute(
            "INSERT INTO session
                (identity_id, conv_id, peer_xid, peer_ik, peer_auth, ratchet, enc,
                 established_ms, hs_ms, initiator_ik, peer_it, mine, usable)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            rusqlite::params![
                identity_id,
                conv_id,
                peer_xid,
                peer_ik,
                peer_auth,
                ratchet_stored,
                enc,
                established_ms,
                facts.hs_ms,
                hex::encode(facts.initiator_ik),
                facts.peer_incarnation.as_slice(),
                facts.initiator as i64,
                usable as i64,
            ],
        )
        .map_err(db_err)?;
        let session_id = tx.last_insert_rowid();
        Self::insert_expected_tags(tx, session_id, recv_tags)?;
        Ok(session_id)
    }

    fn insert_outbound_message_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        sent: Option<&OutboundMessage>,
    ) -> Result<i64> {
        let Some(sent) = sent else {
            return Ok(0);
        };
        if conversation_in_other_app(tx, sent.identity_id, &sent.conv_id, MAIL_APP)? {
            return Err(Error::Db("conversation belongs to another app".into()));
        }
        let members_json = if sent.members.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&sent.members)?)
        };
        let (subject_stored, body_stored, snippet_stored, enc) =
            self.seal_content(&sent.subject, &sent.body);
        let thread_id = upsert_thread_tx(
            tx,
            sent.identity_id,
            &sent.conv_id,
            sent.peer_xid.as_deref(),
            members_json.as_deref(),
            &subject_stored,
            &snippet_stored,
            enc,
            sent.sent_ms,
            0,
            1,
            MAIL_APP,
            false,
        )?;
        tx.execute(
            "INSERT INTO msg
                (identity_id, thread_id, conv_id, dir, sender_xid, subject, body, enc,
                 sent_ms, received_ms, epoch, read, sign_h, source_id)
             VALUES (?1, ?2, ?3, 'out', ?4, ?5, ?6, ?7, ?8, ?8, 0, 1, NULL, ?9)",
            rusqlite::params![
                sent.identity_id,
                thread_id,
                sent.conv_id,
                sent.sender_xid,
                subject_stored,
                body_stored,
                enc,
                sent.sent_ms,
                sent.source_id,
            ],
        )
        .map_err(db_err)?;
        Ok(tx.last_insert_rowid())
    }

    fn query_pending_outbound<P: rusqlite::Params>(
        &self,
        sql: &str,
        params: P,
    ) -> Result<Vec<PendingOutbound>> {
        let conn = self.db.conn()?;
        let mut stmt = conn.prepare(sql).map_err(db_err)?;
        let rows = stmt
            .query_map(params, |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                    row.get::<_, Option<Vec<u8>>>(9)?,
                    row.get::<_, Option<String>>(10)?,
                    row.get::<_, i64>(11)?,
                ))
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (
                outbox_id,
                record_json,
                shard_path,
                created_ms,
                next_attempt_ms,
                author_key,
                key_enc,
                rln_first_unit,
                rln_weight,
                rln_root,
                last_error,
                identity_id,
            ) = row.map_err(db_err)?;
            out.push(PendingOutbound {
                outbox_id,
                identity_id,
                record: serde_json::from_str(&record_json)?,
                shard_path,
                created_ms,
                next_attempt_ms,
                recovery: OutboundRecovery {
                    author_private_key: self.dec_text(&author_key, key_enc)?,
                    rln: decode_rln_reservation(rln_first_unit, rln_weight, rln_root)?,
                },
                last_error,
            });
        }
        Ok(out)
    }

    /// Oldest durable outbound records, in append order.
    pub fn pending_outbound(&self, limit: usize) -> Result<Vec<PendingOutbound>> {
        self.query_pending_outbound(
            "SELECT outbox_id, record_json, shard_path, created_ms, next_attempt_ms,
                    COALESCE(author_key, ''), key_enc, rln_first_unit, rln_weight,
                    rln_root, last_error, identity_id
             FROM outbound ORDER BY outbox_id ASC LIMIT ?1",
            [limit as i64],
        )
    }

    /// Due rows whose ratchet dependencies have no older pending owner. A
    /// migrated legacy row remains a finite global barrier, but a backed-off
    /// normal row blocks only its own conversation/device legs.
    pub fn due_outbound_prefix(&self, now_ms: i64, limit: usize) -> Result<Vec<PendingOutbound>> {
        self.query_pending_outbound(
            "SELECT o.outbox_id, o.record_json, o.shard_path, o.created_ms,
                    o.next_attempt_ms, COALESCE(o.author_key, ''), o.key_enc,
                    o.rln_first_unit, o.rln_weight, o.rln_root, o.last_error,
                    o.identity_id
             FROM outbound o
             WHERE o.next_attempt_ms <= ?1
               AND NOT EXISTS (
                   SELECT 1 FROM outbound_dependency legacy
                   WHERE legacy.dep_key='legacy-global'
                     AND legacy.outbox_id < o.outbox_id)
               AND NOT EXISTS (
                   SELECT 1
                   FROM outbound_dependency mine
                   JOIN outbound_dependency older
                     ON older.dep_key=mine.dep_key
                    AND older.outbox_id < mine.outbox_id
                   WHERE mine.outbox_id=o.outbox_id)
             ORDER BY o.next_attempt_ms ASC, o.outbox_id ASC LIMIT ?2",
            rusqlite::params![now_ms, limit as i64],
        )
    }

    /// Every dependency-ready due row up through `outbox_id`.
    pub fn pending_outbound_through(&self, outbox_id: i64) -> Result<Vec<PendingOutbound>> {
        self.query_pending_outbound(
            "SELECT o.outbox_id, o.record_json, o.shard_path, o.created_ms,
                    o.next_attempt_ms, COALESCE(o.author_key, ''), o.key_enc,
                    o.rln_first_unit, o.rln_weight, o.rln_root, o.last_error,
                    o.identity_id
             FROM outbound o
             WHERE o.outbox_id <= ?1
               AND o.next_attempt_ms <= ?2
               AND NOT EXISTS (
                   SELECT 1 FROM outbound_dependency legacy
                   WHERE legacy.dep_key='legacy-global'
                     AND legacy.outbox_id < o.outbox_id)
               AND NOT EXISTS (
                   SELECT 1
                   FROM outbound_dependency mine
                   JOIN outbound_dependency older
                     ON older.dep_key=mine.dep_key
                    AND older.outbox_id < mine.outbox_id
                   WHERE mine.outbox_id=o.outbox_id)
             ORDER BY o.outbox_id ASC",
            rusqlite::params![outbox_id, epix_core::time::now_ms()],
        )
    }

    pub fn outbound_pending(&self, outbox_id: i64) -> Result<bool> {
        let conn = self.db.conn()?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbound WHERE outbox_id=?1)",
            [outbox_id],
            |row| row.get::<_, i64>(0),
        )
        .map(|exists| exists != 0)
        .map_err(db_err)
    }

    /// Back off a failed append without losing the exact signed record.
    pub fn reschedule_outbound(&self, outbox_id: i64, next_attempt_ms: i64) -> Result<()> {
        self.reschedule_outbound_error(outbox_id, next_attempt_ms, None)
    }

    pub fn reschedule_outbound_error(
        &self,
        outbox_id: i64,
        next_attempt_ms: i64,
        error: Option<&str>,
    ) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute(
            "UPDATE outbound SET next_attempt_ms=?1, last_error=?2 WHERE outbox_id=?3",
            rusqlite::params![next_attempt_ms, error, outbox_id],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Replace only the public representation of a queued logical ciphertext.
    /// Session state, sent-message copy, recovery key, and RLN reservation stay
    /// untouched.
    pub fn replace_outbound_record(
        &self,
        outbox_id: i64,
        record: &Value,
        shard_path: &str,
        recovery: &OutboundRecovery,
    ) -> Result<()> {
        if recovery.rln.is_some() && self.is_outbound_control(outbox_id)? {
            return Err(Error::Db("a ratchet reply cannot spend an RLN allowance".into()));
        }
        let mut conn = self.db.conn()?;
        let record_json = serde_json::to_string(record)?;
        let (author_key, key_enc) = self.enc_text(&recovery.author_private_key);
        let (rln_first_unit, rln_weight, rln_root) = recovery
            .rln
            .as_ref()
            .map(|reservation| {
                (
                    Some(reservation.first_unit as i64),
                    Some(reservation.weight as i64),
                    reservation.root.map(|root| root.to_vec()),
                )
            })
            .unwrap_or((None, None, None));
        let tx = conn.transaction().map_err(db_err)?;
        let old_path = tx
            .query_row(
                "SELECT shard_path FROM outbound WHERE outbox_id=?1",
                [outbox_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| Error::Db(format!("outbox row {outbox_id} disappeared")))?;
        if old_path != shard_path {
            tx.execute(
                "INSERT OR IGNORE INTO outbound_route_cleanup(outbox_id, shard_path)
                 VALUES (?1, ?2)",
                rusqlite::params![outbox_id, old_path],
            )
            .map_err(db_err)?;
            // A repeated route change may return to a path that was previously
            // queued for cleanup. It is current again and must not be removed.
            tx.execute(
                "DELETE FROM outbound_route_cleanup
                 WHERE outbox_id=?1 AND shard_path=?2",
                rusqlite::params![outbox_id, shard_path],
            )
            .map_err(db_err)?;
        }
        let changed = tx
            .execute(
                "UPDATE outbound SET record_json=?1, shard_path=?2,
                    author_key=?3, key_enc=?4, rln_first_unit=?5,
                    rln_weight=?6, rln_root=?7, last_error=NULL
                 WHERE outbox_id=?8",
                rusqlite::params![
                    record_json,
                    shard_path,
                    author_key,
                    key_enc,
                    rln_first_unit,
                    rln_weight,
                    rln_root,
                    outbox_id,
                ],
            )
            .map_err(db_err)?;
        if changed != 1 {
            return Err(Error::Db(format!("outbox row {outbox_id} disappeared")));
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn outbound_route_cleanup(&self, outbox_id: i64) -> Result<Vec<String>> {
        let conn = self.db.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT shard_path FROM outbound_route_cleanup
                 WHERE outbox_id=?1 ORDER BY shard_path",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([outbox_id], |row| row.get::<_, String>(0))
            .map_err(db_err)?;
        rows.map(|row| row.map_err(db_err)).collect()
    }

    /// Queued row count and the oldest row's last error. With an identity,
    /// only that identity's rows (plus pre-v7 rows, which carry no identity).
    pub fn outbox_status(&self, identity_id: Option<i64>) -> Result<(i64, Option<String>)> {
        let conn = self.db.conn()?;
        match identity_id {
            None => conn
                .query_row(
                    "SELECT COUNT(*),
                            (SELECT last_error FROM outbound ORDER BY outbox_id LIMIT 1)
                     FROM outbound",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(db_err),
            Some(identity_id) => conn
                .query_row(
                    "SELECT COUNT(*),
                            (SELECT last_error FROM outbound
                             WHERE identity_id IN (?1, 0) ORDER BY outbox_id LIMIT 1)
                     FROM outbound WHERE identity_id IN (?1, 0)",
                    rusqlite::params![identity_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(db_err),
        }
    }

    /// Persist a route-only descriptor migration for an exact signed record.
    /// The compare on the old path prevents a stale retry from overwriting a
    /// newer migration decision.
    pub fn reroute_outbound(&self, outbox_id: i64, old_path: &str, new_path: &str) -> Result<()> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT OR IGNORE INTO outbound_route_cleanup(outbox_id, shard_path)
             SELECT outbox_id, shard_path FROM outbound
             WHERE outbox_id=?1 AND shard_path=?2",
            rusqlite::params![outbox_id, old_path],
        )
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM outbound_route_cleanup
             WHERE outbox_id=?1 AND shard_path=?2",
            rusqlite::params![outbox_id, new_path],
        )
        .map_err(db_err)?;
        let changed = tx
            .execute(
                "UPDATE outbound SET shard_path=?1
                 WHERE outbox_id=?2 AND shard_path=?3",
                rusqlite::params![new_path, outbox_id, old_path],
            )
            .map_err(db_err)?;
        if changed != 1 {
            return Err(Error::Db(format!(
                "outbox row {outbox_id} changed while rerouting"
            )));
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Remove one outbox row after its exact record was durably merged into the
    /// local pool shard. Repeating the acknowledgement is harmless.
    pub fn ack_outbound(&self, outbox_id: i64) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute("DELETE FROM outbound WHERE outbox_id=?1", [outbox_id])
            .map_err(db_err)?;
        Ok(())
    }

    /// The sessions of one leg, highest-ranked first.
    pub fn sessions_for_leg(
        &self,
        identity_id: i64,
        conv_id: &str,
        peer_ik: &str,
    ) -> Result<Vec<i64>> {
        let conn = self.db.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT session_id FROM session
                 WHERE identity_id=?1 AND conv_id=?2 AND peer_ik=?3
                 ORDER BY hs_ms DESC, initiator_ik DESC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params![identity_id, conv_id, peer_ik], |row| row.get(0))
            .map_err(db_err)?;
        rows.map(|row| row.map_err(db_err)).collect()
    }

    // --- inbound commit (the atomic index write) --------------------------

    /// Commit a decrypted inbound message together with its session/tag updates
    /// in ONE transaction: upsert the thread (+unread), insert the message
    /// (+FTS via triggers), advance the ratchet, consume the matched tag,
    /// register the next lookahead tags, and record the signature as processed.
    /// Returns the new `msg_id`, or `None` if the signature was already indexed
    /// (idempotent replay).
    pub fn commit_inbound(&self, c: &InboundCommit) -> Result<Option<i64>> {
        self.commit_inbound_from(c, None)
    }

    fn commit_inbound_from(&self, c: &InboundCommit, before: Option<&[u8]>) -> Result<Option<i64>> {
        let mut conn = self.db.conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;

        // Idempotency is PER IDENTITY: the same record delivered to a DIFFERENT
        // local identity's slot is a distinct inbox row, not a duplicate.
        let already_processed = tx
            .query_row(
                "SELECT 1 FROM processed WHERE sign_h=? AND identity_id=?",
                rusqlite::params![c.record_id, c.identity_id],
                |_| Ok(()),
            )
            .optional()
            .map_err(db_err)?
            .is_some();
        if already_processed {
            tx.commit().map_err(db_err)?;
            return Ok(None);
        }

        let msg = self.commit_inbound_tx(&tx, c, before)?;
        tx.commit().map_err(db_err)?;
        Ok(msg)
    }

    /// Both mail and controls must still own the matched tag and the
    /// ratchet they opened on. A stale worker must retry on the new state.
    fn check_inbound_session_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        c: &InboundCommit,
        before: &[u8],
    ) -> Result<i64> {
        let id = c.session_id.ok_or_else(|| Error::Db("missing inbound session".into()))?;
        let conv = if c.sent_copy_id.is_some() {
            format!("{}{}", epix_envelope::SENT_COPY_IN, c.conv_id)
        } else {
            c.conv_id.clone()
        };
        let (auth, ik, ratchet, enc) = tx
            .query_row(
                "SELECT s.peer_auth, s.peer_ik, s.ratchet, s.enc
                 FROM session s JOIN expected_tag t USING(session_id)
                 WHERE s.session_id=?1 AND s.identity_id=?2 AND s.conv_id=?3
                   AND t.tag=?4 AND s.peer_xid IS ?5",
                rusqlite::params![id, c.identity_id, conv, c.consumed_tag, c.peer_xid],
                |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?, r.get::<_, i64>(3)?)),
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| Error::Db("stale or mismatched inbound session".into()))?;
        if c.new_session.is_some() || self.dec_blob(&ratchet, enc)? != before {
            return Err(Error::Db("inbound session advanced after it was opened".into()));
        }
        reject_revoked_peer(tx, c.peer_xid.as_deref(), auth.as_deref(), &ik)?;
        Ok(id)
    }

    fn commit_inbound_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        c: &InboundCommit,
        before: Option<&[u8]>,
    ) -> Result<Option<i64>> {
        if local_identity_revoked(tx, c.identity_id)? {
            // A revoked local slot is a permanent discard, not a retriable DB
            // failure. Record it atomically for this identity only, without
            // advancing the session ratchet, so another active local slot in the
            // same count-hiding record can still index.
            tx.execute(
                "INSERT OR IGNORE INTO processed (sign_h, identity_id) VALUES (?1, ?2)",
                rusqlite::params![c.record_id, c.identity_id],
            )
            .map_err(db_err)?;
            return Ok(None);
        }
        let session_id = if let Some(before) = before {
            self.check_inbound_session_tx(tx, c, before)?
        } else if let Some(session_id) = c.session_id {
            let peer = tx
                .query_row(
                    "SELECT peer_xid, peer_auth, peer_ik FROM session WHERE session_id=?1",
                    [session_id],
                    |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    },
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| Error::Db(format!("inbound session {session_id} disappeared")))?;
            reject_revoked_peer(tx, peer.0.as_deref(), peer.1.as_deref(), &peer.2)?;
            session_id
        } else {
            let session = c.new_session.as_ref().ok_or_else(|| {
                Error::Db("first-contact inbound commit is missing its staged session".into())
            })?;
            let original_conv = if c.sent_copy_id.is_some() {
                session.conv_id.strip_prefix(epix_envelope::store::SENT_COPY_IN)
            } else {
                Some(session.conv_id.as_str())
            };
            if original_conv != Some(c.conv_id.as_str()) {
                return Err(Error::Db(
                    "first-contact session does not match its inbound message".into(),
                ));
            }
            reject_revoked_peer(
                tx,
                session.peer_xid.as_deref(),
                session.peer_auth.as_deref(),
                &session.peer_ik,
            )?;
            // Every authentic opener that was not accepted before makes a
            // session, also on a leg that already has one: both sides may
            // open at once, and a device that lost its state opens again.
            // The consumed-opener set keeps one opener from doing it twice.
            let (ratchet_stored, enc) = self.enc_blob(&session.ratchet);
            Self::insert_session_tx(
                tx,
                c.identity_id,
                &session.conv_id,
                session.peer_xid.as_deref(),
                &session.peer_ik,
                session.peer_auth.as_deref(),
                ratchet_stored,
                enc,
                session.established_ms,
                &session.facts,
                &session.recv_tags,
            )?
        };

        let msg_id = self.insert_received_message_tx(tx, c)?;
        self.advance_inbound_tx(tx, c, session_id, epix_envelope::MAX_CONTROL_HOPS)?;
        Ok(msg_id)
    }

    /// Shared by ordinary mail and authenticated ratchet-only steps.
    fn advance_inbound_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        c: &InboundCommit,
        session_id: i64,
        remaining: u8,
    ) -> Result<()> {
        let (ratchet_stored, renc) = self.enc_blob(&c.ratchet_after);
        tx.execute(
            "UPDATE session SET ratchet=?1, enc=?2, peer_xid=COALESCE(peer_xid, ?3),
                    last_recv_ms=MAX(last_recv_ms,?5),
                    usable=CASE WHEN ?6 THEN 1 ELSE usable END,
                    settled_ms=CASE WHEN ?6 THEN COALESCE(settled_ms, ?5) ELSE settled_ms END
             WHERE session_id=?4",
            rusqlite::params![
                ratchet_stored,
                renc,
                c.peer_xid,
                session_id,
                c.received_ms,
                c.peer_holds_session,
            ],
        )
        .map_err(db_err)?;

        if !c.new_tags.is_empty() {
            Self::replace_expected_tags(tx, session_id, &c.new_tags)?;
        } else if c.session_id.is_some() {
            tx.execute(
                "DELETE FROM expected_tag WHERE session_id=?1 AND tag=?2",
                rusqlite::params![session_id, c.consumed_tag],
            )
            .map_err(db_err)?;
        }

        tx.execute(
            "INSERT OR IGNORE INTO processed (sign_h, identity_id) VALUES (?1, ?2)",
            rusqlite::params![c.record_id, c.identity_id],
        )
        .map_err(db_err)?;

        control::received(tx, session_id, c.received_ms, remaining)
    }

    fn insert_received_message_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        c: &InboundCommit,
    ) -> Result<Option<i64>> {
        let sent_copy = c.sent_copy_id.is_some();
        if let Some(source_id) = &c.sent_copy_id {
            if conversation_in_other_app(tx, c.identity_id, &c.conv_id, MAIL_APP)?
            {
                return Ok(None);
            }
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM msg WHERE identity_id=?1 AND dir='out' AND source_id=?2)",
                rusqlite::params![c.identity_id, source_id],
                |row| row.get(0),
            ).map_err(db_err)?;
            if exists {
                // A separately sealed retry still owns a ratchet advance. Skip
                // just the logical row and continue its caller's transaction.
                return Ok(None);
            }
        }
        let members_json = if c.members.is_empty() {
            None
        } else {
            serde_json::to_string(&c.members).ok()
        };
        let (subject_stored, body_stored, snippet_stored, enc) =
            self.seal_content(&c.subject, &c.body);
        let thread_id = upsert_thread_tx(
            tx,
            c.identity_id,
            &c.conv_id,
            if sent_copy {
                None
            } else {
                c.peer_xid.as_deref()
            },
            members_json.as_deref(),
            &subject_stored,
            &snippet_stored,
            enc,
            c.sent_ms,
            i64::from(!sent_copy),
            /*incr_count=*/ 1,
            MAIL_APP,
            sent_copy,
        )?;

        let msg_id: i64 = {
            tx.execute(
                "INSERT INTO msg
                    (identity_id, thread_id, conv_id, dir, sender_xid, subject, body, enc,
                     sent_ms, received_ms, epoch, read, sign_h, source_id)
                 VALUES (?1, ?2, ?3, ?12, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?13, ?11, ?14)",
                rusqlite::params![
                    c.identity_id,
                    thread_id,
                    c.conv_id,
                    c.sender_xid,
                    subject_stored,
                    body_stored,
                    enc,
                    c.sent_ms,
                    c.received_ms,
                    c.epoch,
                    c.record_id,
                    if sent_copy { "out" } else { "in" },
                    sent_copy,
                    c.sent_copy_id,
                ],
            )
            .map_err(db_err)?;
            tx.last_insert_rowid()
        };

        Ok(Some(msg_id))
    }

    /// Insert an OWN sent message (no pool signature; written directly, never
    /// posted encrypted-to-self) and bump its thread.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_sent(
        &self,
        identity_id: i64,
        conv_id: &str,
        peer_xid: Option<&str>,
        members: &[String],
        sender_xid: &str,
        subject: &str,
        body: &str,
        sent_ms: i64,
    ) -> Result<i64> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        let members_json =
            if members.is_empty() { None } else { serde_json::to_string(members).ok() };
        let (subject_stored, body_stored, snippet_stored, enc) = self.seal_content(subject, body);
        let thread_id = upsert_thread_tx(
            &tx, identity_id, conv_id, peer_xid, members_json.as_deref(), &subject_stored,
            &snippet_stored, enc, sent_ms, /*unread=*/ 0, /*count=*/ 1, MAIL_APP, false,
        )?;
        tx.execute(
            "INSERT INTO msg
                (identity_id, thread_id, conv_id, dir, sender_xid, subject, body, enc,
                 sent_ms, received_ms, epoch, read, sign_h)
             VALUES (?1, ?2, ?3, 'out', ?4, ?5, ?6, ?7, ?8, ?8, 0, 1, NULL)",
            rusqlite::params![
                identity_id, thread_id, conv_id, sender_xid, subject_stored, body_stored, enc, sent_ms
            ],
        )
        .map_err(db_err)?;
        let msg_id = tx.last_insert_rowid();
        tx.commit().map_err(db_err)?;
        Ok(msg_id)
    }

    /// Insert one already-decrypted message that came from no pool record,
    /// idempotently. `dedup_h` is a stable 16-byte key for the source message;
    /// it is stored in the `sign_h` column, which is `UNIQUE`. The message is
    /// stored as already read (no unread bump). Returns `true` if a new row
    /// landed, `false` if it was already present.
    ///
    /// Earlier releases imported old `messages.json` mailboxes through this.
    /// Nothing imports them any more (mail already imported stays); tests use
    /// it to place a received message.
    #[allow(clippy::too_many_arguments)]
    pub fn import_legacy(
        &self,
        identity_id: i64,
        conv_id: &str,
        sender_xid: &str,
        is_out: bool,
        members: &[String],
        subject: &str,
        body: &str,
        sent_ms: i64,
        dedup_h: &[u8],
    ) -> Result<bool> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        // Idempotency is PER IDENTITY (matching `UNIQUE(sign_h, identity_id)` and
        // `commit_inbound`): the same source message legitimately imports once per
        // local identity, so scoping the dedup to this identity avoids silently
        // dropping a second identity's own copy.
        let dup: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM msg WHERE sign_h=?1 AND identity_id=?2",
                rusqlite::params![dedup_h, identity_id],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        if dup > 0 {
            return Ok(false);
        }
        let members_json =
            if members.is_empty() { None } else { serde_json::to_string(members).ok() };
        // On a received message the peer is the sender; on a sent one there is
        // no single peer (the thread's members carry the audience).
        let peer_xid = if is_out { None } else { Some(sender_xid) };
        let (subject_stored, body_stored, snippet_stored, enc) = self.seal_content(subject, body);
        let thread_id = upsert_thread_tx(
            &tx, identity_id, conv_id, peer_xid, members_json.as_deref(), &subject_stored,
            &snippet_stored, enc, sent_ms, /*unread=*/ 0, /*count=*/ 1, MAIL_APP, false,
        )?;
        let dir = if is_out { "out" } else { "in" };
        tx.execute(
            "INSERT INTO msg
                (identity_id, thread_id, conv_id, dir, sender_xid, subject, body, enc,
                 sent_ms, received_ms, epoch, read, sign_h)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, 0, 1, ?10)",
            rusqlite::params![
                identity_id, thread_id, conv_id, dir, sender_xid, subject_stored, body_stored, enc,
                sent_ms, dedup_h
            ],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(true)
    }

    // --- reads ------------------------------------------------------------

    /// Threads for an identity/folder, newest first. `last_dir` is the
    /// direction (`in` / `out`) of the conversation's latest message.
    pub fn threads(
        &self,
        identity_id: i64,
        folder: &str,
        offset: i64,
        limit: i64,
    ) -> Result<Vec<Value>> {
        self.threads_in_app(identity_id, None, folder, offset, limit)
    }

    /// The latest received mail in each unarchived conversation. A reply or
    /// linked-device sent copy can change the thread summary, so take the
    /// sender, time and optional subject from the incoming message itself.
    pub fn received_mail_feed(
        &self,
        identity_id: i64,
        limit: i64,
        include_subject: bool,
    ) -> Result<Vec<Value>> {
        let rows = self.db.query(
            "SELECT t.conv_id, m.sender_xid, m.sent_ms, m.enc,
                    CASE WHEN ?3 THEN m.subject END AS subject
             FROM thread t JOIN msg m ON m.msg_id=(
                 SELECT r.msg_id FROM msg r
                 WHERE r.identity_id=t.identity_id AND r.conv_id=t.conv_id AND r.dir='in'
                 ORDER BY r.sent_ms DESC, r.msg_id DESC LIMIT 1
             )
             WHERE t.identity_id=?1 AND t.app=?2 AND t.archived=0
             ORDER BY m.sent_ms DESC, m.msg_id DESC LIMIT ?4",
            &[
                identity_id.into(),
                MAIL_APP.into(),
                i64::from(include_subject).into(),
                limit.max(0).into(),
            ],
        )?;
        self.decrypt_rows(rows, &["subject"])
    }

    /// Bind an identity-scoped, optionally app-scoped, paged query:
    /// `identity_id`, then the app when the query carries its clause, then
    /// `LIMIT ?` and `OFFSET ?`. `app_clause` is the SQL fragment to splice
    /// where the app restriction goes (empty when `app` is `None`).
    fn app_page_params(
        identity_id: i64,
        app: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Vec<Value> {
        let mut params = vec![Value::from(identity_id)];
        if let Some(app) = app {
            params.push(Value::from(app));
        }
        params.push(Value::from(limit));
        params.push(Value::from(offset));
        params
    }

    fn app_clause(app: Option<&str>, column: &str) -> String {
        if app.is_some() { format!(" AND {column}=?") } else { String::new() }
    }

    pub fn threads_in_app(
        &self,
        identity_id: i64,
        app: Option<&str>,
        folder: &str,
        offset: i64,
        limit: i64,
    ) -> Result<Vec<Value>> {
        let filter = match folder {
            "archived" => "archived=1",
            "starred" => "starred=1 AND archived=0",
            _ => "archived=0",
        };
        let app_filter = Self::app_clause(app, "app");
        let sql = format!(
            "SELECT thread_id, conv_id, peer_xid, members, subject, snippet, last_ms, msg_count,
                    unread, starred, archived, enc, app,
                    (SELECT dir FROM msg m WHERE m.identity_id=thread.identity_id
                        AND m.conv_id=thread.conv_id
                     ORDER BY m.sent_ms DESC, m.msg_id DESC LIMIT 1) AS last_dir
             FROM thread WHERE identity_id=? AND {filter}{app_filter}
             ORDER BY last_ms DESC LIMIT ? OFFSET ?"
        );
        let rows = self.db.query(&sql, &Self::app_page_params(identity_id, app, limit, offset))?;
        self.decrypt_rows(rows, &["subject", "snippet"])
    }

    /// When peers last answered a sweep or backfill of `xite`'s pool (ms), if
    /// ever. A boot uses it to decide how far back to refetch history: a node
    /// away for months must not stop at the configured few weeks.
    pub fn pool_last_sync_ms(&self, xite: &str) -> Result<Option<i64>> {
        let conn = self.db.conn()?;
        conn.query_row("SELECT last_ms FROM pool_sync WHERE xite=?1", [xite], |row| row.get(0))
            .optional()
            .map_err(db_err)
    }

    /// Record that peers answered a sweep or backfill of `xite`'s pool now.
    pub fn set_pool_last_sync_ms(&self, xite: &str, ms: i64) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute(
            "INSERT INTO pool_sync (xite, last_ms) VALUES (?1, ?2)
             ON CONFLICT(xite) DO UPDATE SET last_ms=excluded.last_ms",
            rusqlite::params![xite, ms],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Full-text search over subjects+bodies for an identity, newest first. When
    /// at-rest encryption is on, FTS indexes ciphertext (useless), so search
    /// falls back to a decrypt-then-scan over the identity's messages.
    pub fn search(&self, identity_id: i64, query: &str, limit: i64) -> Result<Vec<Value>> {
        self.search_in_app(identity_id, None, query, limit)
    }

    /// [`Self::search`] restricted to one client app (`None` = every app).
    pub fn search_in_app(
        &self,
        identity_id: i64,
        app: Option<&str>,
        query: &str,
        limit: i64,
    ) -> Result<Vec<Value>> {
        if self.is_encrypted() {
            return self.search_scan(identity_id, app, query, limit);
        }
        let app_filter = if app.is_some() { " AND t.app = ?" } else { "" };
        let sql = format!(
            "SELECT m.msg_id, m.conv_id, m.dir, m.sender_xid, m.subject, m.sent_ms,
                    snippet(msg_fts, 1, '[', ']', '…', 12) AS snippet
             FROM msg_fts f JOIN msg m ON m.msg_id = f.rowid
                  JOIN thread t ON t.thread_id = m.thread_id
             WHERE f.msg_fts MATCH ? AND m.identity_id = ?{app_filter}
             ORDER BY m.sent_ms DESC LIMIT ?"
        );
        let mut params = vec![Value::from(query), Value::from(identity_id)];
        if let Some(app) = app {
            params.push(Value::from(app));
        }
        params.push(Value::from(limit));
        self.db.query(&sql, &params)
    }

    /// Decrypt-then-scan search used when content is sealed at rest. Linear in
    /// the identity's message count; a substring (case-insensitive) match, which
    /// is what the site's own client-side search does anyway.
    fn search_scan(
        &self,
        identity_id: i64,
        app: Option<&str>,
        query: &str,
        limit: i64,
    ) -> Result<Vec<Value>> {
        let app_filter = if app.is_some() { " AND t.app = ?" } else { "" };
        let sql = format!(
            "SELECT m.msg_id, m.conv_id, m.dir, m.sender_xid, m.subject, m.body, m.sent_ms, m.enc
             FROM msg m JOIN thread t ON t.thread_id = m.thread_id
             WHERE m.identity_id=?{app_filter} ORDER BY m.sent_ms DESC"
        );
        let mut params = vec![Value::from(identity_id)];
        if let Some(app) = app {
            params.push(Value::from(app));
        }
        let rows = self.db.query(&sql, &params)?;
        let q = query.to_lowercase();
        let mut out = Vec::new();
        for row in rows {
            let enc = row.get("enc").and_then(|v| v.as_i64()).unwrap_or(0);
            let subject = self.dec_text(
                row.get("subject").and_then(|v| v.as_str()).unwrap_or(""),
                enc,
            )?;
            let body =
                self.dec_text(row.get("body").and_then(|v| v.as_str()).unwrap_or(""), enc)?;
            if subject.to_lowercase().contains(&q) || body.to_lowercase().contains(&q) {
                let snippet: String = body.chars().take(80).collect();
                out.push(serde_json::json!({
                    "msg_id": row.get("msg_id").cloned().unwrap_or(Value::Null),
                    "conv_id": row.get("conv_id").cloned().unwrap_or(Value::Null),
                    "dir": row.get("dir").cloned().unwrap_or(Value::Null),
                    "sender_xid": row.get("sender_xid").cloned().unwrap_or(Value::Null),
                    "subject": subject,
                    "sent_ms": row.get("sent_ms").cloned().unwrap_or(Value::Null),
                    "snippet": snippet,
                }));
                if out.len() >= limit as usize {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Mark a conversation read/unread (per-device state).
    pub fn mark_read(&self, identity_id: i64, conv_id: &str, read: bool) -> Result<()> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        let read_i = if read { 1 } else { 0 };
        tx.execute(
            "UPDATE msg SET read=?1 WHERE identity_id=?2 AND conv_id=?3",
            rusqlite::params![read_i, identity_id, conv_id],
        )
        .map_err(db_err)?;
        tx.execute(
            "UPDATE thread SET unread=?1 WHERE identity_id=?2 AND conv_id=?3",
            rusqlite::params![if read { 0 } else { 1 }, identity_id, conv_id],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)
    }

    /// Set per-device conversation flags (star / archive). A `None` field is
    /// left unchanged. Local index only — the sealed pool records are immutable
    /// and never touched, so this state is per-device by design.
    pub fn set_conv_state(
        &self,
        identity_id: i64,
        conv_id: &str,
        starred: Option<bool>,
        archived: Option<bool>,
    ) -> Result<()> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        if let Some(v) = starred {
            tx.execute(
                "UPDATE thread SET starred=?1 WHERE identity_id=?2 AND conv_id=?3",
                rusqlite::params![v as i64, identity_id, conv_id],
            )
            .map_err(db_err)?;
        }
        if let Some(v) = archived {
            tx.execute(
                "UPDATE thread SET archived=?1 WHERE identity_id=?2 AND conv_id=?3",
                rusqlite::params![v as i64, identity_id, conv_id],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)
    }

    /// Establish the initial cutoff before the first background backfill. Existing
    /// inbox contents must never produce a burst of historical notifications.
    pub fn init_mobile_mail(&self) -> Result<()> {
        self.db.conn()?.execute(
            "INSERT OR IGNORE INTO mobile_mail_cursor SELECT 1, COALESCE(MAX(msg_id),0) FROM msg", [],
        ).map_err(db_err)?;
        Ok(())
    }

    /// Inspect a stable high-water mark without consuming it. An expired
    /// wake or a rejected OS request must leave the unread batch available.
    pub fn mobile_mail_batch(&self) -> Result<(u64, bool)> {
        self.db.conn()?.query_row(
            "SELECT COALESCE(MAX(msg_id),0), EXISTS(
                SELECT 1 FROM msg m
                JOIN identity i ON i.identity_id=m.identity_id
                JOIN thread t ON t.thread_id=m.thread_id
                WHERE m.msg_id > (SELECT through_msg_id FROM mobile_mail_cursor WHERE singleton=1)
                AND m.dir='in' AND m.read=0 AND i.enabled=1
                AND t.app='mail' AND t.archived=0 AND t.unread>0
             ) FROM msg", [], |row| Ok((row.get(0)?, row.get(1)?)),
        ).map_err(db_err)
    }

    /// An older OS callback cannot rewind the cursor or consume mail that
    /// arrived between submitting an alert and receiving its acknowledgement.
    pub fn acknowledge_mobile_mail(&self, through: u64) -> Result<()> {
        self.db.conn()?.execute(
            "INSERT INTO mobile_mail_cursor VALUES(1, MIN(?1, (SELECT COALESCE(MAX(msg_id),0) FROM msg)))
             ON CONFLICT(singleton) DO UPDATE SET through_msg_id=MAX(through_msg_id,excluded.through_msg_id)",
            [through],
        ).map_err(db_err)?;
        Ok(())
    }

    /// Total unread conversations for an identity (drives the badge).
    pub fn unread_count(&self, identity_id: i64) -> Result<i64> {
        self.unread_count_in_app(identity_id, None)
    }

    /// Unread threads for an identity within one client app (`None` = every app).
    pub fn unread_count_in_app(&self, identity_id: i64, app: Option<&str>) -> Result<i64> {
        let conn = self.db.conn()?;
        match app {
            Some(app) => conn.query_row(
                "SELECT COUNT(*) FROM thread WHERE identity_id=? AND app=? AND unread>0 AND archived=0",
                rusqlite::params![identity_id, app],
                |r| r.get::<_, i64>(0),
            ),
            None => conn.query_row(
                "SELECT COUNT(*) FROM thread WHERE identity_id=? AND unread>0 AND archived=0",
                [identity_id],
                |r| r.get::<_, i64>(0),
            ),
        }
        .map_err(db_err)
    }

    /// Unread threads for an identity in every app EXCEPT `apps` (the ones a
    /// dedicated client xite badges itself): what the mail badge counts.
    pub fn unread_count_outside_apps(&self, identity_id: i64, apps: &[String]) -> Result<i64> {
        if apps.is_empty() {
            return self.unread_count_in_app(identity_id, None);
        }
        let placeholders = vec!["?"; apps.len()].join(",");
        let sql = format!(
            "SELECT COUNT(*) AS n FROM thread
             WHERE identity_id=? AND unread>0 AND archived=0 AND app NOT IN ({placeholders})"
        );
        let mut params = vec![Value::from(identity_id)];
        params.extend(apps.iter().map(|a| Value::from(a.as_str())));
        let rows = self.db.query(&sql, &params)?;
        Ok(rows.first().and_then(|r| r.get("n")).and_then(Value::as_i64).unwrap_or(0))
    }

    /// Unread conversations of one account held as several identities (an
    /// xID linked from more than one key on this node, each key with its own
    /// copy of a conversation). A conversation counts once, and only while
    /// every copy is unread and not archived: reading it under any key reads
    /// it. `app` limits the count to one app; otherwise `except_apps` are
    /// left out.
    pub fn unread_conversations(
        &self,
        identity_ids: &[i64],
        app: Option<&str>,
        except_apps: &[String],
    ) -> Result<i64> {
        if identity_ids.is_empty() {
            return Ok(0);
        }
        let mut sql = format!(
            "SELECT COUNT(*) AS n FROM (SELECT conv_id FROM thread WHERE identity_id IN ({})",
            vec!["?"; identity_ids.len()].join(",")
        );
        let mut params: Vec<Value> = identity_ids.iter().map(|id| Value::from(*id)).collect();
        if let Some(app) = app {
            sql.push_str(" AND app=?");
            params.push(Value::from(app));
        } else if !except_apps.is_empty() {
            sql.push_str(&format!(" AND app NOT IN ({})", vec!["?"; except_apps.len()].join(",")));
            params.extend(except_apps.iter().map(|a| Value::from(a.as_str())));
        }
        sql.push_str(" GROUP BY conv_id HAVING MIN(unread>0 AND archived=0)=1)");
        let rows = self.db.query(&sql, &params)?;
        Ok(rows.first().and_then(|r| r.get("n")).and_then(Value::as_i64).unwrap_or(0))
    }

    /// The client app a conversation belongs to, if this identity has the thread.
    pub fn thread_app(&self, identity_id: i64, conv_id: &str) -> Result<Option<String>> {
        let conn = self.db.conn()?;
        conn.query_row(
            "SELECT app FROM thread WHERE identity_id=? AND conv_id=?",
            rusqlite::params![identity_id, conv_id],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(db_err)
    }

    /// Delete a conversation from the LOCAL index only (the sealed pool records
    /// are immutable and untouched).
    pub fn delete_conversation(&self, identity_id: i64, conv_id: &str) -> Result<()> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        // Keeping the ratchet for future mail must not authorize background
        // traffic for a conversation the user just removed.
        tx.execute(
            "DELETE FROM ratchet_control WHERE session_id IN
                (SELECT session_id FROM session WHERE identity_id=?1
                 AND conv_id IN (?2, ?3 || ?2, ?4 || ?2))",
            rusqlite::params![identity_id, conv_id, epix_envelope::SENT_COPY_IN, epix_envelope::SENT_COPY_OUT],
        )
        .map_err(db_err)?;
        for marks in ["unsent", "waiting"] {
            tx.execute(
                &format!(
                    "DELETE FROM {marks} WHERE msg_id IN
                         (SELECT msg_id FROM msg WHERE identity_id=?1 AND conv_id=?2)"
                ),
                rusqlite::params![identity_id, conv_id],
            )
            .map_err(db_err)?;
        }
        tx.execute(
            "DELETE FROM msg WHERE identity_id=?1 AND conv_id=?2",
            rusqlite::params![identity_id, conv_id],
        )
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM thread WHERE identity_id=?1 AND conv_id=?2",
            rusqlite::params![identity_id, conv_id],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }
}

/// Upsert a thread inside a transaction and return its id. `incr_unread` /
/// `incr_count` are added to the running totals; `subject_stored`/`snippet_stored`
/// (already sealed if at-rest encryption is on, with `enc` the flag) are set when
/// the thread is new or this message is newer than the stored `last_ms`. `app`
/// (the client app named inside the sealed body) is fixed by the thread's first
/// message: a conversation never moves between apps.
#[allow(clippy::too_many_arguments)]
fn upsert_thread_tx(
    tx: &rusqlite::Transaction,
    identity_id: i64,
    conv_id: &str,
    peer_xid: Option<&str>,
    members: Option<&str>,
    subject_stored: &str,
    snippet_stored: &str,
    enc: i64,
    sent_ms: i64,
    incr_unread: i64,
    incr_count: i64,
    app: &str,
    keep_newer_members: bool,
) -> Result<i64> {
    tx.execute(
        "INSERT INTO thread
            (identity_id, conv_id, peer_xid, members, subject, snippet, enc, last_ms, msg_count, unread, app)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(identity_id, conv_id) DO UPDATE SET
            peer_xid = COALESCE(thread.peer_xid, excluded.peer_xid),
            members  = CASE WHEN ?12 AND thread.last_ms > excluded.last_ms
                            THEN COALESCE(thread.members, excluded.members)
                            ELSE COALESCE(excluded.members, thread.members) END,
            subject  = CASE WHEN excluded.last_ms >= thread.last_ms THEN excluded.subject ELSE thread.subject END,
            snippet  = CASE WHEN excluded.last_ms >= thread.last_ms THEN excluded.snippet ELSE thread.snippet END,
            enc      = CASE WHEN excluded.last_ms >= thread.last_ms THEN excluded.enc ELSE thread.enc END,
            last_ms  = MAX(thread.last_ms, excluded.last_ms),
            msg_count = thread.msg_count + ?9,
            unread   = thread.unread + ?10",
        rusqlite::params![
            identity_id,
            conv_id,
            peer_xid,
            members,
            subject_stored,
            snippet_stored,
            enc,
            sent_ms,
            incr_count,
            incr_unread,
            app,
            keep_newer_members,
        ],
    )
    .map_err(db_err)?;
    let id: i64 = tx
        .query_row(
            "SELECT thread_id FROM thread WHERE identity_id=? AND conv_id=?",
            rusqlite::params![identity_id, conv_id],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    Ok(id)
}

/// `ChannelDb` is one implementation of the generic [`EnvelopeStore`] — it lets the
/// app-agnostic `epix-envelope` indexer write decrypted messages into this schema.
/// The methods forward to the inherent ones above; the app-specific reads
/// (threads/messages/search/…) are NOT part of the trait and stay inherent.
impl EnvelopeStore for ChannelDb {
    fn is_processed(&self, record_id: &[u8], identity_id: i64) -> Result<bool> {
        ChannelDb::is_processed(self, record_id, identity_id)
    }
    fn mark_processed(&self, record_id: &[u8], identity_id: i64) -> Result<()> {
        ChannelDb::mark_processed(self, record_id, identity_id)
    }
    fn no_first_contact(&self, record_id: &[u8], identity_id: i64) -> Result<bool> {
        ChannelDb::no_first_contact(self, record_id, identity_id)
    }
    fn mark_no_first_contact(&self, record_id: &[u8], identity_id: i64) -> Result<()> {
        ChannelDb::mark_no_first_contact(self, record_id, identity_id)
    }
    fn mark_no_first_contact_many(&self, marks: &[([u8; 16], i64)]) -> Result<()> {
        ChannelDb::mark_no_first_contact_many(self, marks)
    }
    fn session_for_tag(&self, tag: &[u8]) -> Result<Option<SessionMatch>> {
        ChannelDb::session_for_tag(self, tag)
    }
    fn peer_revoked(&self, xid: &str, peer_auth: Option<&str>, peer_ik: &str) -> Result<bool> {
        ChannelDb::is_device_revoked(self, xid, peer_auth, peer_ik)
    }
    fn has_unprocessed_tag(&self, record_id: &[u8], tags: &[[u8; 32]]) -> Result<bool> {
        // One checkout and one indexed query for the usual eight slots.
        // Keep the statement reusable for short batches by padding with NULL.
        let conn = self.db.conn()?;
        let mut probe = conn
            .prepare_cached(
                "SELECT EXISTS(
                   SELECT 1 FROM expected_tag e JOIN session s ON s.session_id=e.session_id
                   WHERE e.tag IN (?2,?3,?4,?5,?6,?7,?8,?9)
                   AND NOT EXISTS (SELECT 1 FROM processed p
                                   WHERE p.sign_h=?1 AND p.identity_id=s.identity_id))",
            )
            .map_err(db_err)?;
        for group in tags.chunks(8) {
            let tag = |i: usize| group.get(i).map(<[u8; 32]>::as_slice);
            let args = rusqlite::params![
                record_id, tag(0), tag(1), tag(2), tag(3), tag(4), tag(5), tag(6), tag(7)
            ];
            if probe.query_row(args, |row| row.get::<_, bool>(0)).map_err(db_err)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn session_ratchet(&self, session_id: i64) -> Result<Vec<u8>> {
        ChannelDb::session_ratchet(self, session_id)
    }
    fn sending_session(
        &self,
        identity_id: i64,
        conv_id: &str,
        peer_ik: &str,
        incarnation: &[u8; 8],
    ) -> Result<Option<i64>> {
        ChannelDb::sending_session(self, identity_id, conv_id, peer_ik, incarnation)
    }
    fn commit_outbound(&self, commit: &OutboundCommit) -> Result<(i64, i64)> {
        ChannelDb::commit_outbound(self, commit)
    }
    fn commit_outbound_batch(&self, commits: &[OutboundCommit]) -> Result<Vec<(i64, i64)>> {
        ChannelDb::commit_outbound_batch(self, commits)
    }
    fn commit_inbound(&self, c: &InboundCommit) -> Result<Option<i64>> {
        ChannelDb::commit_inbound(self, c)
    }
    fn commit_inbound_checked(&self, c: &InboundCommit, before: &[u8]) -> Result<Option<i64>> {
        self.commit_inbound_from(c, Some(before))
    }
    fn commit_control(&self, c: &InboundCommit, before: &[u8], remaining: u8) -> Result<bool> {
        self.commit_inbound_control(c, before, remaining)
    }
    fn stage_pending<L: epix_envelope::OpenerLedger + ?Sized>(
        &self,
        ledger: &L,
        tag: &[u8; 32],
        c: &InboundCommit,
    ) -> Result<()> {
        self.stage_pending_opener(ledger, tag, c)
    }
    fn pending_opener_tags(&self, now_ms: i64) -> Result<Vec<[u8; 32]>> {
        self.list_pending_opener_tags(now_ms)
    }
    fn pending_opener(&self, tag: &[u8; 32]) -> Result<Option<InboundCommit>> {
        self.read_pending_opener(tag)
    }
    fn settle_pending(&self, tag: &[u8; 32], c: Option<&InboundCommit>) -> Result<Option<i64>> {
        self.settle_pending_opener(tag, c)
    }
    fn unread_count(&self, identity_id: i64) -> Result<i64> {
        ChannelDb::unread_count(self, identity_id)
    }
}

/// Files as released nodes leave them, for the tests of the cutover.
#[cfg(test)]
pub(crate) mod fixtures {
    /// Every table, index and trigger of a file a v0.7.0 node leaves, as
    /// read from such a file. The cutover runs over these definitions on
    /// every node that is upgraded, not over today's.
    const RELEASED_SCHEMA: &str = include_str!("fixtures/released_v0_7_0.sqlite-schema");

    /// A file as a released node leaves it: schema 8, one identity, a thread
    /// with two own messages, sessions to two peer devices and to a sibling
    /// device, and three queued records.
    pub(crate) fn released_file(path: &std::path::Path) {
        let raw = epix_db::Database::open(path).unwrap();
        raw.execute_batch(RELEASED_SCHEMA).unwrap();
        raw.execute_batch(
            "
             INSERT INTO identity (identity_id, xid, auth_address, derive_index)
                 VALUES (1, 'me.epix', 'epix1me', 0);
             INSERT INTO thread (thread_id, identity_id, conv_id, subject, last_ms)
                 VALUES (1, 1, 'c1', 's', 20);
             INSERT INTO msg (msg_id, identity_id, thread_id, conv_id, dir, sender_xid, subject,
                              body, sent_ms)
                 VALUES (1, 1, 1, 'c1', 'out', 'me.epix', 's', 'older', 10),
                        (2, 1, 1, 'c1', 'out', 'me.epix', 's', 'newer', 20),
                        (3, 1, 1, 'c1', 'out', 'me.epix', 's', 'after the row', 40);
             INSERT INTO session (session_id, identity_id, conv_id, peer_xid, peer_ik, role,
                                  ratchet, established_ms)
                 VALUES (1, 1, 'c1', 'bob.epix', 'bob-phone', 'init', x'01', 1),
                        (2, 1, 'c1', 'carol.epix', 'carol-laptop', 'init', x'02', 1),
                        (3, 1, 'mail-copy-out:c1', 'me.epix', 'my-phone', 'init', x'03', 1);
             INSERT INTO expected_tag (tag, session_id, n) VALUES (x'AA', 1, 0);
             -- A record for bob and carol that never left the node.
             INSERT INTO outbound (outbox_id, identity_id, record_json, shard_path, created_ms,
                                   next_attempt_ms)
                 VALUES (1, 1, '{\"sign\":\"one\"}', 'pool/w0/00.json', 30, 30);
             INSERT INTO outbound_dependency (outbox_id, dep_key) VALUES
                 (1, '[\"conversation\",1,\"c1\"]'),
                 (1, '[\"leg\",1,\"c1\",\"bob-phone\"]'),
                 (1, '[\"leg\",1,\"c1\",\"carol-laptop\"]');
             -- A record that only carries a copy for this identity's own phone.
             INSERT INTO outbound (outbox_id, identity_id, record_json, shard_path, created_ms,
                                   next_attempt_ms)
                 VALUES (2, 1, '{\"sign\":\"two\"}', 'pool/w0/01.json', 30, 30);
             INSERT INTO outbound_dependency (outbox_id, dep_key) VALUES
                 (2, '[\"conversation\",1,\"c1\"]'),
                 (2, '[\"leg\",1,\"mail-copy-out:c1\",\"my-phone\"]');
             -- A record written before dependency keys existed.
             INSERT INTO outbound (outbox_id, identity_id, record_json, shard_path, created_ms,
                                   next_attempt_ms)
                 VALUES (3, 1, '{\"sign\":\"three\"}', 'pool/w0/02.json', 5, 5);
             INSERT INTO mail_sync_cursor VALUES (1, 'me.epix', 'my-phone', 2);
             INSERT INTO mail_sync_staged VALUES (2, 'my-phone');
             PRAGMA user_version = 8;",
        )
        .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_sqlite_replacement_starts_a_new_incarnation_only_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("channel.db");
        let identities = crate::IdentityDb::memory().unwrap();
        let id = identities
            .upsert_identity("alice.epix", "epix1alice", 0, None)
            .unwrap();
        let open = || ChannelDb::open_tracked(&path, None, &identities, "chat", 1).unwrap();
        assert!(!open().1);
        let inst = [1u8; 16];
        identities.set_inst(id, &inst).unwrap();
        std::fs::remove_file(&path).unwrap();
        // Recreate just the SQLite header, as an old pool worker could do.
        drop(Database::open(&path).unwrap());
        assert!(path.metadata().unwrap().len() > 0);
        assert!(open().1);
        let next = identities.inst(id).unwrap().unwrap();
        assert_ne!(inst, next);
        assert!(!open().1);
        assert_eq!(identities.inst(id).unwrap(), Some(next));
    }

    #[test]
    fn a_lost_identity_file_takes_back_the_ids_the_channel_file_uses() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("channel.db");
        let identities = crate::IdentityDb::memory().unwrap();
        let (db, _) = ChannelDb::open_tracked(&path, None, &identities, "chat", 1).unwrap();
        let mut ids = Vec::new();
        for (xid, auth) in [("alice.epix", "epix1alice"), ("bob.epix", "epix1bob")] {
            let bundle = Some(r#"{"v":5}"#);
            let id = identities.upsert_identity(xid, auth, 0, bundle).unwrap();
            db.mirror_identity(id, xid, auth, auth == "epix1alice").unwrap();
            ids.push(id);
        }
        drop(db);

        // The identity file is gone and the channel file is not. Its rows
        // still refer to the two ids.
        let identities = crate::IdentityDb::memory().unwrap();
        let (db, lost) = ChannelDb::open_tracked(&path, None, &identities, "chat", 2).unwrap();
        assert!(!lost);
        // The node asks for the second identity first.
        let bob = identities.identity_by_auth("epix1bob").unwrap().unwrap();
        assert_eq!(bob.identity_id, ids[1]);
        db.mirror_identity(bob.identity_id, "bob.epix", "epix1bob", bob.enabled)
            .unwrap();
        let alice = identities.identity_by_auth("epix1alice").unwrap().unwrap();
        assert_eq!(alice.identity_id, ids[0]);
        // The keys went with the file, so each identity sets up again.
        assert_eq!((alice.enabled, alice.setup.state.as_str()), (true, "keys"));
        assert_eq!((bob.enabled, bob.setup.state.as_str()), (false, "off"));
        assert!(alice.bundle_json.is_none() && bob.bundle_json.is_none());
        // An identity the file already has is left as it is.
        identities
            .set_identity_bundle(alice.identity_id, Some(r#"{"v":5}"#))
            .unwrap();
        drop(db);
        ChannelDb::open_tracked(&path, None, &identities, "chat", 3).unwrap();
        let alice = identities.identity_by_auth("epix1alice").unwrap().unwrap();
        assert!(alice.bundle_json.is_some());
    }

    /// A session as these tests make one: in one call, with a role.
    struct NewSession<'a> {
        identity_id: i64,
        conv_id: &'a str,
        peer_xid: Option<&'a str>,
        peer_ik: &'a str,
        peer_auth: Option<&'a str>,
        role: &'a str,
        ratchet: &'a [u8],
        established_ms: i64,
        recv_tags: &'a [(u32, Vec<u8>)],
    }

    fn facts(initiator: bool) -> SessionFacts {
        SessionFacts {
            initiator,
            hs_ms: 1,
            initiator_ik: [7u8; 32],
            peer_incarnation: [0u8; 8],
        }
    }

    impl ChannelDb {
        fn create_session(&self, s: NewSession<'_>) -> Result<i64> {
            let mut conn = self.db.conn()?;
            let tx = conn.transaction().map_err(db_err)?;
            let (ratchet, enc) = self.enc_blob(s.ratchet);
            let id = Self::insert_session_tx(
                &tx,
                s.identity_id,
                s.conv_id,
                s.peer_xid,
                s.peer_ik,
                s.peer_auth,
                ratchet,
                enc,
                s.established_ms,
                &facts(s.role == "init"),
                s.recv_tags,
            )?;
            tx.commit().map_err(db_err)?;
            Ok(id)
        }

        fn update_session_ratchet(&self, session_id: i64, ratchet: &[u8]) -> Result<()> {
            let conn = self.db.conn()?;
            let (ratchet, enc) = self.enc_blob(ratchet);
            conn.execute(
                "UPDATE session SET ratchet=?1, enc=?2 WHERE session_id=?3",
                rusqlite::params![ratchet, enc, session_id],
            )
            .map_err(db_err)?;
            Ok(())
        }

        fn session_id_for_leg(
            &self,
            identity_id: i64,
            conv_id: &str,
            peer_ik: &str,
        ) -> Result<Option<i64>> {
            Ok(self
                .sessions_for_leg(identity_id, conv_id, peer_ik)?
                .into_iter()
                .next())
        }
    }

    fn db() -> ChannelDb {
        ChannelDb::memory().unwrap()
    }

    fn recovery() -> OutboundRecovery {
        OutboundRecovery {
            author_private_key: epix_crypt::new_seed(),
            rln: None,
        }
    }

    /// The Sent view lists the identity's own outbound messages, newest first,
    /// with the thread's members, and honours the app scope.
    #[test]
    fn sent_messages_list_my_outbound_rows_newest_first() {
        let d = db();
        let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let other = d.upsert_identity("z.epix", "epix1z", 0, None).unwrap();
        let members = vec!["a.epix".to_string(), "b.epix".to_string()];
        d.insert_sent(idn, "cv1", Some("b.epix"), &members, "a.epix", "first", "body1", 10).unwrap();
        d.insert_sent(idn, "cv1", Some("b.epix"), &members, "a.epix", "second", "body2", 20).unwrap();
        d.insert_sent(idn, "cv2", Some("c.epix"), &[], "a.epix", "to c", "body3", 15).unwrap();
        d.insert_sent(other, "cvz", Some("b.epix"), &[], "z.epix", "not mine", "x", 30).unwrap();

        let rows = d.sent_messages_in_app(idn, None, 0, 10).unwrap();
        let subjects: Vec<&str> = rows.iter().map(|r| r["subject"].as_str().unwrap()).collect();
        assert_eq!(subjects, ["second", "to c", "first"]);
        assert_eq!(rows[0]["conv_id"], "cv1");
        assert_eq!(rows[0]["peer_xid"], "b.epix");
        assert_eq!(rows[0]["body"], "body2");
        assert!(rows[0]["members"].as_str().unwrap().contains("b.epix"));
        assert_eq!(rows[1]["peer_xid"], "c.epix");

        assert_eq!(d.sent_messages_in_app(idn, Some("mail"), 0, 10).unwrap().len(), 3);
        assert!(d.sent_messages_in_app(idn, Some("talk"), 0, 10).unwrap().is_empty());
        assert_eq!(d.sent_messages_in_app(idn, None, 1, 1).unwrap()[0]["subject"], "to c");
    }

    #[test]
    fn mobile_alerts_are_once_per_batch_of_incoming_unread_mail() {
        let d = db();
        let id = d.upsert_identity("alice", "test", 0, None).unwrap();
        let add = |app: &str, dir: &str, read: i64, archived: i64| {
            let conn = d.db.conn().unwrap();
            conn.execute(
                "INSERT INTO thread(identity_id, conv_id, app, unread, archived)
                 VALUES (?1, hex(randomblob(8)), ?2,1,?3)", rusqlite::params![id, app, archived],
            ).unwrap();
            conn.execute(
                "INSERT INTO msg(identity_id,thread_id,conv_id,dir,read)
                 SELECT identity_id,thread_id,conv_id,?1,?2 FROM thread WHERE thread_id=last_insert_rowid()",
                rusqlite::params![dir, read],
            ).unwrap();
        };
        add("mail", "in", 0, 0);
        d.init_mobile_mail().unwrap();
        add("mail", "out", 0, 0);
        add("chat", "in", 0, 0);
        add("mail", "in", 1, 0);
        add("mail", "in", 0, 1);
        let (through, new) = d.mobile_mail_batch().unwrap();
        assert!(!new);
        d.acknowledge_mobile_mail(through).unwrap();
        d.set_identity_enabled(id, false).unwrap();
        add("mail", "in", 0, 0);
        let (through, new) = d.mobile_mail_batch().unwrap();
        assert!(!new);
        d.acknowledge_mobile_mail(through).unwrap();
        d.set_identity_enabled(id, true).unwrap();
        add("mail", "in", 0, 0);
        add("mail", "in", 0, 0);
        d.init_mobile_mail().unwrap();
        let first = d.mobile_mail_batch().unwrap();
        assert!(first.1);
        assert_eq!(d.mobile_mail_batch().unwrap(), first, "unacknowledged retry");
        add("mail", "in", 0, 0);
        d.acknowledge_mobile_mail(first.0).unwrap();
        let second = d.mobile_mail_batch().unwrap();
        assert!(second.1 && second.0 > first.0);
        d.acknowledge_mobile_mail(second.0).unwrap();
        d.acknowledge_mobile_mail(first.0).unwrap();
        assert!(!d.mobile_mail_batch().unwrap().1);
    }

    #[test]
    fn pool_last_sync_is_persisted_per_xite() {
        let d = db();
        assert_eq!(d.pool_last_sync_ms("epix1hub").unwrap(), None);
        d.set_pool_last_sync_ms("epix1hub", 1_000).unwrap();
        d.set_pool_last_sync_ms("epix1legacy", 5).unwrap();
        assert_eq!(d.pool_last_sync_ms("epix1hub").unwrap(), Some(1_000));
        d.set_pool_last_sync_ms("epix1hub", 2_000).unwrap();
        assert_eq!(d.pool_last_sync_ms("epix1hub").unwrap(), Some(2_000));
        assert_eq!(d.pool_last_sync_ms("epix1legacy").unwrap(), Some(5));
    }

    #[test]
    fn identity_upsert_is_idempotent() {
        let d = db();
        let a = d.upsert_identity("mud.epix", "epix1mud", 0, Some("{\"ik\":\"x\"}")).unwrap();
        let b = d.upsert_identity("mud.epix", "epix1mud", 0, Some("{\"ik\":\"y\"}")).unwrap();
        assert_eq!(a, b, "same (auth,index) -> same identity row");
        assert_eq!(d.identities().unwrap().len(), 1);
        // different derive_index -> new identity
        let c = d.upsert_identity("mud.epix", "epix1mud", 1, None).unwrap();
        assert_ne!(a, c);
    }

    #[test]
    fn processed_set_roundtrips() {
        let d = db();
        let h = vec![1u8; 16];
        // Per-identity: processed for id 1 does NOT imply processed for id 2.
        assert!(!d.is_processed(&h, 1).unwrap());
        d.mark_processed(&h, 1).unwrap();
        assert!(d.is_processed(&h, 1).unwrap());
        assert!(!d.is_processed(&h, 2).unwrap(), "processed is keyed per identity");
        d.mark_processed(&h, 1).unwrap(); // idempotent
    }

    #[test]
    fn tag_probe_checks_each_session_owner_including_partial_batches() {
        let d = db();
        let first = d.upsert_identity("first.epix", "one", 0, None).unwrap();
        let second = d.upsert_identity("second.epix", "two", 0, None).unwrap();
        for (identity_id, tag) in [(first, 1u8), (second, 2)] {
            d.create_session(NewSession {
                identity_id,
                conv_id: "thread",
                peer_xid: None,
                peer_ik: "peer",
                peer_auth: None,
                role: "resp",
                ratchet: b"state",
                established_ms: 1000,
                recv_tags: &[(0, vec![tag; 32])],
            })
            .unwrap();
        }
        let record = [7; 16];
        let mut tags = [[0; 32]; 9];
        assert!(!d.has_unprocessed_tag(&record, &tags).unwrap());
        tags[7] = [1; 32];
        assert!(d.has_unprocessed_tag(&record, &tags).unwrap());
        d.mark_processed(&record, first).unwrap();
        assert!(!d.has_unprocessed_tag(&record, &tags).unwrap());
        tags[8] = [2; 32];
        assert!(d.has_unprocessed_tag(&record, &tags).unwrap());
        d.mark_processed(&record, second).unwrap();
        assert!(!d.has_unprocessed_tag(&record, &tags).unwrap());
        assert!(d.has_unprocessed_tag(&[8; 16], &tags[8..]).unwrap());
    }

    #[test]
    fn inbound_commit_is_atomic_and_idempotent() {
        let d = db();
        let idn = d.upsert_identity("mud.epix", "epix1mud", 0, None).unwrap();
        let sid = d
            .create_session(NewSession {
                identity_id: idn,
                conv_id: "cafe00",
                peer_xid: Some("dice.epix"),
                peer_ik: "ik-dice",
                peer_auth: None,
                role: "resp",
                ratchet: b"ratchet-v0",
                established_ms: 1000,
                recv_tags: &[],
            })
            .unwrap();

        let c = InboundCommit {
            sent_copy_id: None,
            identity_id: idn,
            session_id: Some(sid),
            new_session: None,
            conv_id: "cafe00".into(),
            peer_xid: Some("dice.epix".into()),
            sender_xid: Some("dice.epix".into()),
            members: vec![],
            subject: "hello".into(),
            body: "secret body ZXQ1".into(),
            sent_ms: 2000,
            received_ms: 2100,
            epoch: 20678,
            record_id: vec![9u8; 16],
            ratchet_after: b"ratchet-v1".to_vec(),
            consumed_tag: vec![],
            new_tags: vec![(1, vec![7u8; 32])],
            peer_holds_session: false,
        };
        let m1 = d.commit_inbound(&c).unwrap();
        assert!(m1.is_some());
        // replay is a no-op (same sign_h)
        let m2 = d.commit_inbound(&c).unwrap();
        assert!(m2.is_none());

        // thread shows one unread, ratchet advanced, tag registered.
        let threads = d.threads(idn, "all", 0, 10).unwrap();
        assert_eq!(threads.len(), 1);
        assert_eq!(threads[0]["unread"].as_i64(), Some(1));
        assert_eq!(threads[0]["msg_count"].as_i64(), Some(1));
        assert_eq!(d.session_ratchet(sid).unwrap(), b"ratchet-v1");
        let sm = d.session_for_tag(&vec![7u8; 32]).unwrap().unwrap();
        assert_eq!(sm.session_id, sid);
        assert_eq!(sm.n, 1);
        assert_eq!(d.unread_count(idn).unwrap(), 1);
    }

    #[test]
    fn fts_search_finds_body_terms() {
        let d = db();
        let idn = d.upsert_identity("mud.epix", "epix1mud", 0, None).unwrap();
        d.insert_sent(idn, "c1", Some("dice.epix"), &[], "mud.epix", "Dinner", "pizza at eight", 5000)
            .unwrap();
        d.insert_sent(idn, "c2", Some("dice.epix"), &[], "mud.epix", "Work", "ship the release", 6000)
            .unwrap();
        let hits = d.search(idn, "pizza", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["conv_id"].as_str(), Some("c1"));
        let hits2 = d.search(idn, "release", 10).unwrap();
        assert_eq!(hits2.len(), 1);
        assert_eq!(hits2[0]["conv_id"].as_str(), Some("c2"));
    }

    #[test]
    fn mark_read_clears_unread_and_delete_removes_thread() {
        let d = db();
        let idn = d.upsert_identity("mud.epix", "epix1mud", 0, None).unwrap();
        let sid = d
            .create_session(NewSession {
                identity_id: idn,
                conv_id: "cx",
                peer_xid: Some("p.epix"),
                peer_ik: "ik-p",
                peer_auth: None,
                role: "resp",
                ratchet: b"r",
                established_ms: 1,
                recv_tags: &[],
            })
            .unwrap();
        d.commit_inbound(&InboundCommit {
            sent_copy_id: None,
            identity_id: idn,
            session_id: Some(sid),
            new_session: None,
            conv_id: "cx".into(),
            peer_xid: Some("p.epix".into()),
            sender_xid: Some("p.epix".into()),
            members: vec![],
            subject: "s".into(),
            body: "b".into(),
            sent_ms: 10,
            received_ms: 11,
            epoch: 1,
            record_id: vec![3u8; 16],
            ratchet_after: b"r2".to_vec(),
            consumed_tag: vec![],
            new_tags: vec![],
            peer_holds_session: false,
        })
        .unwrap();
        assert_eq!(d.unread_count(idn).unwrap(), 1);
        d.mark_read(idn, "cx", true).unwrap();
        assert_eq!(d.unread_count(idn).unwrap(), 0);
        d.delete_conversation(idn, "cx").unwrap();
        assert!(d.threads(idn, "all", 0, 10).unwrap().is_empty());
        assert!(d.messages(idn, "cx").unwrap().is_empty());
    }

    #[test]
    fn read_and_conversation_flag_updates_roll_back_as_units() {
        let d = db();
        let idn = d.upsert_identity("mud.epix", "epix1mud", 0, None).unwrap();
        d.insert_sent(idn, "tx", None, &[], "mud.epix", "s", "b", 1)
            .unwrap();
        d.database()
            .execute_batch(
                "UPDATE msg SET read=0 WHERE conv_id='tx';
                 UPDATE thread SET unread=1 WHERE conv_id='tx';
                 CREATE TRIGGER fail_thread_read BEFORE UPDATE OF unread ON thread
                 BEGIN SELECT RAISE(FAIL, 'injected thread failure'); END;",
            )
            .unwrap();
        assert!(d.mark_read(idn, "tx", true).is_err());
        {
            let conn = d.database().conn().unwrap();
            let read: i64 = conn
                .query_row("SELECT read FROM msg WHERE conv_id='tx'", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(read, 0, "the earlier message update rolled back");
        }
        d.database()
            .execute_batch(
                "DROP TRIGGER fail_thread_read;
                 CREATE TRIGGER fail_archive BEFORE UPDATE OF archived ON thread
                 WHEN new.archived=1
                 BEGIN SELECT RAISE(FAIL, 'injected archive failure'); END;",
            )
            .unwrap();
        assert!(d.set_conv_state(idn, "tx", Some(true), Some(true)).is_err());
        let conn = d.database().conn().unwrap();
        let (starred, archived): (i64, i64) = conn
            .query_row(
                "SELECT starred, archived FROM thread WHERE conv_id='tx'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((starred, archived), (0, 0));
    }

    #[test]
    fn set_conv_state_persists_star_and_archive_into_folders() {
        let d = db();
        let idn = d.upsert_identity("mud.epix", "epix1mud", 0, None).unwrap();
        let sid = d
            .create_session(NewSession {
                identity_id: idn,
                conv_id: "cs",
                peer_xid: Some("p.epix"),
                peer_ik: "ik-p",
                peer_auth: None,
                role: "resp",
                ratchet: b"r",
                established_ms: 1,
                recv_tags: &[],
            })
            .unwrap();
        d.commit_inbound(&InboundCommit {
            sent_copy_id: None,
            identity_id: idn,
            session_id: Some(sid),
            new_session: None,
            conv_id: "cs".into(),
            peer_xid: Some("p.epix".into()),
            sender_xid: Some("p.epix".into()),
            members: vec![],
            subject: "s".into(),
            body: "b".into(),
            sent_ms: 10,
            received_ms: 11,
            epoch: 1,
            record_id: vec![7u8; 16],
            ratchet_after: b"r2".to_vec(),
            consumed_tag: vec![],
            new_tags: vec![],
            peer_holds_session: false,
        })
        .unwrap();
        // Starts in the default (non-archived) folder, not starred/archived.
        assert_eq!(d.threads(idn, "all", 0, 10).unwrap().len(), 1);
        assert!(d.threads(idn, "starred", 0, 10).unwrap().is_empty());

        // Star it: shows in the starred folder, still in "all".
        d.set_conv_state(idn, "cs", Some(true), None).unwrap();
        assert_eq!(d.threads(idn, "starred", 0, 10).unwrap().len(), 1);
        assert_eq!(d.threads(idn, "all", 0, 10).unwrap().len(), 1);

        // Archive it: leaves "all", enters "archived", drops out of "starred"
        // (starred filter excludes archived).
        d.set_conv_state(idn, "cs", None, Some(true)).unwrap();
        assert!(d.threads(idn, "all", 0, 10).unwrap().is_empty());
        assert_eq!(d.threads(idn, "archived", 0, 10).unwrap().len(), 1);
        assert!(d.threads(idn, "starred", 0, 10).unwrap().is_empty());

        // A None field must not clobber the other flag: unarchive, star stays.
        d.set_conv_state(idn, "cs", None, Some(false)).unwrap();
        assert_eq!(d.threads(idn, "all", 0, 10).unwrap().len(), 1);
        assert_eq!(d.threads(idn, "starred", 0, 10).unwrap().len(), 1);
    }

    #[test]
    fn received_mail_feed_orders_by_incoming_activity_and_only_opens_requested_subjects() {
        let mut key = [0; 32];
        getrandom::fill(&mut key).unwrap();
        let d = ChannelDb::memory_encrypted(key).unwrap();
        let me = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let other = d.upsert_identity("b.epix", "epix1b", 0, None).unwrap();
        let receive = |id, conv: &str, subject: &str, ms, tag| {
            d.import_legacy(id, conv, "c.epix", false, &[], subject, "private", ms, &[tag; 16])
                .unwrap();
        };
        receive(me, "older", "first", 10, 1);
        receive(me, "newer", "second", 20, 2);
        receive(me, "newer", "same timestamp", 20, 3);
        receive(other, "older", "other account", 30, 4);
        d.insert_sent(me, "older", None, &[], "a.epix", "my reply", "body", 40).unwrap();

        let brief = d.received_mail_feed(me, 1, false).unwrap();
        assert_eq!(brief.len(), 1);
        assert_eq!(brief[0]["conv_id"], "newer");
        assert!(brief[0]["subject"].is_null());
        let rows = d.received_mail_feed(me, 10, true).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["subject"], "same timestamp");
        assert_eq!(rows[1]["subject"], "first");
        assert!(rows.iter().all(|r| r.get("body").is_none()));
        assert_eq!(d.threads(me, "all", 0, 1).unwrap()[0]["subject"], "my reply");
    }

    #[test]
    fn at_rest_encryption_seals_content_but_reads_and_search_still_work() {
        let d = ChannelDb::memory_encrypted([3u8; 32]).unwrap();
        let idn = d.upsert_identity("mud.epix", "epix1mud", 0, None).unwrap();
        d.insert_sent(idn, "cx", Some("p.epix"), &[], "mud.epix", "Secret Subj", "TOP SECRET ZQ9", 100)
            .unwrap();

        // Reads decrypt transparently.
        let msgs = d.messages(idn, "cx").unwrap();
        assert_eq!(msgs[0]["body"].as_str(), Some("TOP SECRET ZQ9"));
        assert_eq!(msgs[0]["subject"].as_str(), Some("Secret Subj"));
        let threads = d.threads(idn, "all", 0, 10).unwrap();
        assert_eq!(threads[0]["subject"].as_str(), Some("Secret Subj"));
        assert!(threads[0]["snippet"].as_str().unwrap().contains("TOP SECRET"));
        // Search works via decrypt-then-scan.
        assert_eq!(d.search(idn, "secret", 10).unwrap().len(), 1);
        assert_eq!(d.search(idn, "nomatch", 10).unwrap().len(), 0);

        // The RAW columns hold ciphertext, never the plaintext, and enc=1.
        let conn = d.database().conn().unwrap();
        let raw_body: String =
            conn.query_row("SELECT body FROM msg WHERE identity_id=?", [idn], |r| r.get(0)).unwrap();
        assert_ne!(raw_body, "TOP SECRET ZQ9");
        assert!(!raw_body.contains("SECRET"));
        let raw_snip: String =
            conn.query_row("SELECT snippet FROM thread WHERE identity_id=?", [idn], |r| r.get(0)).unwrap();
        assert!(!raw_snip.contains("SECRET"), "thread preview is sealed too");
        let enc: i64 =
            conn.query_row("SELECT enc FROM msg WHERE identity_id=?", [idn], |r| r.get(0)).unwrap();
        assert_eq!(enc, 1);
    }

    #[test]
    fn at_rest_encryption_seals_the_ratchet_blob() {
        let d = ChannelDb::memory_encrypted([4u8; 32]).unwrap();
        let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let sid = d
            .create_session(NewSession {
                identity_id: idn,
                conv_id: "cv",
                peer_xid: Some("b.epix"),
                peer_ik: "ik-b",
                peer_auth: None,
                role: "init",
                ratchet: b"RATCHET-STATE-XYZ",
                established_ms: 1,
                recv_tags: &[],
            })
            .unwrap();
        assert_eq!(d.session_ratchet(sid).unwrap(), b"RATCHET-STATE-XYZ");

        // The raw ratchet column is sealed. Scoped so the single in-memory
        // connection is released before the next db method (pool size 1).
        {
            let conn = d.database().conn().unwrap();
            let raw: Vec<u8> = conn
                .query_row("SELECT ratchet FROM session WHERE session_id=?", [sid], |r| r.get(0))
                .unwrap();
            assert_ne!(raw.as_slice(), b"RATCHET-STATE-XYZ".as_slice());
            assert!(!raw.windows(7).any(|w| w == b"RATCHET"));
        }

        // An advance re-seals and still decrypts, and session_for_tag decrypts too.
        d.update_session_ratchet(sid, b"RATCHET-STATE-2").unwrap();
        assert_eq!(d.session_ratchet(sid).unwrap(), b"RATCHET-STATE-2");
        d.create_session(NewSession {
            identity_id: idn,
            conv_id: "cv",
            peer_xid: Some("b.epix"),
            peer_ik: "ik-b",
            peer_auth: None,
            role: "init",
            ratchet: b"RS3",
            established_ms: 1,
            recv_tags: &[(0, vec![7u8; 32])],
        })
        .unwrap();
        let sm = d.session_for_tag(&[7u8; 32]).unwrap().unwrap();
        assert_eq!(sm.ratchet, b"RS3");
    }

    #[test]
    fn encrypted_database_refuses_reopen_without_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("channels.db");
        {
            let d = ChannelDb::open_encrypted(&path, [5u8; 32]).unwrap();
            let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
            d.insert_sent(
                idn,
                "cv",
                Some("b.epix"),
                &[],
                "a.epix",
                "encrypted",
                "must not look empty",
                1,
            )
            .unwrap();
            d.create_session(NewSession {
                identity_id: idn,
                conv_id: "cv",
                peer_xid: Some("b.epix"),
                peer_ik: "ik-b",
                peer_auth: Some("epix1b"),
                role: "init",
                ratchet: b"encrypted-ratchet",
                established_ms: 1,
                recv_tags: &[],
            })
            .unwrap();
        }

        let err = ChannelDb::open(&path)
            .err()
            .expect("disabled encryption must fail closed");
        assert!(
            err.to_string().contains("channel_encrypt_at_rest"),
            "the startup error explains how to recover: {err}"
        );
        assert!(
            ChannelDb::open_encrypted(&path, [5u8; 32]).is_ok(),
            "the original encryption setting still opens the database"
        );
        assert!(
            ChannelDb::open_encrypted(&path, [6u8; 32]).is_err(),
            "a wrong configured key fails during startup, not on the first read"
        );

        // A thread can outlive all messages and sessions. Its encrypted subject
        // and snippet alone must still prevent a keyless or wrong-key reopen.
        let thread_only = dir.path().join("nested/private/thread-only.db");
        {
            let d = ChannelDb::open_encrypted(&thread_only, [7u8; 32]).unwrap();
            let idn = d.upsert_identity("c.epix", "epix1c", 0, None).unwrap();
            d.insert_sent(idn, "thread", None, &[], "c.epix", "sealed", "preview", 1)
                .unwrap();
            let conn = d.database().conn().unwrap();
            conn.execute("DELETE FROM msg", []).unwrap();
            conn.execute("DELETE FROM session", []).unwrap();
        }
        assert!(ChannelDb::open(&thread_only).is_err());
        assert!(ChannelDb::open_encrypted(&thread_only, [8u8; 32]).is_err());
        assert!(ChannelDb::open_encrypted(&thread_only, [7u8; 32]).is_ok());
    }

    #[test]
    fn enabling_encryption_migrates_every_plaintext_sensitive_row() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private/channels.db");
        let idn;
        let sid;
        let recovery_key = "outbox-recovery-secret".to_string();
        {
            let d = ChannelDb::open(&path).unwrap();
            idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
            d.insert_sent(
                idn,
                "cv",
                Some("b.epix"),
                &[],
                "a.epix",
                "plaintext-subject",
                "plaintext-body",
                1,
            )
            .unwrap();
            sid = d
                .create_session(NewSession {
                    identity_id: idn,
                    conv_id: "cv",
                    peer_xid: Some("b.epix"),
                    peer_ik: "ik-b",
                    peer_auth: Some("epix1b"),
                    role: "init",
                    ratchet: b"plaintext-ratchet",
                    established_ms: 1,
                    recv_tags: &[],
                })
                .unwrap();
            d.commit_outbound(&OutboundCommit {
                sessions: Vec::new(),
                record: serde_json::json!({"v": 1}),
                shard_path: "pool/1/0.json".into(),
                created_ms: 1,
                next_attempt_ms: 1,
                recovery: OutboundRecovery {
                    author_private_key: recovery_key.clone(),
                    rln: Some(RlnReservation {
                        first_unit: 3,
                        weight: 2,
                        root: Some([9u8; 32]),
                    }),
                },
                sent: None,
            })
            .unwrap();
        }

        let d = ChannelDb::open_encrypted(&path, [19u8; 32]).unwrap();
        assert_eq!(d.session_ratchet(sid).unwrap(), b"plaintext-ratchet");
        assert_eq!(d.messages(idn, "cv").unwrap()[0]["body"], "plaintext-body");
        let pending = d.pending_outbound(1).unwrap().remove(0);
        assert_eq!(pending.recovery.author_private_key, recovery_key);
        assert_eq!(pending.recovery.rln.unwrap().root, Some([9u8; 32]));
        let conn = d.database().conn().unwrap();
        let (msg_subject, msg_body, msg_enc): (String, String, i64) = conn
            .query_row("SELECT subject, body, enc FROM msg LIMIT 1", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .unwrap();
        let (thread_subject, thread_snippet, thread_enc): (String, String, i64) = conn
            .query_row(
                "SELECT subject, snippet, enc FROM thread LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let (ratchet, session_enc): (Vec<u8>, i64) = conn
            .query_row("SELECT ratchet, enc FROM session LIMIT 1", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!((msg_enc, thread_enc, session_enc), (1, 1, 1));
        for stored in [msg_subject, msg_body, thread_subject, thread_snippet] {
            assert!(!stored.contains("plaintext"));
        }
        assert!(!ratchet.windows(9).any(|window| window == b"plaintext"));
        let (author_key, key_enc): (String, i64) = conn
            .query_row(
                "SELECT author_key, key_enc FROM outbound LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(key_enc, 1);
        assert!(!author_key.contains("outbox-recovery-secret"));
    }

    #[test]
    fn encrypted_open_validates_later_rows_not_only_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("channels.db");
        {
            let d = ChannelDb::open_encrypted(&path, [20u8; 32]).unwrap();
            let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
            for (conv, ik) in [("one", "ik-one"), ("two", "ik-two")] {
                d.create_session(NewSession {
                    identity_id: idn,
                    conv_id: conv,
                    peer_xid: Some("b.epix"),
                    peer_ik: ik,
                    peer_auth: Some("epix1b"),
                    role: "init",
                    ratchet: conv.as_bytes(),
                    established_ms: 1,
                    recv_tags: &[],
                })
                .unwrap();
            }
            let conn = d.database().conn().unwrap();
            conn.execute(
                "UPDATE session SET ratchet=?1, enc=1 WHERE conv_id='two'",
                rusqlite::params![vec![7u8; 48]],
            )
            .unwrap();
        }
        assert!(
            ChannelDb::open_encrypted(&path, [20u8; 32]).is_err(),
            "a corrupt later encrypted row must fail startup"
        );
    }

    #[test]
    fn v4_migration_is_idempotent_after_column_was_already_added() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("channels.db");
        {
            let d = ChannelDb::open(&path).unwrap();
            d.database()
                .execute_batch("PRAGMA user_version = 3")
                .unwrap();
        }
        let d = ChannelDb::open(&path).unwrap();
        assert_eq!(d.user_version().unwrap(), ChannelDb::SCHEMA_VERSION);
    }

    /// The channel file keeps a copy of an identity under the id that
    /// `identity.db` gave it. The copy follows a rename and the on/off switch;
    /// an id can never move to another linked address.
    #[test]
    fn an_identity_is_mirrored_under_the_id_it_was_given() {
        let d = ChannelDb::memory().unwrap();
        d.mirror_identity(7, "alice.epix", "epix1alice", true).unwrap();
        let row = d.identity_by_auth("epix1alice").unwrap().unwrap();
        assert_eq!((row.identity_id, row.xid.as_str(), row.enabled), (7, "alice.epix", true));

        d.mirror_identity(7, "alicia.epix", "epix1alice", false).unwrap();
        let row = d.identity_by_id(7).unwrap().unwrap();
        assert_eq!((row.xid.as_str(), row.enabled), ("alicia.epix", false));
        assert_eq!(d.identities().unwrap().len(), 1);

        // The same id for another address is refused and changes nothing.
        assert!(d.mirror_identity(7, "mallory.epix", "epix1mallory", true).is_err());
        let row = d.identity_by_id(7).unwrap().unwrap();
        assert_eq!((row.xid.as_str(), row.auth_address.as_str()), ("alicia.epix", "epix1alice"));
        // So is the same address under another id.
        assert!(d.mirror_identity(8, "alice.epix", "epix1alice", true).is_err());
        assert!(d.identity_by_id(8).unwrap().is_none());
    }

    #[test]
    fn v7_identity_setup_state_round_trips_and_delete_cascades() {
        let d = ChannelDb::memory().unwrap();
        let alice = d.upsert_identity("alice.epix", "epix1alice", 0, None).unwrap();
        let bob = d.upsert_identity("bob.epix", "epix1bob", 0, None).unwrap();

        // Fresh rows: enabled, keys derived, nothing published.
        let row = d.identity_by_auth("epix1alice").unwrap().unwrap();
        assert_eq!(row.identity_id, alice);
        assert!(row.enabled);
        assert_eq!(row.setup.state, "keys");
        assert_eq!(row.setup.published_path, None);
        assert!(d.identity_by_auth("epix1nobody").unwrap().is_none());

        // Setup state and the enabled flag persist.
        let setup = IdentitySetup {
            state: "published".into(),
            error: None,
            attempts: 2,
            next_ms: 0,
            published_path: Some("data/users/alice.epix/data.json".into()),
            published_ms: 1234,
            published_peers: 3,
        };
        d.set_identity_setup(alice, &setup).unwrap();
        assert_eq!(d.identity_by_id(alice).unwrap().unwrap().setup, setup);
        d.set_identity_enabled(alice, false).unwrap();
        assert!(!d.identity_by_id(alice).unwrap().unwrap().enabled);

        // Threads default to the mail app; a scoped query sees only its app.
        d.insert_sent(alice, "c1", Some("bob.epix"), &[], "alice.epix", "s", "b", 10).unwrap();
        d.insert_sent(bob, "c2", Some("alice.epix"), &[], "bob.epix", "s", "b", 20).unwrap();
        d.database()
            .execute("UPDATE thread SET app='talk' WHERE conv_id='c2'", &[])
            .unwrap();
        assert_eq!(d.threads_in_app(bob, Some("talk"), "all", 0, 10).unwrap().len(), 1);
        assert!(d.threads_in_app(bob, Some("mail"), "all", 0, 10).unwrap().is_empty());
        assert_eq!(d.threads(bob, "all", 0, 10).unwrap()[0]["app"], "talk");
        assert_eq!(d.threads(alice, "all", 0, 10).unwrap()[0]["app"], "mail");

        // Queued outbound rows are per identity; pre-v7 rows (0) count for everyone.
        for (id, path) in [(alice, "a"), (bob, "b"), (0, "legacy")] {
            d.database()
                .execute(
                    "INSERT INTO outbound (identity_id, record_json, shard_path, created_ms, next_attempt_ms)
                     VALUES (?, '{}', ?, 0, 0)",
                    &[Value::from(id), Value::from(path)],
                )
                .unwrap();
        }
        d.database()
            .execute(
                "INSERT INTO processed (sign_h, identity_id) VALUES (X'01', ?)",
                &[Value::from(alice)],
            )
            .unwrap();
        assert_eq!(d.outbox_status(None).unwrap().0, 3);
        assert_eq!(d.outbox_status(Some(alice)).unwrap().0, 2, "alice's row plus the legacy row");
        assert_eq!(d.outbox_status(Some(bob)).unwrap().0, 2);

        // Deleting alice removes only her rows.
        d.delete_identity(alice).unwrap();
        assert!(d.identity_by_id(alice).unwrap().is_none());
        assert!(d.threads(alice, "all", 0, 10).unwrap().is_empty());
        assert!(d.messages(alice, "c1").unwrap().is_empty());
        assert_eq!(d.threads(bob, "all", 0, 10).unwrap().len(), 1);
        assert_eq!(d.outbox_status(None).unwrap().0, 2);
        let count = |sql: &str| {
            d.database().query(sql, &[]).unwrap()[0].get("n").unwrap().as_i64().unwrap()
        };
        assert_eq!(count("SELECT COUNT(*) AS n FROM processed"), 0);
        assert_eq!(count("SELECT COUNT(*) AS n FROM identity"), 1);
    }

    #[cfg(unix)]
    #[test]
    fn file_database_uses_private_unix_modes() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("profile/private");
        let path = private.join("channels.db");
        let d = ChannelDb::open(&path).unwrap();
        let _conn = d.database().conn().unwrap();
        assert_eq!(
            std::fs::metadata(&private).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        for suffix in ["-wal", "-shm"] {
            let sidecar = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
            if sidecar.exists() {
                assert_eq!(
                    std::fs::metadata(sidecar).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
    }

    #[test]
    fn clean_nested_open_and_revocation_tombstones_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fresh/profile/private/channels.db");
        {
            let d = ChannelDb::open(&path).expect("open creates missing private directories");
            d.remember_revoked_device("peer.epix", Some("epix1old"), "old-ik", 11)
                .unwrap();
        }
        let d = ChannelDb::open(&path).unwrap();
        assert!(d
            .is_device_revoked("peer.epix", Some("epix1old"), "new-ik")
            .unwrap());
        assert!(d
            .is_device_revoked("peer.epix", Some("epix1new"), "old-ik")
            .unwrap());
        assert!(
            !d.is_device_revoked("peer.epix", Some("epix1sibling"), "sibling-ik")
                .unwrap(),
            "a sibling or newly linked device remains usable"
        );
    }

    #[test]
    fn finalized_revocation_snapshot_is_persisted_atomically() {
        let d = db();
        d.database()
            .execute_batch(
                "CREATE TRIGGER fail_second_revocation BEFORE INSERT ON revoked_device
                 WHEN new.peer_ik='second'
                 BEGIN SELECT RAISE(FAIL, 'injected tombstone failure'); END;",
            )
            .unwrap();
        let snapshot = vec![
            RevokedDevice {
                xid: "peer.epix".into(),
                auth_address: "epix1one".into(),
                peer_ik: "first".into(),
            },
            RevokedDevice {
                xid: "peer.epix".into(),
                auth_address: "epix1two".into(),
                peer_ik: "second".into(),
            },
        ];
        assert!(d.remember_revoked_devices(&snapshot, 1).is_err());
        assert!(
            d.revoked_devices().unwrap().is_empty(),
            "an insertion failure rolls back the entire finalized snapshot"
        );
    }

    #[test]
    fn first_contact_session_message_and_processed_marker_roll_back_together() {
        let d = db();
        let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        d.database()
            .execute_batch(
                "CREATE TRIGGER fail_first_contact BEFORE INSERT ON msg
                 BEGIN SELECT RAISE(FAIL, 'injected message failure'); END;",
            )
            .unwrap();
        let sign_h = vec![42u8; 16];
        let commit = InboundCommit {
            sent_copy_id: None,
            identity_id: idn,
            session_id: None,
            new_session: Some(epix_envelope::InboundSession {
                conv_id: "new-conv".into(),
                peer_xid: Some("b.epix".into()),
                peer_ik: "b-ik".into(),
                peer_auth: Some("epix1b".into()),
                ratchet: b"after".to_vec(),
                established_ms: 1,
                recv_tags: vec![(0, vec![1u8; 32])],
                facts: facts(false),
            }),
            conv_id: "new-conv".into(),
            peer_xid: Some("b.epix".into()),
            sender_xid: Some("b.epix".into()),
            members: Vec::new(),
            subject: "subject".into(),
            body: "body".into(),
            sent_ms: 1,
            received_ms: 2,
            epoch: 0,
            record_id: sign_h.clone(),
            ratchet_after: b"after".to_vec(),
            consumed_tag: Vec::new(),
            new_tags: Vec::new(),
            peer_holds_session: false,
        };
        assert!(d.commit_inbound(&commit).is_err());
        assert!(d
            .session_id_for_leg(idn, "new-conv", "b-ik")
            .unwrap()
            .is_none());
        assert!(!d.is_processed(&sign_h, idn).unwrap());
        assert!(d.threads(idn, "all", 0, 10).unwrap().is_empty());
    }

    #[test]
    fn commit_seams_recheck_durable_revocations() {
        let d = db();
        let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let sid = d
            .create_session(NewSession {
                identity_id: idn,
                conv_id: "cv",
                peer_xid: Some("b"),
                peer_ik: "b-ik",
                peer_auth: Some("epix1b"),
                role: "init",
                ratchet: b"before",
                established_ms: 1,
                recv_tags: &[(0, vec![9u8; 32])],
            })
            .unwrap();
        d.remember_revoked_device("b.epix", Some("epix1b"), "b-ik", 2)
            .unwrap();
        let inbound = InboundCommit {
            sent_copy_id: None,
            identity_id: idn,
            session_id: Some(sid),
            new_session: None,
            conv_id: "cv".into(),
            peer_xid: Some("b.epix".into()),
            sender_xid: Some("b.epix".into()),
            members: Vec::new(),
            subject: "blocked".into(),
            body: "blocked".into(),
            sent_ms: 3,
            received_ms: 3,
            epoch: 0,
            record_id: vec![3u8; 16],
            ratchet_after: b"after".to_vec(),
            consumed_tag: vec![9u8; 32],
            new_tags: Vec::new(),
            peer_holds_session: false,
        };
        assert!(d.commit_inbound(&inbound).is_err());
        assert_eq!(d.session_ratchet(sid).unwrap(), b"before");

        d.remember_revoked_device("a.epix", Some("epix1a"), "", 4)
            .unwrap();
        let outbound = OutboundCommit {
            sessions: vec![epix_envelope::OutboundSession {
                sent_copy: false,
                session_id: Some(sid),
                identity_id: idn,
                conv_id: "cv".into(),
                peer_xid: Some("b.epix".into()),
                peer_ik: "b-ik".into(),
                peer_auth: Some("epix1b".into()),
                ratchet_before: Some(b"before".to_vec()),
                ratchet_after: b"out".to_vec(),
                established_ms: 1,
                recv_tags: Vec::new(),
                facts: Some(facts(true)),
                first_contact: false,
                opener_exp: None,
            }],
            record: serde_json::json!({"sign":"blocked"}),
            shard_path: "pool/w0/00.json".into(),
            created_ms: 4,
            next_attempt_ms: 4,
            recovery: recovery(),
            sent: None,
        };
        assert!(d.commit_outbound(&outbound).is_err());
        assert!(d.pending_outbound(10).unwrap().is_empty());
    }

    #[test]
    fn revoked_local_slot_is_discarded_without_blocking_active_slot() {
        let d = db();
        let revoked = d
            .upsert_identity("mine.epix", "epix1revoked", 0, None)
            .unwrap();
        let active = d
            .upsert_identity("mine.epix", "epix1active", 1, None)
            .unwrap();
        let make_commit = |identity_id: i64, suffix: &str| InboundCommit {
            sent_copy_id: None,
            identity_id,
            session_id: None,
            new_session: Some(epix_envelope::InboundSession {
                conv_id: format!("conv-{suffix}"),
                peer_xid: Some("peer.epix".into()),
                peer_ik: format!("peer-ik-{suffix}"),
                peer_auth: Some("epix1peer".into()),
                ratchet: b"after".to_vec(),
                established_ms: 1,
                recv_tags: Vec::new(),
                facts: facts(false),
            }),
            conv_id: format!("conv-{suffix}"),
            peer_xid: Some("peer.epix".into()),
            sender_xid: Some("peer.epix".into()),
            members: Vec::new(),
            subject: "subject".into(),
            body: "body".into(),
            sent_ms: 1,
            received_ms: 2,
            epoch: 0,
            record_id: vec![77u8; 16],
            ratchet_after: b"after".to_vec(),
            consumed_tag: Vec::new(),
            new_tags: Vec::new(),
            peer_holds_session: false,
        };
        d.remember_revoked_device("mine.epix", Some("epix1revoked"), "", 3)
            .unwrap();

        assert!(d
            .commit_inbound(&make_commit(revoked, "revoked"))
            .unwrap()
            .is_none());
        assert!(d.is_processed(&[77u8; 16], revoked).unwrap());
        assert!(d.threads(revoked, "all", 0, 10).unwrap().is_empty());

        assert!(d
            .commit_inbound(&make_commit(active, "active"))
            .unwrap()
            .is_some());
        assert!(d.is_processed(&[77u8; 16], active).unwrap());
        assert_eq!(d.threads(active, "all", 0, 10).unwrap().len(), 1);
    }

    #[test]
    fn outbound_commit_rejects_duplicate_new_legs_before_writing() {
        let d = db();
        let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let session = |ratchet: &[u8]| epix_envelope::OutboundSession {
            sent_copy: false,
            session_id: None,
            identity_id: idn,
            conv_id: "same-conv".into(),
            peer_xid: Some("b.epix".into()),
            peer_ik: "same-device-key".into(),
            peer_auth: Some("epix1b".into()),
            ratchet_before: None,
            ratchet_after: ratchet.to_vec(),
            established_ms: 10,
            recv_tags: Vec::new(),
            facts: Some(facts(true)),
            first_contact: false,
            opener_exp: None,
        };
        let commit = OutboundCommit {
            // Two advances for the same leg fail batch validation before
            // the transaction starts, even when both sessions are new.
            sessions: vec![session(b"state-1"), session(b"state-2")],
            record: serde_json::json!({"sign": "exact-record"}),
            shard_path: "pool/w0/00.json".into(),
            created_ms: 10,
            next_attempt_ms: 20,
            recovery: recovery(),
            sent: None,
        };
        let error = d.commit_outbound(&commit).unwrap_err();
        assert!(error.to_string().contains("advances leg"));
        assert!(
            d.session_id_for_leg(idn, "same-conv", "same-device-key")
                .unwrap()
                .is_none(),
            "neither session was inserted"
        );
        assert!(
            d.pending_outbound(10).unwrap().is_empty(),
            "no orphan outbox row"
        );
    }

    #[test]
    fn later_chunk_failure_rolls_back_the_entire_logical_send() {
        let d = db();
        let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let chunk = |peer_ik: &str, own: bool| OutboundCommit {
            sessions: vec![epix_envelope::OutboundSession {
                sent_copy: false,
                session_id: None,
                identity_id: idn,
                conv_id: "group".into(),
                peer_xid: Some("b.epix".into()),
                peer_ik: peer_ik.into(),
                peer_auth: Some("epix1b".into()),
                ratchet_before: None,
                ratchet_after: b"after".to_vec(),
                established_ms: 1,
                recv_tags: Vec::new(),
                facts: Some(facts(true)),
                first_contact: false,
                opener_exp: None,
            }],
            record: serde_json::json!({"sign": peer_ik}),
            shard_path: "pool/w0/00.json".into(),
            created_ms: 1,
            next_attempt_ms: 1,
            recovery: recovery(),
            sent: own.then(|| epix_envelope::OutboundMessage {
                source_id: None,
                identity_id: idn,
                conv_id: "group".into(),
                peer_xid: None,
                members: vec!["a.epix".into(), "b.epix".into()],
                sender_xid: "a.epix".into(),
                subject: "subject".into(),
                body: "body".into(),
                sent_ms: 1,
            }),
        };
        let duplicate = d
            .commit_outbound_batch(&[chunk("same-device", true), chunk("same-device", false)])
            .unwrap_err();
        assert!(duplicate.to_string().contains("advances leg"));

        // Use distinct, valid legs. Abort only after both outbox inserts
        // have run, so a validation failure cannot pass as a rollback.
        d.database()
            .execute_batch(
                "CREATE TRIGGER fail_second_chunk AFTER INSERT ON outbound
                 WHEN (SELECT COUNT(*) FROM outbound)=2 BEGIN
                     SELECT RAISE(ABORT, 'second chunk inserted');
                 END;",
            )
            .unwrap();
        let error = d
            .commit_outbound_batch(&[chunk("device-a", true), chunk("device-b", false)])
            .unwrap_err();
        assert!(error.to_string().contains("second chunk inserted"));
        for device in ["device-a", "device-b"] {
            assert!(d.session_id_for_leg(idn, "group", device).unwrap().is_none());
        }
        assert!(d.pending_outbound(10).unwrap().is_empty());
        assert!(d.messages(idn, "group").unwrap().is_empty());
    }

    #[test]
    fn outbound_batch_rejects_duplicate_existing_leg_and_stale_ratchet() {
        let d = db();
        let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let sid = d
            .create_session(NewSession {
                identity_id: idn,
                conv_id: "cv",
                peer_xid: Some("b.epix"),
                peer_ik: "ik-b",
                peer_auth: Some("epix1b"),
                role: "init",
                ratchet: b"before",
                established_ms: 1,
                recv_tags: &[],
            })
            .unwrap();
        let commit = |suffix: &str, before: &[u8]| OutboundCommit {
            sessions: vec![epix_envelope::OutboundSession {
                sent_copy: false,
                session_id: Some(sid),
                identity_id: idn,
                conv_id: "cv".into(),
                peer_xid: Some("b.epix".into()),
                peer_ik: "ik-b".into(),
                peer_auth: Some("epix1b".into()),
                ratchet_before: Some(before.to_vec()),
                ratchet_after: format!("after-{suffix}").into_bytes(),
                established_ms: 1,
                recv_tags: Vec::new(),
                facts: Some(facts(true)),
                first_contact: false,
                opener_exp: None,
            }],
            record: serde_json::json!({"sign": suffix}),
            shard_path: "pool/w0/00.json".into(),
            created_ms: 1,
            next_attempt_ms: 1,
            recovery: recovery(),
            sent: None,
        };
        assert!(d
            .commit_outbound_batch(&[commit("one", b"before"), commit("two", b"before")])
            .is_err());
        assert_eq!(d.session_ratchet(sid).unwrap(), b"before");
        assert!(d.pending_outbound(10).unwrap().is_empty());

        assert!(d.commit_outbound(&commit("stale", b"wrong-state")).is_err());
        assert_eq!(d.session_ratchet(sid).unwrap(), b"before");
        assert!(d.pending_outbound(10).unwrap().is_empty());
    }

    #[test]
    fn outbox_readiness_blocks_same_conversation_but_not_an_unrelated_one() {
        let d = db();
        let identity_id = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let commit = |conv: &str, sign: &str, next_attempt_ms| OutboundCommit {
            sessions: Vec::new(),
            record: serde_json::json!({"sign": sign}),
            shard_path: "pool/w0/00.json".into(),
            created_ms: 1,
            next_attempt_ms,
            recovery: recovery(),
            sent: Some(epix_envelope::OutboundMessage {
                source_id: None,
                identity_id,
                conv_id: conv.into(),
                peer_xid: None,
                members: Vec::new(),
                sender_xid: "a.epix".into(),
                subject: sign.into(),
                body: sign.into(),
                sent_ms: 1,
            }),
        };
        let (first, _) = d.commit_outbound(&commit("conv-a", "first", 200)).unwrap();
        let (same_conv, _) = d.commit_outbound(&commit("conv-a", "second", 100)).unwrap();
        let (other_conv, _) = d.commit_outbound(&commit("conv-b", "third", 100)).unwrap();
        let due = d.due_outbound_prefix(150, 10).unwrap();
        assert_eq!(
            due.iter().map(|row| row.outbox_id).collect::<Vec<_>>(),
            vec![other_conv],
            "a backed-off conversation does not block an unrelated one"
        );

        d.reschedule_outbound(first, 50).unwrap();
        let due = d.due_outbound_prefix(150, 10).unwrap();
        assert_eq!(
            due.iter().map(|row| row.outbox_id).collect::<Vec<_>>(),
            vec![first, other_conv],
            "the second same-conversation row waits until the first is acknowledged"
        );
        d.ack_outbound(first).unwrap();
        assert_eq!(
            d.due_outbound_prefix(150, 10).unwrap()[0].outbox_id,
            same_conv
        );
    }

    #[test]
    fn due_outbox_limit_prioritizes_the_oldest_deadline() {
        let d = db();
        let identity_id = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let commit = |conv: String, next_attempt_ms| OutboundCommit {
            sessions: Vec::new(),
            record: serde_json::json!({"sign": conv}),
            shard_path: "pool/w0/00.json".into(),
            created_ms: 1,
            next_attempt_ms,
            recovery: recovery(),
            sent: Some(epix_envelope::OutboundMessage {
                source_id: None,
                identity_id,
                conv_id: conv.clone(),
                peer_xid: None,
                members: Vec::new(),
                sender_xid: "a.epix".into(),
                subject: conv.clone(),
                body: conv,
                sent_ms: 1,
            }),
        };

        let mut older = Vec::new();
        for index in 0..128 {
            let (outbox_id, _) = d
                .commit_outbound(&commit(format!("older-{index}"), 100))
                .unwrap();
            older.push(outbox_id);
        }
        let (newer, _) = d.commit_outbound(&commit("newer".into(), 1)).unwrap();

        let due = d.due_outbound_prefix(100, 128).unwrap();
        assert_eq!(due.len(), 128);
        assert_eq!(due[0].outbox_id, newer);
        assert!(due.iter().any(|row| row.outbox_id == newer));
        assert!(!due.iter().any(|row| row.outbox_id == older[127]));
    }

    #[test]
    fn the_cutover_keeps_mail_and_removes_what_the_new_handshake_cannot_use() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.db");
        super::fixtures::released_file(&path);

        for round in 0..2 {
            let d = ChannelDb::open(&path).unwrap();
            assert_eq!(d.user_version().unwrap(), ChannelDb::SCHEMA_VERSION, "round {round}");
            // Mail stays.
            let bodies: Vec<String> = d
                .messages(1, "c1")
                .unwrap()
                .iter()
                .map(|m| m["body"].as_str().unwrap().to_string())
                .collect();
            assert_eq!(bodies.len(), 3, "{bodies:?}");
            // Queued records and old sessions are gone.
            assert!(d.pending_outbound(usize::MAX).unwrap().is_empty());
            let conn = d.db.conn().unwrap();
            let count = |table: &str| -> i64 {
                conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row.get(0))
                    .unwrap()
            };
            for table in [
                "session",
                "expected_tag",
                "outbound",
                "outbound_dependency",
                "mail_sync_cursor",
                "mail_sync_staged",
            ] {
                assert_eq!(count(table), 0, "{table}");
            }
            // The message the unsent record carried is marked for each name it
            // did not reach: the newest own message written no later than the
            // record. The sibling copy and the record with no keys leave none.
            assert_eq!(d.unsent_to(2).unwrap(), vec!["bob.epix", "carol.epix"]);
            assert!(d.unsent_to(1).unwrap().is_empty());
            assert!(d.unsent_to(3).unwrap().is_empty());
            assert_eq!(count("unsent"), 2);
        }

        // The session table has its new shape: a leg can hold two sessions.
        let d = ChannelDb::open(&path).unwrap();
        let make = |ratchet: &[u8]| {
            d.create_session(NewSession {
                identity_id: 1,
                conv_id: "c1",
                peer_xid: Some("bob.epix"),
                peer_ik: "bob-phone",
                peer_auth: None,
                role: "resp",
                ratchet,
                established_ms: 1,
                recv_tags: &[],
            })
            .unwrap()
        };
        assert_ne!(make(b"a"), make(b"b"));
        assert_eq!(d.sessions_for_leg(1, "c1", "bob-phone").unwrap().len(), 2);
    }

    #[test]
    fn triple_ratchet_cutover_preserves_mail_and_fails_only_the_undelivered_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.db");
        let key = [0x15; 32];
        let db = ChannelDb::open_encrypted(&path, key).unwrap();
        let id = db
            .upsert_identity("alice.epix", "a", 0, Some(r#"{"v":4}"#))
            .unwrap();
        let sent = |text, at| {
            db.insert_sent(
                id,
                "thread",
                Some("bob.epix"),
                &[],
                "alice.epix",
                "subject",
                text,
                at,
            )
            .unwrap()
        };
        let first = sent("first", 1);
        let second = sent("later", 2);
        db.hold_for_bundle(first, &["carol.epix".to_string()], 1)
            .unwrap();
        db.mark_sent_history_staged(id, "sibling", first).unwrap();
        db.mark_sent_history_staged(id, "sibling", second).unwrap();
        db.mark_processed(&[3; 16], id).unwrap();
        db.remember_revoked_device("banned.epix", Some("auth"), "revoked", 2)
            .unwrap();
        db.db.execute_batch(
                r#"DROP TABLE ratchet_control;
                INSERT INTO session(session_id,identity_id,conv_id,peer_xid,peer_ik,ratchet,established_ms)
                    VALUES (1,1,'thread','bob.epix','phone',x'11',1),
                           (2,1,'mail-copy-out:thread','alice.epix','sibling',x'22',1);
                INSERT INTO outbound(outbox_id,identity_id,record_json,shard_path,created_ms,next_attempt_ms,msg_id)
                    VALUES (1,1,'{}','pool/w1/00.json',12,20,1);
                INSERT INTO outbound_dependency(outbox_id,dep_key) VALUES
                    (1,'["conversation",1,"thread"]'),
                    (1,'["leg",1,"thread","phone"]'),
                    (1,'["leg",1,"mail-copy-out:thread","sibling"]');
                INSERT INTO expected_tag(tag,session_id,n) VALUES(x'03',1,0);
                INSERT INTO pending_opener(tag,identity_id,record_id,opened_ms,material,enc)
                    VALUES(x'09',1,x'03030303030303030303030303030303',1,x'12',0);
                PRAGMA user_version=10;"#
            ).unwrap();
        drop(db);
        assert!(ChannelDb::open_encrypted(&path, [0x16; 32]).is_err());
        let gate = std::sync::Barrier::new(3);
        std::thread::scope(|s| {
            let worker = || {
                s.spawn(|| {
                    gate.wait();
                    let db = ChannelDb::open_encrypted(&path, key).unwrap();
                    db.upgrade_notice().is_some()
                })
            };
            let (a, b) = (worker(), worker());
            gate.wait();
            assert_ne!(a.join().unwrap(), b.join().unwrap());
        });
        let db = ChannelDb::open_encrypted(&path, key).unwrap();
        assert!(db.upgrade_notice().is_none());
        assert!(db
            .identity_by_id(id)
            .unwrap()
            .unwrap()
            .bundle_json
            .is_none());
        assert!(db.session_for_tag(&[3]).unwrap().is_none());
        assert!(db
            .sessions_for_leg(id, "thread", "phone")
            .unwrap()
            .is_empty());
        assert!(db.pending_outbound(1).unwrap().is_empty());
        assert!(!db.has_pending_openers().unwrap());
        assert!(db.is_processed(&[3; 16], id).unwrap());
        assert!(db
            .is_device_revoked("banned.epix", Some("auth"), "revoked")
            .unwrap());
        assert_eq!(db.stored_message(id, first).unwrap().unwrap().body, "first");
        assert_eq!(
            db.stored_message(id, second).unwrap().unwrap().body,
            "later"
        );
        assert_eq!(db.unsent_to(first).unwrap(), ["bob.epix", "carol.epix"]);
        assert!(db.waiting_for(first).unwrap().is_empty());
        assert!(db.unsent_to(second).unwrap().is_empty());
        let page = db.next_sent_history(id, "sibling", 10).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].msg_id, first);
        assert_eq!(
            db.send_again(id, first, 200).unwrap(),
            ["bob.epix", "carol.epix"]
        );
        assert_eq!(db.outbox_summary(id).unwrap().waiting_bundle, 1);
    }

    #[test]
    fn a_late_first_open_cannot_rerun_legacy_rebuilds_after_a_concurrent_upgrade() {
        let db = db();
        let identity_id = db.upsert_identity("me.epix", "mine", 0, None).unwrap();
        let id = db.create_session(NewSession {
            identity_id,
            conv_id: "c",
            peer_xid: Some("peer.epix"),
            peer_ik: "ik",
            peer_auth: Some("auth"),
            role: "init",
            ratchet: b"new-session",
            established_ms: 42,
            recv_tags: &[(0, vec![7; 32])],
        }).unwrap();
        db.mark_processed(&[3; 16], identity_id).unwrap();
        // Simulate another opener that read version zero before this one
        // finished. Every migration must recheck under its own write lock.
        db.migrate_to_v2().unwrap();
        db.migrate_to_v3().unwrap();
        db.migrate_to_v4().unwrap();
        db.migrate_to_v5().unwrap();
        db.migrate_to_v6().unwrap();
        db.migrate_to_v7().unwrap();
        db.migrate_sent_history().unwrap();
        db.migrate_to_v9().unwrap();
        db.migrate_to_v10().unwrap();
        assert!(db.migrate_to_v11().unwrap().is_none());
        assert_eq!(db.user_version().unwrap(), ChannelDb::SCHEMA_VERSION);
        assert!(db.is_processed(&[3; 16], identity_id).unwrap());
        assert_eq!(db.session_ratchet(id).unwrap(), b"new-session");
        assert_eq!(db.session_for_tag(&[7; 32]).unwrap().unwrap().session_id, id);
    }

    #[test]
    fn a_future_channel_schema_is_never_stamped_as_current() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.db");
        let db = ChannelDb::open(&path).unwrap();
        db.db.execute_batch("PRAGMA user_version=99").unwrap();
        assert!(ChannelDb::open(&path).is_err());
        assert_eq!(db.user_version().unwrap(), 99);
    }

    #[test]
    fn a_new_file_starts_empty_at_the_current_schema() {
        let d = db();
        assert_eq!(d.user_version().unwrap(), ChannelDb::SCHEMA_VERSION);
        assert!(d.pending_outbound(usize::MAX).unwrap().is_empty());
        let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        assert!(!d.no_first_contact(&[1u8; 16], idn).unwrap());
        d.mark_no_first_contact(&[1u8; 16], idn).unwrap();
        d.mark_no_first_contact(&[1u8; 16], idn).unwrap();
        assert!(d.no_first_contact(&[1u8; 16], idn).unwrap());
        // The mark is per identity and per record.
        assert!(!d.no_first_contact(&[2u8; 16], idn).unwrap());
        assert!(!d.no_first_contact(&[1u8; 16], idn + 1).unwrap());
    }

    /// Which session of a leg is sent on.
    #[test]
    fn a_leg_sends_on_its_highest_session_the_peer_holds() {
        let d = db();
        let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let here = [1u8; 8];
        let insert = |initiator: bool, hs_ms: i64, initiator_ik: u8, peer_it: [u8; 8]| -> i64 {
            let mut conn = d.db.conn().unwrap();
            let tx = conn.transaction().unwrap();
            let id = ChannelDb::insert_session_tx(
                &tx,
                idn,
                "c1",
                Some("bob.epix"),
                "bob-ik",
                None,
                b"r".to_vec(),
                0,
                1,
                &SessionFacts {
                    initiator,
                    hs_ms,
                    initiator_ik: [initiator_ik; 32],
                    peer_incarnation: peer_it,
                },
                &[],
            )
            .unwrap();
            tx.commit().unwrap();
            id
        };
        let pick = |it: &[u8; 8]| d.sending_session(idn, "c1", "bob-ik", it).unwrap();

        assert_eq!(pick(&here), None, "no session: the next send opens a thread");
        // Sessions this node opened, with no answer yet: the newest one.
        let mine_old = insert(true, 100, 5, here);
        assert_eq!(pick(&here), Some(mine_old));
        let mine_new = insert(true, 200, 5, here);
        assert_eq!(pick(&here), Some(mine_new));
        // A session the peer opened is held by the peer for certain, so it is
        // sent on even though its handshake is older.
        let theirs = insert(false, 150, 9, here);
        assert_eq!(pick(&here), Some(theirs));
        // Among sessions the peer holds, the highest (time, initiator key).
        let theirs_later = insert(false, 300, 2, here);
        assert_eq!(pick(&here), Some(theirs_later));
        let same_time_higher_key = insert(false, 300, 3, here);
        assert_eq!(pick(&here), Some(same_time_higher_key));
        // A session made with another incarnation of the peer never sends.
        let other = [2u8; 8];
        let old_incarnation = insert(false, 900, 9, other);
        assert_eq!(pick(&here), Some(same_time_higher_key));
        assert_eq!(pick(&other), Some(old_incarnation));
        assert_eq!(pick(&[3u8; 8]), None);
        // Another leg is another matter.
        assert_eq!(d.sending_session(idn, "c2", "bob-ik", &here).unwrap(), None);
        assert_eq!(d.sending_session(idn, "c1", "carol-ik", &here).unwrap(), None);
    }

    /// A leg's sessions for the deletion rule: each with its rank and what the
    /// rule reads. Returns the ids in the order given.
    fn leg_for_pruning(d: &ChannelDb, sessions: &[(bool, i64, [u8; 8], Option<i64>, i64)]) -> Vec<i64> {
        let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        sessions
            .iter()
            .map(|(initiator, hs_ms, peer_it, settled_ms, last_recv_ms)| {
                let mut conn = d.db.conn().unwrap();
                let tx = conn.transaction().unwrap();
                let id = ChannelDb::insert_session_tx(
                    &tx,
                    idn,
                    "c1",
                    Some("bob.epix"),
                    "bob-ik",
                    None,
                    b"r".to_vec(),
                    0,
                    1,
                    &SessionFacts {
                        initiator: *initiator,
                        hs_ms: *hs_ms,
                        initiator_ik: [5; 32],
                        peer_incarnation: *peer_it,
                    },
                    &[(0, vec![*hs_ms as u8; 32])],
                )
                .unwrap();
                tx.execute(
                    "UPDATE session SET settled_ms=?1, last_recv_ms=?2 WHERE session_id=?3",
                    rusqlite::params![settled_ms, last_recv_ms, id],
                )
                .unwrap();
                tx.commit().unwrap();
                id
            })
            .collect()
    }

    fn session_ids(d: &ChannelDb) -> Vec<i64> {
        let conn = d.db.conn().unwrap();
        let mut stmt = conn.prepare("SELECT session_id FROM session ORDER BY session_id").unwrap();
        let ids = stmt.query_map([], |row| row.get(0)).unwrap();
        ids.map(|id| id.unwrap()).collect()
    }

    const WEEK: i64 = 7 * 86_400_000;
    const HERE: [u8; 8] = [1u8; 8];

    #[test]
    fn a_lower_session_goes_after_a_higher_one_was_settled_for_4_quiet_weeks() {
        let now = 100 * WEEK;
        let pinned = |_: &str, _: &str| Some(HERE);
        let d = db();
        // The higher session settled 4 weeks ago; nothing came on the lower
        // one since.
        let ids = leg_for_pruning(
            &d,
            &[
                (false, 100, HERE, Some(now - 30 * WEEK), now - 4 * WEEK),
                (false, 200, HERE, Some(now - 4 * WEEK), now),
            ],
        );
        assert_eq!(d.prune_sessions(now, &pinned).unwrap(), 1);
        assert_eq!(session_ids(&d), [ids[1]]);
        // Its expected tags went with it.
        let tags: i64 = d
            .db
            .conn()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM expected_tag", [], |row| row.get(0))
            .unwrap();
        assert_eq!(tags, 1);
    }

    #[test]
    fn a_lower_session_stays_while_the_higher_one_is_new_or_mail_still_comes_on_it() {
        let now = 100 * WEEK;
        let pinned = |_: &str, _: &str| Some(HERE);
        // The higher one settled less than 4 weeks ago.
        let d = db();
        leg_for_pruning(
            &d,
            &[
                (false, 100, HERE, Some(now - 30 * WEEK), now - 20 * WEEK),
                (false, 200, HERE, Some(now - 4 * WEEK + 1), now),
            ],
        );
        assert_eq!(d.prune_sessions(now, &pinned).unwrap(), 0);
        // The higher one is not settled at all.
        let d = db();
        leg_for_pruning(
            &d,
            &[
                (false, 100, HERE, Some(now - 30 * WEEK), now - 20 * WEEK),
                (true, 200, HERE, None, 0),
            ],
        );
        assert_eq!(d.prune_sessions(now, &pinned).unwrap(), 0);
        // A record came on the lower one 3 weeks ago.
        let d = db();
        leg_for_pruning(
            &d,
            &[
                (false, 100, HERE, Some(now - 30 * WEEK), now - 3 * WEEK),
                (false, 200, HERE, Some(now - 10 * WEEK), now),
            ],
        );
        assert_eq!(d.prune_sessions(now, &pinned).unwrap(), 0);
        // A higher-ranked session never goes because of a lower one.
        let d = db();
        leg_for_pruning(
            &d,
            &[
                (false, 100, HERE, Some(now - 30 * WEEK), now),
                (false, 200, HERE, Some(now - 10 * WEEK), now - 9 * WEEK),
            ],
        );
        assert_eq!(d.prune_sessions(now, &pinned).unwrap(), 0);
    }

    #[test]
    fn the_session_the_leg_sends_on_is_never_deleted() {
        let now = 100 * WEEK;
        let other = [2u8; 8];
        let d = db();
        // The higher session belongs to an incarnation the peer no longer
        // has, so the lower one is what the leg sends on.
        let ids = leg_for_pruning(
            &d,
            &[
                (false, 100, HERE, Some(now - 30 * WEEK), now - 20 * WEEK),
                (false, 200, other, Some(now - 10 * WEEK), now - 10 * WEEK),
            ],
        );
        assert_eq!(d.prune_sessions(now, &|_: &str, _: &str| Some(HERE)).unwrap(), 0);
        assert_eq!(session_ids(&d), ids);
    }

    #[test]
    fn a_fifth_session_removes_the_lowest_one_of_an_old_incarnation_first() {
        let now = 100 * WEEK;
        let old = [2u8; 8];
        let d = db();
        // Nothing is 4 weeks old, so only the limit of 4 applies.
        let ids = leg_for_pruning(
            &d,
            &[
                (false, 100, HERE, None, now),
                (false, 200, old, None, now),
                (false, 300, HERE, None, now),
                (false, 400, old, None, now),
                (false, 500, HERE, None, now),
            ],
        );
        assert_eq!(d.prune_sessions(now, &|_: &str, _: &str| Some(HERE)).unwrap(), 1);
        assert_eq!(session_ids(&d), [ids[0], ids[2], ids[3], ids[4]]);

        // With every session of the current incarnation, the lowest goes,
        // unless it is the one the leg sends on.
        let d = db();
        let ids = leg_for_pruning(
            &d,
            &[
                (false, 100, HERE, None, now),
                (true, 200, HERE, None, now),
                (true, 300, HERE, None, now),
                (true, 400, HERE, None, now),
                (true, 500, HERE, None, now),
            ],
        );
        // The only session the peer holds for certain is the lowest: it sends.
        assert_eq!(d.prune_sessions(now, &|_: &str, _: &str| Some(HERE)).unwrap(), 1);
        assert_eq!(session_ids(&d), [ids[0], ids[2], ids[3], ids[4]]);
    }

    #[test]
    fn four_sessions_and_other_legs_are_left_alone() {
        let now = 100 * WEEK;
        let d = db();
        let ids = leg_for_pruning(
            &d,
            &[(false, 100, HERE, None, now), (false, 200, HERE, None, now), (false, 300, HERE, None, now), (false, 400, HERE, None, now)],
        );
        assert_eq!(d.prune_sessions(now, &|_: &str, _: &str| Some(HERE)).unwrap(), 0);
        assert_eq!(session_ids(&d), ids);
    }

    #[test]
    fn route_cleanup_paths_survive_repeated_migration_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("channels.db");
        let d = ChannelDb::open(&path).unwrap();
        let recovery = recovery();
        let (outbox_id, _) = d
            .commit_outbound(&OutboundCommit {
                sessions: Vec::new(),
                record: serde_json::json!({"sign": "one"}),
                shard_path: "pool-a/w0/00.json".into(),
                created_ms: 1,
                next_attempt_ms: 1,
                recovery: recovery.clone(),
                sent: None,
            })
            .unwrap();
        d.replace_outbound_record(
            outbox_id,
            &serde_json::json!({"sign": "two"}),
            "pool-b/w0/00.json",
            &recovery,
        )
        .unwrap();
        d.replace_outbound_record(
            outbox_id,
            &serde_json::json!({"sign": "three"}),
            "pool-c/w0/00.json",
            &recovery,
        )
        .unwrap();
        drop(d);

        let reopened = ChannelDb::open(&path).unwrap();
        assert_eq!(
            reopened.outbound_route_cleanup(outbox_id).unwrap(),
            vec!["pool-a/w0/00.json", "pool-b/w0/00.json"]
        );
        reopened.ack_outbound(outbox_id).unwrap();
        assert!(reopened
            .outbound_route_cleanup(outbox_id)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn migrates_v1_db_preserving_data_and_gaining_per_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("channels.db");
        // Seed a v1-shaped db: record-wide `msg.record_id UNIQUE` + `processed(sign_h PK)`,
        // one indexed message, user_version 0.
        {
            let raw = epix_db::Database::open(&path).unwrap();
            raw.execute_batch(
                "CREATE TABLE identity (identity_id INTEGER PRIMARY KEY AUTOINCREMENT, xid TEXT,
                     auth_address TEXT, derive_index INTEGER, bundle_json TEXT, scan_cursor INTEGER DEFAULT 0);
                 CREATE TABLE thread (thread_id INTEGER PRIMARY KEY AUTOINCREMENT, identity_id INTEGER,
                     conv_id TEXT, peer_xid TEXT, members TEXT, subject TEXT, snippet TEXT,
                     last_ms INTEGER DEFAULT 0, msg_count INTEGER DEFAULT 0, unread INTEGER DEFAULT 0,
                     starred INTEGER DEFAULT 0, archived INTEGER DEFAULT 0, enc INTEGER DEFAULT 0);
                 CREATE TABLE msg (msg_id INTEGER PRIMARY KEY AUTOINCREMENT, identity_id INTEGER,
                     thread_id INTEGER, conv_id TEXT, dir TEXT, sender_xid TEXT, subject TEXT, body TEXT,
                     enc INTEGER DEFAULT 0, sent_ms INTEGER DEFAULT 0, received_ms INTEGER DEFAULT 0,
                     epoch INTEGER DEFAULT 0, read INTEGER DEFAULT 0, sign_h BLOB UNIQUE);
                 CREATE TABLE processed (sign_h BLOB PRIMARY KEY NOT NULL);
                 INSERT INTO identity (identity_id, xid, auth_address, derive_index) VALUES (1,'mud.epix','epix1mud',0);
                 INSERT INTO identity (identity_id, xid, auth_address, derive_index) VALUES (2,'work.epix','epix1work',0);
                 INSERT INTO thread (thread_id, identity_id, conv_id) VALUES (1,1,'abcd');
                 INSERT INTO msg (identity_id, thread_id, conv_id, dir, subject, body, sign_h)
                     VALUES (1,1,'abcd','in','Hi','v1 body keep', X'0102');
                 INSERT INTO processed (sign_h) VALUES (X'0102');
                 PRAGMA user_version = 0;",
            )
            .unwrap();
        }

        // Opening via ChannelDb runs the v1→v2→v3 migrations.
        let d = ChannelDb::open(&path).unwrap();
        assert_eq!(d.user_version().unwrap(), ChannelDb::SCHEMA_VERSION, "migrated to latest schema");
        // v7 columns landed on the old identity table and read back with defaults.
        let rows = d.identities().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.enabled && r.setup.state == "keys"));

        // The v1 message survived the msg-table rebuild, FTS included.
        let msgs = d.messages(1, "abcd").unwrap();
        assert_eq!(msgs.len(), 1, "v1 message preserved through migration");
        assert_eq!(msgs[0]["body"].as_str(), Some("v1 body keep"));
        assert_eq!(d.search(1, "keep", 10).unwrap().len(), 1, "FTS rebuilt for the migrated row");

        // Per-identity now: the SAME sign_h under a DIFFERENT identity is allowed
        // (was impossible under v1's record-wide UNIQUE), while a same-identity
        // duplicate is still rejected.
        let conn = d.db.conn().unwrap();
        conn.execute(
            "INSERT INTO msg (identity_id, thread_id, conv_id, dir, sign_h) VALUES (2, 1, 'abcd', 'in', X'0102')",
            [],
        )
        .expect("same sign_h under a different identity is allowed after v2");
        assert!(
            conn.execute(
                "INSERT INTO msg (identity_id, thread_id, conv_id, dir, sign_h) VALUES (1, 1, 'abcd', 'in', X'0102')",
                [],
            )
            .is_err(),
            "a same-(sign_h, identity) duplicate is still rejected"
        );
    }
}
