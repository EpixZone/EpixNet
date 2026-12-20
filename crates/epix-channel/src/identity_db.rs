//! `private/channels/identity.db`: what belongs to an identity and not to one
//! channel xite.
//!
//! Each channel xite has its own private file ([`crate::ChannelDb`]) with its
//! threads, messages, sessions and outbox. This file holds the rest:
//!
//! - the identities and the state of their setup job;
//! - the device's incarnation (`inst`) and its prekey generations, with their
//!   private keys;
//! - the pinned signing and identity keys and latest bundle of each peer device;
//! - the consumed-opener set, which makes every thread opener single use;
//! - finalized device revocations;
//! - the list of channel files this node has created;
//! - the progress of the cutover from the single old file.
//!
//! Identity ids are allocated here and nowhere else. A channel file stores a
//! copy of the identity rows it uses, with the same ids.
//!
//! Deleting a prekey generation must be real: the row is deleted with
//! `secure_delete` on and the write-ahead log is truncated afterwards. This is
//! best effort: file-system snapshots, backups and flash storage can keep old
//! pages.

use crate::db::{IdentityRow, IdentitySetup, RevokedDevice};
use crate::identity_rows::{self, canonical_xid};
use epix_core::{Error, Result};
use epix_db::Database;
use epix_envelope::{OpenerClaim, OpenerLedger};
use rusqlite::OptionalExtension;
use serde_json::Value;

const SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS identity (
    identity_id   INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    xid           TEXT NOT NULL,
    auth_address  TEXT NOT NULL,
    derive_index  INTEGER NOT NULL,
    bundle_json   TEXT,
    enabled       INTEGER NOT NULL DEFAULT 1,
    setup_state   TEXT NOT NULL DEFAULT 'keys',
    setup_error   TEXT,
    setup_attempts INTEGER NOT NULL DEFAULT 0,
    setup_next_ms INTEGER NOT NULL DEFAULT 0,
    published_path TEXT,
    published_ms  INTEGER NOT NULL DEFAULT 0,
    published_peers INTEGER NOT NULL DEFAULT 0,
    -- The device's incarnation: 16 random bytes that change only when the
    -- device lost its sessions.
    inst          BLOB,
    -- Why this device has stopped rotating and publishing, or NULL.
    publish_hold  TEXT,
    UNIQUE(auth_address, derive_index));

-- One prekey generation a device holds. `secret` is the engine's private
-- half; `bundle_hash` names the signed bundle it was published under.
CREATE TABLE IF NOT EXISTS prekey (
    identity_id  INTEGER NOT NULL,
    pk_idx       INTEGER NOT NULL,
    secret       BLOB NOT NULL,
    enc          INTEGER NOT NULL DEFAULT 0,
    bundle_hash  BLOB,
    created_week INTEGER NOT NULL,
    exp_week     INTEGER NOT NULL,
    created_ms   INTEGER NOT NULL,
    PRIMARY KEY(identity_id, pk_idx));

-- What is kept of a deleted generation: enough to recognise one of this
-- device's own old bundles.
CREATE TABLE IF NOT EXISTS retired_prekey (
    identity_id INTEGER NOT NULL,
    bundle_hash BLOB NOT NULL,
    pk_idx      INTEGER NOT NULL,
    deleted_ms  INTEGER NOT NULL,
    PRIMARY KEY(identity_id, bundle_hash));

-- A prekey without a signed hash can also have consumed an index.
CREATE TABLE IF NOT EXISTS prekey_floor (
    identity_id INTEGER PRIMARY KEY NOT NULL,
    pk_idx INTEGER NOT NULL);

-- The long-lived keys of a linked device. Unlike the generation counter,
-- these bindings never move when a newer bundle is published.
CREATE TABLE IF NOT EXISTS peer_signing_pin (
    xid              TEXT NOT NULL,
    auth_address     TEXT NOT NULL,
    ik               BLOB NOT NULL CHECK(length(ik) = 32),
    signing_key_hash BLOB NOT NULL CHECK(length(signing_key_hash) = 32),
    PRIMARY KEY(xid, auth_address),
    UNIQUE(xid, ik));

-- The highest bundle seen for each peer device (a name and an identity key).
CREATE TABLE IF NOT EXISTS peer_pin (
    xid         TEXT NOT NULL,
    ik          BLOB NOT NULL,
    pk_idx      INTEGER NOT NULL,
    inst        BLOB NOT NULL,
    bundle_hash BLOB NOT NULL,
    conflict    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(xid, ik));

-- Every thread opener this node opened, until its generation is deleted.
-- state: 0 = claimed (the session may not be stored yet), 1 = done.
CREATE TABLE IF NOT EXISTS consumed_opener (
    tag         BLOB PRIMARY KEY NOT NULL,
    identity_id INTEGER NOT NULL,
    pk_idx      INTEGER NOT NULL,
    channel     TEXT NOT NULL,
    record_id   BLOB NOT NULL,
    state       INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS consumed_opener_channel ON consumed_opener(channel, state);
CREATE INDEX IF NOT EXISTS consumed_opener_generation ON consumed_opener(identity_id, pk_idx);

CREATE TABLE IF NOT EXISTS revoked_device (
    xid          TEXT NOT NULL,
    auth_address TEXT NOT NULL DEFAULT '',
    peer_ik      TEXT NOT NULL DEFAULT '',
    observed_ms  INTEGER NOT NULL,
    PRIMARY KEY(xid, auth_address, peer_ik));

-- Every channel file this node has created. Creating a file for a channel
-- that is already listed means the earlier file was lost.
CREATE TABLE IF NOT EXISTS channel_file (
    channel    TEXT PRIMARY KEY NOT NULL,
    created_ms INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL);
";

const CUTOVER_KEY: &str = "cutover";

/// A step of the cutover from the single old private file. The stored value
/// names the step to run next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutoverStep {
    /// The last pass over the old pool with the old receive path.
    Pass,
    /// Split the old file and wipe what the new handshake cannot use.
    Migrate,
    /// Delete the old pool's files.
    Cleanup,
    /// Create the first prekey generation of every device and publish it.
    Keys,
    /// Nothing is left to do.
    Done,
}

impl CutoverStep {
    pub fn as_str(self) -> &'static str {
        match self {
            CutoverStep::Pass => "pass",
            CutoverStep::Migrate => "migrate",
            CutoverStep::Cleanup => "cleanup",
            CutoverStep::Keys => "keys",
            CutoverStep::Done => "done",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "pass" => CutoverStep::Pass,
            "migrate" => CutoverStep::Migrate,
            "cleanup" => CutoverStep::Cleanup,
            "keys" => CutoverStep::Keys,
            "done" => CutoverStep::Done,
            _ => return None,
        })
    }
}

/// One prekey generation as stored.
#[derive(Clone)]
pub struct PrekeyRow {
    pub pk_idx: u32,
    /// The engine's private half of the generation.
    pub secret: Vec<u8>,
    /// The hash of the signed bundle it was published under; `None` until
    /// that bundle exists.
    pub bundle_hash: Option<[u8; 32]>,
    pub created_week: i64,
    /// The last week in which a sender may start a thread with it.
    pub exp_week: i64,
    pub created_ms: i64,
}

impl Drop for PrekeyRow {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
    }
}

/// The pinned bundle of one peer device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPin {
    pub pk_idx: u32,
    pub inst: [u8; 16],
    pub bundle_hash: [u8; 32],
    /// Two different bundles were seen with this `pk_idx`. No thread is
    /// started to the device until a bundle with a higher one appears.
    pub conflict: bool,
}

/// A row of the consumed-opener set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedOpener {
    pub tag: [u8; 32],
    pub identity_id: i64,
    pub pk_idx: u32,
    pub channel: String,
    pub record_id: [u8; 16],
    pub done: bool,
}

/// The shared identity database.
#[derive(Clone)]
pub struct IdentityDb {
    db: Database,
    enc_key: Option<[u8; 32]>,
}

fn db_err(e: rusqlite::Error) -> Error {
    Error::Db(e.to_string())
}

fn blob<const N: usize>(bytes: Vec<u8>, what: &str) -> Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| Error::Db(format!("identity.db: {what} has the wrong length")))
}

impl IdentityDb {
    /// Open (creating if needed) the file at `path`.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self> {
        Self::open_file(path.as_ref(), None)
    }

    /// Open the file with at-rest encryption of the prekey secrets under
    /// `key`. The key comes from the seed, so this protects against someone
    /// who has the file and not the seed, and no one else.
    pub fn open_encrypted(path: impl AsRef<std::path::Path>, key: [u8; 32]) -> Result<Self> {
        Self::open_file(path.as_ref(), Some(key))
    }

    fn open_file(path: &std::path::Path, enc_key: Option<[u8; 32]>) -> Result<Self> {
        crate::db::prepare_channel_db_path(path)?;
        let db = Database::open(path)?;
        crate::db::harden_channel_db_files(path)?;
        let opened = Self::open_inner(db, enc_key)?;
        crate::db::harden_channel_db_files(path)?;
        Ok(opened)
    }

    /// An in-memory database (tests, and nodes with no data dir).
    pub fn memory() -> Result<Self> {
        Self::open_inner(Database::open_in_memory()?, None)
    }

    pub fn memory_encrypted(key: [u8; 32]) -> Result<Self> {
        Self::open_inner(Database::open_in_memory()?, Some(key))
    }

    fn open_inner(db: Database, enc_key: Option<[u8; 32]>) -> Result<Self> {
        let me = IdentityDb { db, enc_key };
        let mut conn = me.db.conn()?;
        conn.execute_batch("PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;")
            .map_err(db_err)?;
        // Read the version *after* taking the writer lock. A second start
        // must never retire keys the first start has just published.
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let version: i64 = tx
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(db_err)?;
        if !(0..=2).contains(&version) {
            return Err(Error::Db(format!("unsupported identity schema {version}")));
        }
        tx.execute_batch(SCHEMA).map_err(db_err)?;
        if version == 0 {
            me.retire_v4_bundles(&tx)?;
        }
        if version < 2 {
            // A peer restored from its seed can start its first hybrid bundle
            // at generation one under the same IK. The v6 verifier refuses
            // all earlier bundles. Keep our own v5 prekeys for delayed mail.
            // Older clients refuse version 2 and cannot rewrite the new pins.
            tx.execute_batch("DELETE FROM peer_pin; PRAGMA user_version=2;")
                .map_err(db_err)?;
        }
        let sealed = me.seal_plain_prekeys(&tx)?;
        tx.commit().map_err(db_err)?;
        if version == 0 || sealed {
            truncate_wal(&conn);
        }
        Ok(me)
    }

    /// Seal the prekeys an earlier start kept in the clear. Turning at-rest
    /// encryption on must cover the secrets already in the file, as it does in
    /// a channel's file. `secure_delete` wipes the old cell and the caller
    /// truncates the log, so the plain bytes do not stay behind either.
    fn seal_plain_prekeys(&self, tx: &rusqlite::Transaction<'_>) -> Result<bool> {
        use zeroize::Zeroize;
        if self.enc_key.is_none() {
            return Ok(false);
        }
        let plain: Vec<(i64, Vec<u8>)> = {
            let mut stmt = tx
                .prepare("SELECT rowid, secret FROM prekey WHERE enc=0")
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(db_err)?;
            rows.collect::<rusqlite::Result<_>>().map_err(db_err)?
        };
        let found = !plain.is_empty();
        for (rowid, mut secret) in plain {
            let (stored, enc) = self.seal_secret(&secret);
            secret.zeroize();
            tx.execute(
                "UPDATE prekey SET secret=?1, enc=?2 WHERE rowid=?3",
                rusqlite::params![stored, enc, rowid],
            )
            .map_err(db_err)?;
        }
        Ok(found)
    }

    /// Retire v4 prekeys. Retain local counters, publication holds,
    /// revocations and replay witnesses across the change.
    fn retire_v4_bundles(&self, tx: &rusqlite::Transaction<'_>) -> Result<()> {
        use zeroize::Zeroize;
        {
            let mut stmt = tx
                .prepare("SELECT secret FROM prekey WHERE enc=1")
                .map_err(db_err)?;
            let mut rows = stmt.query([]).map_err(db_err)?;
            while let Some(row) = rows.next().map_err(db_err)? {
                self.open_secret(row.get(0).map_err(db_err)?, 1)?.zeroize();
            }
        }
        tx.execute(
            "INSERT OR IGNORE INTO retired_prekey (identity_id, bundle_hash, pk_idx, deleted_ms)
             SELECT identity_id, bundle_hash, pk_idx, ?1 FROM prekey WHERE bundle_hash IS NOT NULL",
            [epix_core::time::now_ms()],
        )
        .map_err(db_err)?;
        tx.execute_batch(
            "INSERT INTO prekey_floor (identity_id, pk_idx)
                 SELECT identity_id, MAX(pk_idx) FROM prekey GROUP BY identity_id
                 ON CONFLICT(identity_id) DO UPDATE SET pk_idx=MAX(pk_idx,excluded.pk_idx);
             DELETE FROM prekey;
             UPDATE consumed_opener SET state=1 WHERE state=0;",
        )
        .map_err(db_err)?;
        let ids = {
            let mut stmt = tx
                .prepare("SELECT identity_id FROM identity")
                .map_err(db_err)?;
            let rows = stmt.query_map([], |r| r.get::<_, i64>(0)).map_err(db_err)?;
            rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db_err)?
        };
        for id in ids {
            let mut inst = [0u8; 16];
            getrandom::fill(&mut inst).map_err(|e| Error::Db(e.to_string()))?;
            tx.execute(
                "UPDATE identity SET inst=?1, bundle_json=NULL,
                     setup_state=CASE WHEN enabled=1 THEN 'keys' ELSE 'off' END,
                     setup_error=NULL, setup_attempts=0, setup_next_ms=0,
                     published_path=NULL, published_ms=0, published_peers=0
                 WHERE identity_id=?2",
                rusqlite::params![inst.as_slice(), id],
            )
            .map_err(db_err)?;
        }
        Ok(())
    }

    // --- identities ---------------------------------------------------------

    /// Insert or update one identity, keyed by its linked address and derive
    /// index. Returns its id.
    pub fn upsert_identity(
        &self,
        xid: &str,
        auth_address: &str,
        derive_index: i64,
        bundle_json: Option<&str>,
    ) -> Result<i64> {
        identity_rows::upsert(&self.db, xid, auth_address, derive_index, bundle_json)
    }

    /// Insert an identity row with the id it already has in a channel file:
    /// used when this file is rebuilt from the copies the channel files keep.
    pub fn adopt_identity(&self, row: &IdentityRow) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute(
            "INSERT OR IGNORE INTO identity
                (identity_id, xid, auth_address, derive_index, bundle_json, enabled, setup_state,
                 setup_error, setup_attempts, setup_next_ms, published_path, published_ms,
                 published_peers)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            rusqlite::params![
                row.identity_id,
                row.xid,
                row.auth_address,
                row.derive_index,
                row.bundle_json,
                row.enabled as i64,
                row.setup.state,
                row.setup.error,
                row.setup.attempts,
                row.setup.next_ms,
                row.setup.published_path,
                row.setup.published_ms,
                row.setup.published_peers,
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// All identities, newest first.
    pub fn identities(&self) -> Result<Vec<IdentityRow>> {
        identity_rows::select(&self.db, "", &[])
    }

    pub fn identity_by_id(&self, identity_id: i64) -> Result<Option<IdentityRow>> {
        identity_rows::by_id(&self.db, identity_id)
    }

    /// One identity by its linked address (any derive index; the first wins).
    pub fn identity_by_auth(&self, auth_address: &str) -> Result<Option<IdentityRow>> {
        identity_rows::by_auth(&self.db, auth_address)
    }

    pub fn set_identity_enabled(&self, identity_id: i64, enabled: bool) -> Result<()> {
        identity_rows::set_enabled(&self.db, identity_id, enabled)
    }

    pub fn set_identity_bundle(&self, identity_id: i64, bundle_json: Option<&str>) -> Result<()> {
        self.db.execute(
            "UPDATE identity SET bundle_json=? WHERE identity_id=?",
            &[
                bundle_json.map(Value::from).unwrap_or(Value::Null),
                Value::from(identity_id),
            ],
        )?;
        Ok(())
    }

    /// Persist one identity's setup-job state.
    pub fn set_identity_setup(&self, identity_id: i64, setup: &IdentitySetup) -> Result<()> {
        identity_rows::set_setup(&self.db, identity_id, setup)
    }

    /// Forget an identity here: its row, its generations (really deleted) and
    /// its consumed openers. The caller removes it from every channel file.
    pub fn delete_identity(&self, identity_id: i64) -> Result<()> {
        let mut conn = self.db.conn()?;
        conn.execute_batch("PRAGMA secure_delete=ON;")
            .map_err(db_err)?;
        let tx = conn.transaction().map_err(db_err)?;
        for sql in [
            "DELETE FROM prekey WHERE identity_id=?1",
            "DELETE FROM retired_prekey WHERE identity_id=?1",
            "DELETE FROM prekey_floor WHERE identity_id=?1",
            "DELETE FROM consumed_opener WHERE identity_id=?1",
            "DELETE FROM identity WHERE identity_id=?1",
        ] {
            tx.execute(sql, rusqlite::params![identity_id])
                .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        truncate_wal(&conn);
        Ok(())
    }

    /// Why this device has stopped rotating and publishing, if it has.
    pub fn publish_hold(&self, identity_id: i64) -> Result<Option<String>> {
        let conn = self.db.conn()?;
        conn.query_row(
            "SELECT publish_hold FROM identity WHERE identity_id=?1",
            rusqlite::params![identity_id],
            |row| row.get(0),
        )
        .map_err(db_err)
    }

    pub fn set_publish_hold(&self, identity_id: i64, reason: Option<&str>) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute(
            "UPDATE identity SET publish_hold=?2 WHERE identity_id=?1",
            rusqlite::params![identity_id, reason],
        )
        .map_err(db_err)?;
        Ok(())
    }

    // --- incarnation --------------------------------------------------------

    /// The device's `inst`, if one was ever made.
    pub fn inst(&self, identity_id: i64) -> Result<Option<[u8; 16]>> {
        let conn = self.db.conn()?;
        let stored: Option<Vec<u8>> = conn
            .query_row(
                "SELECT inst FROM identity WHERE identity_id=?1",
                rusqlite::params![identity_id],
                |row| row.get(0),
            )
            .map_err(db_err)?;
        stored.map(|bytes| blob(bytes, "inst")).transpose()
    }

    /// Set the device's `inst`: on first setup, and again whenever the device
    /// lost its sessions.
    pub fn set_inst(&self, identity_id: i64, inst: &[u8; 16]) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute(
            "UPDATE identity SET inst=?2 WHERE identity_id=?1",
            rusqlite::params![identity_id, inst.as_slice()],
        )
        .map_err(db_err)?;
        Ok(())
    }

    // --- prekey generations -------------------------------------------------

    fn seal_secret(&self, secret: &[u8]) -> (Vec<u8>, i64) {
        match &self.enc_key {
            Some(key) => (crate::enc::seal(key, secret), 1),
            None => (secret.to_vec(), 0),
        }
    }

    fn open_secret(&self, stored: Vec<u8>, enc: i64) -> Result<Vec<u8>> {
        if enc == 0 {
            return Ok(stored);
        }
        let key = self.enc_key.as_ref().ok_or_else(|| {
            Error::Db("identity.db: prekeys are encrypted and no key was given".into())
        })?;
        crate::enc::open(key, &stored)
            .ok_or_else(|| Error::Db("identity.db: a prekey does not open under this key".into()))
    }

    /// Store a new generation.
    pub fn insert_prekey(&self, identity_id: i64, row: &PrekeyRow) -> Result<()> {
        let (stored, enc) = self.seal_secret(&row.secret);
        let conn = self.db.conn()?;
        conn.execute(
            "INSERT INTO prekey
                (identity_id, pk_idx, secret, enc, bundle_hash, created_week, exp_week, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                identity_id,
                row.pk_idx,
                stored,
                enc,
                row.bundle_hash.as_ref().map(|h| h.as_slice()),
                row.created_week,
                row.exp_week,
                row.created_ms,
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Record the bundle a generation was published under.
    pub fn set_prekey_bundle_hash(
        &self,
        identity_id: i64,
        pk_idx: u32,
        bundle_hash: &[u8; 32],
    ) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute(
            "UPDATE prekey SET bundle_hash=?3 WHERE identity_id=?1 AND pk_idx=?2",
            rusqlite::params![identity_id, pk_idx, bundle_hash.as_slice()],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// The generations a device holds, oldest first.
    pub fn prekeys(&self, identity_id: i64) -> Result<Vec<PrekeyRow>> {
        let conn = self.db.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT pk_idx, secret, enc, bundle_hash, created_week, exp_week, created_ms
                 FROM prekey WHERE identity_id=?1 ORDER BY pk_idx",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params![identity_id], |row| {
                Ok((
                    row.get::<_, u32>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (pk_idx, stored, enc, hash, created_week, exp_week, created_ms) =
                row.map_err(db_err)?;
            out.push(PrekeyRow {
                pk_idx,
                secret: self.open_secret(stored, enc)?,
                bundle_hash: hash.map(|h| blob(h, "bundle hash")).transpose()?,
                created_week,
                exp_week,
                created_ms,
            });
        }
        Ok(out)
    }

    /// Delete one generation for good, with the consumed openers it opened,
    /// and keep only the hash of its bundle. The page that held the keys is
    /// overwritten and the write-ahead log is truncated.
    pub fn delete_prekey(&self, identity_id: i64, pk_idx: u32, now_ms: i64) -> Result<()> {
        let mut conn = self.db.conn()?;
        conn.execute_batch("PRAGMA secure_delete=ON;")
            .map_err(db_err)?;
        let tx = conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT OR IGNORE INTO retired_prekey (identity_id, bundle_hash, pk_idx, deleted_ms)
             SELECT identity_id, bundle_hash, pk_idx, ?3 FROM prekey
             WHERE identity_id=?1 AND pk_idx=?2 AND bundle_hash IS NOT NULL",
            rusqlite::params![identity_id, pk_idx, now_ms],
        )
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM consumed_opener WHERE identity_id=?1 AND pk_idx=?2",
            rusqlite::params![identity_id, pk_idx],
        )
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM prekey WHERE identity_id=?1 AND pk_idx=?2",
            rusqlite::params![identity_id, pk_idx],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        truncate_wal(&conn);
        Ok(())
    }

    /// Whether `bundle_hash` names a bundle of a generation this device made,
    /// held or deleted.
    pub fn is_own_bundle(&self, identity_id: i64, bundle_hash: &[u8; 32]) -> Result<bool> {
        let conn = self.db.conn()?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM prekey WHERE identity_id=?1 AND bundle_hash=?2)
                 OR EXISTS(SELECT 1 FROM retired_prekey WHERE identity_id=?1 AND bundle_hash=?2)",
            rusqlite::params![identity_id, bundle_hash.as_slice()],
            |row| row.get(0),
        )
        .map_err(db_err)
    }

    /// The highest `pk_idx` this device has made, held or deleted.
    pub fn highest_own_pk_idx(&self, identity_id: i64) -> Result<Option<u32>> {
        let conn = self.db.conn()?;
        conn.query_row(
            "SELECT MAX(pk_idx) FROM (
                 SELECT pk_idx FROM prekey WHERE identity_id=?1
                 UNION ALL SELECT pk_idx FROM retired_prekey WHERE identity_id=?1
                 UNION ALL SELECT pk_idx FROM prekey_floor WHERE identity_id=?1)",
            rusqlite::params![identity_id],
            |row| row.get(0),
        )
        .map_err(db_err)
    }

    // --- peer pins ----------------------------------------------------------

    /// Check the permanent identity key and SHA-256 of the ML-DSA public key
    /// of a verified bundle. Only allow first use after verifying the device's
    /// link to the name. Without that permission a missing pin returns false.
    /// Every channel shares these bindings, including across prekey rotations.
    pub fn check_signing_pin(
        &self,
        xid: &str,
        auth: &str,
        ik: &[u8; 32],
        signing_key_hash: &[u8; 32],
        allow_first_use: bool,
    ) -> Result<bool> {
        let xid = canonical_xid(&xid.to_ascii_lowercase());
        let conn = self.db.conn()?;
        let params = rusqlite::params![xid, auth, ik.as_slice(), signing_key_hash.as_slice()];
        // Existing pins are immutable, so the common path needs no writer lock.
        let check = || {
            conn.query_row(
                "SELECT ik=?3 AND signing_key_hash=?4 FROM peer_signing_pin
                 WHERE xid=?1 AND auth_address=?2",
                params,
                |row| row.get::<_, bool>(0),
            )
            .optional()
            .map_err(db_err)
        };
        if let Some(matches) = check()? {
            return Ok(matches);
        }
        if !allow_first_use {
            return Ok(false);
        }
        // Both uniqueness constraints are enforced by one atomic insert.
        // A concurrent first use may have pinned the exact same keys.
        let inserted = conn
            .execute(
                "INSERT INTO peer_signing_pin (xid, auth_address, ik, signing_key_hash)
                 VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
                params,
            )
            .map_err(db_err)?;
        Ok(inserted == 1 || check()? == Some(true))
    }

    pub fn pin(&self, xid: &str, ik: &[u8; 32]) -> Result<Option<PeerPin>> {
        let conn = self.db.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT pk_idx, inst, bundle_hash, conflict FROM peer_pin WHERE xid=?1 AND ik=?2",
            )
            .map_err(db_err)?;
        let mut rows = stmt
            .query_map(
                rusqlite::params![canonical_xid(xid), ik.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, u32>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .map_err(db_err)?;
        let Some(row) = rows.next() else {
            return Ok(None);
        };
        let (pk_idx, inst, hash, conflict) = row.map_err(db_err)?;
        Ok(Some(PeerPin {
            pk_idx,
            inst: blob(inst, "pinned inst")?,
            bundle_hash: blob(hash, "pinned bundle hash")?,
            conflict: conflict != 0,
        }))
    }

    /// Apply the pin rule to a verified bundle of a peer device and return the
    /// pin that results. A bundle with a higher `pk_idx` moves the pin and
    /// ends a conflict. One with a lower `pk_idx` changes nothing. A different
    /// bundle with the pinned `pk_idx` is a conflict: the pin stays and is
    /// marked.
    pub fn observe_bundle(
        &self,
        xid: &str,
        ik: &[u8; 32],
        pk_idx: u32,
        inst: &[u8; 16],
        bundle_hash: &[u8; 32],
    ) -> Result<PeerPin> {
        let xid = canonical_xid(xid);
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        let current: Option<(u32, Vec<u8>, Vec<u8>, i64)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT pk_idx, inst, bundle_hash, conflict FROM peer_pin WHERE xid=?1 AND ik=?2",
                )
                .map_err(db_err)?;
            let mut rows = stmt
                .query_map(rusqlite::params![xid, ik.as_slice()], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })
                .map_err(db_err)?;
            rows.next().transpose().map_err(db_err)?
        };
        let offered = PeerPin {
            pk_idx,
            inst: *inst,
            bundle_hash: *bundle_hash,
            conflict: false,
        };
        let pin = match current {
            None => offered,
            Some((pinned_idx, _, _, _)) if pk_idx > pinned_idx => offered,
            Some((pinned_idx, pinned_inst, pinned_hash, conflict)) => {
                let pinned = PeerPin {
                    pk_idx: pinned_idx,
                    inst: blob(pinned_inst, "pinned inst")?,
                    bundle_hash: blob(pinned_hash, "pinned bundle hash")?,
                    conflict: conflict != 0,
                };
                if pk_idx < pinned_idx || pinned.bundle_hash == *bundle_hash {
                    tx.commit().map_err(db_err)?;
                    return Ok(pinned);
                }
                PeerPin {
                    conflict: true,
                    ..pinned
                }
            }
        };
        tx.execute(
            "INSERT INTO peer_pin (xid, ik, pk_idx, inst, bundle_hash, conflict)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(xid, ik) DO UPDATE SET pk_idx=excluded.pk_idx, inst=excluded.inst,
                 bundle_hash=excluded.bundle_hash, conflict=excluded.conflict",
            rusqlite::params![
                xid,
                ik.as_slice(),
                pin.pk_idx,
                pin.inst.as_slice(),
                pin.bundle_hash.as_slice(),
                pin.conflict as i64,
            ],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(pin)
    }

    // --- consumed openers ---------------------------------------------------

    /// Step 1 of accepting an opener: claim its tag.
    pub fn claim_opener(
        &self,
        tag: &[u8; 32],
        identity_id: i64,
        pk_idx: u32,
        channel: &str,
        record_id: &[u8; 16],
    ) -> Result<OpenerClaim> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        let state: Option<i64> = {
            let mut stmt = tx
                .prepare("SELECT state FROM consumed_opener WHERE tag=?1")
                .map_err(db_err)?;
            let mut rows = stmt
                .query_map(rusqlite::params![tag.as_slice()], |row| row.get(0))
                .map_err(db_err)?;
            rows.next().transpose().map_err(db_err)?
        };
        let outcome = match state {
            Some(1) => OpenerClaim::Done,
            Some(_) => OpenerClaim::Pending,
            None => {
                tx.execute(
                    "INSERT INTO consumed_opener (tag, identity_id, pk_idx, channel, record_id, state)
                     VALUES (?1, ?2, ?3, ?4, ?5, 0)",
                    rusqlite::params![
                        tag.as_slice(),
                        identity_id,
                        pk_idx,
                        channel,
                        record_id.as_slice()
                    ],
                )
                .map_err(db_err)?;
                OpenerClaim::Claimed
            }
        };
        tx.commit().map_err(db_err)?;
        Ok(outcome)
    }

    /// Step 3 of accepting an opener: the session is stored.
    pub fn finish_opener(&self, tag: &[u8; 32]) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute(
            "UPDATE consumed_opener SET state=1 WHERE tag=?1",
            rusqlite::params![tag.as_slice()],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Set a `done` row back to `claimed`: the first step of removing a
    /// pending row for room.
    pub fn reclaim_opener(&self, tag: &[u8; 32]) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute(
            "UPDATE consumed_opener SET state=0 WHERE tag=?1",
            rusqlite::params![tag.as_slice()],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Release a claim whose session was never stored, so the opener can be
    /// accepted on a later pass.
    pub fn release_opener(&self, tag: &[u8; 32]) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute(
            "DELETE FROM consumed_opener WHERE tag=?1 AND state=0",
            rusqlite::params![tag.as_slice()],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// The `claimed` rows of one channel: checked when its file is opened.
    pub fn claimed_openers(&self, channel: &str) -> Result<Vec<ConsumedOpener>> {
        let conn = self.db.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT tag, identity_id, pk_idx, record_id FROM consumed_opener
                 WHERE channel=?1 AND state=0",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params![channel], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, u32>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (tag, identity_id, pk_idx, record_id) = row.map_err(db_err)?;
            out.push(ConsumedOpener {
                tag: blob(tag, "opener tag")?,
                identity_id,
                pk_idx,
                channel: channel.to_string(),
                record_id: blob(record_id, "record id")?,
                done: false,
            });
        }
        Ok(out)
    }

    /// Whether any opener of this identity and generation is still `claimed`.
    /// A generation is not deleted while one is.
    pub fn has_claimed_openers(&self, identity_id: i64, pk_idx: u32) -> Result<bool> {
        let conn = self.db.conn()?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM consumed_opener
                           WHERE identity_id=?1 AND pk_idx=?2 AND state=0)",
            rusqlite::params![identity_id, pk_idx],
            |row| row.get(0),
        )
        .map_err(db_err)
    }

    /// Set every `claimed` row of a channel to `done` without a check: its
    /// file was lost and may have held the session.
    pub fn finish_claimed_openers(&self, channel: &str) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute(
            "UPDATE consumed_opener SET state=1 WHERE channel=?1 AND state=0",
            rusqlite::params![channel],
        )
        .map_err(db_err)?;
        Ok(())
    }

    // --- revoked devices ----------------------------------------------------

    /// Persist one finalized revocation snapshot atomically.
    pub fn remember_revoked_devices(
        &self,
        devices: &[RevokedDevice],
        observed_ms: i64,
    ) -> Result<()> {
        identity_rows::remember_revoked(&self.db, devices, observed_ms)
    }

    /// Every revocation on record: a new channel file starts with a copy.
    pub fn revoked_devices(&self) -> Result<Vec<RevokedDevice>> {
        identity_rows::revoked(&self.db)
    }

    // --- channel files ------------------------------------------------------

    /// Record that a file is being created for `channel`. Returns `true` when
    /// the channel was already on the list: the earlier file was lost, with
    /// its sessions, and the device must start a new incarnation.
    pub fn note_channel_file(&self, channel: &str, now_ms: i64) -> Result<bool> {
        let conn = self.db.conn()?;
        let inserted = conn
            .execute(
                "INSERT OR IGNORE INTO channel_file (channel, created_ms) VALUES (?1, ?2)",
                rusqlite::params![channel, now_ms],
            )
            .map_err(db_err)?;
        Ok(inserted == 0)
    }

    /// Record that a file is about to be created for `channel`. This runs
    /// before the file is created, so that a crash in between is seen as a
    /// lost file on the next start and never as a file that was always there.
    ///
    /// Returns `true` when the channel was already on the list: the earlier
    /// file was lost, with its sessions. Every identity that has an
    /// incarnation then gets a new one and is set to publish again, and that
    /// publish makes the new generation. A claim on an opener of the channel
    /// becomes `done` without a check, because the lost file may have held
    /// its session. All of it is one transaction.
    pub fn begin_channel_file(&self, channel: &str, now_ms: i64) -> Result<bool> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO channel_file (channel, created_ms) VALUES (?1, ?2)",
                rusqlite::params![channel, now_ms],
            )
            .map_err(db_err)?;
        let lost = inserted == 0;
        tx.execute(
            "UPDATE consumed_opener SET state=1 WHERE channel=?1 AND state=0",
            rusqlite::params![channel],
        )
        .map_err(db_err)?;
        if lost {
            let ids: Vec<i64> = {
                let mut stmt = tx
                    .prepare("SELECT identity_id FROM identity WHERE inst IS NOT NULL")
                    .map_err(db_err)?;
                let rows = stmt.query_map([], |row| row.get(0)).map_err(db_err)?;
                rows.collect::<std::result::Result<_, _>>().map_err(db_err)?
            };
            for identity_id in ids {
                let mut inst = [0u8; 16];
                getrandom::fill(&mut inst).map_err(|e| Error::Db(e.to_string()))?;
                tx.execute(
                    "UPDATE identity SET inst=?2,
                         setup_state=CASE setup_state WHEN 'off' THEN 'off' ELSE 'keys' END,
                         setup_error=NULL, setup_attempts=0, setup_next_ms=0
                     WHERE identity_id=?1",
                    rusqlite::params![identity_id, inst.as_slice()],
                )
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(lost)
    }

    /// Settle the claims a crash left on a channel's openers. This runs when
    /// the channel's file is opened, before it is scanned or used for
    /// sending. `stored` says whether the file holds the processed mark of
    /// the claim's record and identity: with it the session was stored and
    /// the claim becomes `done`; without it the claim is released and the
    /// next pass accepts the opener.
    pub fn settle_claimed_openers(
        &self,
        channel: &str,
        stored: impl Fn(&ConsumedOpener) -> Result<bool>,
    ) -> Result<()> {
        for opener in self.claimed_openers(channel)? {
            if stored(&opener)? {
                self.finish_opener(&opener.tag)?;
            } else {
                self.release_opener(&opener.tag)?;
            }
        }
        Ok(())
    }

    pub fn channel_files(&self) -> Result<Vec<String>> {
        let conn = self.db.conn()?;
        let mut stmt = conn
            .prepare("SELECT channel FROM channel_file ORDER BY channel")
            .map_err(db_err)?;
        let rows = stmt.query_map([], |row| row.get(0)).map_err(db_err)?;
        rows.map(|row| row.map_err(db_err)).collect()
    }

    // --- cutover ------------------------------------------------------------

    /// The cutover step to run next, or `None` when no cutover was ever
    /// started on this node.
    pub fn cutover_step(&self) -> Result<Option<CutoverStep>> {
        Ok(self.meta(CUTOVER_KEY)?.and_then(|v| CutoverStep::parse(&v)))
    }

    pub fn set_cutover_step(&self, step: CutoverStep) -> Result<()> {
        self.set_meta(CUTOVER_KEY, step.as_str())
    }

    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        let conn = self.db.conn()?;
        let mut stmt = conn
            .prepare("SELECT value FROM meta WHERE key=?1")
            .map_err(db_err)?;
        let mut rows = stmt
            .query_map(rusqlite::params![key], |row| row.get(0))
            .map_err(db_err)?;
        rows.next().transpose().map_err(db_err)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.db.conn()?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            rusqlite::params![key, value],
        )
        .map_err(db_err)?;
        Ok(())
    }
}

impl OpenerLedger for IdentityDb {
    fn claim(
        &self,
        tag: &[u8; 32],
        identity_id: i64,
        pk_idx: u32,
        channel: &str,
        record_id: &[u8; 16],
    ) -> Result<OpenerClaim> {
        self.claim_opener(tag, identity_id, pk_idx, channel, record_id)
    }

    fn finish(&self, tag: &[u8; 32]) -> Result<()> {
        self.finish_opener(tag)
    }

    fn reclaim_for_eviction(
        &self,
        tag: &[u8; 32],
    ) -> Result<epix_envelope::store::PendingEviction> {
        use epix_envelope::store::PendingEviction;
        let conn = self.db.conn()?;
        let reclaimed = conn
            .execute(
                "UPDATE consumed_opener SET state=0 WHERE tag=?1 AND state=1",
                [tag.as_slice()],
            )
            .map_err(db_err)?;
        if reclaimed == 1 {
            return Ok(PendingEviction::Reclaimed);
        }
        let busy: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM consumed_opener WHERE tag=?1)",
                [tag.as_slice()],
                |row| row.get(0),
            )
            .map_err(db_err)?;
        Ok(if busy {
            PendingEviction::Busy
        } else {
            PendingEviction::GenerationGone
        })
    }

    fn release(&self, tag: &[u8; 32]) -> Result<()> {
        self.release_opener(tag)
    }
}

/// Truncate the write-ahead log, so that pages a delete just overwrote do not
/// survive in it. Best effort: a busy reader can keep the log alive, and a
/// database that does not use a write-ahead log has none.
pub(crate) fn truncate_wal(conn: &rusqlite::Connection) {
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: &str = "epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c";
    const CHANNEL: &str = "epix1pvta40a8d944w3npr9ztqrfh3wec53hh2je4fa";

    fn db_with_identity() -> (IdentityDb, i64) {
        let db = IdentityDb::memory().unwrap();
        let id = db.upsert_identity("alice.epix", ADDR, 0, None).unwrap();
        (db, id)
    }

    fn prekey(pk_idx: u32, fill: u8) -> PrekeyRow {
        PrekeyRow {
            pk_idx,
            secret: vec![fill; 96],
            bundle_hash: Some([fill; 32]),
            created_week: 2970,
            exp_week: 2986,
            created_ms: 1,
        }
    }

    /// Every byte of the identity file and of the files SQLite keeps beside
    /// it.
    fn file_bytes(path: &std::path::Path) -> Vec<u8> {
        let mut all = std::fs::read(path).unwrap();
        for sidecar in ["-wal", "-shm"] {
            let mut name = path.as_os_str().to_owned();
            name.push(sidecar);
            all.extend(std::fs::read(std::path::PathBuf::from(name)).unwrap_or_default());
        }
        all
    }

    #[test]
    fn turning_encryption_on_seals_the_prekeys_already_kept() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("identity.db");
        let secret = vec![0xA7u8; 96];
        let db = IdentityDb::open(&path).unwrap();
        let id = db.upsert_identity("alice.epix", ADDR, 0, None).unwrap();
        db.insert_prekey(id, &prekey(7, 0xA7)).unwrap();
        drop(db);
        let holds_secret = |bytes: &[u8]| bytes.windows(secret.len()).any(|w| w == &secret[..]);
        assert!(holds_secret(&file_bytes(&path)));

        let db = IdentityDb::open_encrypted(&path, [17; 32]).unwrap();
        let enc: i64 = db
            .db
            .conn()
            .unwrap()
            .query_row("SELECT enc FROM prekey", [], |r| r.get(0))
            .unwrap();
        assert_eq!(enc, 1);
        assert_eq!(db.prekeys(id).unwrap()[0].secret, secret);
        // Gone from the file and from its log while the node still runs.
        assert!(!holds_secret(&file_bytes(&path)));
        drop(db);
        assert!(!holds_secret(&file_bytes(&path)));
        // Sealed rows need the key from then on.
        assert!(IdentityDb::open_encrypted(&path, [18; 32])
            .unwrap()
            .prekeys(id)
            .is_err());
        assert_eq!(
            IdentityDb::open_encrypted(&path, [17; 32])
                .unwrap()
                .prekeys(id)
                .unwrap()[0]
                .secret,
            secret
        );
    }

    #[test]
    fn v4_upgrade_republishes_once_and_preserves_revocations_and_replay_protection() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("identity.db");
        let key = [17; 32];
        let db = IdentityDb::open_encrypted(&path, key).unwrap();
        let id = db
            .upsert_identity("alice.epix", ADDR, 0, Some(r#"{"v":4}"#))
            .unwrap();
        let off = db.upsert_identity("off.epix", "disabled", 0, None).unwrap();
        db.set_identity_enabled(off, false).unwrap();
        db.set_publish_hold(off, Some("retired")).unwrap();
        db.set_identity_setup(
            id,
            &IdentitySetup {
                state: "published".into(),
                published_path: Some("data.json".into()),
                published_ms: 321,
                ..Default::default()
            },
        )
        .unwrap();
        db.set_inst(id, &[8; 16]).unwrap();
        db.insert_prekey(id, &prekey(7, 1)).unwrap();
        let mut unpublished = prekey(8, 2);
        unpublished.bundle_hash = None;
        db.insert_prekey(id, &unpublished).unwrap();
        db.observe_bundle("bob.epix", &[9; 32], 91, &[6; 16], &[5; 32])
            .unwrap();
        db.claim_opener(&[10; 32], id, 7, CHANNEL, &[11; 16])
            .unwrap();
        db.note_channel_file(CHANNEL, 100).unwrap();
        db.set_cutover_step(CutoverStep::Done).unwrap();
        db.set_meta("cutover_done_ms", "500").unwrap();
        db.remember_revoked_devices(
            &[RevokedDevice {
                xid: "bob.epix".into(),
                auth_address: "blocked".into(),
                peer_ik: "bad".into(),
            }],
            5,
        )
        .unwrap();
        db.db
            .execute_batch("DROP TABLE prekey_floor; PRAGMA user_version=0;")
            .unwrap();
        drop(db);

        // A wrong key must not destroy the only surviving evidence that
        // encryption was enabled.
        assert!(IdentityDb::open(&path).is_err());
        assert!(IdentityDb::open_encrypted(&path, [18; 32]).is_err());
        let start = std::sync::Barrier::new(3);
        let inst = std::thread::scope(|s| {
            let launch = || {
                s.spawn(|| {
                    start.wait();
                    IdentityDb::open_encrypted(&path, key)
                        .unwrap()
                        .inst(id)
                        .unwrap()
                        .unwrap()
                })
            };
            let (a, b) = (launch(), launch());
            start.wait();
            let first = a.join().unwrap();
            assert_eq!(first, b.join().unwrap());
            first
        });
        assert_ne!(inst, [8; 16]);
        let db = IdentityDb::open_encrypted(&path, key).unwrap();
        assert_eq!(db.inst(id).unwrap(), Some(inst));
        assert!(db.prekeys(id).unwrap().is_empty());
        assert_eq!(db.highest_own_pk_idx(id).unwrap(), Some(8));
        assert!(db.is_own_bundle(id, &[1; 32]).unwrap());
        assert_eq!(
            db.claim_opener(&[10; 32], id, 7, CHANNEL, &[11; 16])
                .unwrap(),
            OpenerClaim::Done
        );
        assert_eq!(db.cutover_step().unwrap(), Some(CutoverStep::Done));
        assert_eq!(db.meta("cutover_done_ms").unwrap().as_deref(), Some("500"));
        assert_eq!(db.channel_files().unwrap(), vec![CHANNEL]);
        assert_eq!(db.revoked_devices().unwrap()[0].peer_ik, "bad");
        assert_eq!(db.identity_by_id(off).unwrap().unwrap().setup.state, "off");
        assert_eq!(db.publish_hold(off).unwrap().as_deref(), Some("retired"));
        let row = db.identity_by_id(id).unwrap().unwrap();
        assert!(row.bundle_json.is_none());
        assert_eq!(
            row.setup,
            IdentitySetup {
                state: "keys".into(),
                ..Default::default()
            }
        );

        // Prior v4 pins cannot lock out a restored v6 peer. New pins and
        // locally published generations survive subsequent starts.
        assert!(db.pin("bob.epix", &[9; 32]).unwrap().is_none());
        let pin = db
            .observe_bundle("bob.epix", &[9; 32], 2, &[7; 16], &[6; 32])
            .unwrap();
        db.insert_prekey(id, &prekey(9, 3)).unwrap();
        db.set_identity_bundle(id, Some(r#"{"v":6}"#)).unwrap();
        drop(db);
        let db = IdentityDb::open_encrypted(&path, key).unwrap();
        assert_eq!(db.prekeys(id).unwrap()[0].pk_idx, 9);
        assert_eq!(db.inst(id).unwrap(), Some(inst));
        assert_eq!(
            db.observe_bundle("bob.epix", &[9; 32], 1, &[4; 16], &[9; 32])
                .unwrap(),
            pin
        );
        assert_eq!(
            db.identity_by_id(id)
                .unwrap()
                .unwrap()
                .bundle_json
                .as_deref(),
            Some(r#"{"v":6}"#)
        );
    }

    #[test]
    fn identities_keep_their_setup_and_their_inst() {
        let (db, id) = db_with_identity();
        assert_eq!(
            db.upsert_identity("alice.epix", ADDR, 0, Some("{}"))
                .unwrap(),
            id
        );
        let row = db.identity_by_id(id).unwrap().unwrap();
        assert_eq!(
            (row.xid.as_str(), row.setup.state.as_str()),
            ("alice.epix", "keys")
        );
        assert!(row.enabled);
        db.set_identity_setup(
            id,
            &IdentitySetup {
                state: "published".into(),
                published_ms: 9,
                ..Default::default()
            },
        )
        .unwrap();
        db.set_identity_enabled(id, false).unwrap();
        let row = db.identity_by_auth(ADDR).unwrap().unwrap();
        assert_eq!(
            (
                row.setup.state.as_str(),
                row.setup.published_ms,
                row.enabled
            ),
            ("published", 9, false)
        );

        assert_eq!(db.inst(id).unwrap(), None);
        db.set_inst(id, &[5u8; 16]).unwrap();
        assert_eq!(db.inst(id).unwrap(), Some([5u8; 16]));
        assert_eq!(db.publish_hold(id).unwrap(), None);
        db.set_publish_hold(id, Some("foreign_keys")).unwrap();
        assert_eq!(
            db.publish_hold(id).unwrap().as_deref(),
            Some("foreign_keys")
        );
    }

    #[test]
    fn a_deleted_generation_leaves_only_its_bundle_hash() {
        let (db, id) = db_with_identity();
        db.insert_prekey(id, &prekey(1, 0x11)).unwrap();
        db.insert_prekey(id, &prekey(2, 0x22)).unwrap();
        let held = db.prekeys(id).unwrap();
        assert_eq!(
            held.iter().map(|p| p.pk_idx).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(held[0].secret, vec![0x11; 96]);
        assert_eq!(db.highest_own_pk_idx(id).unwrap(), Some(2));

        db.claim_opener(&[7u8; 32], id, 1, CHANNEL, &[1u8; 16])
            .unwrap();
        db.finish_opener(&[7u8; 32]).unwrap();
        db.claim_opener(&[8u8; 32], id, 2, CHANNEL, &[2u8; 16])
            .unwrap();
        db.finish_opener(&[8u8; 32]).unwrap();

        db.delete_prekey(id, 1, 50).unwrap();
        let held = db.prekeys(id).unwrap();
        assert_eq!(held.iter().map(|p| p.pk_idx).collect::<Vec<_>>(), vec![2]);
        // Its own old bundle is still recognised, and its counter still counts.
        assert!(db.is_own_bundle(id, &[0x11; 32]).unwrap());
        assert!(db.is_own_bundle(id, &[0x22; 32]).unwrap());
        assert!(!db.is_own_bundle(id, &[0x33; 32]).unwrap());
        db.delete_prekey(id, 2, 60).unwrap();
        assert_eq!(db.highest_own_pk_idx(id).unwrap(), Some(2));
        // The openers a generation opened go with it: the opener of
        // generation 1 can be claimed again only because its key is gone.
        assert_eq!(
            db.claim_opener(&[7u8; 32], id, 3, CHANNEL, &[1u8; 16])
                .unwrap(),
            OpenerClaim::Claimed
        );
    }

    #[test]
    fn prekey_secrets_are_sealed_at_rest_when_a_key_is_given() {
        let db = IdentityDb::memory_encrypted([9u8; 32]).unwrap();
        let id = db.upsert_identity("alice.epix", ADDR, 0, None).unwrap();
        db.insert_prekey(id, &prekey(1, 0x5A)).unwrap();
        let raw: Vec<u8> = db
            .db
            .conn()
            .unwrap()
            .query_row("SELECT secret FROM prekey", [], |row| row.get(0))
            .unwrap();
        assert_ne!(raw, vec![0x5A; 96]);
        assert!(!raw.windows(8).any(|w| w == [0x5A; 8]));
        assert_eq!(db.prekeys(id).unwrap()[0].secret, vec![0x5A; 96]);
    }

    #[test]
    fn signing_pins_bind_both_keys_to_one_device_of_a_name() {
        let db = IdentityDb::memory().unwrap();
        let check = |name, auth, ik, signer, allow| {
            db.check_signing_pin(name, auth, &[ik; 32], &[signer; 32], allow)
                .unwrap()
        };
        // A read during a resolver outage cannot establish a pin.
        assert!(!check("bob", ADDR, 1, 2, false));
        assert!(check("bob.epix", ADDR, 3, 4, true));
        assert!(check(" Bob.EPIX. ", ADDR, 3, 4, false));
        assert!(!check("bob", ADDR, 3, 5, true));
        assert!(!check("bob", ADDR, 6, 4, true));
        assert!(!check("bob", ADDR, 6, 5, true));
        assert!(!check("bob", CHANNEL, 3, 5, true));
        assert!(check("bob", CHANNEL, 6, 5, true));
        assert!(check("bob", ADDR, 3, 4, false));
        assert!(check("bob", CHANNEL, 6, 5, false));
    }

    #[test]
    fn v5_upgrade_resets_only_peer_generations_and_only_once() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("identity.db");
        let key = [17; 32];
        let db = IdentityDb::open_encrypted(&path, key).unwrap();
        let id = db
            .upsert_identity("alice.epix", ADDR, 0, Some(r#"{"v":5}"#))
            .unwrap();
        db.set_inst(id, &[4; 16]).unwrap();
        db.insert_prekey(id, &prekey(7, 1)).unwrap();
        db.delete_prekey(id, 7, 42).unwrap();
        db.insert_prekey(id, &prekey(8, 2)).unwrap();
        db.set_publish_hold(id, Some("retired")).unwrap();
        db.remember_revoked_devices(
            &[RevokedDevice {
                xid: "bob.epix".into(),
                auth_address: "revoked".into(),
                peer_ik: "old".into(),
            }],
            5,
        )
        .unwrap();
        let ik = [1; 32];
        db.observe_bundle("bob", &ik, 10, &[7; 16], &[8; 32])
            .unwrap();
        // A v5 installation has generation pins but no signing pin table.
        db.db
            .execute_batch("DROP TABLE peer_signing_pin; PRAGMA user_version=1;")
            .unwrap();
        drop(db);

        let db = IdentityDb::open_encrypted(&path, key).unwrap();
        let version: i64 = db
            .db
            .conn()
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 2);
        assert_eq!(db.inst(id).unwrap(), Some([4; 16]));
        assert_eq!(db.prekeys(id).unwrap()[0].secret, vec![2; 96]);
        assert!(db.is_own_bundle(id, &[1; 32]).unwrap());
        assert_eq!(db.highest_own_pk_idx(id).unwrap(), Some(8));
        assert_eq!(db.publish_hold(id).unwrap().as_deref(), Some("retired"));
        assert_eq!(db.revoked_devices().unwrap()[0].auth_address, "revoked");
        assert_eq!(db.pin("bob", &ik).unwrap(), None);
        assert!(!db
            .check_signing_pin("bob", ADDR, &ik, &[2; 32], false)
            .unwrap());
        assert!(db
            .check_signing_pin("bob", ADDR, &ik, &[2; 32], true)
            .unwrap());
        let pin = db
            .observe_bundle("bob", &ik, 1, &[9; 16], &[10; 32])
            .unwrap();
        assert_eq!(pin.pk_idx, 1);
        drop(db);

        let db = IdentityDb::open_encrypted(&path, key).unwrap();
        assert_eq!(db.pin("bob", &ik).unwrap(), Some(pin));
        assert!(!db
            .check_signing_pin("bob", ADDR, &ik, &[3; 32], true)
            .unwrap());
        assert!(db
            .check_signing_pin("bob", ADDR, &ik, &[2; 32], false)
            .unwrap());
    }

    #[test]
    fn newer_identity_schemas_are_refused() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("identity.db");
        let db = IdentityDb::open(&path).unwrap();
        db.db.execute_batch("PRAGMA user_version=3;").unwrap();
        drop(db);
        assert!(matches!(
            IdentityDb::open(&path),
            Err(Error::Db(message)) if message == "unsupported identity schema 3"
        ));
    }

    #[test]
    fn concurrent_first_use_accepts_only_one_signer_across_channels() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("identity.db");
        let db = IdentityDb::open(&path).unwrap();
        let start = std::sync::Barrier::new(4);
        let check = |signer| {
            start.wait();
            db.check_signing_pin("bob", ADDR, &[1; 32], &[signer; 32], true)
                .unwrap()
        };
        std::thread::scope(|scope| {
            let a = scope.spawn(|| check(2));
            let b = scope.spawn(|| check(3));
            let c = scope.spawn(|| check(2));
            let d = check(3);
            assert_ne!(a.join().unwrap(), d);
            assert_eq!(b.join().unwrap(), d);
            assert_ne!(c.join().unwrap(), d);
        });
    }

    #[test]
    fn the_pin_follows_only_a_higher_counter_and_marks_a_conflict() {
        let (db, _) = db_with_identity();
        let ik = [1u8; 32];
        assert_eq!(db.pin("bob.epix", &ik).unwrap(), None);
        let first = db
            .observe_bundle("bob.epix", &ik, 3, &[1u8; 16], &[0xA; 32])
            .unwrap();
        assert_eq!((first.pk_idx, first.conflict), (3, false));
        // The same bundle again, and an older one: nothing changes.
        assert_eq!(
            db.observe_bundle("bob", &ik, 3, &[1u8; 16], &[0xA; 32])
                .unwrap(),
            first
        );
        assert_eq!(
            db.observe_bundle("bob.epix", &ik, 2, &[9u8; 16], &[0xB; 32])
                .unwrap(),
            first
        );
        // Another bundle with the pinned counter: the pin stays, in conflict.
        let conflict = db
            .observe_bundle("bob.epix", &ik, 3, &[2u8; 16], &[0xC; 32])
            .unwrap();
        assert_eq!(
            (
                conflict.pk_idx,
                conflict.inst,
                conflict.bundle_hash,
                conflict.conflict
            ),
            (3, [1u8; 16], [0xA; 32], true)
        );
        // The conflict does not end by seeing either bundle again.
        assert!(
            db.observe_bundle("bob.epix", &ik, 3, &[1u8; 16], &[0xA; 32])
                .unwrap()
                .conflict
        );
        // A higher counter ends it and moves the pin.
        let moved = db
            .observe_bundle("bob.epix", &ik, 4, &[2u8; 16], &[0xD; 32])
            .unwrap();
        assert_eq!(
            (moved.pk_idx, moved.inst, moved.conflict),
            (4, [2u8; 16], false)
        );
        assert_eq!(db.pin("bob.epix", &ik).unwrap(), Some(moved));
        // Another device of the same name has its own pin.
        assert_eq!(db.pin("bob.epix", &[2u8; 32]).unwrap(), None);
    }

    #[test]
    fn an_opener_is_claimed_once_and_released_only_while_claimed() {
        let (db, id) = db_with_identity();
        let tag = [3u8; 32];
        assert_eq!(
            db.claim_opener(&tag, id, 1, CHANNEL, &[4u8; 16]).unwrap(),
            OpenerClaim::Claimed
        );
        assert_eq!(
            db.claim_opener(&tag, id, 1, CHANNEL, &[4u8; 16]).unwrap(),
            OpenerClaim::Pending
        );
        assert!(db.has_claimed_openers(id, 1).unwrap());
        let claimed = db.claimed_openers(CHANNEL).unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(
            (claimed[0].tag, claimed[0].record_id, claimed[0].pk_idx),
            (tag, [4u8; 16], 1)
        );
        assert!(db.claimed_openers("another").unwrap().is_empty());

        // Released: it can be claimed again.
        db.release_opener(&tag).unwrap();
        assert_eq!(
            db.claim_opener(&tag, id, 1, CHANNEL, &[4u8; 16]).unwrap(),
            OpenerClaim::Claimed
        );
        db.finish_opener(&tag).unwrap();
        assert!(!db.has_claimed_openers(id, 1).unwrap());
        assert_eq!(
            db.claim_opener(&tag, id, 1, CHANNEL, &[4u8; 16]).unwrap(),
            OpenerClaim::Done
        );
        // A done row is never released.
        db.release_opener(&tag).unwrap();
        assert_eq!(
            db.claim_opener(&tag, id, 1, CHANNEL, &[4u8; 16]).unwrap(),
            OpenerClaim::Done
        );
        // Unless it is first set back to claimed (a pending row removed for room).
        db.reclaim_opener(&tag).unwrap();
        db.release_opener(&tag).unwrap();
        assert_eq!(
            db.claim_opener(&tag, id, 1, CHANNEL, &[4u8; 16]).unwrap(),
            OpenerClaim::Claimed
        );
        // A lost channel file: its claims become done without a check.
        db.finish_claimed_openers(CHANNEL).unwrap();
        assert_eq!(
            db.claim_opener(&tag, id, 1, CHANNEL, &[4u8; 16]).unwrap(),
            OpenerClaim::Done
        );
    }

    #[test]
    fn a_replaced_channel_file_starts_a_new_incarnation() {
        let (db, alice) = db_with_identity();
        let off = db.upsert_identity("bob.epix", "epix1bob", 0, None).unwrap();
        let unused = db.upsert_identity("carol.epix", "epix1carol", 0, None).unwrap();
        let published = IdentitySetup {
            state: "published".into(),
            error: Some("an earlier error".into()),
            attempts: 3,
            next_ms: 99,
            published_path: Some("data/users/alice.epix/data.json".into()),
            published_ms: 5,
            published_peers: 2,
        };
        db.set_identity_setup(alice, &published).unwrap();
        db.set_identity_setup(
            off,
            &IdentitySetup {
                state: "off".into(),
                ..published.clone()
            },
        )
        .unwrap();
        db.set_identity_setup(unused, &published).unwrap();
        db.set_inst(alice, &[1u8; 16]).unwrap();
        db.set_inst(off, &[2u8; 16]).unwrap();

        // The first file of a channel changes nothing.
        assert!(!db.begin_channel_file(CHANNEL, 1).unwrap());
        assert_eq!(db.inst(alice).unwrap(), Some([1u8; 16]));
        assert_eq!(db.identity_by_id(alice).unwrap().unwrap().setup, published);

        // The session of a claimed opener may have been in the file that is
        // gone, so the opener is never accepted again.
        let tag = [3u8; 32];
        db.claim_opener(&tag, alice, 1, CHANNEL, &[4u8; 16]).unwrap();

        // A second file for the same channel: the first one was lost.
        assert!(db.begin_channel_file(CHANNEL, 2).unwrap());
        let inst = db.inst(alice).unwrap().unwrap();
        assert_ne!(inst, [1u8; 16], "a new incarnation");
        let setup = db.identity_by_id(alice).unwrap().unwrap().setup;
        assert_eq!(
            (setup.state.as_str(), setup.error, setup.attempts, setup.next_ms),
            ("keys", None, 0, 0),
            "the new incarnation is published at once"
        );
        assert_eq!(setup.published_path, published.published_path);
        // Channels that are off stay off, with a new incarnation for later.
        let other = db.inst(off).unwrap().unwrap();
        assert_ne!(other, [2u8; 16]);
        assert_ne!(other, inst, "every identity gets its own");
        assert_eq!(db.identity_by_id(off).unwrap().unwrap().setup.state, "off");
        // An identity that never made an incarnation has no sessions to lose.
        assert_eq!(db.inst(unused).unwrap(), None);
        assert_eq!(db.identity_by_id(unused).unwrap().unwrap().setup, published);
        assert_eq!(
            db.claim_opener(&tag, alice, 1, CHANNEL, &[4u8; 16]).unwrap(),
            OpenerClaim::Done
        );
        assert_eq!(db.channel_files().unwrap(), vec![CHANNEL.to_string()]);

        // Another channel's first file changes nothing here.
        assert!(!db.begin_channel_file("another", 3).unwrap());
        assert_eq!(db.inst(alice).unwrap(), Some(inst));
    }

    #[test]
    fn a_claim_left_by_a_crash_is_settled_when_the_file_opens() {
        let (db, id) = db_with_identity();
        let (never_stored, stored, elsewhere) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        db.claim_opener(&never_stored, id, 1, CHANNEL, &[1u8; 16]).unwrap();
        db.claim_opener(&stored, id, 1, CHANNEL, &[2u8; 16]).unwrap();
        db.claim_opener(&elsewhere, id, 1, "another", &[3u8; 16]).unwrap();

        // The channel's file holds the processed mark of the second record
        // only: its session was stored before the crash.
        db.settle_claimed_openers(CHANNEL, |opener| {
            assert_eq!(opener.identity_id, id);
            Ok(opener.record_id == [2u8; 16])
        })
        .unwrap();

        // The first opener can be accepted on the next pass.
        assert_eq!(
            db.claim_opener(&never_stored, id, 1, CHANNEL, &[1u8; 16]).unwrap(),
            OpenerClaim::Claimed
        );
        // The second is done: its session is never derived again.
        assert_eq!(
            db.claim_opener(&stored, id, 1, CHANNEL, &[2u8; 16]).unwrap(),
            OpenerClaim::Done
        );
        // Another channel's claim waits for its own file.
        assert_eq!(
            db.claim_opener(&elsewhere, id, 1, "another", &[3u8; 16]).unwrap(),
            OpenerClaim::Pending
        );
    }

    #[test]
    fn a_channel_file_created_twice_is_noticed() {
        let (db, _) = db_with_identity();
        assert!(!db.note_channel_file(CHANNEL, 1).unwrap());
        assert!(
            db.note_channel_file(CHANNEL, 2).unwrap(),
            "the earlier file was lost"
        );
        assert_eq!(db.channel_files().unwrap(), vec![CHANNEL.to_string()]);
    }

    #[test]
    fn the_cutover_value_is_absent_until_a_cutover_starts() {
        let (db, _) = db_with_identity();
        assert_eq!(db.cutover_step().unwrap(), None);
        for step in [
            CutoverStep::Pass,
            CutoverStep::Migrate,
            CutoverStep::Cleanup,
            CutoverStep::Keys,
            CutoverStep::Done,
        ] {
            db.set_cutover_step(step).unwrap();
            assert_eq!(db.cutover_step().unwrap(), Some(step));
        }
    }

    #[test]
    fn deleting_an_identity_removes_its_keys_and_openers() {
        let (db, id) = db_with_identity();
        db.insert_prekey(id, &prekey(1, 1)).unwrap();
        db.claim_opener(&[3u8; 32], id, 1, CHANNEL, &[4u8; 16])
            .unwrap();
        db.remember_revoked_devices(
            &[RevokedDevice {
                xid: "bob".into(),
                auth_address: ADDR.into(),
                peer_ik: "aa".into(),
            }],
            5,
        )
        .unwrap();
        db.delete_identity(id).unwrap();
        assert!(db.identities().unwrap().is_empty());
        assert!(db.prekeys(id).unwrap().is_empty());
        assert!(db.claimed_openers(CHANNEL).unwrap().is_empty());
        // Revocations belong to peers and stay.
        assert_eq!(db.revoked_devices().unwrap()[0].xid, "bob.epix");
    }
}
