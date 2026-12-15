//! First contacts kept private until their sender's directory bundle arrives.

use super::{db_err, local_identity_revoked, ChannelDb};
use epix_core::{Error, Result};
use epix_envelope::store::PendingEviction;
use epix_envelope::{InboundCommit, OpenerLedger};
use rusqlite::{params, OptionalExtension, TransactionBehavior};

const MAX_ROWS: usize = 256;
const MAX_BYTES: i64 = 16 * 1024 * 1024;
// Reserve the nonce and authentication tag even in a plaintext file, so
// turning encryption on cannot push existing rows over the byte cap.
const SEAL_OVERHEAD: i64 = 24 + 16;
const MAX_AGE_MS: i64 = 30 * 86_400_000;

impl ChannelDb {
    /// Run age expiry even when no active identity or directory is available
    /// to verify the senders. Avoid a write transaction on an empty table.
    pub fn prune_and_check_pending(&self, now: i64) -> Result<bool> {
        if !self.has_pending_openers()? {
            return Ok(false);
        }
        self.expire_pending(now)?;
        self.has_pending_openers()
    }

    pub fn has_pending_openers(&self) -> Result<bool> {
        self.db
            .conn()?
            .query_row("SELECT EXISTS (SELECT 1 FROM pending_opener)", [], |row| {
                row.get(0)
            })
            .map_err(db_err)
    }

    // Age expiry is final: keep the processed mark and the consumed opener.
    pub(super) fn expire_pending(&self, now: i64) -> Result<()> {
        self.db
            .conn()?
            .execute(
                "DELETE FROM pending_opener WHERE opened_ms <= ?1",
                [now.saturating_sub(MAX_AGE_MS)],
            )
            .map_err(db_err)?;
        Ok(())
    }

    pub(super) fn list_pending_opener_tags(&self, now: i64) -> Result<Vec<[u8; 32]>> {
        self.expire_pending(now)?;
        let conn = self.db.conn()?;
        let mut stmt = conn
            .prepare("SELECT tag FROM pending_opener ORDER BY opened_ms, rowid")
            .map_err(db_err)?;
        let rows = stmt.query_map([], |r| r.get(0)).map_err(db_err)?;
        rows.collect::<rusqlite::Result<_>>().map_err(db_err)
    }

    pub(super) fn read_pending_opener(&self, tag: &[u8; 32]) -> Result<Option<InboundCommit>> {
        let stored: Option<(Vec<u8>, i64)> = self
            .db
            .conn()?
            .query_row(
                "SELECT material, enc FROM pending_opener WHERE tag=?1",
                [tag.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_err)?;
        stored
            .map(|(material, enc)| {
                serde_json::from_slice(&self.dec_blob(&material, enc)?)
                    .map_err(|e| Error::Db(format!("reading pending opener: {e}")))
            })
            .transpose()
    }

    pub(super) fn stage_pending_opener<L: OpenerLedger + ?Sized>(
        &self,
        ledger: &L,
        tag: &[u8; 32],
        c: &InboundCommit,
    ) -> Result<()> {
        let bytes = serde_json::to_vec(c)
            .map_err(|e| Error::Db(format!("encoding pending opener: {e}")))?;
        let (material, enc) = self.enc_blob(&bytes);
        let needed = bytes.len() as i64 + SEAL_OVERHEAD;
        if needed > MAX_BYTES {
            return Err(Error::Db("opener exceeds pending storage limit".into()));
        }

        self.expire_pending(c.received_ms)?;
        loop {
            let mut conn = self.db.conn()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            if local_identity_revoked(&tx, c.identity_id)? {
                tx.execute(
                    "INSERT OR IGNORE INTO processed(sign_h, identity_id) VALUES (?1,?2)",
                    params![c.record_id, c.identity_id],
                )
                .map_err(db_err)?;
                return tx.commit().map_err(db_err);
            }
            let (count, used): (usize, i64) = tx
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(length(material) + (1 - enc) * ?1),0)
                     FROM pending_opener",
                    [SEAL_OVERHEAD],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(db_err)?;
            if count < MAX_ROWS && used + needed <= MAX_BYTES {
                let new_mark = tx
                    .execute(
                        "INSERT OR IGNORE INTO processed(sign_h, identity_id) VALUES (?1,?2)",
                        params![c.record_id, c.identity_id],
                    )
                    .map_err(db_err)?
                    != 0;
                if new_mark {
                    tx.execute(
                        "INSERT INTO pending_opener(tag,identity_id,record_id,opened_ms,material,enc)
                         VALUES (?1,?2,?3,?4,?5,?6)",
                        params![tag.as_slice(), c.identity_id, c.record_id, c.received_ms, material, enc],
                    ).map_err(db_err)?;
                }
                return tx.commit().map_err(db_err);
            }

            // A held generation can open an evicted record again. Prefer the
            // oldest of those, then the oldest irrecoverable row. Holding the
            // channel writer keeps completion and other evictions serialized.
            let candidates: Vec<([u8; 32], i64, Vec<u8>)> = {
                let mut stmt = tx.prepare(
                    "SELECT tag, identity_id, record_id FROM pending_opener ORDER BY opened_ms, rowid",
                ).map_err(db_err)?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .map_err(db_err)?;
                rows.collect::<rusqlite::Result<_>>().map_err(db_err)?
            };
            let mut victim = None;
            for candidate in &candidates {
                match ledger.reclaim_for_eviction(&candidate.0)? {
                    PendingEviction::Reclaimed => {
                        victim = Some((candidate, true));
                        break;
                    }
                    PendingEviction::GenerationGone if victim.is_none() => {
                        victim = Some((candidate, false));
                    }
                    _ => {}
                }
            }
            let Some(((old_tag, id, record), recoverable)) = victim else {
                return Err(Error::Db(
                    "pending openers are held by another operation".into(),
                ));
            };
            let removal = (|| {
                if recoverable {
                    tx.execute(
                        "DELETE FROM processed WHERE sign_h=?1 AND identity_id=?2",
                        params![record, id],
                    )?;
                }
                tx.execute(
                    "DELETE FROM pending_opener WHERE tag=?1",
                    [old_tag.as_slice()],
                )?;
                tx.commit()
            })();
            drop(conn);
            if recoverable {
                if removal.is_err() && self.is_processed(record, *id)? {
                    ledger.finish(old_tag)?;
                } else {
                    ledger.release(old_tag)?;
                }
            }
            removal.map_err(db_err)?;
        }
    }

    pub(super) fn settle_pending_opener(
        &self,
        tag: &[u8; 32],
        commit: Option<&InboundCommit>,
    ) -> Result<Option<i64>> {
        let mut conn = self.db.conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let message = if let Some(c) = commit {
            let removed = tx
                .execute(
                    "DELETE FROM pending_opener WHERE tag=?1 AND identity_id=?2 AND record_id=?3",
                    params![tag.as_slice(), c.identity_id, c.record_id],
                )
                .map_err(db_err)?;
            if removed == 0 {
                None
            } else {
                self.commit_inbound_tx(&tx, c, None)?
            }
        } else {
            tx.execute("DELETE FROM pending_opener WHERE tag=?1", [tag.as_slice()])
                .map_err(db_err)?;
            None
        };
        tx.commit().map_err(db_err)?;
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IdentityDb;
    use epix_envelope::{EnvelopeStore, InboundSession, OpenerClaim, SessionFacts};

    fn stage(db: &ChannelDb, ledger: &IdentityDb, n: u16, generation: u32) -> ([u8; 32], [u8; 16]) {
        let mut tag = [0; 32];
        tag[..2].copy_from_slice(&n.to_le_bytes());
        let mut id = [0; 16];
        id[..2].copy_from_slice(&n.to_le_bytes());
        let commit = InboundCommit {
            identity_id: 1,
            session_id: None,
            new_session: Some(InboundSession {
                conv_id: "thread".into(),
                peer_xid: Some("alice.epix".into()),
                peer_ik: "ik".into(),
                peer_auth: None,
                ratchet: vec![1],
                established_ms: 0,
                recv_tags: vec![],
                facts: SessionFacts {
                    initiator: false,
                    hs_ms: 0,
                    initiator_ik: [0; 32],
                    peer_incarnation: [1; 8],
                },
            }),
            conv_id: "thread".into(),
            peer_xid: Some("alice.epix".into()),
            sender_xid: Some("alice.epix".into()),
            sent_copy_id: None,
            members: vec![],
            subject: "LATE SENDER".into(),
            body: "private".into(),
            sent_ms: 0,
            received_ms: epix_core::time::now_ms() + i64::from(n),
            epoch: 0,
            record_id: id.to_vec(),
            ratchet_after: vec![1],
            consumed_tag: vec![],
            new_tags: vec![],
            peer_holds_session: false,
        };
        assert_eq!(
            ledger.claim(&tag, 1, generation, "channel", &id).unwrap(),
            OpenerClaim::Claimed
        );
        db.stage_pending(ledger, &tag, &commit).unwrap();
        ledger.finish(&tag).unwrap();
        (tag, id)
    }

    #[test]
    fn capacity_releases_a_recoverable_opener_first_and_age_keeps_its_witness() {
        let db = ChannelDb::memory().unwrap();
        db.upsert_identity("bob.epix", "bob", 0, None).unwrap();
        let ledger = IdentityDb::memory().unwrap();
        let (first, first_id) = stage(&db, &ledger, 0, 1);
        let (second, second_id) = stage(&db, &ledger, 1, 2);
        // The oldest opener can no longer be reopened.
        ledger.delete_prekey(1, 1, 2).unwrap();
        for n in 2..=MAX_ROWS as u16 {
            stage(&db, &ledger, n, 2);
        }
        let rows = db.pending_opener_tags(epix_core::time::now_ms()).unwrap();
        assert_eq!(rows.len(), MAX_ROWS);
        assert_eq!(rows[0], first);
        assert!(db.is_processed(&first_id, 1).unwrap());
        assert!(!db.is_processed(&second_id, 1).unwrap());
        assert_eq!(
            ledger.claim(&second, 1, 2, "channel", &second_id).unwrap(),
            OpenerClaim::Claimed
        );
        let third = rows[1];
        let third_id: [u8; 16] = db
            .pending_opener(&third)
            .unwrap()
            .unwrap()
            .record_id
            .try_into()
            .unwrap();
        assert!(db
            .pending_opener_tags(epix_core::time::now_ms() + 1000 + MAX_AGE_MS)
            .unwrap()
            .is_empty());
        assert_eq!(
            ledger.claim(&third, 1, 2, "channel", &third_id).unwrap(),
            OpenerClaim::Done
        );
        assert!(db.is_processed(&third_id, 1).unwrap());
    }

    #[test]
    fn stored_byte_limit_applies_even_with_just_one_old_row() {
        let db = ChannelDb::memory().unwrap();
        db.upsert_identity("bob.epix", "bob", 0, None).unwrap();
        let ledger = IdentityDb::memory().unwrap();
        let (first, id) = stage(&db, &ledger, 0, 1);
        db.db
            .conn()
            .unwrap()
            .execute(
                "UPDATE pending_opener SET material=zeroblob(?1)",
                [MAX_BYTES],
            )
            .unwrap();
        let (second, _) = stage(&db, &ledger, 1, 1);
        let rows = db.pending_opener_tags(epix_core::time::now_ms()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0], second);
        assert!(!db.is_processed(&id, 1).unwrap());
        assert_eq!(
            ledger.claim(&first, 1, 1, "channel", &id).unwrap(),
            OpenerClaim::Claimed
        );
    }

    #[test]
    fn periodic_expiry_needs_no_directory_or_active_identity() {
        let db = ChannelDb::memory().unwrap();
        db.upsert_identity("bob.epix", "bob", 0, None).unwrap();
        let ledger = IdentityDb::memory().unwrap();
        let (_, id) = stage(&db, &ledger, 0, 1);
        let now = epix_core::time::now_ms();
        assert!(db.prune_and_check_pending(now).unwrap());
        assert!(!db.prune_and_check_pending(now + MAX_AGE_MS).unwrap());
        assert!(!db.has_pending_openers().unwrap());
        assert!(db.is_processed(&id, 1).unwrap());
    }

    #[test]
    fn reopening_expires_old_material_and_preserves_replay_protection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.db");
        let db = ChannelDb::open(&path).unwrap();
        db.upsert_identity("bob.epix", "bob", 0, None).unwrap();
        let ledger = IdentityDb::memory().unwrap();
        let (tag, id) = stage(&db, &ledger, 1, 1);
        db.db
            .conn()
            .unwrap()
            .execute(
                "UPDATE pending_opener SET opened_ms=?1",
                [epix_core::time::now_ms() - MAX_AGE_MS],
            )
            .unwrap();
        drop(db);
        let db = ChannelDb::open(&path).unwrap();
        assert!(!db.has_pending_openers().unwrap());
        assert!(db.is_processed(&id, 1).unwrap());
        assert_eq!(
            ledger.claim(&tag, 1, 1, "channel", &id).unwrap(),
            OpenerClaim::Done
        );
    }

    #[test]
    fn enabling_encryption_protects_an_existing_pending_opener() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.db");
        let db = ChannelDb::open(&path).unwrap();
        db.upsert_identity("bob.epix", "bob", 0, None).unwrap();
        let ledger = IdentityDb::memory().unwrap();
        let (tag, id) = stage(&db, &ledger, 1, 1);
        drop(db);
        let encrypted = ChannelDb::open_encrypted(&path, [1; 32]).unwrap();
        let raw: Vec<u8> = encrypted
            .db
            .conn()
            .unwrap()
            .query_row("SELECT material FROM pending_opener WHERE enc=1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(!raw.windows(11).any(|bytes| bytes == b"LATE SENDER"));
        drop(encrypted);
        assert!(ChannelDb::open(&path).is_err());
        assert!(ChannelDb::open_encrypted(&path, [2; 32]).is_err());
        let db = ChannelDb::open_encrypted(&path, [1; 32]).unwrap();
        let mut commit = db.pending_opener(&tag).unwrap().unwrap();
        assert_eq!(commit.subject, "LATE SENDER");
        commit.new_session.as_mut().unwrap().conv_id = "wrong".into();
        assert!(db.settle_pending(&tag, Some(&commit)).is_err());
        assert!(
            db.has_pending_openers().unwrap(),
            "failed promotion rolls back"
        );
        commit.new_session.as_mut().unwrap().conv_id = "thread".into();
        assert!(db.settle_pending(&tag, Some(&commit)).unwrap().is_some());
        assert!(db.settle_pending(&tag, Some(&commit)).unwrap().is_none());
        assert_eq!(db.thread_and_message_counts().unwrap(), (1, 1));
        assert!(db.is_processed(&id, 1).unwrap());
        assert!(!db.has_pending_openers().unwrap());
    }
}
