//! Encrypted ratchet replies use the same session, tag window and durable
//! outbox as mail. They must never create a message, thread or read receipt.

use super::{db_err, device_revoked_conn, local_identity_revoked, ChannelDb};
use epix_core::{Error, Result};
use epix_envelope::{
    InboundCommit, OutboundCommit, SessionMatch, MAX_CONTROL_HOPS, SENT_COPY_IN, SENT_COPY_OUT,
};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

const MIN_DELAY_MS: i64 = 30_000;
const JITTER_MS: u32 = 60_000;
const INTERVAL_MS: i64 = 5 * 60_000;
const MAX_AGE_MS: i64 = 24 * 60 * 60_000;

/// Record participation on the actual pairwise session. The conversation
/// number or members supplied by another party are not evidence of consent.
pub(super) fn sent(tx: &Transaction<'_>, session: i64) -> Result<()> {
    tx.execute(
        "INSERT INTO ratchet_control(session_id,participated) VALUES (?1,1)
         ON CONFLICT(session_id) DO UPDATE SET participated=1,due_ms=NULL,lease_ms=0,remaining=0",
        [session],
    )
    .map_err(db_err)?;
    Ok(())
}

/// A device may answer its own verified linked devices and peers it has
/// written to. Directory, publication hold and incarnation checks happen
/// again in the sender, where the identity database and current keys live.
fn eligible(tx: &Transaction<'_>, session: i64, mail: bool) -> Result<bool> {
    // A linked device's first real sent copy may establish participation.
    // Controls alone cannot re-establish it after deletion.
    let Some((own, local_auth, peer, auth, ik)) = tx
        .query_row(
            "SELECT i.xid, i.auth_address, s.peer_xid, s.peer_auth, s.peer_ik
             FROM session s JOIN identity i USING(identity_id)
             LEFT JOIN ratchet_control c USING(session_id)
             WHERE s.session_id=?1 AND i.enabled=1 AND s.peer_xid<>''
               AND s.peer_ik<>'' AND (?4 OR c.session_id IS NOT NULL)
               AND CASE WHEN instr(s.conv_id,?2)=1 OR instr(s.conv_id,?3)=1
                        THEN s.peer_xid=i.xid ELSE c.participated=1 END",
            params![session, SENT_COPY_IN, SENT_COPY_OUT, mail],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                ))
            },
        )
        .optional()
        .map_err(db_err)?
    else {
        return Ok(false);
    };
    Ok(!device_revoked_conn(tx, &own, Some(&local_auth), "")?
        && !device_revoked_conn(tx, &peer, auth.as_deref(), &ik)?)
}

pub(super) fn received(tx: &Transaction<'_>, session: i64, now: i64, remaining: u8) -> Result<()> {
    if remaining == 0 || !eligible(tx, session, remaining == MAX_CONTROL_HOPS)? {
        return Ok(());
    }
    let mut random = [0u8; 4];
    getrandom::fill(&mut random).map_err(|e| Error::Db(e.to_string()))?;
    let jitter = u32::from_le_bytes(random) % (JITTER_MS + 1);
    let due = now.saturating_add(MIN_DELAY_MS + i64::from(jitter));
    // Keep the first due time under a burst. A fresh message can request a
    // full exchange while a delayed control is still in flight.
    tx.execute(
        "INSERT INTO ratchet_control(session_id,due_ms,remaining) VALUES (?1,?2,?3)
         ON CONFLICT(session_id) DO UPDATE SET
            due_ms=MAX(COALESCE(last_sent_ms+?4,0),
                       CASE WHEN due_ms>=?5 THEN MIN(due_ms,?2) ELSE ?2 END),
            remaining=CASE WHEN due_ms>=?5 THEN MAX(remaining,?3) ELSE ?3 END",
        params![
            session,
            due,
            remaining,
            INTERVAL_MS,
            now.saturating_sub(MAX_AGE_MS)
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

impl ChannelDb {
    /// Reserve a bounded batch. A failed lookup, a disconnected peer or a
    /// crashed worker cannot block the front of the queue indefinitely.
    pub fn control_candidates(&self, now_ms: i64, limit: usize) -> Result<Vec<(SessionMatch, u8)>> {
        let mut conn = self.db.conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        // Bound the indexed time range so expired schedules never turn an
        // idle poll into a full historical scan. Leases put failed attempts
        // behind the other due devices.
        let ids = {
            let mut stmt = tx
                .prepare(
                    "SELECT c.session_id FROM ratchet_control c JOIN session s USING(session_id)
                     WHERE c.due_ms BETWEEN ?2 AND ?1 AND c.lease_ms<=?1 AND c.remaining>0
                       AND s.last_recv_ms BETWEEN ?2 AND ?1 AND s.last_recv_ms>0
                     ORDER BY MAX(c.due_ms, c.lease_ms), c.session_id LIMIT ?3",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(
                    params![
                        now_ms,
                        now_ms.saturating_sub(MAX_AGE_MS),
                        limit.min(64) as i64
                    ],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(db_err)?;
            rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db_err)?
        };
        let mut batch = Vec::new();
        for id in ids {
            if !eligible(&tx, id, false)? {
                tx.execute(
                    "UPDATE ratchet_control SET due_ms=NULL,remaining=0 WHERE session_id=?1",
                    [id],
                )
                .map_err(db_err)?;
                continue;
            }
            let (mut candidate, enc, remaining) = tx
                .query_row(
                    "SELECT identity_id,conv_id,peer_xid,peer_ik,peer_auth,ratchet,enc,remaining
                 FROM session JOIN ratchet_control USING(session_id) WHERE session_id=?1",
                    [id],
                    |r| {
                        Ok((
                            SessionMatch {
                                session_id: id,
                                identity_id: r.get(0)?,
                                conv_id: r.get(1)?,
                                peer_xid: r.get(2)?,
                                peer_ik: r.get(3)?,
                                peer_auth: r.get(4)?,
                                ratchet: r.get(5)?,
                                n: 0,
                            },
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )
                .map_err(db_err)?;
            candidate.ratchet = self.dec_blob(&candidate.ratchet, enc)?;
            tx.execute(
                "UPDATE ratchet_control SET lease_ms=?2 WHERE session_id=?1",
                params![id, now_ms.saturating_add(INTERVAL_MS)],
            )
            .map_err(db_err)?;
            batch.push((candidate, remaining));
        }
        tx.commit().map_err(db_err)?;
        Ok(batch)
    }

    /// Stage exactly one response. The ordinary outbound CAS also rejects
    /// a concurrent send or receive since the candidate was read.
    pub fn commit_outbound_control(&self, c: &OutboundCommit, now_ms: i64) -> Result<(i64, i64)> {
        let [s] = c.sessions.as_slice() else {
            return Err(Error::Db("a ratchet reply must use one session".into()));
        };
        let Some(id) = s.session_id else {
            return Err(Error::Db("a ratchet reply cannot open a session".into()));
        };
        if c.recovery.rln.is_some() {
            return Err(Error::Db(
                "a ratchet reply cannot spend an RLN allowance".into(),
            ));
        }
        if c.sent.is_some() || s.first_contact || s.sent_copy || s.opener_exp.is_some() {
            return Err(Error::Db("unexpected mail in ratchet reply".into()));
        }
        let mut conn = self.db.conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let ready: bool = tx
            .query_row(
                "SELECT EXISTS(
                SELECT 1 FROM session s JOIN ratchet_control c USING(session_id)
                WHERE s.session_id=?1 AND c.due_ms<=?2 AND c.remaining>0 AND c.lease_ms>?2
                  AND s.last_recv_ms BETWEEN ?3 AND ?2 AND s.last_recv_ms>0
                  AND s.peer_xid=?4 AND s.peer_auth IS ?5
                  AND ?6 BETWEEN c.lease_ms-?7 AND ?2)",
                params![
                    id,
                    now_ms,
                    now_ms.saturating_sub(MAX_AGE_MS),
                    s.peer_xid,
                    s.peer_auth,
                    c.created_ms,
                    INTERVAL_MS,
                ],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        if !ready || !eligible(&tx, id, false)? {
            return Err(Error::Db(
                "ratchet reply is no longer due or permitted".into(),
            ));
        }
        let result = self.commit_outbound_tx(&tx, c)?;
        tx.execute(
            "INSERT INTO outbound_control(outbox_id) VALUES (?1)",
            [result.0],
        )
        .map_err(db_err)?;
        tx.execute(
            "UPDATE ratchet_control SET last_sent_ms=?2 WHERE session_id=?1",
            params![id, now_ms],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(result)
    }

    /// A missing row is stale work, never permission to spend a mail budget.
    pub fn is_outbound_control(&self, outbox_id: i64) -> Result<bool> {
        let conn = self.db.conn()?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbound_control WHERE outbox_id=?1)
             FROM outbound WHERE outbox_id=?1",
            [outbox_id],
            |r| r.get(0),
        )
        .map_err(db_err)
    }

    /// Drop only an optional control whose current pool requirements exceed
    /// its budget. The same cascade as an acknowledgement releases ordering
    /// and cleanup rows. The committed send key must never be used again.
    pub fn retire_outbound_control(&self, outbox_id: i64) -> Result<bool> {
        let conn = self.db.conn()?;
        let removed = conn
            .execute(
                "DELETE FROM outbound WHERE outbox_id=?1 AND msg_id IS NULL
             AND EXISTS(SELECT 1 FROM outbound_control WHERE outbox_id=?1)",
                [outbox_id],
            )
            .map_err(db_err)?;
        Ok(removed == 1)
    }

    /// A control must have authenticated on this exact session. Commit the
    /// received key change, tag set, replay mark and optional response together.
    pub(super) fn commit_inbound_control(
        &self,
        c: &InboundCommit,
        before: &[u8],
        remaining: u8,
    ) -> Result<bool> {
        let Some(id) = c.session_id else {
            return Err(Error::Db("a control cannot initiate a session".into()));
        };
        if c.new_session.is_some() || c.sent_copy_id.is_some() || remaining >= MAX_CONTROL_HOPS {
            return Err(Error::Db("invalid control metadata".into()));
        }
        let mut conn = self.db.conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let marked = tx
            .execute(
                "INSERT OR IGNORE INTO processed(sign_h, identity_id) VALUES (?1,?2)",
                params![c.record_id, c.identity_id],
            )
            .map_err(db_err)?;
        if marked == 0 || local_identity_revoked(&tx, c.identity_id)? {
            tx.commit().map_err(db_err)?;
            return Ok(false);
        }
        self.check_inbound_session_tx(&tx, c, before)?;
        self.advance_inbound_tx(&tx, c, id, remaining)?;
        tx.commit().map_err(db_err)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use epix_envelope::{EnvelopeStore, OutboundRecovery, OutboundSession};

    const START: i64 = 5_000_000;
    const DUE: i64 = START + MIN_DELAY_MS + JITTER_MS as i64 + 1;

    fn session(db: &ChannelDb, id: i64, conv: &str, peer: &str, participated: bool) {
        let mut conn = db.db.conn().unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO session(session_id,identity_id,conv_id,peer_xid,peer_ik,peer_auth,ratchet,established_ms,last_recv_ms)
             VALUES (?1,1,?2,?3,?4,'peer-auth',x'01',1,?5)",
            params![id,conv,peer,format!("ik-{id}"),START],
        ).unwrap();
        tx.execute(
            "INSERT INTO expected_tag(tag,session_id,n) VALUES (?1,?2,0)",
            params![vec![id as u8; 32], id],
        )
        .unwrap();
        if participated {
            sent(&tx, id).unwrap();
        }
        received(&tx, id, START, MAX_CONTROL_HOPS).unwrap();
        tx.commit().unwrap();
    }

    fn setup(db: &ChannelDb) {
        assert_eq!(db.upsert_identity("me.epix", "mine", 0, None).unwrap(), 1);
    }

    fn inbound(id: i64) -> InboundCommit {
        InboundCommit {
            identity_id: 1,
            session_id: Some(id),
            new_session: None,
            conv_id: "c".into(),
            peer_xid: Some("peer.epix".into()),
            sender_xid: None,
            members: Vec::new(),
            subject: String::new(),
            body: String::new(),
            sent_ms: START,
            received_ms: START,
            epoch: 0,
            record_id: vec![4; 16],
            ratchet_after: vec![2],
            consumed_tag: vec![id as u8; 32],
            new_tags: vec![(2, vec![7; 32]), (3, vec![8; 32])],
            sent_copy_id: None,
            peer_holds_session: true,
        }
    }

    fn outbound(s: &SessionMatch, now: i64) -> OutboundCommit {
        OutboundCommit {
            sessions: vec![OutboundSession {
                identity_id: s.identity_id,
                conv_id: s.conv_id.clone(),
                session_id: Some(s.session_id),
                peer_xid: s.peer_xid.clone(),
                peer_auth: s.peer_auth.clone(),
                peer_ik: s.peer_ik.clone(),
                ratchet_before: Some(s.ratchet.clone()),
                ratchet_after: vec![3],
                established_ms: 1,
                recv_tags: vec![(3, vec![8; 32]), (4, vec![9; 32])],
                facts: None,
                first_contact: false,
                sent_copy: false,
                opener_exp: None,
            }],
            record: serde_json::json!({"sign":"control"}),
            shard_path: "pool/w1/00.json".into(),
            created_ms: now,
            next_attempt_ms: now,
            recovery: OutboundRecovery {
                author_private_key: epix_crypt::new_seed(),
                rln: None,
            },
            sent: None,
        }
    }

    #[test]
    fn replies_are_scoped_to_the_actual_peer_session_and_cancelled_on_delete_or_disable() {
        let db = ChannelDb::memory().unwrap();
        setup(&db);
        session(&db, 1, "c", "peer.epix", true);
        session(&db, 2, "c", "peer.epix", false);
        session(&db, 3, "mail-copy-in:c", "me.epix", false);
        session(&db, 4, "mail-copy-out:c", "me.epix", true);
        session(&db, 5, "mail-copy-in:c", "peer.epix", true);
        session(&db, 6, "other", "peer.epix", true);
        assert!(db
            .control_candidates(START + MIN_DELAY_MS - 1, 6)
            .unwrap()
            .is_empty());
        let mut ids: Vec<_> = db
            .control_candidates(DUE, 6)
            .unwrap()
            .iter()
            .map(|(s, _)| s.session_id)
            .collect();
        ids.sort();
        assert_eq!(ids, [1, 3, 4, 6]);
        db.delete_conversation(1, "c").unwrap();
        // A delayed control on a sibling leg still advances decryption, but
        // must not restart the deleted conversation's automatic responses.
        let mut delayed = inbound(3);
        delayed.conv_id = "mail-copy-in:c".into();
        delayed.peer_xid = Some("me.epix".into());
        assert!(db.commit_control(&delayed, &[1], 3).unwrap());
        let reserved = db.control_candidates(DUE + INTERVAL_MS, 6).unwrap();
        assert_eq!(reserved.len(), 1);
        assert_eq!(reserved[0].0.session_id, 6);
        db.mirror_identity(1, "me.epix", "mine", false).unwrap();
        db.set_identity_enabled(1, true).unwrap();
        assert!(db
            .control_candidates(DUE + 2 * INTERVAL_MS, 6)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn blocked_legs_rejoin_at_the_back_and_stale_traffic_expires() {
        let db = ChannelDb::memory().unwrap();
        setup(&db);
        session(&db, 1, "c", "peer.epix", true);
        session(&db, 2, "d", "peer.epix", true);
        let a = db.control_candidates(DUE, 1).unwrap();
        let b = db.control_candidates(DUE + INTERVAL_MS, 1).unwrap();
        assert_ne!(a[0].0.session_id, b[0].0.session_id);
        assert!(db
            .control_candidates(START + MAX_AGE_MS + 1, 2)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn pending_replies_coalesce_without_adding_hops_or_reviving_expired_work() {
        let db = ChannelDb::memory().unwrap();
        setup(&db);
        session(&db, 1, "c", "peer.epix", true);
        let (candidate, _) = db.control_candidates(DUE, 1).unwrap().pop().unwrap();
        db.commit_outbound_control(&outbound(&candidate, DUE), DUE)
            .unwrap();

        let mut conn = db.db.conn().unwrap();
        let tx = conn.transaction().unwrap();
        let schedule = |now, budget| {
            received(&tx, 1, now, budget).unwrap();
            tx.query_row(
                "SELECT due_ms,remaining FROM ratchet_control WHERE session_id=1",
                [],
                |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, u8>(1)?)),
            )
            .unwrap()
        };
        assert_eq!(schedule(DUE + 1, 0), (None, 0));
        let floor = DUE + INTERVAL_MS;
        assert_eq!(schedule(DUE + 2, 3), (Some(floor), 3));
        assert_eq!(schedule(DUE + 3, 4), (Some(floor), 4));
        assert_eq!(schedule(DUE + 4, 2), (Some(floor), 4));
        assert_eq!(schedule(DUE + 5, 0), (Some(floor), 4));
        // Even a fresh request for a full exchange keeps the earlier due
        // time. The age limit is inclusive at its exact boundary.
        assert_eq!(
            schedule(floor + 1, MAX_CONTROL_HOPS),
            (Some(floor), MAX_CONTROL_HOPS)
        );
        let boundary = floor + MAX_AGE_MS;
        assert_eq!(schedule(boundary, 2), (Some(floor), MAX_CONTROL_HOPS));
        let (due, budget) = schedule(boundary + 1, 2);
        assert_eq!(budget, 2);
        let earliest = boundary + 1 + MIN_DELAY_MS;
        assert!((earliest..=earliest + i64::from(JITTER_MS)).contains(&due.unwrap()));
        tx.commit().unwrap();
    }

    #[test]
    fn control_updates_are_atomic_and_retain_only_the_engines_authoritative_tag_window() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.db");
        let open = || ChannelDb::open_encrypted(&path, [0x33; 32]).unwrap();
        let db = open();
        setup(&db);
        session(&db, 1, "c", "peer.epix", true);
        session(&db, 2, "c", "peer.epix", false);
        let c = inbound(1);
        let mut other_tag = c.clone();
        other_tag.consumed_tag = vec![2; 32];
        assert!(db.commit_control(&other_tag, &[1], 3).is_err());
        assert!(db.commit_control(&c, &[0], 3).is_err());
        assert!(!db.is_processed(&c.record_id, 1).unwrap());
        assert!(db.commit_control(&c, &[1], 3).unwrap());
        assert!(!db.commit_control(&c, &[1], 3).unwrap());
        assert!(db.session_for_tag(&[1; 32]).unwrap().is_none());
        assert!(db.session_for_tag(&[7; 32]).unwrap().is_some());
        drop(db);
        let db = open();
        let due = db.control_candidates(DUE, 1).unwrap();
        assert_eq!(due[0].0.ratchet, [2]);
        let out = outbound(&due[0].0, DUE);
        let mut collision = out.clone();
        collision.sessions[0].recv_tags.push((5, vec![2; 32]));
        assert!(db.commit_outbound_control(&collision, DUE).is_err());
        assert_eq!(db.session_ratchet(1).unwrap(), [2]);
        assert!(db.commit_outbound_control(&out, DUE).is_ok());
        assert!(db.commit_outbound_control(&out, DUE).is_err());
        assert!(db.session_for_tag(&[7; 32]).unwrap().is_none());
        for tag in [2, 8, 9] {
            assert!(db.session_for_tag(&[tag; 32]).unwrap().is_some());
        }
        assert_eq!(db.thread_and_message_counts().unwrap(), (0, 0));
        assert_eq!(db.unread_count(1).unwrap(), 0);
        assert!(db
            .control_candidates(DUE + INTERVAL_MS, 1)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_stale_mail_open_cannot_undo_a_concurrent_control_even_if_its_tag_survives() {
        let db = ChannelDb::memory().unwrap();
        setup(&db);
        session(&db, 1, "c", "peer.epix", true);
        let due = db.control_candidates(DUE, 1).unwrap();
        let mut out = outbound(&due[0].0, DUE);
        out.sessions[0].recv_tags.push((0, vec![1; 32]));
        assert!(db.commit_outbound_control(&out, DUE + INTERVAL_MS).is_err());
        db.commit_outbound_control(&out, DUE + 100).unwrap();
        let mut c = inbound(1);
        c.received_ms = DUE + 200;
        assert!(db.commit_inbound_checked(&c, &[1]).is_err());
        assert_eq!(db.session_ratchet(1).unwrap(), [3]);
        assert_eq!(db.thread_and_message_counts().unwrap(), (0, 0));
        assert!(!db.is_processed(&c.record_id, 1).unwrap());
        assert!(db.commit_inbound_checked(&c, &[3]).unwrap().is_some());
        assert!(db.commit_inbound_checked(&c, &[1]).unwrap().is_none());
        assert_eq!(db.thread_and_message_counts().unwrap(), (1, 1));
        assert!(db
            .control_candidates(DUE + INTERVAL_MS, 1)
            .unwrap()
            .is_empty());
        let due = db.control_candidates(DUE + INTERVAL_MS + 100, 1).unwrap();
        assert_eq!(due[0].1, MAX_CONTROL_HOPS);
        // Sending real mail on that session takes precedence over its reply.
        db.commit_outbound(&outbound(&due[0].0, DUE + INTERVAL_MS + 100))
            .unwrap();
        assert!(db
            .control_candidates(DUE + 3 * INTERVAL_MS, 1)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn retiring_a_control_after_restart_releases_later_mail_without_reusing_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.db");
        let open = || ChannelDb::open_encrypted(&path, [0x33; 32]).unwrap();
        let db = open();
        setup(&db);
        session(&db, 1, "c", "peer.epix", true);
        let due = db.control_candidates(DUE, 1).unwrap();
        let mut reply = outbound(&due[0].0, DUE);
        reply.recovery.rln = Some(epix_envelope::RlnReservation {
            first_unit: 1,
            weight: 1,
            root: None,
        });
        assert!(db.commit_outbound_control(&reply, DUE).is_err());
        let paid = reply.recovery.clone();
        reply.recovery.rln = None;
        let (control, _) = db.commit_outbound_control(&reply, DUE).unwrap();
        db.reroute_outbound(control, &reply.shard_path, "pool/w1/01.json")
            .unwrap();

        // A later record on the same leg has no message ID, as can also
        // happen for ordinary copies. Only an explicit marker permits removal.
        let current = db.session_for_tag(&[8; 32]).unwrap().unwrap();
        let mut mail = outbound(&current, DUE + 1);
        mail.sessions[0].ratchet_after = vec![4];
        let (ordinary, _) = db.commit_outbound(&mail).unwrap();
        drop(db);
        let db = open();
        assert!(db.is_outbound_control(control).unwrap());
        assert!(!db.is_outbound_control(ordinary).unwrap());
        assert!(!db.retire_outbound_control(ordinary).unwrap());
        assert!(db
            .replace_outbound_record(control, &reply.record, &reply.shard_path, &paid)
            .is_err());
        let ready = || {
            db.due_outbound_prefix(DUE + 2, 5)
                .unwrap()
                .into_iter()
                .map(|row| row.outbox_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ready(), [control]);
        assert!(db.retire_outbound_control(control).unwrap());
        assert!(!db.retire_outbound_control(control).unwrap());
        assert!(db.is_outbound_control(control).is_err());
        assert!(db.outbound_route_cleanup(control).unwrap().is_empty());
        assert_eq!(ready(), [ordinary]);
        assert_eq!(db.session_ratchet(1).unwrap(), [4]);
        assert!(db.session_for_tag(&[8; 32]).unwrap().is_some());
        assert_eq!(db.thread_and_message_counts().unwrap(), (0, 0));
        let markers: i64 = db
            .db
            .conn()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM outbound_control", [], |r| r.get(0))
            .unwrap();
        assert_eq!(markers, 0);
    }

    #[test]
    fn revocation_after_leasing_cancels_the_send_and_prevents_a_ratchet_advance() {
        let db = ChannelDb::memory().unwrap();
        setup(&db);
        session(&db, 1, "c", "peer.epix", true);
        let due = db.control_candidates(DUE, 1).unwrap();
        db.remember_revoked_device("peer.epix", Some("peer-auth"), "ik-1", DUE)
            .unwrap();
        assert!(db
            .commit_outbound_control(&outbound(&due[0].0, DUE), DUE)
            .is_err());
        let c = inbound(1);
        assert!(db.commit_control(&c, &[1], 1).is_err());
        assert_eq!(db.session_ratchet(1).unwrap(), [1]);
        assert!(!db.is_processed(&c.record_id, 1).unwrap());
        assert!(db
            .control_candidates(DUE + INTERVAL_MS, 1)
            .unwrap()
            .is_empty());
    }
}
