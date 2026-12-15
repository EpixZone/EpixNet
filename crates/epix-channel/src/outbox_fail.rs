//! Thread openers that outlived the bundle they were sealed to.
//!
//! A record that opens a thread is sealed to one generation of the peer's
//! prekeys. The peer deletes that generation some weeks after the `exp` of
//! its bundle, so an opener still queued after `exp` is not published any
//! more: it may never open. This module settles such a row and everything
//! that depended on it.
use super::{db_err, ChannelDb};
use epix_core::Result;
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// What [`ChannelDb::fail_expired_openers`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FailedOpeners {
    /// Queued records removed. None of them was ever stored by a peer.
    pub rows: usize,
    /// Sessions deleted: the ones the failed openers began, which the peer
    /// cannot hold.
    pub sessions: usize,
    /// The `unsent` marks written, as (own message, recipient name).
    pub unsent: Vec<(i64, String)>,
}

/// One device a queued record has a slot for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Leg {
    identity_id: i64,
    conv_id: String,
    peer_ik: String,
}

impl Leg {
    /// A copy for one of the sender's own devices, which is no recipient.
    fn is_sent_copy(&self) -> bool {
        self.conv_id.starts_with(epix_envelope::SENT_COPY_OUT)
    }
}

struct QueuedRow {
    outbox_id: i64,
    created_ms: i64,
    msg_id: Option<i64>,
    conversation: Option<(i64, String)>,
    legs: Vec<Leg>,
}

fn queued_row(tx: &Transaction<'_>, outbox_id: i64) -> Result<QueuedRow> {
    let (created_ms, msg_id): (i64, Option<i64>) = tx
        .query_row(
            "SELECT created_ms, msg_id FROM outbound WHERE outbox_id=?1",
            [outbox_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(db_err)?;
    let keys: Vec<String> = {
        let mut stmt = tx
            .prepare("SELECT dep_key FROM outbound_dependency WHERE outbox_id=?1")
            .map_err(db_err)?;
        let rows = stmt
            .query_map([outbox_id], |row| row.get(0))
            .map_err(db_err)?;
        rows.collect::<std::result::Result<_, _>>()
            .map_err(db_err)?
    };
    let mut conversation = None;
    let mut legs = Vec::new();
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
                if let (Some(identity_id), Some(conv), Some(peer_ik)) =
                    (identity.as_i64(), conv.as_str(), peer_ik.as_str())
                {
                    legs.push(Leg {
                        identity_id,
                        conv_id: conv.to_string(),
                        peer_ik: peer_ik.to_string(),
                    });
                }
            }
            _ => {}
        }
    }
    Ok(QueuedRow {
        outbox_id,
        created_ms,
        msg_id: msg_id.filter(|id| *id > 0),
        conversation,
        legs,
    })
}

/// The sessions of `leg` that this node began and that the peer is not known
/// to hold: the ones a never-published opener leaves behind.
fn unanswered_sessions(tx: &Transaction<'_>, leg: &Leg) -> Result<Vec<i64>> {
    let mut stmt = tx
        .prepare(
            "SELECT session_id FROM session
             WHERE identity_id=?1 AND conv_id=?2 AND peer_ik=?3 AND mine=1 AND usable=0",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![leg.identity_id, leg.conv_id, leg.peer_ik], |row| {
            row.get(0)
        })
        .map_err(db_err)?;
    rows.collect::<std::result::Result<_, _>>().map_err(db_err)
}

/// The recipient name behind `leg`, from any session of it.
fn leg_name(tx: &Transaction<'_>, leg: &Leg) -> Result<Option<String>> {
    if leg.is_sent_copy() {
        return Ok(None);
    }
    let name: Option<String> = tx
        .query_row(
            "SELECT peer_xid FROM session
             WHERE identity_id=?1 AND conv_id=?2 AND peer_ik=?3 AND peer_xid IS NOT NULL
             LIMIT 1",
            params![leg.identity_id, leg.conv_id, leg.peer_ik],
            |row| row.get(0),
        )
        .optional()
        .map_err(db_err)?;
    Ok(name.filter(|name| !name.is_empty()))
}

/// The own message a queued row carries: the one stored with it, else, for a
/// row written before rows stored it, the newest own message of the
/// conversation written no later than the row.
fn own_message(tx: &Transaction<'_>, row: &QueuedRow) -> Result<Option<i64>> {
    if row.msg_id.is_some() {
        return Ok(row.msg_id);
    }
    let Some((identity_id, conv_id)) = &row.conversation else {
        return Ok(None);
    };
    tx.query_row(
        "SELECT msg_id FROM msg
         WHERE identity_id=?1 AND conv_id=?2 AND dir='out' AND sign_h IS NULL AND sent_ms<=?3
         ORDER BY sent_ms DESC, msg_id DESC LIMIT 1",
        params![identity_id, conv_id, row.created_ms],
        |row| row.get(0),
    )
    .optional()
    .map_err(db_err)
}

/// Return the queued sent copies of a sibling to the history worker. The
/// receipt cursor records staging, so dropping an unpublished row otherwise
/// strands that copy. A historical row may lack an exact msg_id. In that
/// case requeue just this conversation, keeping source IDs for deduplication.
fn requeue_sibling(tx: &Transaction<'_>, leg: &Leg, msg_id: Option<i64>) -> Result<()> {
    let Some(conv) = leg.conv_id.strip_prefix(epix_envelope::SENT_COPY_OUT) else {
        return Ok(());
    };
    let first: Option<i64> = tx
        .query_row(
            "SELECT MIN(msg_id) FROM msg WHERE identity_id=?1 AND conv_id=?2
         AND dir='out' AND sign_h IS NULL AND (?3 IS NULL OR msg_id=?3)",
            params![leg.identity_id, conv, msg_id],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    let Some(first) = first else { return Ok(()) };
    // Recreate the receipts above the gap before moving the cursor back.
    tx.execute(
        "INSERT OR IGNORE INTO mail_sync_staged (msg_id,peer_ik)
         SELECT m.msg_id,c.peer_ik FROM mail_sync_cursor c JOIN msg m
           ON c.identity_id=m.identity_id AND c.xid=m.sender_xid
         WHERE c.identity_id=?1 AND c.peer_ik=?2 AND m.msg_id BETWEEN ?3 AND c.through_msg_id
           AND m.dir='out' AND m.sign_h IS NULL",
        params![leg.identity_id, leg.peer_ik, first],
    )
    .map_err(db_err)?;
    tx.execute(
        "UPDATE mail_sync_cursor SET through_msg_id=?3-1
         WHERE identity_id=?1 AND peer_ik=?2 AND through_msg_id>=?3",
        params![leg.identity_id, leg.peer_ik, first],
    )
    .map_err(db_err)?;
    tx.execute(
        "DELETE FROM mail_sync_staged WHERE peer_ik=?1 AND msg_id IN
            (SELECT msg_id FROM msg WHERE identity_id=?2 AND conv_id=?3
             AND (?4 IS NULL OR msg_id=?4))",
        params![leg.peer_ik, leg.identity_id, conv, msg_id],
    )
    .map_err(db_err)?;
    tx.execute(
        "DELETE FROM mail_sync_retry_position WHERE identity_id=?1 AND peer_ik=?2",
        params![leg.identity_id, leg.peer_ik],
    )
    .map_err(db_err)?;
    Ok(())
}

/// A v2 record cannot be converted to v3 or published after the cutover.
/// Mark only actual recipient legs, never the sender's own linked devices.
fn retire_outbound(tx: &Transaction<'_>) -> Result<usize> {
    let ids = {
        let mut stmt = tx
            .prepare("SELECT outbox_id FROM outbound")
            .map_err(db_err)?;
        let rows = stmt.query_map([], |r| r.get::<_, i64>(0)).map_err(db_err)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db_err)?
    };
    for &id in &ids {
        let row = queued_row(tx, id)?;
        let msg_id = own_message(tx, &row)?;
        for leg in &row.legs {
            if leg.is_sent_copy() {
                requeue_sibling(tx, leg, row.msg_id)?;
            } else if let (Some(msg_id), Some(name)) = (msg_id, leg_name(tx, leg)?) {
                tx.execute(
                    "INSERT OR IGNORE INTO unsent (msg_id, peer_xid) VALUES (?1, ?2)",
                    params![msg_id, name],
                )
                .map_err(db_err)?;
            }
        }
    }
    Ok(ids.len())
}

impl ChannelDb {
    /// Keep the inbox, sent history, replay witnesses and revocations. A v2
    /// opener still waiting for verification must never install a v2 session.
    /// The separate identity upgrade owns the prekeys and publication state.
    pub(super) fn migrate_to_v11(&self) -> Result<Option<String>> {
        let mut conn = self.db.conn()?;
        conn.execute_batch("PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;")
            .map_err(db_err)?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        // A concurrent opener might have completed the upgrade and started
        // a new session while we were acquiring the lock.
        let version: i64 = tx
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(db_err)?;
        if version == 11 {
            return Ok(None);
        }
        if version != 10 {
            return Err(epix_core::Error::Db(format!(
                "unsupported channel schema {version}"
            )));
        }
        let queued = retire_outbound(&tx)?;
        tx.execute_batch(
            "INSERT OR IGNORE INTO unsent (msg_id, peer_xid) SELECT msg_id, peer_xid FROM waiting;
             DELETE FROM outbound_dependency;
             DELETE FROM outbound_route_cleanup;
             DELETE FROM outbound;
             DELETE FROM ratchet_control;
             DELETE FROM expected_tag;
             DELETE FROM session;
             UPDATE identity SET bundle_json=NULL, setup_state=CASE WHEN enabled=1 THEN 'keys' ELSE 'off' END,
                 setup_error=NULL, setup_attempts=0, setup_next_ms=0, published_path=NULL,
                 published_ms=0, published_peers=0;",
        ).map_err(db_err)?;
        let waiting = tx.execute("DELETE FROM waiting", []).map_err(db_err)?;
        let pending = tx
            .execute("DELETE FROM pending_opener", [])
            .map_err(db_err)?;
        // Covers both direct changes and updates mirrored from the identity
        // file. Re-enabling an identity never revives an older reply.
        tx.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS ratchet_control_disable AFTER UPDATE OF enabled ON identity
             WHEN NEW.enabled=0 AND OLD.enabled<>0 BEGIN
                UPDATE ratchet_control SET due_ms=NULL, lease_ms=0, remaining=0
                WHERE session_id IN (SELECT session_id FROM session WHERE identity_id=NEW.identity_id);
             END;
             PRAGMA user_version=11;",
        ).map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        crate::identity_db::truncate_wal(&conn);
        Ok((queued + waiting + pending != 0).then(|| format!(
            "channels: the Triple Ratchet upgrade retired {queued} queued records, {waiting} waits for keys and {pending} unverified incoming messages. Check Sent for messages to send again."
        )))
    }
}

impl ChannelDb {
    /// Fail every queued record that opens a thread and is still unpublished
    /// in a week after the `exp` it was sealed to (`cur_week > exp`).
    ///
    /// In one transaction:
    ///
    /// - the sessions those openers began, which no peer holds, are deleted,
    ///   so that sending again begins a new thread opener;
    /// - every other queued record with a slot under one of them is settled:
    ///   that slot can never open, because only a session's first record
    ///   carries the handshake. A record with no other slot is failed too. A
    ///   record with another slot is still published;
    /// - each own message gets an `unsent` mark for every recipient name that
    ///   no slot can reach any more;
    /// - the failed records are removed. None of them was published.
    pub fn fail_expired_openers(&self, cur_week: i64) -> Result<FailedOpeners> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        let expired: BTreeSet<i64> = {
            let mut stmt = tx
                .prepare(
                    "SELECT outbox_id FROM outbound
                     WHERE state='queued' AND opener_exp IS NOT NULL AND opener_exp < ?1",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map([cur_week], |row| row.get(0))
                .map_err(db_err)?;
            rows.collect::<std::result::Result<_, _>>()
                .map_err(db_err)?
        };
        if expired.is_empty() {
            return Ok(FailedOpeners::default());
        }

        // The legs whose thread never began, and their sessions.
        let mut dead_legs: BTreeSet<Leg> = BTreeSet::new();
        let mut dead_sessions: BTreeSet<i64> = BTreeSet::new();
        for outbox_id in &expired {
            for leg in queued_row(&tx, *outbox_id)?.legs {
                let sessions = unanswered_sessions(&tx, &leg)?;
                if !sessions.is_empty() {
                    dead_sessions.extend(sessions);
                    dead_legs.insert(leg);
                }
            }
        }

        // Every queued record with a slot on a dead leg, and the expired ones.
        let mut affected = expired.clone();
        for leg in &dead_legs {
            let key = serde_json::to_string(&("leg", leg.identity_id, &leg.conv_id, &leg.peer_ik))?;
            let mut stmt = tx
                .prepare(
                    "SELECT d.outbox_id FROM outbound_dependency d
                     JOIN outbound o ON o.outbox_id=d.outbox_id
                     WHERE d.dep_key=?1 AND o.state='queued'",
                )
                .map_err(db_err)?;
            let rows = stmt.query_map([key], |row| row.get(0)).map_err(db_err)?;
            for row in rows {
                affected.insert(row.map_err(db_err)?);
            }
        }

        let mut out = FailedOpeners::default();
        let mut failed: Vec<i64> = Vec::new();
        for outbox_id in &affected {
            let row = queued_row(&tx, *outbox_id)?;
            let fails = expired.contains(outbox_id)
                || (!row.legs.is_empty() && row.legs.iter().all(|leg| dead_legs.contains(leg)));
            // Per recipient name: whether any slot of this record still
            // reaches a device of it.
            let mut reached: BTreeMap<String, bool> = BTreeMap::new();
            for leg in &row.legs {
                let Some(name) = leg_name(&tx, leg)? else {
                    continue;
                };
                let live = !fails && !dead_legs.contains(leg);
                *reached.entry(name).or_insert(false) |= live;
            }
            // Since v11 every mail record explicitly names its own message.
            // Controls have none. Never attribute them to nearby sent mail.
            if let Some(msg_id) = row.msg_id {
                for (name, _) in reached.iter().filter(|(_, live)| !**live) {
                    let added = tx
                        .execute(
                            "INSERT OR IGNORE INTO unsent (msg_id, peer_xid) VALUES (?1, ?2)",
                            params![msg_id, name],
                        )
                        .map_err(db_err)?;
                    if added == 1 {
                        out.unsent.push((msg_id, name.clone()));
                    }
                }
            }
            if fails {
                failed.push(row.outbox_id);
            }
        }

        for session_id in &dead_sessions {
            tx.execute(
                "DELETE FROM ratchet_control WHERE session_id=?1",
                [session_id],
            )
            .map_err(db_err)?;
            tx.execute("DELETE FROM expected_tag WHERE session_id=?1", [session_id])
                .map_err(db_err)?;
            tx.execute("DELETE FROM session WHERE session_id=?1", [session_id])
                .map_err(db_err)?;
        }
        for outbox_id in &failed {
            tx.execute("DELETE FROM outbound WHERE outbox_id=?1", [outbox_id])
                .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        out.rows = failed.len();
        out.sessions = dead_sessions.len();
        out.unsent.sort();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::FailedOpeners;
    use crate::ChannelDb;
    use epix_envelope::{
        OutboundCommit, OutboundMessage, OutboundRecovery, OutboundSession, SessionFacts,
    };

    const CONV: &str = "cv";

    /// A slot that opens a thread with `name`'s device, sealed to a bundle
    /// that expires in week `exp`.
    fn opener(idn: i64, conv: &str, name: &str, exp: i64) -> OutboundSession {
        OutboundSession {
            sent_copy: false,
            session_id: None,
            identity_id: idn,
            conv_id: conv.into(),
            peer_xid: Some(format!("{name}.epix")),
            peer_ik: format!("{name}-ik"),
            peer_auth: None,
            ratchet_before: None,
            ratchet_after: b"opened".to_vec(),
            established_ms: 1,
            recv_tags: Vec::new(),
            facts: Some(SessionFacts {
                initiator: true,
                hs_ms: 1,
                initiator_ik: [7u8; 32],
                peer_incarnation: [0u8; 8],
            }),
            first_contact: true,
            opener_exp: Some(exp),
        }
    }

    /// A later slot on the session a queued opener began with `name`'s device.
    fn follow_up(d: &ChannelDb, idn: i64, conv: &str, name: &str) -> OutboundSession {
        let ik = format!("{name}-ik");
        let session_id = d.sessions_for_leg(idn, conv, &ik).unwrap()[0];
        let before = d.session_ratchet(session_id).unwrap();
        let mut after = before.clone();
        after.push(b'+');
        OutboundSession {
            session_id: Some(session_id),
            ratchet_before: Some(before),
            ratchet_after: after,
            facts: None,
            first_contact: false,
            opener_exp: None,
            ..opener(idn, conv, name, 0)
        }
    }

    /// A session `name`'s device began, so the peer holds it for certain.
    fn answered(idn: i64, conv: &str, name: &str) -> OutboundSession {
        let mut slot = opener(idn, conv, name, 0);
        slot.facts.as_mut().unwrap().initiator = false;
        slot.first_contact = false;
        slot.opener_exp = None;
        slot
    }

    /// Queue one record with these slots and its own copy. Returns the row
    /// and the own message.
    fn queue(
        d: &ChannelDb,
        idn: i64,
        conv: &str,
        ms: i64,
        slots: Vec<OutboundSession>,
    ) -> (i64, i64) {
        let members: Vec<String> = slots.iter().filter_map(|s| s.peer_xid.clone()).collect();
        d.commit_outbound(&OutboundCommit {
            sessions: slots,
            record: serde_json::json!({ "sign": format!("record-{conv}-{ms}") }),
            shard_path: "pool/w0/00.json".into(),
            created_ms: ms,
            next_attempt_ms: ms,
            recovery: OutboundRecovery {
                author_private_key: epix_crypt::new_seed(),
                rln: None,
            },
            sent: Some(OutboundMessage {
                source_id: None,
                identity_id: idn,
                conv_id: conv.into(),
                peer_xid: None,
                members,
                sender_xid: "a.epix".into(),
                subject: "s".into(),
                body: format!("body {ms}"),
                sent_ms: ms,
            }),
        })
        .unwrap()
    }

    fn queued(d: &ChannelDb) -> Vec<i64> {
        d.pending_outbound(usize::MAX)
            .unwrap()
            .iter()
            .map(|row| row.outbox_id)
            .collect()
    }

    /// An opener still queued in a week after the `exp` it was sealed to is
    /// failed with the records that could only be read through it. The
    /// sessions it began go, so the next send opens a new thread, and each
    /// message says which names it did not reach. A record that also reaches
    /// another device is still published.
    #[test]
    fn an_opener_that_outlived_its_bundle_is_failed_with_what_depends_on_it() {
        let d = ChannelDb::memory().unwrap();
        let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        // The first message opens threads with bob (bundle expires in week
        // 100) and carol (week 120), and has a slot for frank, whose device
        // holds its session.
        let (first, first_msg) = queue(
            &d,
            idn,
            CONV,
            10,
            vec![
                opener(idn, CONV, "bob", 100),
                opener(idn, CONV, "carol", 120),
                answered(idn, CONV, "frank"),
            ],
        );
        // The second goes over the same two sessions.
        let (second, second_msg) = queue(
            &d,
            idn,
            CONV,
            20,
            vec![
                follow_up(&d, idn, CONV, "bob"),
                follow_up(&d, idn, CONV, "carol"),
            ],
        );
        // The third, written in the same millisecond, also reaches erin,
        // whose device holds its session.
        let (third, third_msg) = queue(
            &d,
            idn,
            CONV,
            20,
            vec![follow_up(&d, idn, CONV, "bob"), answered(idn, CONV, "erin")],
        );
        // Another conversation opens a thread with dave (week 200).
        let (other, other_msg) = queue(&d, idn, "cv2", 40, vec![opener(idn, "cv2", "dave", 200)]);

        // In week 100 the opener may still be published.
        assert_eq!(
            d.fail_expired_openers(100).unwrap(),
            FailedOpeners::default()
        );
        assert_eq!(queued(&d), [first, second, third, other]);

        let done = d.fail_expired_openers(101).unwrap();
        assert_eq!(done.rows, 2, "{done:?}");
        assert_eq!(done.sessions, 2, "{done:?}");
        assert_eq!(
            done.unsent,
            [
                (first_msg, "bob.epix".to_string()),
                (first_msg, "carol.epix".to_string()),
                (first_msg, "frank.epix".to_string()),
                (second_msg, "bob.epix".to_string()),
                (second_msg, "carol.epix".to_string()),
                (third_msg, "bob.epix".to_string()),
            ]
        );
        assert_eq!(
            queued(&d),
            [third, other],
            "the record that reaches erin stays"
        );
        assert_eq!(d.unsent_to(third_msg).unwrap(), ["bob.epix"]);
        assert!(d.unsent_to(other_msg).unwrap().is_empty());
        // No session to bob or carol is left, so the next send opens anew.
        assert!(d.sessions_for_leg(idn, CONV, "bob-ik").unwrap().is_empty());
        assert!(d
            .sessions_for_leg(idn, CONV, "carol-ik")
            .unwrap()
            .is_empty());
        // A session the peer holds is kept, also on a record that failed.
        assert_eq!(d.sessions_for_leg(idn, CONV, "frank-ik").unwrap().len(), 1);
        assert_eq!(d.sessions_for_leg(idn, CONV, "erin-ik").unwrap().len(), 1);
        assert_eq!(d.sessions_for_leg(idn, "cv2", "dave-ik").unwrap().len(), 1);

        // A second pass finds nothing more.
        assert_eq!(
            d.fail_expired_openers(101).unwrap(),
            FailedOpeners::default()
        );
    }
}
