//! What the sender's own copy of a message says about each recipient name
//! it has not reached.
//!
//! - `waiting`: no device of the name can be opened to right now (its bundle
//!   has expired or is in conflict). The node seals the message for the name
//!   when a bundle that may start a thread appears.
//! - `unsent`: the message did not reach the name and the node does nothing
//!   more about it until the user sends it again.
//!
//! A name is in at most one of the two for one message.
use super::{db_err, ChannelDb, MAIL_APP};
use epix_core::Result;
use epix_envelope::SENT_COPY_OUT;
use rusqlite::{params, OptionalExtension};
use serde_json::Value;

/// An own message as it is stored, to seal it again for some of its names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    pub msg_id: i64,
    pub identity_id: i64,
    pub conv_id: String,
    pub sender_xid: String,
    /// Every name of the conversation, the sender included.
    pub members: Vec<String>,
    pub subject: String,
    pub body: String,
    pub sent_ms: i64,
    /// The id every copy of this message carries.
    pub source_id: String,
}

/// Where the outbox of one identity stands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboxSummary {
    /// Sealed records no peer has stored yet.
    pub queued: i64,
    /// Locally authored messages awaiting recipient delivery or keys, counted once.
    pub pending_messages: i64,
    /// Queued records carrying only copies for this identity's linked devices.
    pub device_sync: i64,
    /// Own messages with a name they did not reach.
    pub failed: i64,
    /// Own messages that wait for a recipient's bundle.
    pub waiting_bundle: i64,
    /// The last error of the oldest queued record.
    pub error: Option<String>,
    /// When the next queued record is tried.
    pub next_attempt_ms: Option<i64>,
}

// Each transport chunk has its own leg dependencies. All chunks of one
// send can share a msg_id, and sent-history copies can have no msg_id.
// Classify by the actual legs before grouping by message. A mixed chunk
// still carries recipient mail. Old non-JSON dependency keys have no legs.
const DELIVERY: &str = "
    WITH records AS (
        SELECT o.outbox_id, o.msg_id,
               MAX(instr(json_extract(d.dep_key,'$[2]'),?2) <> 1) AS recipient
        FROM outbound o JOIN outbound_dependency d USING(outbox_id)
        WHERE o.identity_id=?1 AND o.state='queued'
          AND NOT EXISTS (SELECT 1 FROM outbound_control c WHERE c.outbox_id=o.outbox_id)
          AND CASE WHEN json_valid(d.dep_key) THEN
              json_array_length(d.dep_key)=4
              AND json_extract(d.dep_key,'$[0]')='leg'
              AND json_type(d.dep_key,'$[1]')='integer'
              AND json_extract(d.dep_key,'$[1]')=o.identity_id
              AND json_type(d.dep_key,'$[2]')='text'
              AND json_type(d.dep_key,'$[3]')='text'
          END
        GROUP BY o.outbox_id
    ),
    pending AS (
        SELECT m.msg_id, MAX(source.queued) AS queued
        FROM (
            SELECT msg_id, 1 AS queued FROM records WHERE recipient=1
            UNION ALL
            SELECT msg_id, 0 FROM waiting
        ) source
        JOIN msg m ON m.msg_id=source.msg_id
        JOIN thread t ON t.thread_id=m.thread_id
        WHERE m.identity_id=?1 AND m.dir='out' AND m.sign_h IS NULL
          AND t.identity_id=?1 AND t.app=?3
        GROUP BY m.msg_id
    )";

// Read the marks in the same SQLite snapshot as the page. A worker may
// replace a wait with a delivery, or acknowledge the last record at any time.
const MARKS: &str = "
    p.queued,
    (SELECT json_group_array(peer_xid ORDER BY peer_xid) FROM waiting WHERE msg_id=m.msg_id) AS waiting,
    (SELECT json_group_array(peer_xid ORDER BY peer_xid) FROM unsent WHERE msg_id=m.msg_id) AS unsent";

fn names_of(conn: &rusqlite::Connection, table: &str, msg_id: i64) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT peer_xid FROM {table} WHERE msg_id=?1 ORDER BY peer_xid"
        ))
        .map_err(db_err)?;
    let rows = stmt.query_map([msg_id], |row| row.get(0)).map_err(db_err)?;
    rows.map(|row| row.map_err(db_err)).collect()
}

/// What a send changes about the names its message waits for. It is written
/// in the transaction that stages the records of the send, so that a crash
/// never leaves a queued message without the names it still waits for, or a
/// name waiting for a record that is already queued for it.
#[derive(Debug, Default, Clone, Copy)]
pub struct SendMarks<'a> {
    /// The stored message the records carry, for one that is sent again. A
    /// new message is the own copy its first record writes.
    pub stored: Option<i64>,
    /// The names the records have a slot for: waited for no longer.
    pub reached: &'a [String],
    /// The names no record reaches yet: waited for.
    pub waiting: &'a [String],
    pub now_ms: i64,
}

impl SendMarks<'_> {
    pub(super) fn write(&self, tx: &rusqlite::Transaction<'_>, msg_id: i64) -> Result<()> {
        for name in self.reached {
            tx.execute(
                "DELETE FROM waiting WHERE msg_id=?1 AND peer_xid=?2",
                params![msg_id, name],
            )
            .map_err(db_err)?;
        }
        for name in self.waiting {
            tx.execute(
                "INSERT OR IGNORE INTO waiting (msg_id, peer_xid, created_ms) VALUES (?1, ?2, ?3)",
                params![msg_id, name, self.now_ms],
            )
            .map_err(db_err)?;
        }
        Ok(())
    }
}

impl ChannelDb {
    /// An own message of `identity_id`, or `None` when there is no such
    /// message (it was deleted, or it is not this identity's).
    pub fn stored_message(&self, identity_id: i64, msg_id: i64) -> Result<Option<StoredMessage>> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        let row = {
            tx.query_row(
                "SELECT m.conv_id, COALESCE(m.sender_xid, ''), COALESCE(m.subject, ''),
                        COALESCE(m.body, ''), m.enc, m.sent_ms, t.members, t.peer_xid,
                        m.source_id
                 FROM msg m JOIN thread t ON t.thread_id=m.thread_id
                 WHERE m.msg_id=?1 AND m.identity_id=?2 AND m.dir='out'",
                params![msg_id, identity_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, Option<String>>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(db_err)?
        };
        let Some((conv_id, sender_xid, subject, body, enc, sent_ms, members, peer_xid, source_id)) =
            row
        else {
            return Ok(None);
        };
        // A message written before messages had ids gets one now, once.
        let source_id = match source_id.filter(|id| !id.is_empty()) {
            Some(id) => id,
            None => super::sent_history::assign_source_id(&tx, msg_id)?,
        };
        tx.commit().map_err(db_err)?;
        let (subject, body) = if enc != 0 {
            (self.dec_text(&subject, enc)?, self.dec_text(&body, enc)?)
        } else {
            (subject, body)
        };
        let mut members: Vec<String> = members
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default();
        if members.is_empty() {
            members.extend(peer_xid.filter(|name| !name.is_empty()));
            members.push(sender_xid.clone());
        }
        Ok(Some(StoredMessage {
            msg_id,
            identity_id,
            conv_id,
            sender_xid,
            members,
            subject,
            body,
            sent_ms,
            source_id,
        }))
    }

    /// Store the sender's own copy of a message that no record carries yet,
    /// because every recipient name is waited for. Returns the message.
    pub fn store_own_message(&self, sent: &epix_envelope::OutboundMessage) -> Result<i64> {
        self.store_waiting_message(sent, &[], 0)
    }

    /// [`Self::store_own_message`], with the names the message waits for in
    /// the same write: a stored message that no record carries is never
    /// without them.
    pub fn store_waiting_message(
        &self,
        sent: &epix_envelope::OutboundMessage,
        names: &[String],
        now_ms: i64,
    ) -> Result<i64> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        super::reject_revoked_local_identity(&tx, sent.identity_id)?;
        let msg_id = self.insert_outbound_message_tx(&tx, Some(sent))?;
        let marks = SendMarks {
            waiting: names,
            now_ms,
            ..SendMarks::default()
        };
        marks.write(&tx, msg_id)?;
        tx.commit().map_err(db_err)?;
        Ok(msg_id)
    }

    /// Keep an own message for these names until a bundle that may start a
    /// thread appears for them.
    pub fn hold_for_bundle(&self, msg_id: i64, names: &[String], now_ms: i64) -> Result<()> {
        let conn = self.db.conn()?;
        for name in names {
            conn.execute(
                "INSERT OR IGNORE INTO waiting (msg_id, peer_xid, created_ms) VALUES (?1, ?2, ?3)",
                params![msg_id, name, now_ms],
            )
            .map_err(db_err)?;
        }
        Ok(())
    }

    /// The names an own message waits for.
    pub fn waiting_for(&self, msg_id: i64) -> Result<Vec<String>> {
        names_of(&*self.db.conn()?, "waiting", msg_id)
    }

    /// Every own message that waits for a bundle, oldest first, as
    /// (identity, message, names).
    pub fn waiting_messages(&self) -> Result<Vec<(i64, i64, Vec<String>)>> {
        let conn = self.db.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT m.identity_id, w.msg_id, w.peer_xid
                 FROM waiting w JOIN msg m ON m.msg_id=w.msg_id
                 ORDER BY w.msg_id, w.peer_xid",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(db_err)?;
        let mut out: Vec<(i64, i64, Vec<String>)> = Vec::new();
        for row in rows {
            let (identity_id, msg_id, name) = row.map_err(db_err)?;
            match out.last_mut() {
                Some((_, last, names)) if *last == msg_id => names.push(name),
                _ => out.push((identity_id, msg_id, vec![name])),
            }
        }
        Ok(out)
    }

    /// These names were sealed to: the message waits for them no longer.
    pub fn settle_waiting(&self, msg_id: i64, names: &[String]) -> Result<()> {
        let conn = self.db.conn()?;
        for name in names {
            conn.execute(
                "DELETE FROM waiting WHERE msg_id=?1 AND peer_xid=?2",
                params![msg_id, name],
            )
            .map_err(db_err)?;
        }
        Ok(())
    }

    /// Stop waiting: every name an own message of `identity_id` waits for is
    /// marked as not sent to. Returns those names.
    pub fn cancel_waiting(&self, identity_id: i64, msg_id: i64) -> Result<Vec<String>> {
        self.move_marks(identity_id, msg_id, "waiting", "unsent")
    }

    /// Send again: every name an own message of `identity_id` did not reach
    /// is waited for. Returns those names.
    pub fn send_again(&self, identity_id: i64, msg_id: i64, now_ms: i64) -> Result<Vec<String>> {
        let names = self.move_marks(identity_id, msg_id, "unsent", "waiting")?;
        let conn = self.db.conn()?;
        conn.execute(
            "UPDATE waiting SET created_ms=?2 WHERE msg_id=?1 AND created_ms=0",
            params![msg_id, now_ms],
        )
        .map_err(db_err)?;
        Ok(names)
    }

    fn move_marks(
        &self,
        identity_id: i64,
        msg_id: i64,
        from: &str,
        to: &str,
    ) -> Result<Vec<String>> {
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        let own: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM msg
                 WHERE msg_id=?1 AND identity_id=?2 AND dir='out')",
                params![msg_id, identity_id],
                |row| row.get(0),
            )
            .map_err(db_err)?;
        if !own {
            return Ok(Vec::new());
        }
        let names = names_of(&tx, from, msg_id)?;
        for name in &names {
            let insert = if to == "waiting" {
                "INSERT OR IGNORE INTO waiting (msg_id, peer_xid, created_ms) VALUES (?1, ?2, 0)"
            } else {
                "INSERT OR IGNORE INTO unsent (msg_id, peer_xid) VALUES (?1, ?2)"
            };
            tx.execute(insert, params![msg_id, name]).map_err(db_err)?;
        }
        tx.execute(&format!("DELETE FROM {from} WHERE msg_id=?1"), [msg_id])
            .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(names)
    }

    /// The own message a queued record carries, if it names one.
    pub fn outbound_message(&self, outbox_id: i64) -> Result<Option<i64>> {
        let conn = self.db.conn()?;
        let msg_id: Option<Option<i64>> = conn
            .query_row(
                "SELECT msg_id FROM outbound WHERE outbox_id=?1",
                [outbox_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)?;
        Ok(msg_id.flatten().filter(|id| *id > 0))
    }

    /// Where the outbox of `identity_id` stands.
    pub fn outbox_summary(&self, identity_id: i64) -> Result<OutboxSummary> {
        // Acknowledgements and changes to marks may happen between reads.
        // Keep raw transport status and all message counts in one snapshot.
        let sql = format!(
            "{DELIVERY}
             SELECT COUNT(*), MIN(next_attempt_ms),
                    (SELECT last_error FROM outbound
                     WHERE identity_id IN (?1, 0) ORDER BY outbox_id LIMIT 1),
                    (SELECT COUNT(*) FROM pending),
                    (SELECT COUNT(*) FROM records WHERE recipient=0),
                    (SELECT COUNT(DISTINCT u.msg_id) FROM unsent u
                     JOIN msg m ON m.msg_id=u.msg_id WHERE m.identity_id=?1),
                    (SELECT COUNT(DISTINCT w.msg_id) FROM waiting w
                     JOIN msg m ON m.msg_id=w.msg_id WHERE m.identity_id=?1)
             FROM outbound WHERE identity_id IN (?1, 0)"
        );
        self.db
            .conn()?
            .query_row(&sql, params![identity_id, SENT_COPY_OUT, MAIL_APP], |row| {
                Ok(OutboxSummary {
                    queued: row.get(0)?,
                    next_attempt_ms: row.get(1)?,
                    error: row.get(2)?,
                    pending_messages: row.get(3)?,
                    device_sync: row.get(4)?,
                    failed: row.get(5)?,
                    waiting_bundle: row.get(6)?,
                })
            })
            .map_err(db_err)
    }

    /// Pending original mail, newest first. A waiting-only message has
    /// `queued: false` even if its linked-device copies are in flight.
    pub fn outbox_messages(&self, identity_id: i64, offset: i64, limit: i64) -> Result<Vec<Value>> {
        self.sent_page(
            identity_id,
            Some(MAIL_APP),
            offset.max(0),
            limit.max(0),
            true,
        )
    }

    /// Sent mail across conversations, newest first, with the thread's
    /// members and peer. The optional app filter scopes the caller's view.
    pub fn sent_messages_in_app(
        &self,
        identity_id: i64,
        app: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> Result<Vec<Value>> {
        self.sent_page(identity_id, app, offset, limit, false)
    }

    fn sent_page(
        &self,
        identity_id: i64,
        app: Option<&str>,
        offset: i64,
        limit: i64,
        outbox_only: bool,
    ) -> Result<Vec<Value>> {
        let join = if outbox_only { "JOIN" } else { "LEFT JOIN" };
        let sql = format!(
            "{DELIVERY}
             SELECT m.msg_id, m.conv_id, m.subject, m.body, m.sent_ms, m.enc,
                    t.members, t.peer_xid, t.app, {MARKS}
             FROM msg m JOIN thread t ON t.thread_id=m.thread_id
             {join} pending p ON p.msg_id=m.msg_id
             WHERE m.identity_id=?1 AND m.dir='out' AND (?4 IS NULL OR t.app=?4)
             ORDER BY m.sent_ms DESC, m.msg_id DESC LIMIT ?5 OFFSET ?6"
        );
        let rows = self.db.query(
            &sql,
            &[
                identity_id.into(),
                SENT_COPY_OUT.into(),
                MAIL_APP.into(),
                app.into(),
                limit.into(),
                offset.into(),
            ],
        )?;
        self.message_rows(rows, outbox_only)
    }

    /// Messages of a conversation, oldest first.
    pub fn messages(&self, identity_id: i64, conv_id: &str) -> Result<Vec<Value>> {
        let sql = format!(
            "{DELIVERY}
             SELECT m.msg_id, m.dir, m.sender_xid, m.subject, m.body, m.sent_ms,
                    m.received_ms, m.read, m.enc, {MARKS}
             FROM msg m LEFT JOIN pending p ON p.msg_id=m.msg_id
             WHERE m.identity_id=?1 AND m.conv_id=?4 ORDER BY m.sent_ms ASC, m.msg_id ASC"
        );
        let rows = self.db.query(
            &sql,
            &[
                identity_id.into(),
                SENT_COPY_OUT.into(),
                MAIL_APP.into(),
                conv_id.into(),
            ],
        )?;
        self.message_rows(rows, false)
    }

    fn message_rows(&self, rows: Vec<Value>, outbox_only: bool) -> Result<Vec<Value>> {
        let mut rows = self.decrypt_rows(rows, &["subject", "body"])?;
        for row in &mut rows {
            let Some(obj) = row.as_object_mut() else {
                continue;
            };
            let queued = obj.remove("queued").and_then(|v| v.as_i64()) == Some(1);
            if outbox_only || queued {
                obj.insert("queued".into(), Value::Bool(queued));
            }
            for key in ["waiting", "unsent"] {
                if let Some(Value::String(names)) = obj.remove(key) {
                    if names != "[]" {
                        obj.insert(key.into(), serde_json::from_str(&names)?);
                    }
                }
            }
        }
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::OutboxSummary;
    use crate::ChannelDb;
    use rusqlite::params;
    use serde_json::json;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    fn queue(db: &ChannelDb, owner: i64, msg: i64, conv: &str) -> i64 {
        let conn = db.db.conn().unwrap();
        conn.execute(
            "INSERT INTO outbound(identity_id,msg_id,record_json,shard_path,created_ms,next_attempt_ms)
             VALUES(?1,?2,'{}','pool/w0/00.json',10,20)",
            params![owner, msg],
        ).unwrap();
        let row = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO outbound_dependency(outbox_id,dep_key) VALUES(?1,?2)",
            params![row, json!(["leg", owner, conv, "device"]).to_string()],
        )
        .unwrap();
        row
    }

    #[test]
    fn outbox_pages_count_each_message_once_and_preserve_its_marks() {
        let mut key = [0; 32];
        getrandom::fill(&mut key).unwrap();
        let db = ChannelDb::memory_encrypted(key).unwrap();
        let id = db.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let members = names(&["a.epix", "bob.epix", "carol.epix", "dora.epix", "eve.epix"]);
        let send = |subject: &str, ms| {
            db.insert_sent(id, "cv", None, &members, "a.epix", subject, "private", ms)
                .unwrap()
        };
        let mixed = send("mixed", 10);
        let waiting = send("waiting", 10);
        let failed = send("failed", 20);
        for msg in [mixed, failed] {
            db.hold_for_bundle(msg, &names(&["carol.epix"]), 10)
                .unwrap();
            db.cancel_waiting(id, msg).unwrap();
        }
        db.hold_for_bundle(mixed, &names(&["eve.epix", "dora.epix"]), 10)
            .unwrap();
        db.hold_for_bundle(waiting, &names(&["bob.epix"]), 10)
            .unwrap();
        let record = queue(&db, id, mixed, "cv");
        db.reschedule_outbound_error(record, 50, Some("offline"))
            .unwrap();
        let summary = db.outbox_summary(id).unwrap();
        assert_eq!(
            summary,
            OutboxSummary {
                queued: 1,
                pending_messages: 2,
                device_sync: 0,
                failed: 2,
                waiting_bundle: 2,
                error: Some("offline".into()),
                next_attempt_ms: Some(50),
            }
        );
        // Equal timestamps break ties by descending message ID. The newer
        // failed-only message belongs in Sent, outside both Outbox pages.
        let first = db.outbox_messages(id, 0, 1).unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0]["msg_id"], waiting);
        assert_eq!(first[0]["queued"], false);
        assert_eq!(first[0]["waiting"], json!(["bob.epix"]));
        let second = db.outbox_messages(id, 1, 1).unwrap();
        assert_eq!(second.len(), 1);
        let row = &second[0];
        assert_eq!(row["msg_id"], mixed);
        assert_eq!(row["queued"], true);
        assert_eq!(row["waiting"], json!(["dora.epix", "eve.epix"]));
        assert_eq!(row["unsent"], json!(["carol.epix"]));
        assert_eq!(row["subject"], "mixed");
        assert_eq!(row["body"], "private");
        assert_eq!(row["app"], "mail");
        assert_eq!(row["members"], serde_json::to_string(&members).unwrap());
        assert!(db.outbox_messages(id, 2, 1).unwrap().is_empty());
        assert!(db.outbox_messages(id, 0, 0).unwrap().is_empty());
        assert!(db.outbox_messages(id, 0, -1).unwrap().is_empty());
        let sent = db.sent_messages_in_app(id, Some("mail"), 0, 10).unwrap();
        assert_eq!(sent.len(), 3);
        assert_eq!(&sent[2], row);
        assert_eq!(sent[0]["msg_id"], failed);
        assert!(sent[1].get("queued").is_none());
        assert_eq!(db.messages(id, "cv").unwrap()[0]["queued"], true);
        db.ack_outbound(record).unwrap();
        let row = &db.outbox_messages(id, 1, 1).unwrap()[0];
        assert_eq!(row["queued"], false);
        db.settle_waiting(mixed, &names(&["eve.epix", "dora.epix"]))
            .unwrap();
        assert_eq!(db.outbox_summary(id).unwrap().pending_messages, 1);
        assert_eq!(db.outbox_messages(id, 0, 10).unwrap(), first);
    }

    #[test]
    fn outbox_scopes_originals_and_ignores_controls_legacy_keys_and_deleted_mail() {
        let db = ChannelDb::memory().unwrap();
        let a = db.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let z = db.upsert_identity("z.epix", "epix1z", 1, None).unwrap();
        let own = db
            .insert_sent(a, "cv", None, &[], "a.epix", "own", "", 10)
            .unwrap();
        let other = db
            .insert_sent(z, "cv", None, &[], "z.epix", "other", "", 10)
            .unwrap();
        // Pre-v7 records still contribute to raw status for every identity.
        let global = queue(&db, 0, own, "cv");
        db.reschedule_outbound_error(global, 5, Some("retry"))
            .unwrap();
        let control = queue(&db, a, own, "cv");
        let sync_control = queue(&db, a, own, &format!("{}cv", super::SENT_COPY_OUT));
        let legacy = queue(&db, a, own, "cv");
        {
            let conn = db.db.conn().unwrap();
            conn.execute(
                "INSERT INTO outbound_control(outbox_id) VALUES(?1),(?2)",
                params![control, sync_control],
            )
            .unwrap();
            conn.execute(
                "UPDATE outbound_dependency SET dep_key='legacy-global' WHERE outbox_id IN (?1,?2)",
                [legacy, global],
            )
            .unwrap();
        }
        queue(&db, z, other, "cv");
        queue(&db, a, other, "cv");
        queue(&db, z, own, "cv");
        let summary = db.outbox_summary(a).unwrap();
        assert_eq!(
            (
                summary.queued,
                summary.pending_messages,
                summary.device_sync
            ),
            (5, 0, 0)
        );
        assert_eq!(summary.next_attempt_ms, Some(5));
        assert_eq!(summary.error.as_deref(), Some("retry"));
        assert_eq!(
            (summary.queued, summary.error),
            db.outbox_status(Some(a)).unwrap()
        );
        assert!(db.outbox_messages(a, 0, 10).unwrap().is_empty());
        let items = db.outbox_messages(z, 0, 10).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["msg_id"], other);
        assert_eq!(db.outbox_summary(z).unwrap().pending_messages, 1);
        db.delete_conversation(z, "cv").unwrap();
        assert!(db.outbox_messages(z, 0, 10).unwrap().is_empty());
        assert_eq!(db.outbox_summary(z).unwrap().queued, 3);
        assert_eq!(db.outbox_summary(z).unwrap().pending_messages, 0);
    }

    /// One record that opens a thread with `name`'s device, with the own copy
    /// of a new message when `own_copy`.
    fn record_for(idn: i64, conv: &str, name: &str, own_copy: bool) -> epix_envelope::OutboundCommit {
        use epix_envelope::{OutboundCommit, OutboundMessage, OutboundRecovery, OutboundSession};
        OutboundCommit {
            sessions: vec![OutboundSession {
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
                facts: Some(epix_envelope::SessionFacts {
                    initiator: true,
                    hs_ms: 1,
                    initiator_ik: [7u8; 32],
                    peer_incarnation: [0u8; 8],
                }),
                first_contact: true,
                opener_exp: Some(90),
            }],
            record: json!({ "sign": format!("record-{conv}-{name}") }),
            shard_path: "pool/w0/00.json".into(),
            created_ms: 1,
            next_attempt_ms: 1,
            recovery: OutboundRecovery {
                author_private_key: epix_crypt::new_seed(),
                rln: None,
            },
            sent: own_copy.then(|| OutboundMessage {
                source_id: None,
                identity_id: idn,
                conv_id: conv.into(),
                peer_xid: None,
                members: names(&["a.epix", "bob.epix", "carol.epix", "dave.epix"]),
                sender_xid: "a.epix".into(),
                subject: "hello".into(),
                body: "the body".into(),
                sent_ms: 1,
            }),
        }
    }

    /// The records of a send and what the send changes about the names its
    /// message waits for are one write: a message is never queued without
    /// the names it still waits for, and a name is never left waiting for a
    /// record that is already queued for it.
    #[test]
    fn a_send_writes_its_marks_with_its_records() {
        use super::SendMarks;
        let d = ChannelDb::memory().unwrap();
        let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();

        // A new message: sealed for bob, carol and dave have no usable keys.
        let marks = SendMarks {
            stored: None,
            reached: &names(&["bob.epix"]),
            waiting: &names(&["carol.epix", "dave.epix"]),
            now_ms: 5,
        };
        let staged = d
            .commit_outbound_batch_marked(&[record_for(idn, "cv", "bob", true)], marks)
            .unwrap();
        let (_, msg) = staged[0];
        assert_eq!(d.waiting_for(msg).unwrap(), ["carol.epix", "dave.epix"]);

        // Carol's keys arrived: the stored message is sealed for her. The
        // record names the message, and only dave is still waited for.
        let marks = SendMarks {
            stored: Some(msg),
            reached: &names(&["carol.epix"]),
            waiting: &names(&["dave.epix"]),
            now_ms: 6,
        };
        let staged = d
            .commit_outbound_batch_marked(&[record_for(idn, "cv", "carol", false)], marks)
            .unwrap();
        assert_eq!(d.outbound_message(staged[0].0).unwrap(), Some(msg));
        assert_eq!(d.waiting_for(msg).unwrap(), ["dave.epix"]);

        // A send that is refused changes nothing: here the second record
        // continues a session that does not exist.
        let mut broken = record_for(idn, "cv", "erin", false);
        broken.sessions[0].session_id = Some(9_999);
        broken.sessions[0].ratchet_before = Some(b"gone".to_vec());
        broken.sessions[0].facts = None;
        broken.sessions[0].first_contact = false;
        let marks = SendMarks {
            stored: Some(msg),
            reached: &names(&["dave.epix"]),
            waiting: &names(&["erin.epix"]),
            now_ms: 7,
        };
        let queued_before = d.pending_outbound(10).unwrap().len();
        assert!(d
            .commit_outbound_batch_marked(&[record_for(idn, "cv", "dave", false), broken], marks)
            .is_err());
        assert_eq!(d.pending_outbound(10).unwrap().len(), queued_before);
        assert_eq!(d.waiting_for(msg).unwrap(), ["dave.epix"]);

        // A message no record carries yet is stored with the names it waits
        // for.
        let sent = record_for(idn, "cv2", "erin", true).sent.unwrap();
        let whole = d
            .store_waiting_message(&sent, &names(&["erin.epix"]), 8)
            .unwrap();
        assert_eq!(d.waiting_for(whole).unwrap(), ["erin.epix"]);
        assert_eq!(d.messages(idn, "cv2").unwrap().len(), 1);
    }

    /// A message waits for the names it could not be sealed to, the user can
    /// stop the wait or ask again, and the rows of the conversation say which
    /// names each message waits for or did not reach.
    #[test]
    fn a_message_waits_for_a_name_until_it_is_sent_or_the_wait_is_cancelled() {
        let d = ChannelDb::memory().unwrap();
        let idn = d.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        let other = d.upsert_identity("z.epix", "epix1z", 1, None).unwrap();
        let members = names(&["a.epix", "bob.epix", "carol.epix"]);
        let msg = d
            .insert_sent(idn, "cv", None, &members, "a.epix", "hello", "the body", 10)
            .unwrap();
        let plain = d
            .insert_sent(idn, "cv", None, &members, "a.epix", "second", "more", 20)
            .unwrap();

        d.hold_for_bundle(msg, &names(&["carol.epix", "bob.epix"]), 11)
            .unwrap();
        assert_eq!(d.waiting_for(msg).unwrap(), ["bob.epix", "carol.epix"]);
        assert_eq!(
            d.waiting_messages().unwrap(),
            [(idn, msg, names(&["bob.epix", "carol.epix"]))]
        );
        let stored = d.stored_message(idn, msg).unwrap().unwrap();
        assert_eq!(
            (
                stored.conv_id.as_str(),
                stored.subject.as_str(),
                stored.body.as_str(),
                stored.sent_ms
            ),
            ("cv", "hello", "the body", 10)
        );
        assert_eq!(stored.members, members);
        // The id it is given is kept.
        assert_eq!(stored.source_id.len(), 64);
        assert_eq!(
            d.stored_message(idn, msg).unwrap().unwrap().source_id,
            stored.source_id
        );

        // A message whose every name waits is stored like one a record carries.
        let whole = d
            .store_own_message(&epix_envelope::OutboundMessage {
                source_id: Some("ab".repeat(32)),
                identity_id: idn,
                conv_id: "cv3".into(),
                peer_xid: None,
                members: members.clone(),
                sender_xid: "a.epix".into(),
                subject: "later".into(),
                body: "when the keys come".into(),
                sent_ms: 12,
            })
            .unwrap();
        let stored_whole = d.stored_message(idn, whole).unwrap().unwrap();
        assert_eq!(stored_whole.source_id, "ab".repeat(32));
        assert_eq!(stored_whole.body, "when the keys come");
        assert_eq!(d.messages(idn, "cv3").unwrap().len(), 1);
        // Another identity cannot read it, stop it or ask for it again.
        assert_eq!(d.stored_message(other, msg).unwrap(), None);
        assert!(d.cancel_waiting(other, msg).unwrap().is_empty());
        assert_eq!(d.waiting_for(msg).unwrap().len(), 2);

        // Bob's bundle arrived and the message was sealed for him.
        d.settle_waiting(msg, &names(&["bob.epix"])).unwrap();
        assert_eq!(d.waiting_for(msg).unwrap(), ["carol.epix"]);
        assert_eq!(
            d.outbox_summary(idn).unwrap(),
            OutboxSummary {
                pending_messages: 1,
                waiting_bundle: 1,
                ..OutboxSummary::default()
            }
        );

        // The user stops the wait: the message is shown as not sent to carol.
        assert_eq!(d.cancel_waiting(idn, msg).unwrap(), ["carol.epix"]);
        assert!(d.waiting_for(msg).unwrap().is_empty());
        assert_eq!(d.unsent_to(msg).unwrap(), ["carol.epix"]);
        assert_eq!(
            d.outbox_summary(idn).unwrap(),
            OutboxSummary {
                failed: 1,
                ..OutboxSummary::default()
            }
        );
        let rows = d.messages(idn, "cv").unwrap();
        assert_eq!(rows[0]["unsent"], serde_json::json!(["carol.epix"]));
        assert!(rows[0].get("waiting").is_none(), "{}", rows[0]);
        assert!(
            rows[1].get("unsent").is_none() && rows[1].get("waiting").is_none(),
            "{}",
            rows[1]
        );
        assert_eq!(rows[1]["msg_id"], plain);

        // "Send again" waits for carol once more.
        assert!(d.send_again(other, msg, 30).unwrap().is_empty());
        assert_eq!(d.send_again(idn, msg, 30).unwrap(), ["carol.epix"]);
        assert!(d.unsent_to(msg).unwrap().is_empty());
        let rows = d.messages(idn, "cv").unwrap();
        assert_eq!(rows[0]["waiting"], serde_json::json!(["carol.epix"]));
        assert!(rows[0].get("unsent").is_none());
        let sent = d.sent_messages_in_app(idn, None, 0, 10).unwrap();
        let row = sent.iter().find(|row| row["msg_id"] == msg).unwrap();
        assert_eq!(row["waiting"], serde_json::json!(["carol.epix"]));

        // Deleting the conversation ends every wait in it.
        d.delete_conversation(idn, "cv").unwrap();
        assert!(d.waiting_messages().unwrap().is_empty());
        assert_eq!(d.outbox_summary(idn).unwrap(), OutboxSummary::default());
    }
}
