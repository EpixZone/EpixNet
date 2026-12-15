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
use super::{db_err, ChannelDb};
use epix_core::Result;
use rusqlite::{params, OptionalExtension};
use serde_json::Value;
use std::collections::BTreeMap;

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
    /// Own messages with a name they did not reach.
    pub failed: i64,
    /// Own messages that wait for a recipient's bundle.
    pub waiting_bundle: i64,
    /// The last error of the oldest queued record.
    pub error: Option<String>,
    /// When the next queued record is tried.
    pub next_attempt_ms: Option<i64>,
}

fn names_of(conn: &rusqlite::Connection, table: &str, msg_id: i64) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT peer_xid FROM {table} WHERE msg_id=?1 ORDER BY peer_xid"
        ))
        .map_err(db_err)?;
    let rows = stmt.query_map([msg_id], |row| row.get(0)).map_err(db_err)?;
    rows.map(|row| row.map_err(db_err)).collect()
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
        let mut conn = self.db.conn()?;
        let tx = conn.transaction().map_err(db_err)?;
        super::reject_revoked_local_identity(&tx, sent.identity_id)?;
        let msg_id = self.insert_outbound_message_tx(&tx, Some(sent))?;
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

    /// Name the own message that these queued records carry, so that a
    /// record that fails marks that message.
    pub fn name_outbound_message(&self, outbox_ids: &[i64], msg_id: i64) -> Result<()> {
        let conn = self.db.conn()?;
        for outbox_id in outbox_ids {
            conn.execute(
                "UPDATE outbound SET msg_id=?1 WHERE outbox_id=?2",
                params![msg_id, outbox_id],
            )
            .map_err(db_err)?;
        }
        Ok(())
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
        let (queued, error) = self.outbox_status(Some(identity_id))?;
        let conn = self.db.conn()?;
        let next_attempt_ms: Option<i64> = conn
            .query_row(
                "SELECT MIN(next_attempt_ms) FROM outbound WHERE identity_id IN (?1, 0)",
                [identity_id],
                |row| row.get(0),
            )
            .map_err(db_err)?;
        let marked = |table: &str| -> Result<i64> {
            conn.query_row(
                &format!(
                    "SELECT COUNT(DISTINCT w.msg_id) FROM {table} w
                     JOIN msg m ON m.msg_id=w.msg_id WHERE m.identity_id=?1"
                ),
                [identity_id],
                |row| row.get(0),
            )
            .map_err(db_err)
        };
        Ok(OutboxSummary {
            queued,
            failed: marked("unsent")?,
            waiting_bundle: marked("waiting")?,
            error,
            next_attempt_ms,
        })
    }

    /// Add `unsent` and `waiting` (lists of names) to each message row that
    /// has such marks. Rows without marks are left as they are.
    pub(super) fn with_send_marks(&self, mut rows: Vec<Value>) -> Result<Vec<Value>> {
        let conn = self.db.conn()?;
        let mut marks: BTreeMap<(i64, &str), Vec<String>> = BTreeMap::new();
        for table in ["unsent", "waiting"] {
            for row in &rows {
                let Some(msg_id) = row.get("msg_id").and_then(Value::as_i64) else {
                    continue;
                };
                let names = names_of(&conn, table, msg_id)?;
                if !names.is_empty() {
                    marks.insert((msg_id, table), names);
                }
            }
        }
        for row in rows.iter_mut() {
            let Some(msg_id) = row.get("msg_id").and_then(Value::as_i64) else {
                continue;
            };
            for table in ["unsent", "waiting"] {
                if let Some(names) = marks.remove(&(msg_id, table)) {
                    row[table] = Value::from(names);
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

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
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
