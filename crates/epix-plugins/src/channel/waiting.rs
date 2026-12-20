//! Own messages that have not reached every recipient name.
//!
//! Two things can keep a message from a name:
//!
//! - No device of the name can be opened to when the message is sent: each
//!   has a bundle that expired or that is in conflict with its pin. The
//!   message **waits** for the name. This module seals it for the name when a
//!   bundle that may start a thread has synced.
//! - A record that opens a thread stays queued past the `exp` of the bundle
//!   it was sealed to. The peer may have deleted that key, so the record is
//!   not published any more. The message is marked as **not sent** to the
//!   name, and the user may send it again, which makes it wait.

use super::{
    channel_rln_send_context, channel_staging_guard, deliver_channel_event, load_published_bundles,
    now_ms, prepare_outbound_records, resolve_destinations, validated_local_sender, week_of_ms,
    ChannelSendRequest, ChannelState, LocalChannelSender, OwnCopy, PublishedBundles, StagedSend,
};
use async_trait::async_trait;
use epix_channel::StoredMessage;
use epix_ui::command::{WsCommand, WsSession};
use epix_ui::state::AppState;
use serde_json::{json, Value};
use std::sync::Arc;

/// Fallback interval for waiting messages. A completed directory bundle
/// wakes them sooner through the channel indexer.
pub(crate) const RETRY_EVERY_MS: i64 = 60 * 1000;

/// Fail the queued records that can never be published: the thread openers
/// whose bundle has expired and the records of a week the pool no longer
/// holds, with what depended on them (see `ChannelDb::fail_unpublishable`).
/// Returns whether a message changed, so that the caller tells the page.
pub(crate) async fn fail_expired_openers(state: &Arc<AppState>, ms: &ChannelState) -> bool {
    // The first week of the pool this node sends to, as delivery reads it.
    // With no pool rule loaded nothing is failed for its week.
    let first_week = state
        .pool_rules_for(&ms.xite)
        .await
        .into_iter()
        .find(|rule| rule.is_class_2() && rule.is_bound() && rule.channel == ms.xite)
        .map(|rule| rule.since_week);
    let week = week_of_ms(now_ms());
    // Nearly every pass finds nothing. It must not wait for the locks then:
    // a send holds one for as long as it seals, and delivery runs after
    // this pass.
    if matches!(ms.db.has_unpublishable(week, first_week), Ok(false)) {
        return false;
    }
    // Delivery, staging and sealing are all excluded: the pass deletes
    // queued records and sessions.
    let failed = {
        let _delivery = ms.delivery_lock.lock().await;
        let _staging = ms.outbox_lock.lock().await;
        let _send = ms.send_lock.lock().await;
        ms.db.fail_unpublishable(week, first_week)
    };
    match failed {
        Ok(done) if done.rows == 0 && done.unsent.is_empty() => false,
        Ok(done) => {
            state
                .log(
                    "INFO",
                    &format!(
                        "channels: {} queued record(s) can no longer be published (sealed to \
                         keys that have expired, or older than the pool keeps); {} message(s) \
                         are marked as not sent",
                        done.rows,
                        done.unsent
                            .iter()
                            .map(|(msg_id, _)| msg_id)
                            .collect::<std::collections::BTreeSet<_>>()
                            .len()
                    ),
                )
                .await;
            true
        }
        Err(error) => {
            state
                .log(
                    "WARN",
                    &format!("channels: could not settle expired thread openers: {error}"),
                )
                .await;
            false
        }
    }
}

/// Seal a stored message for those of `names` that have a device a thread
/// can be opened with now. The names it is sealed for stop waiting; the
/// others keep waiting. Returns what was queued.
pub(crate) async fn send_stored_message(
    state: &Arc<AppState>,
    ms: &ChannelState,
    sender: LocalChannelSender,
    stored: &StoredMessage,
    names: &[String],
    published: &PublishedBundles,
) -> Result<StagedSend, String> {
    let conv: [u8; 16] = hex::decode(&stored.conv_id)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("the message has an invalid conversation id")?;
    // A name that is revoked, or that has no bundle at all, keeps waiting:
    // it must not hold back the names that can be written to.
    let sendable: Vec<String> = names
        .iter()
        .filter(|name| {
            !published.revoked_names.contains(*name)
                && published
                    .active
                    .get(*name)
                    .is_some_and(|devices| devices.iter().any(|b| ms.engine.verify_bundle(b)))
        })
        .cloned()
        .collect();
    if sendable.is_empty() {
        return Err("no name the message waits for has published keys that can be used".into());
    }
    let request = ChannelSendRequest {
        recipients: sendable.clone(),
        subject: stored.subject.clone(),
        body: stored.body.clone(),
        conv_hint: Some(conv),
    };
    // Only the devices of the names that wait: the sender's other devices
    // get their copy through the sent history.
    let destinations: Vec<Value> = resolve_destinations(ms, &request, &sender, published)
        .await?
        .into_iter()
        .filter(|bundle| {
            bundle
                .get("xid")
                .and_then(Value::as_str)
                .is_some_and(|xid| sendable.contains(&super::norm_xid(xid)))
        })
        .collect();

    let _staging = channel_staging_guard(ms).await?;
    let _rule_transaction = state.pool_rule_transaction(&ms.xite).await;
    if !super::channel_active(state, ms).await {
        return Err("this channel is no longer active".into());
    }
    let rule = state
        .pool_rules_for(&ms.xite)
        .await
        .into_iter()
        .find(|rule| rule.is_class_2() && rule.is_bound() && rule.channel == ms.xite)
        .ok_or("this xite has no pool configured")?;
    let rln = channel_rln_send_context(state, ms, &rule, &sender.auth).await?;
    // A message its writer addressed to their own name is delivered to that
    // name like to any other, as in the first send. Sealed as sent copies its
    // devices would count for no recipient, the name would never stop
    // waiting, and every retry would seal the message again.
    let to_own_name = sendable.contains(&super::norm_xid(&sender.xid));
    // The copies carry the time the message was written.
    let mail_origin = (!to_own_name).then(|| epix_envelope::MailOrigin {
        source_id: stored.source_id.clone(),
        sent_ms: stored.sent_ms,
    });
    prepare_outbound_records(
        state,
        ms,
        sender,
        &request,
        stored.members.clone(),
        &destinations,
        conv,
        rule,
        rln,
        0,
        now_ms(),
        mail_origin,
        OwnCopy::Stored(stored.msg_id),
    )
    .await
}

/// Whether any device of `names` could be opened to this week, as far as the
/// published bundles tell. A cheap look before the locks of a send are taken.
fn may_reach_any(ms: &ChannelState, published: &PublishedBundles, names: &[String]) -> bool {
    let week = week_of_ms(now_ms());
    names.iter().any(|name| {
        published
            .active
            .get(name)
            .into_iter()
            .flatten()
            .any(|bundle| {
                ms.engine.bundle_info(bundle).is_some_and(|info| {
                    epix_pairwise_engine::bundle::may_open_in_week(info.exp, week)
                })
            })
    })
}

/// Try every waiting message once. Returns whether any was sealed for a name.
pub(crate) async fn retry_waiting(state: &Arc<AppState>, ms: &ChannelState) -> bool {
    let waiting = match ms.db.waiting_messages() {
        Ok(waiting) if !waiting.is_empty() => waiting,
        _ => return false,
    };
    let targets: Vec<_> = waiting.iter().flat_map(|(_, _, names)| names.iter().cloned()).collect();
    let query = super::BundleQuery::Requested(&targets);
    let published = match load_published_bundles(state, ms, query).await {
        Ok(published) => published,
        Err(_) => return false,
    };
    let identities = state.identities().await;
    let mut sent_any = false;
    for (identity_id, msg_id, names) in waiting {
        if !may_reach_any(ms, &published, &names) {
            continue;
        }
        let result: Result<bool, String> = async {
            let row = ms
                .identity_db
                .identity_by_id(identity_id)
                .map_err(|e| e.to_string())?
                .ok_or("the identity of a waiting message is gone")?;
            let identity = identities
                .iter()
                .find(|identity| identity.auth_address == row.auth_address)
                .ok_or("the identity of a waiting message is not held any more")?;
            let ctx = super::identity_ctx_for(state, ms, identity).await?;
            let sender = validated_local_sender(state, ms, ctx).await?;
            let stored = ms
                .db
                .stored_message(identity_id, msg_id)
                .map_err(|e| e.to_string())?
                .ok_or("a waiting message is gone")?;
            let staged =
                send_stored_message(state, ms, sender, &stored, &names, &published).await?;
            Ok(!staged.records.is_empty())
        }
        .await;
        match result {
            Ok(sent) => sent_any |= sent,
            Err(error) => {
                state
                    .log(
                        "DEBUG",
                        &format!("channels: a waiting message was not sent: {error}"),
                    )
                    .await;
            }
        }
    }
    sent_any
}

/// One pass of the outbox worker over the messages that did not reach every
/// name: fail what expired, then retry after bundle updates or a minute.
pub(crate) async fn settle(state: &Arc<AppState>, ms: &ChannelState) {
    if !super::channel_active(state, ms).await {
        return;
    }
    let mut changed = fail_expired_openers(state, ms).await;
    let now = now_ms();
    let last = ms
        .waiting_retry_ms
        .load(std::sync::atomic::Ordering::Acquire);
    if now - last >= RETRY_EVERY_MS {
        ms.waiting_retry_ms
            .store(now, std::sync::atomic::Ordering::Release);
        changed |= retry_waiting(state, ms).await;
    }
    if changed {
        deliver_channel_event(
            state,
            &ms.xite,
            json!({ "type": "outbox", "app": super::DEFAULT_APP }),
        )
        .await;
    }
}

fn msg_id_param(p: &Value, command: &str) -> Result<i64, String> {
    super::first_param_object(p)
        .and_then(|object| object.get("msg_id"))
        .or_else(|| p.get(0))
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("{command}: msg_id required"))
}

/// `channelSendAgain([msg_id])` - try an own message again for every name it
/// did not reach. Each such name is waited for, and the ones that can be
/// written to now are sealed for at once. Answers `{waiting: [names]}` with
/// the names still waited for.
pub(crate) struct ChannelSendAgain;
#[async_trait]
impl WsCommand for ChannelSendAgain {
    fn name(&self) -> &'static str {
        "channelSendAgain"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = super::channel_state(s, p).await?;
        let msg_id = msg_id_param(p, "channelSendAgain")?;
        let ctx = super::require_identity(s, &ms, p).await?;
        let identity_id = ctx.identity_id;
        ms.db
            .send_again(identity_id, msg_id, now_ms())
            .map_err(|e| e.to_string())?;
        let names = ms.db.waiting_for(msg_id).map_err(|e| e.to_string())?;
        if names.is_empty() {
            return Err("channelSendAgain: this message reached every recipient".into());
        }
        let stored = ms
            .db
            .stored_message(identity_id, msg_id)
            .map_err(|e| e.to_string())?
            .ok_or("channelSendAgain: no such message")?;
        let sender = validated_local_sender(&s.state, &ms, ctx).await?;
        let published =
            load_published_bundles(&s.state, &ms, super::BundleQuery::Requested(&names)).await?;
        // A name that cannot be written to now is no error: the message
        // waits for it, and the answer says so.
        let envelopes =
            match send_stored_message(&s.state, &ms, sender, &stored, &names, &published).await {
                Ok(staged) => staged.records.len(),
                Err(error) => {
                    let line = format!("channels: a message sent again waits: {error}");
                    s.state.log("DEBUG", &line).await;
                    0
                }
            };
        let waiting = ms.db.waiting_for(msg_id).map_err(|e| e.to_string())?;
        deliver_channel_event(
            &s.state,
            &ms.xite,
            json!({ "type": "outbox", "app": super::DEFAULT_APP }),
        )
        .await;
        Ok(json!({ "ok": true, "msg_id": msg_id, "envelopes": envelopes, "waiting": waiting }))
    }
}

/// `channelWaitingCancel([msg_id])` - stop waiting for the names an own
/// message could not be sealed for. The message is then shown as not sent to
/// them. Answers `{unsent: [names]}`.
pub(crate) struct ChannelWaitingCancel;
#[async_trait]
impl WsCommand for ChannelWaitingCancel {
    fn name(&self) -> &'static str {
        "channelWaitingCancel"
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let ms = super::channel_state(s, p).await?;
        let msg_id = msg_id_param(p, "channelWaitingCancel")?;
        let ctx = super::require_identity(s, &ms, p).await?;
        // Not while a pass seals the message for one of these names: that
        // pass holds this lock from the look at the names to the queued
        // record, so a name is never both sent to and marked as not sent.
        let names = {
            let _staging = ms.outbox_lock.lock().await;
            ms.db
                .cancel_waiting(ctx.identity_id, msg_id)
                .map_err(|e| e.to_string())?
        };
        deliver_channel_event(
            &s.state,
            &ms.xite,
            json!({ "type": "outbox", "app": super::DEFAULT_APP }),
        )
        .await;
        Ok(json!({ "ok": true, "msg_id": msg_id, "unsent": names }))
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{signed_bundle, signed_bundle_until};
    use super::super::{
        prepare_outbound_records, week_of_ms, writable_destinations, ChannelSendRequest,
        ChannelState, LocalChannelSender, OwnCopy,
    };
    use epix_channel::ChannelDb;
    use epix_envelope::IdentitySecret;
    use epix_pairwise_engine::PairwiseEngine;
    use epix_ui::state::AppState;
    use serde_json::Value;
    use std::sync::Arc;

    #[test]
    fn waiting_commands_accept_legacy_ids_and_scoped_object_params() {
        use serde_json::json;
        let object = json!({"channel":"example", "msg_id":21});
        for params in [json!([21]), json!([object]), object] {
            assert_eq!(
                super::msg_id_param(&params, "channelSendAgain").unwrap(),
                21
            );
        }
        assert!(
            super::msg_id_param(&json!({"channel":"example"}), "channelWaitingCancel").is_err()
        );
    }

    fn seed() -> [u8; 32] {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&hex::decode(epix_crypt::new_seed()).unwrap()[..32]);
        seed
    }

    /// A node with one identity that has published its keys.
    fn sender_on(ms: &ChannelState) -> LocalChannelSender {
        let identity_id = ms
            .identity_db
            .upsert_identity("a.epix", "epix1a", 0, None)
            .unwrap();
        let mirrored = ms.db.upsert_identity("a.epix", "epix1a", 0, None).unwrap();
        assert_eq!(identity_id, mirrored);
        ms.identity_db.set_inst(identity_id, &[9u8; 16]).unwrap();
        LocalChannelSender {
            identity_id,
            secret: IdentitySecret::new(seed()),
            xid: "a.epix".into(),
            auth: "epix1a".into(),
        }
    }

    fn rule() -> epix_content::pool::PoolRule {
        let channel = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        epix_content::pool::PoolRule::parse(&serde_json::json!({
            "dir": "pool", "class": "epix-pool-2", "since_week": 0, "fanout": 16, "pow_bits": 4,
            "pad_buckets": [20480, 40960, 131072], "max_record_bytes": 200000,
            "max_shard_bytes": 6000000
        }))
        .unwrap()
        .bound_to(&channel)
        .unwrap()
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    /// One queued record of pool day `epoch` for a session bob's device
    /// began, with its own message. Returns the message.
    fn queue_on_day(ms: &ChannelState, identity_id: i64, conv: &str, epoch: i64) -> i64 {
        use epix_envelope::{OutboundCommit, OutboundMessage, OutboundRecovery, OutboundSession};
        let (_, msg_id) = ms
            .db
            .commit_outbound(&OutboundCommit {
                sessions: vec![OutboundSession {
                    sent_copy: false,
                    session_id: None,
                    identity_id,
                    conv_id: conv.into(),
                    peer_xid: Some("bob.epix".into()),
                    peer_ik: "bob-ik".into(),
                    peer_auth: None,
                    ratchet_before: None,
                    ratchet_after: b"opened".to_vec(),
                    established_ms: 1,
                    recv_tags: Vec::new(),
                    facts: Some(epix_envelope::SessionFacts {
                        initiator: false,
                        hs_ms: 1,
                        initiator_ik: [7u8; 32],
                        peer_incarnation: [0u8; 8],
                    }),
                    first_contact: false,
                    opener_exp: None,
                }],
                record: serde_json::json!({ "sign": format!("record-{conv}"), "epoch": epoch }),
                shard_path: "pool/w0/00.json".into(),
                created_ms: 1,
                next_attempt_ms: 1,
                recovery: OutboundRecovery {
                    author_private_key: epix_crypt::new_seed(),
                    rln: None,
                },
                sent: Some(OutboundMessage {
                    source_id: None,
                    identity_id,
                    conv_id: conv.into(),
                    peer_xid: None,
                    members: names(&["a.epix", "bob.epix"]),
                    sender_xid: "a.epix".into(),
                    subject: "hello".into(),
                    body: "the body".into(),
                    sent_ms: 1,
                }),
            })
            .unwrap();
        msg_id
    }

    /// A record that stayed queued until its week left the pool (here the
    /// owner keeps four weeks) can never be published. The worker fails it
    /// and marks its message as not sent, instead of trying it for ever. A
    /// record of a week the pool holds stays queued.
    #[tokio::test]
    async fn the_worker_fails_a_record_older_than_the_pool_keeps() {
        use epix_ui::state::XiteEntry;
        use epix_xite::XiteStorage;
        let address = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("test");
        let root = serde_json::json!({
            "address": address, "files": {},
            "pool": { "channels": {
                "dir": "pool", "class": "epix-pool-2", "since_week": 0, "fanout": 16,
                "pow_bits": 20, "pad_buckets": [20480, 40960, 131072],
                "max_record_bytes": 200000, "max_shard_bytes": 6000000,
                "retention_weeks": 4
            }}
        });
        state
            .add_xite(
                &address,
                XiteEntry { storage: XiteStorage::new(dir.path()), content: Some(root) },
            )
            .await;
        let first_week = state.pool_rules_for(&address).await[0].since_week;
        let week = week_of_ms(super::now_ms());
        assert!(first_week > 0 && first_week <= week, "{first_week} {week}");

        let db = Arc::new(ChannelDb::memory().unwrap());
        let ms = ChannelState::for_test(db, Arc::new(PairwiseEngine), address);
        let sender = sender_on(&ms);
        let old = queue_on_day(&ms, sender.identity_id, "cv-old", (first_week - 1) * 7 + 6);
        let fresh = queue_on_day(&ms, sender.identity_id, "cv-new", week * 7);

        assert!(super::fail_expired_openers(&state, &ms).await);
        let queued = ms.db.pending_outbound(10).unwrap();
        assert_eq!(queued.len(), 1, "{queued:?}");
        assert_eq!(queued[0].record["sign"], "record-cv-new");
        assert_eq!(ms.db.unsent_to(old).unwrap(), ["bob.epix"]);
        assert!(ms.db.unsent_to(fresh).unwrap().is_empty());
        // Nothing is left to fail.
        assert!(!super::fail_expired_openers(&state, &ms).await);
    }

    /// A name whose every device has an expired bundle is waited for. The
    /// names that can be written to are written to at once.
    #[test]
    fn a_name_whose_keys_expired_waits_and_the_others_are_written_to() {
        let db = Arc::new(ChannelDb::memory().unwrap());
        let ms = ChannelState::for_test(db, Arc::new(PairwiseEngine), "epix1mail".into());
        let sender = sender_on(&ms);
        let week = week_of_ms(super::now_ms());
        let old =
            |xid: &str| signed_bundle_until(seed(), xid, &epix_crypt::new_seed(), 1, week - 1).0;
        let bundles = [old("bob.epix"), signed_bundle(seed(), "carol.epix")];

        let found = writable_destinations(&ms, &sender, [1u8; 16], &bundles, true, week).unwrap();
        assert_eq!(found.dests.len(), 1);
        assert_eq!(found.reached, ["carol.epix"]);
        assert_eq!(found.waiting, ["bob.epix"]);

        // Nobody can be written to: nothing to seal, every name waits.
        let bundles = [old("bob.epix"), old("dave.epix")];
        let found = writable_destinations(&ms, &sender, [2u8; 16], &bundles, true, week).unwrap();
        assert!(found.dests.is_empty() && found.reached.is_empty());
        assert_eq!(found.waiting, ["bob.epix", "dave.epix"]);

        // A copy for the sender's own other device names no recipient, so
        // there is no name to wait for: it is refused as before.
        let sibling = [old("a.epix")];
        assert!(writable_destinations(&ms, &sender, [3u8; 16], &sibling, true, week).is_err());
    }

    /// A send that carries no sent copies was addressed to the sender's own
    /// name: its devices are recipients, so the name is reached or waited for
    /// and a message sent again to it stops waiting. With sent copies the
    /// same devices count for no recipient.
    #[test]
    fn the_senders_own_name_is_a_recipient_when_it_was_addressed() {
        let db = Arc::new(ChannelDb::memory().unwrap());
        let ms = ChannelState::for_test(db, Arc::new(PairwiseEngine), "epix1mail".into());
        let sender = sender_on(&ms);
        let week = week_of_ms(super::now_ms());
        let own = [signed_bundle(seed(), "a.epix")];

        let addressed = writable_destinations(&ms, &sender, [4u8; 16], &own, false, week).unwrap();
        assert_eq!(addressed.dests.len(), 1);
        assert_eq!(addressed.reached, ["a.epix"]);
        assert!(addressed.waiting.is_empty());

        let copy = writable_destinations(&ms, &sender, [4u8; 16], &own, true, week).unwrap();
        assert_eq!(copy.dests.len(), 1);
        assert!(copy.reached.is_empty() && copy.waiting.is_empty());

        let old = [signed_bundle_until(seed(), "a.epix", &epix_crypt::new_seed(), 1, week - 1).0];
        let waits = writable_destinations(&ms, &sender, [5u8; 16], &old, false, week).unwrap();
        assert!(waits.dests.is_empty() && waits.reached.is_empty());
        assert_eq!(waits.waiting, ["a.epix"]);
    }

    /// A message to two names, one of which has only an expired bundle, is
    /// sent to the other and waits for the first. When a new bundle of that
    /// name has synced the same message is sealed for it: there is still one
    /// own copy, and it waits for nobody.
    #[tokio::test]
    async fn a_waiting_message_is_sent_when_the_name_publishes_new_keys() {
        let state = AppState::new("test");
        let db = Arc::new(ChannelDb::memory().unwrap());
        let ms = ChannelState::for_test(db.clone(), Arc::new(PairwiseEngine), "epix1mail".into());
        let sender = sender_on(&ms);
        let week = week_of_ms(super::now_ms());
        let bob_seed = seed();
        let bob_auth = epix_crypt::new_seed();
        let bob_old = signed_bundle_until(bob_seed, "bob.epix", &bob_auth, 1, week - 1).0;
        let carol = signed_bundle(seed(), "carol.epix");
        let conv = [5u8; 16];
        let request = ChannelSendRequest {
            recipients: names(&["bob.epix", "carol.epix"]),
            subject: "hello".into(),
            body: "to both of you".into(),
            conv_hint: Some(conv),
        };
        let members = names(&["a.epix", "bob.epix", "carol.epix"]);
        let (state, ms_ref, sender_ref, request, members) =
            (&state, &ms, &sender, &request, &members);
        let send = |bundles: Vec<Value>, own: OwnCopy| async move {
            prepare_outbound_records(
                state,
                ms_ref,
                sender_ref.clone(),
                request,
                members.clone(),
                &bundles,
                conv,
                rule(),
                None,
                0,
                super::now_ms(),
                Some(epix_envelope::MailOrigin {
                    source_id: hex::encode([7u8; 32]),
                    sent_ms: super::now_ms(),
                }),
                own,
            )
            .await
        };

        let first = send(vec![bob_old.clone(), carol], OwnCopy::Write)
            .await
            .unwrap();
        assert_eq!(first.records.len(), 1);
        assert_eq!(first.waiting, ["bob.epix"]);
        let msg_id = first.msg_id.expect("the own copy");
        assert_eq!(db.waiting_for(msg_id).unwrap(), ["bob.epix"]);
        assert_eq!(
            db.outbound_message(first.records[0].outbox_id).unwrap(),
            Some(msg_id)
        );
        let rows = db.messages(sender.identity_id, &hex::encode(conv)).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["waiting"], serde_json::json!(["bob.epix"]));

        // Bob's bundle is still the old one: the message keeps waiting.
        let again = send(vec![bob_old], OwnCopy::Stored(msg_id)).await.unwrap();
        assert!(again.records.is_empty());
        assert_eq!(db.waiting_for(msg_id).unwrap(), ["bob.epix"]);

        // Bob publishes a new generation.
        let bob_new = signed_bundle_until(bob_seed, "bob.epix", &bob_auth, 2, week + 8).0;
        let later = send(vec![bob_new.clone()], OwnCopy::Stored(msg_id)).await.unwrap();
        assert_eq!(later.records.len(), 1);
        assert!(later.waiting.is_empty());
        assert_eq!(later.msg_id, Some(msg_id));
        assert!(db.waiting_for(msg_id).unwrap().is_empty());
        assert_eq!(
            db.outbound_message(later.records[0].outbox_id).unwrap(),
            Some(msg_id)
        );
        let rows = db.messages(sender.identity_id, &hex::encode(conv)).unwrap();
        assert_eq!(rows.len(), 1, "one own copy");
        assert!(rows[0].get("waiting").is_none(), "{}", rows[0]);

        // A second pass that read the names before the first one sealed (the
        // worker's retry and "send again" at once) seals nothing: the
        // message waits for bob no longer, and he gets it once.
        let queued = db.pending_outbound(usize::MAX).unwrap().len();
        let stale = send(vec![bob_new], OwnCopy::Stored(msg_id)).await.unwrap();
        assert!(stale.records.is_empty());
        assert_eq!(stale.msg_id, Some(msg_id));
        assert_eq!(db.pending_outbound(usize::MAX).unwrap().len(), queued);
    }

    /// A message whose every name waits is kept without any record, and its
    /// own copy says who it waits for.
    #[tokio::test]
    async fn a_message_nobody_can_be_written_to_is_kept_and_waits() {
        let state = AppState::new("test");
        let db = Arc::new(ChannelDb::memory().unwrap());
        let ms = ChannelState::for_test(db.clone(), Arc::new(PairwiseEngine), "epix1mail".into());
        let sender = sender_on(&ms);
        let week = week_of_ms(super::now_ms());
        let bob_old =
            signed_bundle_until(seed(), "bob.epix", &epix_crypt::new_seed(), 1, week - 1).0;
        let conv = [6u8; 16];
        let request = ChannelSendRequest {
            recipients: names(&["bob.epix"]),
            subject: "later".into(),
            body: "when your keys are back".into(),
            conv_hint: Some(conv),
        };
        let staged = prepare_outbound_records(
            &state,
            &ms,
            sender.clone(),
            &request,
            names(&["a.epix", "bob.epix"]),
            &[bob_old],
            conv,
            rule(),
            None,
            0,
            super::now_ms(),
            Some(epix_envelope::MailOrigin {
                source_id: hex::encode([8u8; 32]),
                sent_ms: super::now_ms(),
            }),
            OwnCopy::Write,
        )
        .await
        .unwrap();
        assert!(staged.records.is_empty());
        assert!(db.pending_outbound(usize::MAX).unwrap().is_empty());
        let msg_id = staged.msg_id.expect("the own copy");
        let rows = db.messages(sender.identity_id, &hex::encode(conv)).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["body"], "when your keys are back");
        assert_eq!(rows[0]["waiting"], serde_json::json!(["bob.epix"]));
        assert_eq!(
            db.outbox_summary(sender.identity_id)
                .unwrap()
                .waiting_bundle,
            1
        );
        assert_eq!(
            db.stored_message(sender.identity_id, msg_id)
                .unwrap()
                .unwrap()
                .source_id,
            hex::encode([8u8; 32])
        );
    }
}
