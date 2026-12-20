//! Advance a trusted, idle leg without creating a visible message.
//!
//! The database schedules jittered, budgeted replies and leases the oldest
//! eligible leg. A tick attempts one record at most. A failed check consumes
//! only the lease, allowing other legs to progress on the next tick.

use super::{
    channel_staging_guard, directory_xite, norm_xid, now_ms, own_committed_bundle,
    published_identity_snapshot, rand_u64_below, send_jitter_max_secs,
    validate_prepared_record_sizes, week_of_ms, ChannelState,
};
use epix_chain::{XidIdentitySnapshot, XidIdentityStatus};
use epix_content::pool::PoolRule;
use epix_envelope::{
    BundleInfo, IdentitySecret, SessionFacts, SessionMatch, MAX_CONTROL_HOPS, SENT_COPY_IN,
    SENT_COPY_OUT,
};
use epix_ui::state::AppState;
use std::sync::{atomic::Ordering, Arc};

// Automatic traffic must fit Mail's ordinary smallest bucket and proof
// budget. Never reserve a user's limited RLN allowance for a control.
fn approved_bucket(rule: &PoolRule) -> Option<usize> {
    if rule.since_week > week_of_ms(now_ms()) {
        return None;
    }
    epix_envelope::multislot::control_bucket(rule)
}

/// A retry reuses the ciphertext and must still fit the current budget.
/// Capacity retries would bid higher, even with an unchanged pool rule.
pub(super) fn may_retry(
    rule: &PoolRule,
    ciphertext_bytes: usize,
    age_ms: i64,
    capacity_retry: bool,
) -> bool {
    !capacity_retry
        && (0..86_400_000).contains(&age_ms)
        && approved_bucket(rule) == Some(ciphertext_bytes)
}

async fn current_rule(
    state: &Arc<AppState>,
    ms: &ChannelState,
) -> Result<Option<PoolRule>, String> {
    if !super::channel_active(state, ms).await
        || ms.directory != directory_xite()
        || !ms.channel_ready.load(Ordering::Acquire)
        || !ms.directory_ready.load(Ordering::Acquire)
        || !ms.rln_usage_ready.load(Ordering::Acquire)
        || state.offline_by_policy()
        || state.ui_restrict().await
    {
        return Ok(None);
    }
    for site in [&ms.xite, &ms.directory] {
        if !state.is_serving(site).await || state.siteblock_reason(site).await.is_some() {
            return Ok(None);
        }
    }
    // Leave room for user sends. An older failing delivery takes priority.
    let (queued, error) = ms.db.outbox_status(None).map_err(|e| e.to_string())?;
    if queued >= 4 || error.is_some() {
        return Ok(None);
    }
    // Match the first bound class 2 rule like user sends and outbox retries.
    // A later declaration must never bypass that rule's proof policy.
    Ok(state
        .pool_rules_for(&ms.xite)
        .await
        .into_iter()
        .find(|rule| rule.is_class_2() && rule.is_bound() && rule.channel == ms.xite)
        .filter(|rule| approved_bucket(rule).is_some()))
}

#[derive(PartialEq, Eq)]
struct Device {
    name: String,
    auth: String,
    keys: BundleInfo,
}

impl Device {
    async fn committed(
        state: &Arc<AppState>,
        ms: &ChannelState,
        name: &str,
        auth: &str,
    ) -> Option<Self> {
        let bundle =
            own_committed_bundle(state, &ms.directory, ms.engine.as_ref(), auth, name).await?;
        let keys = ms.engine.bundle_info(&bundle)?;
        if !epix_pairwise_engine::bundle::may_open_in_week(keys.exp, week_of_ms(now_ms())) {
            return None;
        }
        Some(Self {
            name: name.into(),
            auth: auth.into(),
            keys,
        })
    }

    fn confirmed(&self, snapshot: &XidIdentitySnapshot) -> bool {
        snapshot.finality.is_some()
            && norm_xid(&snapshot.canonical_name) == self.name
            && snapshot.status_for(&self.auth) == Some(XidIdentityStatus::Active)
    }

    fn current_local(
        &self,
        ms: &ChannelState,
        row: &epix_channel::IdentityRow,
    ) -> Result<bool, String> {
        let stored = row
            .bundle_json
            .as_deref()
            .and_then(|bytes| serde_json::from_str(bytes).ok())
            .and_then(|bundle| ms.engine.bundle_info(&bundle));
        let inst = ms
            .identity_db
            .inst(row.identity_id)
            .map_err(|e| e.to_string())?;
        Ok(row.auth_address == self.auth
            && row.xid == self.name
            && inst == Some(self.keys.inst)
            && stored.as_ref() == Some(&self.keys))
    }

    fn revoked(&self, ms: &ChannelState) -> Result<bool, String> {
        ms.db
            .is_device_revoked(&self.name, Some(&self.auth), &hex::encode(self.keys.ik))
            .map_err(|e| e.to_string())
    }
}

#[derive(PartialEq, Eq)]
struct Route {
    local: Device,
    peer: Device,
}

impl Route {
    // Sent copies are usable in either direction, exclusively between two
    // different devices of the same name, in the same finalized snapshot.
    fn matches(&self, session: &SessionMatch, facts: &SessionFacts) -> bool {
        let copy =
            session.conv_id.starts_with(SENT_COPY_IN) || session.conv_id.starts_with(SENT_COPY_OUT);
        let initiator = if facts.initiator {
            &self.local
        } else {
            &self.peer
        };
        copy == (self.local.name == self.peer.name)
            && facts.initiator_ik == initiator.keys.ik
            && session
                .peer_xid
                .as_deref()
                .is_some_and(|name| norm_xid(name) == self.peer.name)
            && session.peer_auth.as_deref() == Some(&self.peer.auth)
            && self.local.auth != self.peer.auth
            && self.local.keys.ik != self.peer.keys.ik
            && self.peer.keys.incarnation == facts.peer_incarnation
            && hex::encode(self.peer.keys.ik) == session.peer_ik
    }

    async fn confirmed(&self, state: &Arc<AppState>) -> bool {
        let Ok(Some(own)) = published_identity_snapshot(state, &self.local.name).await else {
            return false;
        };
        if !self.local.confirmed(&own) {
            return false;
        }
        if self.local.name == self.peer.name {
            return self.peer.confirmed(&own);
        }
        matches!(
            published_identity_snapshot(state, &self.peer.name).await,
            Ok(Some(snapshot)) if self.peer.confirmed(&snapshot)
        )
    }

    fn allowed(&self, ms: &ChannelState, id: i64) -> Result<bool, String> {
        let Some(row) = published_sender(ms, id)? else {
            return Ok(false);
        };
        let pin = ms
            .identity_db
            .pin(&self.peer.name, &self.peer.keys.ik)
            .map_err(|e| e.to_string())?;
        Ok(self.local.current_local(ms, &row)?
            && !self.local.revoked(ms)?
            && !self.peer.revoked(ms)?
            && pin.is_some_and(|pin| {
                !pin.conflict
                    && pin.bundle_hash == self.peer.keys.hash
                    && pin.inst == self.peer.keys.inst
            }))
    }
}

fn published_sender(
    ms: &ChannelState,
    id: i64,
) -> Result<Option<epix_channel::IdentityRow>, String> {
    let row = ms
        .identity_db
        .identity_by_id(id)
        .map_err(|e| e.to_string())?;
    let hold = ms.identity_db.publish_hold(id).map_err(|e| e.to_string())?;
    Ok(row.filter(|r| {
        r.enabled && r.setup.state == crate::channel_setup::STATE_PUBLISHED && hold.is_none()
    }))
}

async fn permitted_peer(state: &AppState, auth: &str) -> bool {
    !state
        .muted_authors()
        .await
        .iter()
        .any(|address| address == auth)
        && state.siteblock_reason(auth).await.is_none()
}

// Check just the two devices on this leg. No directory-wide scan or chain
// lookup for unrelated names, and no chain query for an unlinked sender.
async fn resolve(
    state: &Arc<AppState>,
    ms: &ChannelState,
    session: &SessionMatch,
) -> Result<Option<Route>, String> {
    let (Some(name), Some(auth)) = (&session.peer_xid, &session.peer_auth) else {
        return Ok(None);
    };
    let Some(row) = published_sender(ms, session.identity_id)? else {
        return Ok(None);
    };
    if !permitted_peer(state, auth).await
        || !state
            .identities()
            .await
            .iter()
            .any(|id| id.auth_address == row.auth_address && id.xid() == row.xid)
    {
        return Ok(None);
    }
    let Some(local) = Device::committed(state, ms, &row.xid, &row.auth_address).await else {
        return Ok(None);
    };
    let seed = state
        .derive_consumer_seed("channel", &row.auth_address)
        .await;
    if ms.engine.identity_key(&IdentitySecret::new(seed)) != local.keys.ik {
        return Ok(None);
    }
    let Some(peer) = Device::committed(state, ms, &norm_xid(name), auth).await else {
        return Ok(None);
    };
    let Ok(facts) = ms.engine.session_facts(&session.ratchet) else {
        return Ok(None);
    };
    let route = Route { local, peer };
    if !route.matches(session, &facts)
        || !route.local.current_local(ms, &row)?
        || route.local.revoked(ms)?
        || route.peer.revoked(ms)?
        || !route.confirmed(state).await
    {
        return Ok(None);
    }
    let keys = &route.peer.keys;
    // Controls only advance an existing session. They cannot establish a
    // new trust binding from a single file outside the full directory scan.
    if !super::signing::matches_pin(ms, &route.peer.name, &route.peer.auth, keys, false)? {
        return Ok(None);
    }
    ms.identity_db
        .observe_bundle(
            &route.peer.name,
            &keys.ik,
            keys.pk_idx,
            &keys.inst,
            &keys.hash,
        )
        .map_err(|e| e.to_string())?;
    Ok(route.allowed(ms, row.identity_id)?.then_some(route))
}

pub(super) async fn send_due(state: &Arc<AppState>, ms: &Arc<ChannelState>) -> Result<(), String> {
    let Some(rule) = current_rule(state, ms).await? else {
        return Ok(());
    };
    let now = now_ms();
    let Some((session, remaining)) = ms
        .db
        .control_candidates(now, 1)
        .map_err(|e| e.to_string())?
        .pop()
    else {
        return Ok(());
    };
    if !(1..=MAX_CONTROL_HOPS).contains(&remaining) {
        return Ok(());
    }
    let Some(route) = resolve(state, ms, &session).await? else {
        return Ok(());
    };
    let jitter = send_jitter_max_secs(state).await;
    let delay = rand_u64_below(jitter.saturating_add(1)).saturating_mul(1000);
    let scheduled = now.saturating_add(i64::try_from(delay).unwrap_or(i64::MAX));
    let engine = ms.engine.clone();
    let (prepared, session, rule) = tokio::task::spawn_blocking(move || {
        epix_envelope::prepare_control(
            engine.as_ref(),
            &session,
            remaining,
            &rule,
            now,
            scheduled,
            None,
        )
        .map(|result| (result, session, rule))
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    validate_prepared_record_sizes(std::slice::from_ref(&prepared), &rule)?;
    // The proof can run alongside a real conversation. Nothing leaves this
    // process until the authorization is fresh and the ratchet CAS succeeds.
    if resolve(state, ms, &session).await?.as_ref() != Some(&route) {
        return Ok(());
    }
    let _staging = channel_staging_guard(ms).await?;
    let _pool = state.pool_rule_transaction(&ms.xite).await;
    if current_rule(state, ms).await?.as_ref() != Some(&rule)
        || !permitted_peer(state, &route.peer.auth).await
    {
        return Ok(());
    }
    let _send = ms.send_lock.lock().await;
    if route.allowed(ms, session.identity_id)? {
        ms.db
            .commit_outbound_control(&prepared.commit, now_ms())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::{mail_xite, test_support::signed_bundle_with_key};
    use epix_chain::{XidFinalityBinding, XidIdentityAuth};
    use epix_channel::{ChannelDb, IdentitySetup};
    use epix_envelope::Engine;
    use epix_pairwise_engine::PairwiseEngine;
    use serde_json::json;

    fn device(name: &str, seed: u8) -> (Device, String) {
        let key = epix_crypt::new_seed();
        let (bundle, _, _) = signed_bundle_with_key([seed; 32], name, &key, 1);
        let device = Device {
            name: name.into(),
            auth: bundle["auth"].as_str().unwrap().into(),
            keys: PairwiseEngine.bundle_info(&bundle).unwrap(),
        };
        (device, bundle.to_string())
    }

    #[test]
    fn only_the_two_devices_of_the_same_name_can_use_a_copy_leg() {
        let local = device("alice.epix", 1).0;
        let peer = device("alice.epix", 2).0;
        let mut session = SessionMatch {
            session_id: 1,
            identity_id: 2,
            conv_id: "a".repeat(32),
            peer_xid: Some(peer.name.clone()),
            peer_auth: Some(peer.auth.clone()),
            peer_ik: hex::encode(peer.keys.ik),
            ratchet: Vec::new(),
            n: 0,
        };
        let mut facts = SessionFacts {
            initiator: false,
            initiator_ik: peer.keys.ik,
            hs_ms: 1,
            peer_incarnation: peer.keys.incarnation,
        };
        let mut route = Route { local, peer };
        assert!(!route.matches(&session, &facts));
        for prefix in [SENT_COPY_IN, SENT_COPY_OUT] {
            session.conv_id = format!("{prefix}{}", "a".repeat(32));
            assert!(route.matches(&session, &facts));
            facts.peer_incarnation[0] ^= 1;
            assert!(!route.matches(&session, &facts));
            facts.peer_incarnation[0] ^= 1;
        }
        route.peer.name = "bob.epix".into();
        assert!(!route.matches(&session, &facts));
        session.conv_id = "a".repeat(32);
        assert!(!route.matches(&session, &facts));
        session.peer_xid = Some(route.peer.name.clone());
        assert!(route.matches(&session, &facts));
        facts.initiator = true;
        assert!(!route.matches(&session, &facts));
        facts.initiator_ik = route.local.keys.ik;
        assert!(route.matches(&session, &facts));
        session.peer_ik = hex::encode(route.local.keys.ik);
        assert!(!route.matches(&session, &facts));
    }

    #[test]
    fn both_devices_need_positive_finality() {
        let device = device("alice.epix", 2).0;
        let mut snapshot = XidIdentitySnapshot {
            canonical_name: device.name.clone(),
            identities: vec![XidIdentityAuth {
                auth_address: device.auth.clone(),
                status: XidIdentityStatus::Active,
                revoked_at: 0,
                revoked_at_time: 0,
            }],
            finality: None,
        };
        assert!(!device.confirmed(&snapshot));
        snapshot.finality = Some(XidFinalityBinding {
            height: 4,
            digest: [7; 32],
        });
        assert!(device.confirmed(&snapshot));
        snapshot.canonical_name = "bob.epix".into();
        assert!(!device.confirmed(&snapshot));
        snapshot.canonical_name = device.name.clone();
        snapshot.identities[0].status = XidIdentityStatus::Revoked;
        assert!(!device.confirmed(&snapshot));
        snapshot.identities.clear();
        assert!(!device.confirmed(&snapshot));
    }

    fn pinned_route() -> (ChannelState, Route, i64) {
        let ms = ChannelState::for_test(
            Arc::new(ChannelDb::memory().unwrap()),
            Arc::new(PairwiseEngine),
            mail_xite().into(),
        );
        let (local, bundle) = device("alice.epix", 1);
        let id = ms
            .identity_db
            .upsert_identity(&local.name, &local.auth, 0, Some(&bundle))
            .unwrap();
        ms.identity_db.set_inst(id, &local.keys.inst).unwrap();
        ms.identity_db
            .set_identity_setup(
                id,
                &IdentitySetup {
                    state: crate::channel_setup::STATE_PUBLISHED.into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let route = Route {
            local,
            peer: device("bob.epix", 2).0,
        };
        let peer = &route.peer;
        let keys = &peer.keys;
        assert!(!route.allowed(&ms, id).unwrap());
        ms.identity_db
            .observe_bundle(&peer.name, &keys.ik, keys.pk_idx, &keys.inst, &keys.hash)
            .unwrap();
        assert!(route.allowed(&ms, id).unwrap());
        (ms, route, id)
    }

    #[test]
    fn a_conflicting_or_superseded_peer_pin_cancels_a_prepared_reply() {
        let (ms, route, id) = pinned_route();
        let peer = &route.peer;
        let keys = &peer.keys;
        let mut changed = keys.hash;
        changed[0] ^= 1;
        let observe = |generation| {
            ms.identity_db
                .observe_bundle(&peer.name, &keys.ik, generation, &keys.inst, &changed)
                .unwrap()
        };
        assert!(observe(keys.pk_idx).conflict);
        assert!(!route.allowed(&ms, id).unwrap());
        assert!(!observe(keys.pk_idx + 1).conflict);
        assert!(!route.allowed(&ms, id).unwrap());
    }

    #[test]
    fn fresh_authorization_is_required_after_proof_work() {
        let (ms, route, id) = pinned_route();
        let peer = &route.peer;
        ms.identity_db
            .set_publish_hold(id, Some("retired"))
            .unwrap();
        assert!(!route.allowed(&ms, id).unwrap());
        ms.identity_db.set_publish_hold(id, None).unwrap();
        ms.identity_db.set_identity_enabled(id, false).unwrap();
        assert!(!route.allowed(&ms, id).unwrap());
        ms.identity_db.set_identity_enabled(id, true).unwrap();
        ms.identity_db.set_inst(id, &[44; 16]).unwrap();
        assert!(!route.allowed(&ms, id).unwrap());
        ms.identity_db.set_inst(id, &route.local.keys.inst).unwrap();
        assert!(route.allowed(&ms, id).unwrap());
        ms.db
            .remember_revoked_device(&peer.name, Some(&peer.auth), "", 1)
            .unwrap();
        assert!(!route.allowed(&ms, id).unwrap());
    }

    fn mail_rule() -> serde_json::Value {
        json!({
            "dir":"pool", "class":"epix-pool-2", "since_week":0, "fanout":16,
            "pow_bits":20, "pad_buckets":[20480,40960,131072],
            "max_record_bytes":200000, "max_shard_bytes":6000000
        })
    }

    #[test]
    fn automatic_proofs_stay_within_the_mail_budget() {
        let mut rule = PoolRule::parse(&mail_rule())
            .unwrap()
            .bound_to(mail_xite())
            .unwrap();
        assert_eq!(approved_bucket(&rule), Some(20_480));
        rule.since_week = i64::MAX;
        assert!(approved_bucket(&rule).is_none());
        rule.since_week = 0;
        rule.pow_bits = 21;
        assert!(approved_bucket(&rule).is_none());
        rule.pow_bits = 20;
        rule.rln_required = true;
        assert!(approved_bucket(&rule).is_none());
        rule.rln_required = false;
        rule.pad_buckets = vec![20_481, 131_072];
        assert!(approved_bucket(&rule).is_none());
        rule.pad_buckets = vec![20_480, 131_072];
        assert_eq!(approved_bucket(&rule), Some(20_480));
        rule.channel = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        assert_eq!(approved_bucket(&rule), Some(20_480));
        rule.channel.clear();
        assert!(approved_bucket(&rule).is_none());
        rule.channel = mail_xite().to_owned();
        rule.class = "epix-pool-1".into();
        assert!(approved_bucket(&rule).is_none());
    }

    #[test]
    fn a_control_retry_obeys_the_current_budget_bucket_and_age_limit() {
        let mut rule = PoolRule::parse(&mail_rule())
            .unwrap()
            .bound_to(mail_xite())
            .unwrap();
        assert!(!may_retry(&rule, 20_480, -1, false));
        assert!(may_retry(&rule, 20_480, 86_399_999, false));
        assert!(!may_retry(&rule, 20_480, 86_400_000, false));
        assert!(!may_retry(&rule, 20_480, 0, true));
        assert!(!may_retry(&rule, 40_960, 0, false));
        // The queued size is still listed and within the cap, but no
        // longer the smallest fitting bucket under the current rule.
        rule.pad_buckets = vec![18_432, 20_480, 40_960];
        assert!(!may_retry(&rule, 20_480, 0, false));
        assert!(may_retry(&rule, 18_432, 0, false));
        rule.pad_buckets = vec![20_480, 40_960];
        rule.pow_bits = 21;
        assert!(!may_retry(&rule, 20_480, 0, false));
        rule.pow_bits = 20;
        rule.rln_required = true;
        assert!(!may_retry(&rule, 20_480, 0, false));
    }

    #[tokio::test]
    async fn controls_wait_for_the_directory_and_pool_and_obey_local_settings() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("control-rule", dir.path());
        let ms = ChannelState::new(
            Arc::new(ChannelDb::memory().unwrap()),
            Arc::new(epix_channel::IdentityDb::memory().unwrap()),
            Arc::new(PairwiseEngine),
            directory_xite().into(),
            epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap(),
        );
        let mut other = mail_rule();
        other["dir"] = json!("archive");
        other["class"] = json!("epix-pool-1");
        for site in [&ms.directory, &ms.xite] {
            state
                .add_xite(
                    site,
                    epix_ui::state::XiteEntry {
                        storage: epix_xite::XiteStorage::new(dir.path().join(site)),
                        content: Some(json!({
                            "address":site, "pool":{"archive":other, "channels":mail_rule()}
                        })),
                    },
                )
                .await;
        }
        ms.rln_usage_ready.store(true, Ordering::Release);
        ms.channel_ready.store(true, Ordering::Release);
        assert!(current_rule(&state, &ms).await.unwrap().is_none());
        ms.directory_ready.store(true, Ordering::Release);
        assert!(current_rule(&state, &ms).await.unwrap().is_some());
        state.config_set("channel_enabled", json!(false)).await;
        assert!(current_rule(&state, &ms).await.unwrap().is_none());
        state.config_set("channel_enabled", json!(true)).await;
        assert!(current_rule(&state, &ms).await.unwrap().is_some());
        state.set_offline_by_policy(true);
        assert!(current_rule(&state, &ms).await.unwrap().is_none());
        state.set_offline_by_policy(false);
        state.config_set("ui_restrict", json!(true)).await;
        assert!(current_rule(&state, &ms).await.unwrap().is_none());
        state.config_set("ui_restrict", json!(false)).await;
        assert!(current_rule(&state, &ms).await.unwrap().is_some());
        state.set_serving(&ms.directory, false).await;
        assert!(current_rule(&state, &ms).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn only_a_current_and_committed_bundle_for_the_exact_name_can_receive_controls() {
        use sha2::{Digest, Sha512};

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("control-bundle", dir.path());
        let ms = ChannelState::for_test(
            Arc::new(ChannelDb::memory().unwrap()),
            Arc::new(PairwiseEngine),
            directory_xite().into(),
        );
        let root = dir.path().join("directory");
        state
            .add_xite(
                &ms.directory,
                epix_ui::state::XiteEntry {
                    storage: epix_xite::XiteStorage::new(&root),
                    content: None,
                },
            )
            .await;
        let (peer, bundle) = device("alice.epix", 1);
        let declare = |name: &str, hash: &str| {
            let user = root.join("data/users").join(name);
            std::fs::create_dir_all(&user).unwrap();
            std::fs::write(user.join("data.json"), &bundle).unwrap();
            let content = json!({"files":{"data.json":{"sha512":hash}}});
            std::fs::write(user.join("content.json"), content.to_string()).unwrap();
        };
        let digest = hex::encode(Sha512::digest(&bundle));
        declare(&peer.name, "");
        assert!(Device::committed(&state, &ms, &peer.name, &peer.auth)
            .await
            .is_none());
        declare("bob.epix", &digest[..64]);
        assert!(Device::committed(&state, &ms, "bob.epix", &peer.auth)
            .await
            .is_none());
        declare(&peer.name, &digest[..64]);
        let found = Device::committed(&state, &ms, &peer.name, &peer.auth).await;
        assert!(found.as_ref() == Some(&peer));
        assert!(Device::committed(&state, &ms, &peer.name, "other")
            .await
            .is_none());
    }

    #[tokio::test]
    async fn a_mute_or_block_suppresses_controls() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("control-policy", dir.path());
        state.set_plugins(vec!["ContentFilter".into()]).await;
        let auth = device("alice.epix", 1).0.auth;
        assert!(permitted_peer(&state, &auth).await);
        state.mute_add(&auth, "alice@xid.epix", "test").await;
        assert!(!permitted_peer(&state, &auth).await);
        state.mute_remove(&auth).await;
        assert!(permitted_peer(&state, &auth).await);
        state.siteblock_add(&auth, "test").await;
        assert!(!permitted_peer(&state, &auth).await);
    }
}
