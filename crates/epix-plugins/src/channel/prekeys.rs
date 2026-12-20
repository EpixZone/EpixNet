//! Prekey generations: when a device makes one, and when it deletes one.
//!
//! A device publishes a new generation every 8 weeks plus up to 7 days. A
//! generation may start threads for 16 weeks. It is deleted 2 weeks after
//! that when everything that could still be addressed to it has been looked
//! at, and no later than 6 weeks after it whatever is left. A device never
//! holds more than four generations.
//!
//! The rules are section 14.6 of `docs/channel-per-xite-pools.md`.

use super::{
    ensure_identity_row, index_pool, now_ms, random_bytes, week_of_ms, ChannelState,
    ScannedRecord,
    PREKEY_LIFETIME_WEEKS,
};
use epix_channel::PrekeyRow;
use epix_envelope::IdentitySecret;
use epix_ui::state::AppState;
use serde_json::Value;
use sha2::Digest as _;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DAY_MS: i64 = 86_400_000;
const WEEK_MS: i64 = 7 * DAY_MS;

/// A new generation is made this long after the newest one, plus the jitter.
const ROTATE_AFTER_MS: i64 = 8 * WEEK_MS;
/// The jitter is below this.
const ROTATE_JITTER_MS: i64 = 7 * DAY_MS;
/// Weeks after `exp` before a generation may be deleted.
const DELETE_AFTER_WEEKS: i64 = 2;
/// Weeks after `exp` at which a running node deletes it whatever is left.
const DELETE_LIMIT_WEEKS: i64 = 6;
/// A device never holds more generations than this.
pub(crate) const MAX_GENERATIONS: usize = 4;

/// The first pass waits for the node to have synced what it missed.
const FIRST_PASS_DELAY: Duration = Duration::from_secs(600);
const PASS_INTERVAL: Duration = Duration::from_secs(3600);
/// How long a rotation that is due waits for the directory it asked to be
/// refreshed before the pass that makes the generation.
const REFRESH_WAIT: Duration = Duration::from_secs(120);
/// Running time after which a pool no peer answers for, or a catch-up that
/// does not finish, stops delaying a deletion.
const GIVE_UP_AFTER: Duration = Duration::from_secs(24 * 3600);

/// The publish hold of a device that saw keys it never made published for it.
pub(crate) const HOLD_OTHER_COMPUTER: &str = "other_computer";
/// The publish hold of a device its user retired for the identity.
pub(crate) const HOLD_RETIRED: &str = "retired";

/// How long after 8 weeks this generation is replaced: below 7 days, fixed for
/// the generation, and taken from its private half so that no one else can
/// predict the day.
fn rotation_jitter_ms(secret: &[u8]) -> i64 {
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"epix-channel/rotation-jitter/v1");
    hasher.update(secret);
    let digest = hasher.finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    (u64::from_be_bytes(first) % ROTATE_JITTER_MS as u64) as i64
}

/// Whether the newest generation is old enough to be replaced.
pub(crate) fn rotation_due(newest: &PrekeyRow, now_ms: i64) -> bool {
    now_ms >= newest.created_ms + ROTATE_AFTER_MS + rotation_jitter_ms(&newest.secret)
}

/// Never wrap a signed generation number to a value a peer has already seen.
pub(crate) fn next_generation(highest: u32) -> Result<u32, String> {
    highest
        .checked_add(1)
        .ok_or_else(|| "channel prekey generation counter exhausted".to_string())
}

/// Make a new generation for an identity and return its `pk_idx`: one more
/// than every generation this device has made, and at least `at_least`. When
/// that leaves more than [`MAX_GENERATIONS`], the oldest are deleted at once.
pub(crate) fn add_generation(
    ms: &ChannelState,
    identity_id: i64,
    secret: &IdentitySecret,
    at_least: u32,
    now_ms: i64,
) -> Result<u32, String> {
    let db_err = |e: epix_core::Error| e.to_string();
    let highest = ms
        .identity_db
        .highest_own_pk_idx(identity_id)
        .map_err(db_err)?
        .unwrap_or(0);
    let pk_idx = next_generation(highest)?.max(at_least);
    let week = week_of_ms(now_ms);
    let prekey = ms.engine.new_prekey(secret, &random_bytes::<32>()?, pk_idx);
    ms.identity_db
        .insert_prekey(
            identity_id,
            &PrekeyRow {
                pk_idx,
                secret: prekey.secret.clone(),
                bundle_hash: None,
                created_week: week,
                exp_week: week + PREKEY_LIFETIME_WEEKS,
                created_ms: now_ms,
            },
        )
        .map_err(db_err)?;
    let held = ms.identity_db.prekeys(identity_id).map_err(db_err)?;
    for oldest in held.iter().take(held.len().saturating_sub(MAX_GENERATIONS)) {
        ms.identity_db
            .delete_prekey(identity_id, oldest.pk_idx, now_ms)
            .map_err(db_err)?;
    }
    Ok(pk_idx)
}

/// What the directory carries for this device, set against what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnSlot {
    /// No committed bundle of this device.
    Missing,
    /// The bundle of its newest generation.
    Newest,
    /// One of its own older bundles.
    Older,
    /// Keys this computer never made, with a `pk_idx` below its newest
    /// generation: senders follow this computer once it publishes.
    Outranked(u32),
    /// Keys this computer never made, that its newest generation does not
    /// outrank: another computer is using the identity. A computer that holds
    /// no generation at all (a first run, a restore) is not in this state: it
    /// makes one that outranks the bundle.
    OtherComputer(u32),
}

/// Compare the committed bundle of this device with its generations. The
/// comparison is by the hash of the signed payload, so by key, never by
/// `pk_idx` alone.
pub(crate) fn classify_own_slot(
    ms: &ChannelState,
    identity_id: i64,
    committed: Option<&Value>,
) -> Result<OwnSlot, String> {
    let db_err = |e: epix_core::Error| e.to_string();
    let Some(info) = committed.and_then(|bundle| ms.engine.bundle_info(bundle)) else {
        return Ok(OwnSlot::Missing);
    };
    let held = ms.identity_db.prekeys(identity_id).map_err(db_err)?;
    let newest = held.last();
    if newest.is_some_and(|row| row.bundle_hash == Some(info.hash)) {
        return Ok(OwnSlot::Newest);
    }
    if ms
        .identity_db
        .is_own_bundle(identity_id, &info.hash)
        .map_err(db_err)?
    {
        return Ok(OwnSlot::Older);
    }
    Ok(match newest {
        Some(row) if row.pk_idx <= info.pk_idx => OwnSlot::OtherComputer(info.pk_idx),
        _ => OwnSlot::Outranked(info.pk_idx),
    })
}

/// What the deletion rule says about a generation in a given week.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Deletion {
    /// It may still be needed.
    Keep,
    /// It goes once everything that could be addressed to it was looked at.
    WhenSettled,
    /// It goes now.
    AtTheLimit,
}

pub(crate) fn deletion_state(exp_week: i64, week: i64) -> Deletion {
    if week >= exp_week + DELETE_LIMIT_WEEKS {
        Deletion::AtTheLimit
    } else if week >= exp_week + DELETE_AFTER_WEEKS {
        Deletion::WhenSettled
    } else {
        Deletion::Keep
    }
}

/// The last look at every active pool before deleting a shared generation.
#[derive(Debug, Clone, Copy)]
struct CatchUp {
    /// At least one peer answered for each pool.
    answered: bool,
    /// Every local pool was scanned to the end without an error.
    scanned: bool,
    /// The catch-up has been tried for [`GIVE_UP_AFTER`] of running time.
    gave_up: bool,
}

/// Whether a record of the weeks a generation covers is in `records` with
/// neither mark for this identity: it was never opened and never ruled out.
fn has_unsettled_record(
    ms: &ChannelState,
    identity_id: i64,
    row: &PrekeyRow,
    records: &[ScannedRecord],
) -> Result<bool, String> {
    let db_err = |e: epix_core::Error| e.to_string();
    for record in records {
        let week = epix_content::pool::week_of(record.epoch);
        if week < row.created_week - 1 || week > row.exp_week {
            continue;
        }
        if !ms.db.is_processed(&record.id, identity_id).map_err(db_err)?
            && !ms.db.no_first_contact(&record.id, identity_id).map_err(db_err)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Each pool owns its processing marks. Remember only the generations that
/// still need work so one pool's scan can be dropped before reading the next.
fn collect_unsettled(
    ms: &ChannelState,
    identity_id: i64,
    records: &[ScannedRecord],
    week: i64,
    unsettled: &mut HashSet<(i64, u32)>,
) -> Result<(), String> {
    let held = ms
        .identity_db
        .prekeys(identity_id)
        .map_err(|e| e.to_string())?;
    for row in held.iter().rev().skip(1) {
        let key = (identity_id, row.pk_idx);
        if deletion_state(row.exp_week, week) == Deletion::WhenSettled
            && !unsettled.contains(&key)
            && has_unsettled_record(ms, identity_id, row, records)?
        {
            unsettled.insert(key);
        }
    }
    Ok(())
}

/// Delete every generation of an identity that the rule lets go after all
/// pools were checked. The newest generation always stays. Returns the
/// `pk_idx` of each one deleted.
fn delete_after_catch_up(
    ms: &ChannelState,
    identity_id: i64,
    unsettled: &HashSet<(i64, u32)>,
    catch_up: CatchUp,
    now_ms: i64,
) -> Result<Vec<u32>, String> {
    let db_err = |e: epix_core::Error| e.to_string();
    let held = ms.identity_db.prekeys(identity_id).map_err(db_err)?;
    let week = week_of_ms(now_ms);
    let mut deleted = Vec::new();
    for row in held.iter().take(held.len().saturating_sub(1)) {
        let goes = match deletion_state(row.exp_week, week) {
            Deletion::Keep => false,
            // Whatever is left unsettled, but not before one catch-up: a
            // pass that a peer answered and a scan of what it brought. A
            // device back from months away holds, before that, none of the
            // records sealed to this generation while it was gone.
            Deletion::AtTheLimit => (catch_up.answered && catch_up.scanned) || catch_up.gave_up,
            Deletion::WhenSettled => {
                (catch_up.answered || catch_up.gave_up)
                    && catch_up.scanned
                    && !ms
                        .identity_db
                        .has_claimed_openers(identity_id, row.pk_idx)
                        .map_err(db_err)?
                    && !unsettled.contains(&(identity_id, row.pk_idx))
            }
        };
        if goes {
            ms.identity_db
                .delete_prekey(identity_id, row.pk_idx, now_ms)
                .map_err(db_err)?;
            deleted.push(row.pk_idx);
        }
    }
    Ok(deleted)
}

/// Whether any generation of the identity is past the point where the rule
/// starts to ask for a catch-up.
fn deletion_pending(ms: &ChannelState, identity_id: i64, week: i64) -> bool {
    let Ok(held) = ms.identity_db.prekeys(identity_id) else {
        return false;
    };
    held.iter()
        .take(held.len().saturating_sub(1))
        .any(|row| deletion_state(row.exp_week, week) != Deletion::Keep)
}

/// Whether this device rotates and deletes for the identity: its channels are
/// on, its bundle is published, and no publish hold is set.
fn rotates(ms: &ChannelState, identity_id: i64) -> bool {
    let Ok(Some(row)) = ms.identity_db.identity_by_id(identity_id) else {
        return false;
    };
    row.enabled
        && row.setup.state == crate::channel_setup::STATE_PUBLISHED
        && matches!(ms.identity_db.publish_hold(identity_id), Ok(None))
}

/// What the worker remembers between passes.
#[derive(Default)]
struct Worker {
    /// The directory was asked for an update in the last pass, so a rotation
    /// that is due may be signed over a fresh copy of the name's folder.
    refreshed: bool,
    /// When a catch-up was first needed and not finished.
    catching_up_since: Option<Instant>,
}

/// How long the worker rests after a pass. A pass that asked for a refresh
/// of the directory because a rotation is due is followed soon by the pass
/// that makes the generation. Waiting a whole interval for it would mean
/// that a node which never runs that long never replaces its keys: they
/// would expire, and nobody could start a thread to it any more.
fn pause_after_pass(worker: &Worker) -> Duration {
    if worker.refreshed {
        REFRESH_WAIT
    } else {
        PASS_INTERVAL
    }
}

/// Rotate and delete prekey generations for as long as the node runs.
pub(crate) async fn run_prekey_worker(state: Arc<AppState>, ms: Arc<ChannelState>) {
    let mut worker = Worker::default();
    let mut pause = FIRST_PASS_DELAY;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(pause) => {}
            _ = super::wait_for_channel_change(&state, true) => {
                // Offline time cannot count toward giving up on an unanswered
                // pool. Refresh again before rotating after a suspension.
                worker = Worker::default();
                super::wait_for_channel_change(&state, false).await;
            }
        }
        pause = REFRESH_WAIT;
        if super::channels_enabled(&state).await
            && ms
                .directory_ready
                .load(std::sync::atomic::Ordering::Acquire)
        {
            pass(&state, &ms, &mut worker).await;
            pause = pause_after_pass(&worker);
        }
    }
}

async fn prune_channel_sessions(state: &Arc<AppState>, ms: &Arc<ChannelState>) {
    match super::prune_sessions(ms).await {
        Ok(0) => {}
        Ok(removed) => {
            state
                .log(
                    "INFO",
                    format!("channels: removed {removed} old session(s) that a newer one replaced"),
                )
                .await;
        }
        Err(error) => {
            state
                .log(
                    "WARNING",
                    format!("channels: could not remove old sessions: {error}"),
                )
                .await;
        }
    }
}

/// A peer must answer for each active pool and each local scan must
/// finish. With no active pool, there is no history to fetch or scan.
async fn catch_up_pools(
    state: &Arc<AppState>,
    identities: &[(i64, epix_user::Identity)],
    week: i64,
    since: Instant,
) -> Option<(CatchUp, HashSet<(i64, u32)>)> {
    let mut unsettled = HashSet::new();
    let mut answered = true;
    let mut scanned = true;
    let channels = super::active_channels(state).await;
    for channel in &channels {
        if !super::channel_active(state, channel).await {
            return None;
        }
        answered &= state.backfill_pool_shards(&channel.xite, 0).await;
        if !super::channel_active(state, channel).await {
            return None;
        }
        let mut records = Vec::new();
        let scan = index_pool(state, channel, Some(&mut records))
            .await
            .and_then(|_| {
                identities.iter().try_for_each(|(identity_id, _)| {
                    collect_unsettled(channel, *identity_id, &records, week, &mut unsettled)
                })
            });
        if let Err(error) = scan {
            scanned = false;
            state
                .log(
                    "WARNING",
                    format!("channels: the scan before deleting old channel keys failed: {error}"),
                )
                .await;
        }
    }
    // A grant can arrive during a network fetch. Include its pool on the
    // next pass before dropping keys that might still open its records.
    if !super::channels_enabled(state).await
        || super::active_channels(state)
            .await
            .iter()
            .any(|active| !channels.iter().any(|scanned| Arc::ptr_eq(scanned, active)))
    {
        return None;
    }
    let catch_up = CatchUp {
        answered,
        scanned,
        gave_up: since.elapsed() >= GIVE_UP_AFTER,
    };
    Some((catch_up, unsettled))
}

async fn pass(state: &Arc<AppState>, ms: &Arc<ChannelState>, worker: &mut Worker) {
    let now = now_ms();
    for channel in super::active_channels(state).await {
        prune_channel_sessions(state, &channel).await;
    }
    if !super::channels_enabled(state).await {
        return;
    }
    let mut identities = Vec::new();
    for identity in state.identities().await {
        let Ok(identity_id) = ensure_identity_row(ms, &identity) else {
            continue;
        };
        if rotates(ms, identity_id) {
            identities.push((identity_id, identity));
        }
    }

    // A new generation is published first, so that a device that was away
    // is reachable again before it catches up and deletes.
    let due: Vec<_> = identities
        .iter()
        .filter(|(identity_id, _)| {
            ms.identity_db
                .prekeys(*identity_id)
                .ok()
                .and_then(|held| held.last().map(|newest| rotation_due(newest, now)))
                .unwrap_or(false)
        })
        .collect();
    if due.is_empty() {
        worker.refreshed = false;
    } else if !worker.refreshed {
        // One signed list covers the bundle files of every device of a name.
        // Signing it over a stale copy would point back at a sibling's old
        // bundle, so the folder is refreshed and the rotation waits a pass.
        state.request_xite_update(&ms.directory).await;
        worker.refreshed = true;
    } else {
        worker.refreshed = false;
        for (identity_id, identity) in due {
            let seed = state
                .derive_consumer_seed("channel", &identity.auth_address)
                .await;
            if !super::channels_enabled(state).await {
                return;
            }
            match add_generation(ms, *identity_id, &IdentitySecret::new(seed), 0, now) {
                Ok(pk_idx) => {
                    state
                        .log(
                            "INFO",
                            format!(
                                "channels: {} has new channel keys (generation {pk_idx}); publishing them",
                                identity.xid()
                            ),
                        )
                        .await;
                }
                Err(error) => {
                    state
                        .log(
                            "ERROR",
                            format!(
                                "channels: could not make new channel keys for {}: {error}",
                                identity.xid()
                            ),
                        )
                        .await;
                }
            }
        }
        // The setup worker sees a published bundle that is no longer the
        // newest generation and publishes again.
        ms.setup_wake.notify_one();
    }

    let week = week_of_ms(now);
    if !identities
        .iter()
        .any(|(identity_id, _)| deletion_pending(ms, *identity_id, week))
    {
        worker.catching_up_since = None;
        return;
    }
    let since = *worker.catching_up_since.get_or_insert_with(Instant::now);
    let Some((catch_up, unsettled)) = catch_up_pools(state, &identities, week, since).await else {
        return;
    };
    for (identity_id, identity) in &identities {
        match delete_after_catch_up(ms, *identity_id, &unsettled, catch_up, now) {
            Ok(deleted) if !deleted.is_empty() => {
                state
                    .log(
                        "INFO",
                        format!(
                            "channels: deleted {} old generation(s) of {}'s channel keys",
                            deleted.len(),
                            identity.xid()
                        ),
                    )
                    .await;
            }
            Ok(_) => {}
            Err(error) => {
                state
                    .log(
                        "ERROR",
                        format!("channels: could not delete old channel keys: {error}"),
                    )
                    .await;
            }
        }
    }
    if !identities
        .iter()
        .any(|(identity_id, _)| deletion_pending(ms, *identity_id, week))
    {
        worker.catching_up_since = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use epix_channel::ChannelDb;
    use epix_pairwise_engine::PairwiseEngine;

    const XITE: &str = "epix1pvta40a8d944w3npr9ztqrfh3wec53hh2je4fa";
    const NOW: i64 = 1_800_000_000_000;

    fn state_with_identity() -> (ChannelState, i64, IdentitySecret) {
        let ms = ChannelState::for_test(
            Arc::new(ChannelDb::memory().unwrap()),
            Arc::new(PairwiseEngine),
            XITE.to_string(),
        );
        let id = ms
            .identity_db
            .upsert_identity("alice.epix", "epix1alice", 0, None)
            .unwrap();
        ms.db
            .mirror_identity(id, "alice.epix", "epix1alice", true)
            .unwrap();
        (ms, id, IdentitySecret::new([7u8; 32]))
    }

    fn held(ms: &ChannelState, id: i64) -> Vec<u32> {
        ms.identity_db
            .prekeys(id)
            .unwrap()
            .iter()
            .map(|row| row.pk_idx)
            .collect()
    }

    /// A pool record of a week, as the scanner sees it.
    fn record(sign: &str, week: i64) -> ScannedRecord {
        ScannedRecord::of(&serde_json::json!({ "sign": sign, "epoch": week * 7 }))
            .expect("a record with a signature and a day")
    }

    const ALL_DONE: CatchUp = CatchUp {
        answered: true,
        scanned: true,
        gave_up: false,
    };

    fn delete_due(
        ms: &ChannelState,
        identity_id: i64,
        records: &[ScannedRecord],
        catch_up: CatchUp,
        now: i64,
    ) -> Result<Vec<u32>, String> {
        let mut unsettled = HashSet::new();
        collect_unsettled(ms, identity_id, records, week_of_ms(now), &mut unsettled)?;
        delete_after_catch_up(ms, identity_id, &unsettled, catch_up, now)
    }

    /// A rotation that is due waits for one refresh of the directory, not
    /// for the next hourly pass: a node that only ever runs for a short
    /// while (a phone, a desktop app opened briefly) must still get to
    /// replace its keys before they expire.
    #[test]
    fn a_rotation_that_waits_for_the_directory_is_tried_again_soon() {
        let waiting = Worker {
            refreshed: true,
            catching_up_since: None,
        };
        assert_eq!(pause_after_pass(&waiting), REFRESH_WAIT);
        assert_eq!(pause_after_pass(&Worker::default()), PASS_INTERVAL);
        // From the start of the node to the new generation.
        assert!(FIRST_PASS_DELAY + REFRESH_WAIT <= Duration::from_secs(15 * 60));
    }

    #[test]
    fn a_generation_is_replaced_between_8_and_9_weeks() {
        let (ms, id, secret) = state_with_identity();
        add_generation(&ms, id, &secret, 0, NOW).unwrap();
        let newest = ms.identity_db.prekeys(id).unwrap().pop().unwrap();
        assert!(!rotation_due(&newest, NOW + 8 * WEEK_MS - 1));
        assert!(rotation_due(&newest, NOW + 9 * WEEK_MS));
        let jitter = rotation_jitter_ms(&newest.secret);
        assert!((0..ROTATE_JITTER_MS).contains(&jitter));
        assert!(!rotation_due(&newest, NOW + 8 * WEEK_MS + jitter - 1));
        assert!(rotation_due(&newest, NOW + 8 * WEEK_MS + jitter));
    }

    #[test]
    fn a_new_generation_counts_on_and_expires_16_weeks_later() {
        let (ms, id, secret) = state_with_identity();
        assert_eq!(add_generation(&ms, id, &secret, 0, NOW).unwrap(), 1);
        assert_eq!(add_generation(&ms, id, &secret, 0, NOW).unwrap(), 2);
        // A bundle seen from another computer of the device sets the floor.
        assert_eq!(add_generation(&ms, id, &secret, 9, NOW).unwrap(), 9);
        assert_eq!(add_generation(&ms, id, &secret, 3, NOW).unwrap(), 10);
        let newest = ms.identity_db.prekeys(id).unwrap().pop().unwrap();
        assert_eq!(newest.exp_week, week_of_ms(NOW) + 16);
        assert_eq!(newest.created_week, week_of_ms(NOW));
    }

    #[test]
    fn an_exhausted_generation_never_wraps_or_replaces_keys() {
        let (ms, id, secret) = state_with_identity();
        assert_eq!(next_generation(u32::MAX - 1).unwrap(), u32::MAX);
        assert!(next_generation(u32::MAX).is_err());
        add_generation(&ms, id, &secret, u32::MAX, NOW).unwrap();
        assert!(add_generation(&ms, id, &secret, 1, NOW).is_err());
        assert_eq!(held(&ms, id), [u32::MAX]);
    }

    #[test]
    fn a_fifth_generation_deletes_the_oldest_at_once() {
        let (ms, id, secret) = state_with_identity();
        for _ in 0..4 {
            add_generation(&ms, id, &secret, 0, NOW).unwrap();
        }
        assert_eq!(held(&ms, id), [1, 2, 3, 4]);
        add_generation(&ms, id, &secret, 0, NOW).unwrap();
        assert_eq!(held(&ms, id), [2, 3, 4, 5]);
        // A deleted generation still counts for the next number.
        assert_eq!(ms.identity_db.highest_own_pk_idx(id).unwrap(), Some(5));
    }

    #[test]
    fn the_rule_waits_2_weeks_and_stops_waiting_at_6() {
        assert_eq!(deletion_state(100, 100), Deletion::Keep);
        assert_eq!(deletion_state(100, 101), Deletion::Keep);
        assert_eq!(deletion_state(100, 102), Deletion::WhenSettled);
        assert_eq!(deletion_state(100, 105), Deletion::WhenSettled);
        assert_eq!(deletion_state(100, 106), Deletion::AtTheLimit);
    }

    /// Two generations: the first made at `NOW`, the second 8 weeks later.
    fn two_generations() -> (ChannelState, i64, i64) {
        let (ms, id, secret) = state_with_identity();
        add_generation(&ms, id, &secret, 0, NOW).unwrap();
        add_generation(&ms, id, &secret, 0, NOW + 8 * WEEK_MS).unwrap();
        (ms, id, week_of_ms(NOW))
    }

    #[test]
    fn an_expired_generation_is_deleted_once_the_pool_was_looked_at() {
        let (ms, id, _) = two_generations();
        let too_early = NOW + 17 * WEEK_MS;
        assert!(delete_due(&ms, id, &[], ALL_DONE, too_early)
            .unwrap()
            .is_empty());
        let after_two_weeks = NOW + 18 * WEEK_MS;
        assert_eq!(
            delete_due(&ms, id, &[], ALL_DONE, after_two_weeks).unwrap(),
            [1]
        );
        assert_eq!(held(&ms, id), [2]);
        // Its bundle is still recognised as this device's own.
        assert_eq!(ms.identity_db.highest_own_pk_idx(id).unwrap(), Some(2));
    }

    #[test]
    fn the_newest_generation_is_never_deleted() {
        let (ms, id, secret) = state_with_identity();
        add_generation(&ms, id, &secret, 0, NOW).unwrap();
        let long_after = NOW + 60 * WEEK_MS;
        let gave_up = CatchUp {
            answered: false,
            scanned: true,
            gave_up: true,
        };
        assert!(delete_due(&ms, id, &[], gave_up, long_after)
            .unwrap()
            .is_empty());
        assert_eq!(held(&ms, id), [1]);
    }

    #[test]
    fn a_record_that_was_never_looked_at_blocks_the_deletion() {
        let (ms, id, week) = two_generations();
        let now = NOW + 18 * WEEK_MS;
        let inside = record("c2lnbi1pbnNpZGU=", week + 3);
        let records = [inside];
        assert!(delete_due(&ms, id, &records, ALL_DONE, now)
            .unwrap()
            .is_empty());
        // Ruled out for this identity: it no longer blocks.
        ms.db.mark_no_first_contact(&inside.id, id).unwrap();
        assert_eq!(delete_due(&ms, id, &records, ALL_DONE, now).unwrap(), [1]);
    }

    #[tokio::test]
    async fn re_enabling_channels_wakes_a_suspended_prekey_worker() {
        let home = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("prekey-toggle", home.path());
        let ms = Arc::new(ChannelState::for_test(
            Arc::new(ChannelDb::memory().unwrap()),
            Arc::new(PairwiseEngine),
            XITE.into(),
        ));
        ms.directory_ready
            .store(true, std::sync::atomic::Ordering::Release);
        let auth = state.test_support_link_identity("prekeytoggle").await;
        state
            .config_set("channel_enabled", Value::Bool(false))
            .await;
        let worker = run_prekey_worker(state.clone(), ms.clone());
        tokio::pin!(worker);
        // Poll once while paused to subscribe before enabling channels.
        tokio::select! {
            biased;
            _ = &mut worker => panic!("prekey worker stopped"),
            _ = tokio::task::yield_now() => {}
        }
        assert!(ms.identity_db.identity_by_auth(&auth).unwrap().is_none());
        state.config_set("channel_enabled", Value::Bool(true)).await;
        tokio::select! {
            _ = &mut worker => panic!("prekey worker stopped"),
            _ = async {
                while ms.identity_db.identity_by_auth(&auth).unwrap().is_none() {
                    tokio::task::yield_now().await;
                }
            } => {}
            _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("prekey worker did not wake"),
        }
    }

    #[tokio::test]
    async fn no_held_channel_needs_no_history_fetch_before_cleanup() {
        let state = AppState::new("channel-less");
        let (catch_up, unsettled) = catch_up_pools(&state, &[], week_of_ms(NOW), Instant::now())
            .await
            .unwrap();
        assert!(catch_up.answered && catch_up.scanned);
        assert!(unsettled.is_empty());
    }

    #[test]
    fn a_shared_generation_waits_for_processing_in_each_channels_own_database() {
        let (first, id, week) = two_generations();
        let second = ChannelState::new(
            Arc::new(ChannelDb::memory().unwrap()),
            first.identity_db.clone(),
            first.engine.clone(),
            first.directory.clone(),
            epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap(),
        );
        second
            .db
            .mirror_identity(id, "alice.epix", "epix1alice", true)
            .unwrap();
        let now = NOW + 18 * WEEK_MS;
        let records = [record("c2lnbi1pbnNpZGU=", week + 3)];
        let run_pass = || {
            let mut unsettled = HashSet::new();
            for channel in [&first, &second] {
                collect_unsettled(channel, id, &records, week_of_ms(now), &mut unsettled).unwrap();
            }
            delete_after_catch_up(&first, id, &unsettled, ALL_DONE, now).unwrap()
        };
        first.db.mark_no_first_contact(&records[0].id, id).unwrap();
        assert!(run_pass().is_empty());
        second.db.mark_no_first_contact(&records[0].id, id).unwrap();
        assert_eq!(run_pass(), [1]);
    }

    #[test]
    fn a_record_outside_the_generations_weeks_does_not_block() {
        let (ms, id, week) = two_generations();
        let now = NOW + 18 * WEEK_MS;
        let records = [record("YmVmb3Jl", week - 2), record("YWZ0ZXI=", week + 17)];
        assert_eq!(delete_due(&ms, id, &records, ALL_DONE, now).unwrap(), [1]);
    }

    #[test]
    fn the_week_before_a_generation_was_made_counts_as_its_own() {
        let (ms, id, week) = two_generations();
        let now = NOW + 18 * WEEK_MS;
        let records = [record("d2Vlay1iZWZvcmU=", week - 1)];
        assert!(delete_due(&ms, id, &records, ALL_DONE, now)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn an_opener_still_being_accepted_blocks_the_deletion() {
        let (ms, id, _) = two_generations();
        let now = NOW + 18 * WEEK_MS;
        ms.identity_db
            .claim_opener(&[9u8; 32], id, 1, XITE, &[1u8; 16])
            .unwrap();
        assert!(delete_due(&ms, id, &[], ALL_DONE, now).unwrap().is_empty());
        ms.identity_db.finish_opener(&[9u8; 32]).unwrap();
        assert_eq!(delete_due(&ms, id, &[], ALL_DONE, now).unwrap(), [1]);
    }

    #[test]
    fn a_pass_no_peer_answered_or_a_failed_scan_blocks_the_deletion() {
        let (ms, id, _) = two_generations();
        let now = NOW + 18 * WEEK_MS;
        let unanswered = CatchUp {
            answered: false,
            scanned: true,
            gave_up: false,
        };
        assert!(delete_due(&ms, id, &[], unanswered, now)
            .unwrap()
            .is_empty());
        let unscanned = CatchUp {
            answered: true,
            scanned: false,
            gave_up: false,
        };
        assert!(delete_due(&ms, id, &[], unscanned, now).unwrap().is_empty());
        // After 24 hours of running time an unreachable pool stops delaying.
        let unreachable = CatchUp {
            answered: false,
            scanned: true,
            gave_up: true,
        };
        assert_eq!(delete_due(&ms, id, &[], unreachable, now).unwrap(), [1]);
    }

    #[test]
    fn at_6_weeks_it_is_deleted_whatever_is_left_after_one_catch_up() {
        let (ms, id, week) = two_generations();
        let now = NOW + 22 * WEEK_MS;
        let records = [record("bmV2ZXItbG9va2VkLWF0", week + 3)];
        // A node that starts past the limit still makes one catch-up first.
        let not_yet = CatchUp {
            answered: false,
            scanned: false,
            gave_up: false,
        };
        assert!(delete_due(&ms, id, &records, not_yet, now)
            .unwrap()
            .is_empty());
        // A scan of the local copy alone is no catch-up: a device back from
        // months away, with no peer reached yet, holds none of the records
        // that were sealed to this generation while it was gone.
        let nobody_answered = CatchUp {
            answered: false,
            scanned: true,
            gave_up: false,
        };
        assert!(delete_due(&ms, id, &records, nobody_answered, now)
            .unwrap()
            .is_empty());
        let caught_up = CatchUp {
            answered: true,
            scanned: true,
            gave_up: false,
        };
        assert_eq!(delete_due(&ms, id, &records, caught_up, now).unwrap(), [1]);
    }

    #[test]
    fn at_6_weeks_a_catch_up_that_never_finishes_is_given_up() {
        let (ms, id, _) = two_generations();
        let now = NOW + 22 * WEEK_MS;
        let gave_up = CatchUp {
            answered: false,
            scanned: false,
            gave_up: true,
        };
        assert_eq!(delete_due(&ms, id, &[], gave_up, now).unwrap(), [1]);
    }

    const SEED: [u8; 32] = [7u8; 32];

    /// A computer that holds the identity: its state, the row id and the
    /// linked key. Two of these with one key are one identity on two
    /// computers, which is what restoring a keys backup makes.
    fn computer(auth_key: &str) -> (ChannelState, i64, String) {
        let (ms, id, _) = state_with_identity();
        let auth = epix_crypt::privatekey_to_address(auth_key).unwrap();
        (ms, id, auth)
    }

    fn publish(ms: &ChannelState, id: i64, auth_key: &str, xid: &str, at_least: u32) -> Value {
        let auth = epix_crypt::privatekey_to_address(auth_key).unwrap();
        let ctx = crate::channel::IdentityCtx {
            identity_id: id,
            auth,
            xid: xid.to_owned(),
            secret: IdentitySecret::new(SEED),
        };
        super::super::ensure_identity_bundle(ms, &ctx, auth_key, at_least, NOW).unwrap()
    }

    #[test]
    fn publishing_again_keeps_the_generation_and_its_bundle() {
        let key = epix_crypt::new_seed();
        let (ms, id, _) = computer(&key);
        let first = publish(&ms, id, &key, "alice.epix", 0);
        let again = publish(&ms, id, &key, "alice.epix", 0);
        assert_eq!(first, again);
        assert_eq!(held(&ms, id), [1]);
    }

    #[test]
    fn an_older_generation_is_replaced_once_when_the_suite_changes() {
        for version in [4, 5] {
            check_bundle_migration(version);
        }
    }

    fn check_bundle_migration(version: u32) {
        let key = epix_crypt::new_seed();
        let (ms, id, _) = computer(&key);
        let mut old = publish(&ms, id, &key, "alice.epix", 0);
        old["v"] = serde_json::json!(version);
        old.as_object_mut().unwrap().remove("dsa_pk");
        old.as_object_mut().unwrap().remove("dsa_sig");
        old.as_object_mut().unwrap().remove("auth_sig");
        old.as_object_mut().unwrap().sort_keys();
        let old_payload = format!("epix-channel/bundle-auth/v{}\n{old}", version - 2);
        old["auth_sig"] = serde_json::json!(epix_crypt::sign_keccak(&old_payload, &key).unwrap());
        let old_hash = sha2::Sha256::digest(old_payload).into();
        ms.identity_db.set_prekey_bundle_hash(id, 1, &old_hash).unwrap();
        assert_eq!(classify_own_slot(&ms, id, Some(&old)).unwrap(), OwnSlot::Missing);
        let current = publish(&ms, id, &key, "alice.epix", 0);
        assert_eq!(current["v"], 6);
        assert!(!ms.engine.verify_bundle(&old));
        assert!(ms.engine.verify_bundle(&current));
        assert_eq!(current["pk_idx"], 2);
        assert_eq!(current["ik"], old["ik"]);
        assert_ne!(current["spk"], old["spk"]);
        assert_ne!(current["pqk"], old["pqk"]);
        assert_eq!(current, publish(&ms, id, &key, "alice.epix", 0));
        assert_eq!(held(&ms, id), [1, 2]);
    }

    #[test]
    fn a_changed_name_makes_a_new_generation_and_never_a_second_bundle_under_one_number() {
        let key = epix_crypt::new_seed();
        let (ms, id, _) = computer(&key);
        let first = publish(&ms, id, &key, "alice.epix", 0);
        let renamed = publish(&ms, id, &key, "alicia.epix", 0);
        assert_eq!(held(&ms, id), [1, 2]);
        assert_eq!(first["pk_idx"], 1);
        assert_eq!(renamed["pk_idx"], 2);
        assert_eq!(renamed["xid"], "alicia.epix");
        // The first generation still answers to the bundle it was published
        // under: an opener sealed to it needs that hash.
        let rows = ms.identity_db.prekeys(id).unwrap();
        assert_eq!(
            rows[0].bundle_hash,
            Some(ms.engine.bundle_info(&first).unwrap().hash)
        );
        assert_eq!(
            rows[1].bundle_hash,
            Some(ms.engine.bundle_info(&renamed).unwrap().hash)
        );
    }

    #[test]
    fn a_replaced_channel_file_makes_a_new_generation_under_a_new_incarnation() {
        let key = epix_crypt::new_seed();
        let (ms, id, _) = computer(&key);
        let first = publish(&ms, id, &key, "alice.epix", 0);
        // The channel's first file changes nothing.
        assert!(!ms.identity_db.begin_channel_file(XITE, NOW).unwrap());
        assert_eq!(publish(&ms, id, &key, "alice.epix", 0), first);
        // A second file for it: the first was lost, with its sessions.
        assert!(ms.identity_db.begin_channel_file(XITE, NOW).unwrap());
        let replaced = publish(&ms, id, &key, "alice.epix", 0);
        assert_eq!(held(&ms, id), [1, 2]);
        assert_eq!(replaced["pk_idx"], 2);
        assert_ne!(replaced["inst"], first["inst"], "a new incarnation");
        // The directory still shows the bundle of the lost incarnation, so
        // the new one is published.
        assert_eq!(
            classify_own_slot(&ms, id, Some(&first)).unwrap(),
            OwnSlot::Older
        );
    }

    #[test]
    fn the_directory_is_compared_with_what_this_computer_made() {
        let key = epix_crypt::new_seed();
        let (ms, id, _) = computer(&key);
        assert_eq!(classify_own_slot(&ms, id, None).unwrap(), OwnSlot::Missing);
        let first = publish(&ms, id, &key, "alice.epix", 0);
        assert_eq!(
            classify_own_slot(&ms, id, Some(&first)).unwrap(),
            OwnSlot::Newest
        );
        // After a rotation the directory still shows the older bundle.
        add_generation(&ms, id, &IdentitySecret::new(SEED), 0, NOW).unwrap();
        assert_eq!(
            classify_own_slot(&ms, id, Some(&first)).unwrap(),
            OwnSlot::Older
        );
        // A deleted generation's bundle is still recognised as its own.
        ms.identity_db.delete_prekey(id, 1, NOW).unwrap();
        assert_eq!(
            classify_own_slot(&ms, id, Some(&first)).unwrap(),
            OwnSlot::Older
        );
    }

    #[test]
    fn keys_from_another_computer_are_told_from_its_own_by_key_not_by_number() {
        let key = epix_crypt::new_seed();
        let (here, id, _) = computer(&key);
        let (there, there_id, _) = computer(&key);
        let ours = publish(&here, id, &key, "alice.epix", 0);
        let theirs = publish(&there, there_id, &key, "alice.epix", 0);
        // Same name, same identity key, same number, different prekeys.
        assert_eq!(ours["pk_idx"], theirs["pk_idx"]);
        assert_eq!(ours["ik"], theirs["ik"]);
        assert_ne!(ours["spk"], theirs["spk"]);
        assert_eq!(
            classify_own_slot(&here, id, Some(&theirs)).unwrap(),
            OwnSlot::OtherComputer(1)
        );
        assert_eq!(
            classify_own_slot(&there, there_id, Some(&ours)).unwrap(),
            OwnSlot::OtherComputer(1)
        );

        // "Use this computer" makes a generation above what was seen.
        add_generation(&here, id, &IdentitySecret::new(SEED), 2, NOW).unwrap();
        assert_eq!(
            classify_own_slot(&here, id, Some(&theirs)).unwrap(),
            OwnSlot::Outranked(1)
        );
        let chosen = publish(&here, id, &key, "alice.epix", 0);
        assert_eq!(chosen["pk_idx"], 2);
        // The other computer now sees keys it never made, above its own.
        assert_eq!(
            classify_own_slot(&there, there_id, Some(&chosen)).unwrap(),
            OwnSlot::OtherComputer(2)
        );
    }

    #[test]
    fn a_computer_with_no_generation_outranks_what_is_published_for_it() {
        let key = epix_crypt::new_seed();
        let (there, there_id, _) = computer(&key);
        let published = publish(&there, there_id, &key, "alice.epix", 4);
        assert_eq!(published["pk_idx"], 4);
        // A restore: the same identity, nothing held.
        let (restored, id, _) = computer(&key);
        assert_eq!(
            classify_own_slot(&restored, id, Some(&published)).unwrap(),
            OwnSlot::Outranked(4)
        );
        let first = publish(&restored, id, &key, "alice.epix", 5);
        assert_eq!(first["pk_idx"], 5);
        assert_ne!(
            first["inst"], published["inst"],
            "a restore starts a new incarnation"
        );
    }

    #[test]
    fn a_device_on_hold_or_switched_off_does_not_rotate() {
        let (ms, id, _) = state_with_identity();
        let published = epix_channel::IdentitySetup {
            state: crate::channel_setup::STATE_PUBLISHED.to_string(),
            ..Default::default()
        };
        assert!(!rotates(&ms, id), "nothing is published yet");
        ms.identity_db.set_identity_setup(id, &published).unwrap();
        assert!(rotates(&ms, id));
        ms.identity_db
            .set_publish_hold(id, Some(HOLD_OTHER_COMPUTER))
            .unwrap();
        assert!(!rotates(&ms, id));
        ms.identity_db.set_publish_hold(id, None).unwrap();
        ms.identity_db.set_identity_enabled(id, false).unwrap();
        assert!(!rotates(&ms, id));
    }
}
