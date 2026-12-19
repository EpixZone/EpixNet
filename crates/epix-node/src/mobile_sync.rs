//! One user-requested, OS-bounded sync. The host owns the wake, cancellation
//! and notification UI. There is no additional timer or persistent service.
use epix_plugins::channel;
pub use epix_plugins::channel::acknowledge_mobile_mail;
use epix_ui::{config_schema::mobile_sync_minutes, AppState};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{sleep, timeout_at, Instant},
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

async fn interval(state: &AppState) -> Option<u64> {
    if state.offline_by_policy() || state.config_bool("offline", false).await {
        return None;
    }
    mobile_sync_minutes(&state.config_get("mobile_sync_interval_minutes").await?)
        .filter(|m| *m > 0)
        .map(|m| m * 60_000)
}

async fn channels_enabled(state: &AppState) -> bool {
    state.private_channels_enabled().await
}

async fn mail_allowed(state: &AppState) -> bool {
    state
        .mobile_notifications_enabled(channel::mail_xite())
        .await
        && channels_enabled(state).await
}

async fn mail_active(state: &AppState) -> bool {
    mail_allowed(state).await
        && state
            .private_channel_address(channel::mail_xite())
            .await
            .is_some()
}

pub async fn notifications_enabled(state: &AppState) -> bool {
    if interval(state).await.is_none() || state.ui_restrict().await {
        return false;
    }
    state
        .mobile_notification_xites()
        .await
        .iter()
        .any(|site| site != channel::mail_xite())
        || mail_allowed(state).await
}

// Non-mail xites use the same notification subscriptions and local providers
// as the dashboard. Keep only aggregate counters. The SQL, names, identities
// and xite titles never become platform notification text.
#[derive(Debug, Default, PartialEq)]
struct Activity(HashMap<String, i64>);

impl Activity {
    fn path(state: &AppState) -> Option<PathBuf> {
        Some(state.data_root_path()?.join("private/mobile-activity.json"))
    }

    async fn load(state: &AppState) -> Self {
        let Some(path) = Self::path(state) else {
            return Self::default();
        };
        let Ok(bytes) = tokio::fs::read(path).await else {
            return Self::default();
        };
        Self(serde_json::from_slice(&bytes).unwrap_or_default())
    }

    async fn active_sites(state: &AppState) -> HashSet<String> {
        let mut active = HashSet::new();
        for site in state.mobile_notification_xites().await {
            if site != channel::mail_xite() && state.is_serving(&site).await {
                active.insert(site);
            }
        }
        active
    }

    async fn snapshot(state: &AppState) -> Self {
        let active = Self::active_sites(state).await;
        if active.is_empty() {
            return Self::default();
        }
        let query = state.notification_query_for(Some(&active)).await;
        Self::counts(active, &query)
    }

    fn counts(active: HashSet<String>, query: &serde_json::Value) -> Self {
        let mut totals: HashMap<_, i64> = active.into_iter().map(|site| (site, 0)).collect();
        let mut failed = HashSet::new();
        for item in query["results"].as_array().into_iter().flatten() {
            let Some(site) = item["site"].as_str() else {
                continue;
            };
            let Some(count) = totals.get_mut(site) else {
                continue;
            };
            if item.get("error").is_some() {
                failed.insert(site);
            } else {
                *count = count.saturating_add(item["count"].as_i64().unwrap_or(0).max(0));
            }
        }
        // A read failure must not simulate an empty inbox and re-alert on recovery.
        for site in failed {
            totals.remove(site);
        }
        Self(totals)
    }

    // A timed-out index may expose partial counts. Keep the last acknowledged
    // baseline for those sites and let the next wake finish the same round.
    fn preserve_pending(&mut self, pending: &HashSet<String>, prior: &Self) {
        self.0.retain(|site, count| {
            if !pending.contains(site) {
                return true;
            }
            let Some(old) = prior.0.get(site) else {
                return false;
            };
            *count = *old;
            true
        });
    }

    fn increased(&self, prior: &Self) -> bool {
        self.0
            .iter()
            .any(|(site, count)| prior.0.get(site).is_some_and(|old| count > old))
    }

    async fn save(&self, state: &AppState) -> std::io::Result<()> {
        let Some(path) = Self::path(state) else {
            return Ok(());
        };
        let tmp = path.with_extension("tmp");
        tokio::fs::write(&tmp, serde_json::to_vec(&self.0)?).await?;
        tokio::fs::rename(tmp, path).await
    }
}

/// Called on the shell I/O queue when leaving the foreground. Establish a
/// baseline for each consenting xite while its current data is still available.
pub async fn leave_foreground(state: &AppState) {
    if !notifications_enabled(state).await {
        return;
    }
    if mail_active(state).await {
        if let Some((through, _)) = channel::mobile_mail_batch(state).await {
            acknowledge_mobile_mail(state, through).await;
        }
    }
    let snapshot = Activity::snapshot(state).await;
    if let Err(e) = snapshot.save(state).await {
        state
            .log("WARN", format!("Could not save notification baseline: {e}"))
            .await;
    }
}

// Only unfinished rounds keep a set of pending registration keys, next to
// the existing private xite registry. Never store a message or identity here.
#[derive(Default)]
struct Progress {
    last: u64,
    offset: usize,
    remaining: HashSet<String>,
    round_started: u64,
}

impl Progress {
    fn path(state: &AppState) -> Option<PathBuf> {
        Some(state.data_root_path()?.join("private/mobile-sync.json"))
    }

    async fn load(state: &AppState) -> Self {
        let Some(path) = Self::path(state) else {
            return Self::default();
        };
        let Ok(data) = tokio::fs::read(path).await else {
            return Self::default();
        };
        if let Ok((last, offset, remaining, round_started)) = serde_json::from_slice(&data) {
            return Self {
                last,
                offset,
                remaining,
                round_started,
            };
        }
        let (last, offset) = serde_json::from_slice(&data).unwrap_or_default();
        Self {
            last,
            offset,
            ..Self::default()
        }
    }

    fn resume(&mut self, sites: &mut VecDeque<(String, u64)>, now: u64, period: u64) {
        // A peer that outlasts every wake cannot hold the other xites back
        // beyond one requested interval. Retries never extend the round.
        if self.remaining.is_empty()
            || now < self.round_started
            || now - self.round_started >= period
        {
            self.round_started = now;
        } else {
            sites.retain(|(key, _)| self.remaining.contains(key));
        }
        self.remaining = sites.iter().map(|(key, _)| key.clone()).collect();
        if !sites.is_empty() {
            sites.make_contiguous().sort_unstable();
            sites.rotate_left(self.offset % sites.len());
        }
    }

    fn delay(&self, now: u64, interval: u64) -> u64 {
        if self.last == 0 || self.last > now {
            0
        } else {
            interval.saturating_sub(now - self.last)
        }
    }

    async fn save(&self, state: &AppState) -> std::io::Result<()> {
        let Some(path) = Self::path(state) else {
            return Ok(());
        };
        let tmp = path.with_extension("tmp");
        let bytes = if self.remaining.is_empty() {
            serde_json::to_vec(&(self.last, self.offset))?
        } else {
            serde_json::to_vec(&(self.last, self.offset, &self.remaining, self.round_started))?
        };
        tokio::fs::write(&tmp, bytes).await?;
        tokio::fs::rename(tmp, path).await
    }
}

/// The first pass is due on the next opportunity. Subsequent early EVX
/// wakes don't trigger another sweep or move its deadline.
pub async fn next_ms(state: &AppState) -> Option<u64> {
    let period = interval(state).await?;
    Some(Progress::load(state).await.delay(now_ms(), period))
}

#[derive(Default, Debug)]
pub struct Outcome {
    pub mail_through: u64,
    activity: Option<Activity>,
    pub attempted: usize,
    pub total: usize,
}

impl Outcome {
    pub fn new_activity(&self) -> bool {
        self.activity.is_some()
    }

    /// A single, privacy-preserving OS alert covers the eligible changes in
    /// this wake. An unsuccessful delivery leaves the previous baselines intact.
    pub async fn acknowledge(&self, state: &AppState) {
        if self.mail_through > 0 {
            acknowledge_mobile_mail(state, self.mail_through).await;
        }
        if let Some(snapshot) = &self.activity {
            if let Err(e) = snapshot.save(state).await {
                state
                    .log("WARN", format!("Could not acknowledge xite activity: {e}"))
                    .await;
            }
        }
    }
}

/// The coordinator owns all tasks, including the cold-start update passes.
/// Dropping the receipt stream cancels further work for this sweep only.
async fn sweep(
    state: &AppState,
    progress: &mut Progress,
    until: Instant,
    period: u64,
) -> Option<Outcome> {
    let ready_by = until.min(Instant::now() + Duration::from_secs(10));
    while state.boot_restore_pending()
        || !state.edx_fetcher_ready().await
        || !epix_runtime::mobile_sweep::ready(state)
    {
        if Instant::now() >= ready_by {
            return None;
        }
        sleep(Duration::from_millis(100)).await;
    }
    let mut sites = VecDeque::new();
    for key in state.xite_addresses().await {
        if let Some(generation) = state.xite_membership_generation(&key).await {
            if state.xite_update_is_current(&key, generation).await {
                sites.push_back((key, generation));
            }
        }
    }
    progress.resume(&mut sites, now_ms(), period);
    let total = sites.len();
    if total == 0 {
        return Some(Outcome::default());
    }
    let mut receipts = epix_runtime::mobile_sweep::request(state, sites).await?;
    let mut attempted = 0;
    while attempted < total {
        match timeout_at(until, receipts.recv()).await {
            Ok(Some(key)) => {
                progress.remaining.remove(&key);
                attempted += 1;
            }
            Ok(None) => return None,
            Err(_) => break,
        }
    }
    // Prioritize the next group when even the first peers consume the window.
    progress.offset = if attempted < total {
        progress.offset.wrapping_add(1)
    } else {
        0
    };
    Some(Outcome {
        attempted,
        total,
        ..Outcome::default()
    })
}

// All opted-in indexes share one deadline. A slow channel cannot consume
// the time available to drain another. Dropping the set cancels its waiters.
async fn pending_channels(
    state: &Arc<AppState>,
    include_mail: bool,
    until: Instant,
) -> HashSet<String> {
    if !channels_enabled(state).await {
        return HashSet::new();
    }
    let mut pending = Activity::active_sites(state).await;
    if include_mail {
        pending.insert(channel::mail_xite().to_owned());
    }
    let mut drains = JoinSet::new();
    for site in &pending {
        let state = state.clone();
        let site = site.clone();
        drains.spawn(async move {
            let ready = if site == channel::mail_xite() {
                channel::flush_mobile_mail(&state).await
            } else {
                channel::flush_mobile_channel(&state, &site).await
            };
            (site, ready)
        });
    }
    while let Ok(Some(result)) = timeout_at(until, drains.join_next()).await {
        if let Ok((site, true)) = result {
            pending.remove(&site);
        }
    }
    pending
}

async fn prepare_notifications(
    state: &Arc<AppState>,
    result: &mut Outcome,
    until: Instant,
) -> bool {
    if !notifications_enabled(state).await {
        return true;
    }
    let include_mail = mail_active(state).await;
    let pending = pending_channels(state, include_mail, until).await;
    // Recheck consent after waiting. A muted or removed Xite is excluded
    // even if its index has just finished.
    if !notifications_enabled(state).await {
        return true;
    }
    let mut snapshot = Activity::snapshot(state).await;
    let prior = Activity::load(state).await;
    snapshot.preserve_pending(&pending, &prior);
    if snapshot.increased(&prior) {
        result.activity = Some(snapshot);
    } else if prior != snapshot {
        if let Err(e) = snapshot.save(state).await {
            state
                .log(
                    "WARN",
                    format!("Could not refresh notification baseline: {e}"),
                )
                .await;
        }
    }
    // Mail has its own durable acknowledgement cursor. A failed read of that
    // cursor leaves the wake due without discarding other Xites' alerts.
    if include_mail && mail_active(state).await {
        let Some((through, fresh)) = channel::mobile_mail_batch(state).await else {
            return false;
        };
        if fresh {
            result.mail_through = through;
        } else {
            acknowledge_mobile_mail(state, through).await;
        }
    }
    pending.is_empty()
}

async fn run_inner(state: &Arc<AppState>, budget: Duration) -> Option<Outcome> {
    let Some(period) = interval(state).await else {
        return Some(Outcome::default());
    };
    let mut progress = Progress::load(state).await;
    if progress.delay(now_ms(), period) != 0 {
        return Some(Outcome::default());
    }
    let deadline = Instant::now() + budget;
    // Reserve time to drain the local channel index and submit a notification.
    let until = deadline - (budget / 8).min(Duration::from_secs(4));
    let mut result = sweep(state, &mut progress, until, period).await?;
    let index_deadline = deadline - (budget / 16).min(Duration::from_secs(1));
    let indexed = prepare_notifications(state, &mut result, index_deadline).await;
    let complete = result.attempted == result.total && indexed;
    // Only a fully attempted pass advances the clock. On an interrupted
    // batch the offset still rotates, leaving the next request due.
    if complete {
        progress.last = now_ms();
    }
    if let Err(error) = progress.save(state).await {
        state
            .log("WARN", format!("Cannot save mobile sync progress: {error}"))
            .await;
        return None;
    }
    state
        .log(
            "INFO",
            format!(
                "Mobile sync: {}/{} active xites checked",
                result.attempted, result.total
            ),
        )
        .await;
    // A partial batch can still report changes from completed indexes.
    // The clock stays due so the shell schedules another pass.
    if !complete && result.mail_through == 0 && !result.new_activity() {
        return None;
    }
    Some(result)
}

pub async fn run(
    state: &Arc<AppState>,
    mut cancelled: watch::Receiver<bool>,
    budget: Duration,
) -> Option<Outcome> {
    if *cancelled.borrow() || budget.is_zero() {
        return None;
    }
    tokio::select! {
        biased;
        _ = cancelled.changed() => None,
        result = tokio::time::timeout(budget, run_inner(state, budget)) => result.ok().flatten(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn other_xites_use_their_own_dashboard_counts_independently_of_mail() {
        let root = tempfile::tempdir().unwrap();
        let node = AppState::with_data_dir("test", root.path());
        node.config_set("mobile_sync_interval_minutes", json!("1"))
            .await;
        node.set_plugin_enabled("Channel", false).await;
        for site in ["blog", "forum"] {
            let storage = epix_xite::XiteStorage::new(root.path().join(site));
            let schema = root.path().join(site).join("dbschema.json");
            tokio::fs::create_dir_all(schema.parent().unwrap())
                .await
                .unwrap();
            tokio::fs::write(
                &schema,
                br#"{"db_name":"Test","db_file":"db.db","version":2,"maps":{},"tables":{}}"#,
            )
            .await
            .unwrap();
            node.add_xite(
                site,
                epix_ui::XiteEntry {
                    storage,
                    content: Some(json!({"address":site, "files":{"dbschema.json":{}}})),
                },
            )
            .await;
            // Model a local development xite with an initialized database.
            node.set_owned(site, true).await;
            assert!(node.is_serving(site).await);
            node.notification_subscribe(site, json!({"updates":"SELECT 1 AS count"}))
                .await;
        }
        node.set_mobile_notifications("blog", true).await.unwrap();
        assert!(notifications_enabled(&node).await);
        leave_foreground(&node).await;
        let q = node.notification_query().await;
        assert_eq!(q["results"][0]["count"], 1, "{q}");
        let prior = Activity::load(&node).await;
        assert_eq!(prior.0, HashMap::from([("blog".into(), 1)]));
        node.notification_subscribe("forum", json!({"updates":"SELECT 22 AS count"}))
            .await;
        assert!(!Activity::snapshot(&node).await.increased(&prior));
        node.notification_subscribe("blog", json!({"updates":"SELECT 2 AS count"}))
            .await;
        assert!(Activity::snapshot(&node).await.increased(&prior));
        node.notification_mute(true, Some("blog")).await;
        assert!(Activity::snapshot(&node).await.0.is_empty());
        node.notification_mute(false, Some("blog")).await;
        node.set_mobile_notifications("blog", false).await.unwrap();
        assert!(!notifications_enabled(&node).await);
    }

    #[tokio::test]
    async fn private_badges_use_only_opted_in_serving_xites_without_mail() {
        use std::sync::atomic::{AtomicI64, Ordering};
        struct Badges(AtomicI64);
        #[async_trait::async_trait]
        impl epix_ui::local_feed::LocalFeedSource for Badges {
            async fn feed_rows(&self, _: i64) -> Vec<serde_json::Value> {
                Vec::new()
            }

            async fn notification_entry(&self) -> Option<serde_json::Value> {
                None
            }

            async fn notification_entries(&self) -> Vec<serde_json::Value> {
                vec![
                    json!({"site":"chat", "count":self.0.load(Ordering::Relaxed), "name":"channel:alice.epix"}),
                    json!({"site":"chat", "count":2, "name":"channel:bob.epix"}),
                    json!({"site":"club", "count":4}),
                    json!({"site":"absent", "count":5}),
                    json!({"site":channel::mail_xite(), "count":6}),
                ]
            }
        }

        let root = tempfile::tempdir().unwrap();
        let node = AppState::with_data_dir("test", root.path());
        node.config_set("mobile_sync_interval_minutes", json!("1"))
            .await;
        for site in ["chat", "club"] {
            node.add_xite(
                site,
                epix_ui::XiteEntry {
                    storage: epix_xite::XiteStorage::new(root.path().join(site)),
                    content: Some(json!({"address":site,"files":{}})),
                },
            )
            .await;
            node.set_owned(site, true).await;
        }
        let badges = Arc::new(Badges(AtomicI64::new(3)));
        node.register_local_source(badges.clone()).await;
        node.set_mobile_notifications("chat", true).await.unwrap();
        node.set_mobile_notifications("absent", true).await.unwrap();
        leave_foreground(&node).await;
        let prior = Activity::load(&node).await;
        assert_eq!(prior.0, HashMap::from([("chat".into(), 5)]));
        badges.0.store(4, Ordering::Relaxed);
        let mut result = Outcome::default();
        let until = Instant::now() + Duration::from_secs(2);
        assert!(prepare_notifications(&node, &mut result, until).await);
        assert_eq!(result.mail_through, 0);
        assert_eq!(
            result.activity.unwrap().0,
            HashMap::from([("chat".into(), 6)])
        );
        assert_eq!(Activity::load(&node).await, prior);
        node.notification_mute(true, Some("chat")).await;
        node.set_mobile_notifications("club", true).await.unwrap();
        let snapshot = Activity::snapshot(&node).await;
        assert_eq!(snapshot.0, HashMap::from([("club".into(), 4)]));
        assert!(!snapshot.increased(&prior));
        assert!(!node.has_xite(channel::mail_xite()).await);
    }

    #[test]
    fn incomplete_indexes_preserve_baselines_without_hiding_other_alerts() {
        let prior = Activity(HashMap::from([("slow".into(), 4), ("ready".into(), 2)]));
        let mut sample = Activity(HashMap::from([
            ("slow".into(), 0),
            ("new".into(), 7),
            ("ready".into(), 3),
        ]));
        let pending = HashSet::from(["slow".into(), "new".into()]);
        sample.preserve_pending(&pending, &prior);
        assert_eq!(
            sample.0,
            HashMap::from([("slow".into(), 4), ("ready".into(), 3)])
        );
        assert!(sample.increased(&prior));
        assert!(!prior.increased(&sample));
    }

    #[tokio::test]
    async fn activity_uses_only_eligible_xites_and_persists_only_after_delivery() {
        let root = tempfile::tempdir().unwrap();
        let node = AppState::with_data_dir("test", root.path());
        tokio::fs::create_dir_all(root.path().join("private"))
            .await
            .unwrap();
        let snapshot = |n| {
            Activity::counts(
                HashSet::from(["a".to_owned()]),
                &json!({"results":[
                    {"site":"b", "count":99}, {"site":"a", "count":n},{"site":"a","count":1}
                ]}),
            )
        };
        let prior = snapshot(0);
        assert_eq!(prior.0, HashMap::from([("a".to_owned(), 1)]));
        assert!(!prior.increased(&Activity::default()));
        prior.save(&node).await.unwrap();
        let alert = Outcome {
            activity: Some(snapshot(2)),
            ..Outcome::default()
        };
        assert!(snapshot(2).increased(&Activity::load(&node).await));
        alert.acknowledge(&node).await;
        assert!(!snapshot(2).increased(&Activity::load(&node).await));
        assert!(!snapshot(1).increased(&Activity::load(&node).await));
        assert!(snapshot(3).increased(&Activity::load(&node).await));
    }

    #[tokio::test]
    async fn schedule_survives_cold_start_and_respects_opt_out_and_offline_policy() {
        let root = tempfile::tempdir().unwrap();
        let node = AppState::with_data_dir("test", root.path());
        assert_eq!(next_ms(&node).await, None);
        node.config_set("mobile_sync_interval_minutes", json!("20"))
            .await;
        assert_eq!(next_ms(&node).await, Some(0));
        assert!(!notifications_enabled(&node).await);
        node.set_mobile_notifications(channel::mail_xite(), true)
            .await
            .unwrap();
        assert!(notifications_enabled(&node).await);
        node.set_plugin_enabled("Channel", false).await;
        assert!(!notifications_enabled(&node).await);
        node.set_plugin_enabled("Channel", true).await;
        Progress {
            last: now_ms(),
            offset: 5,
            ..Progress::default()
        }
        .save(&node)
        .await
        .unwrap();
        drop(node);
        let node = AppState::with_data_dir("test", root.path());
        assert!(matches!(next_ms(&node).await, Some(1_180_000..=1_200_000)));
        let (_tx, cancel) = watch::channel(false);
        assert_eq!(
            run(&node, cancel, Duration::from_secs(1))
                .await
                .unwrap()
                .total,
            0
        );
        assert_eq!(Progress::load(&node).await.offset, 5);
        node.set_offline_by_policy(true);
        assert_eq!(next_ms(&node).await, None);
        assert!(!notifications_enabled(&node).await);
        node.set_offline_by_policy(false);
        node.config_set("mobile_sync_interval_minutes", json!("0"))
            .await;
        assert_eq!(next_ms(&node).await, None);
        assert!(!notifications_enabled(&node).await);
        assert_eq!(
            Progress {
                last: 300,
                offset: 0,
                ..Progress::default()
            }
            .delay(200, 1000),
            0
        );
    }

    #[tokio::test]
    async fn a_long_round_resumes_only_unfinished_active_xites_after_restart() {
        let root = tempfile::tempdir().unwrap();
        let node = AppState::with_data_dir("test", root.path());
        let mut progress = Progress::default();
        let mut batch = VecDeque::from([("a".into(), 1), ("b".into(), 2), ("c".into(), 3)]);
        progress.resume(&mut batch, 1_000, 60_000);
        progress.remaining.remove("b");
        progress.save(&node).await.unwrap();
        let mut resumed = Progress::load(&node).await;
        // b completed out of order. c is paused between wakes.
        batch.pop_back();
        resumed.resume(&mut batch, 2_000, 60_000);
        assert_eq!(batch, VecDeque::from([("a".into(), 1)]));
        resumed.remaining.remove("a");
        resumed.save(&node).await.unwrap();
        assert!(Progress::load(&node).await.remaining.is_empty());
    }

    #[tokio::test]
    async fn repeated_timeouts_do_not_starve_other_xites_across_restarts() {
        let root = tempfile::tempdir().unwrap();
        let node = AppState::with_data_dir("test", root.path());
        let active = VecDeque::from([("a".to_owned(), 1), ("b".to_owned(), 2)]);
        let mut progress = Progress::default();
        progress.resume(&mut active.clone(), 1_000, 60_000);
        progress.remaining.remove("b");
        progress.save(&node).await.unwrap();

        // Only a is unfinished. Its second timeout must not reset the clock.
        let mut retry = Progress::load(&node).await;
        let mut batch = active.clone();
        retry.resume(&mut batch, 60_999, 60_000);
        assert_eq!(batch, VecDeque::from([("a".into(), 1)]));
        retry.save(&node).await.unwrap();

        let mut next = Progress::load(&node).await;
        let mut batch = active.clone();
        next.resume(&mut batch, 61_000, 60_000);
        assert_eq!(batch, active);
    }

    #[tokio::test]
    async fn cancelled_wake_does_not_advance_the_schedule() {
        let node = AppState::new("test");
        node.config_set("mobile_sync_interval_minutes", json!("15"))
            .await;
        let (_tx, cancel) = watch::channel(true);
        assert!(run(&node, cancel, Duration::from_secs(1)).await.is_none());
        assert_eq!(next_ms(&node).await, Some(0));
    }
}
