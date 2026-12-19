//! A receive window spans batches, but an envelope does not identify its
//! session. Keep bounded hints from the public tags already seen on disk.
//! A hit only chooses local shards to reverify. It never directs a network
//! request or bypasses normal authentication.
use super::{AppState, ChannelState, Scan, RESCAN_MIN_GAP};
use base64::Engine as _;
use epix_content::pool;
use epix_envelope::indexer::ScanEvent;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use tokio::time::Instant;

// About 160 MiB of minimum-sized envelopes. For larger pools keep a small
// Bloom filter too. A collision costs a coalesced scan, never missed mail.
const MAX_HINTS: usize = 65_536;
const OVERFLOW_WORDS: usize = 65_536;
const MAX_TARGETS: usize = 256;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Route {
    epoch: i64,
    first: u8,
}

impl Route {
    fn of(record: &serde_json::Value) -> Option<Self> {
        let tag = base64::engine::general_purpose::STANDARD
            .decode(record.get("tag")?.as_str()?)
            .ok()?;
        Some(Self {
            epoch: record.get("epoch")?.as_i64()?,
            first: *tag.first()?,
        })
    }
}

#[derive(Default)]
struct Work {
    all: bool,
    targets: HashMap<[u8; 32], Route>,
}

impl Work {
    fn pending(&self) -> bool {
        self.all || !self.targets.is_empty()
    }

    async fn scan(self, state: &Arc<AppState>, ms: &ChannelState) -> Scan {
        if self.all {
            #[cfg(test)]
            ms.full_rescans
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Scan::Pool;
        }
        let rules = state.pool_rules_for(&ms.xite).await;
        let mut paths = HashSet::new();
        for rule in rules
            .iter()
            .filter(|rule| rule.is_class_2() && rule.is_bound() && rule.channel == ms.xite)
        {
            for route in self.targets.values() {
                paths.insert(pool::shard_path(rule, route.epoch, &[route.first]));
            }
        }
        Scan::Shards(paths.into_iter().collect())
    }
}

#[derive(Default)]
struct Hints {
    // None means the same tag was observed on more than one route. Keep
    // both reachable even when someone copies a public tag to a decoy.
    tags: HashMap<[u8; 32], Option<Route>>,
    overflow: Vec<u64>,
    work: Work,
    last: Option<Instant>,
}

fn bits(tag: &[u8; 32]) -> impl Iterator<Item = (usize, u64)> + '_ {
    tag.chunks_exact(8).map(|part| {
        let n = u64::from_le_bytes(part.try_into().unwrap()) as usize;
        ((n >> 6) % OVERFLOW_WORDS, 1u64 << (n % 64))
    })
}

impl Hints {
    fn remember(&mut self, route: Route, tags: &[[u8; 32]]) {
        for tag in tags {
            if let Some(old) = self.tags.get_mut(tag) {
                if *old != Some(route) {
                    *old = None;
                }
            } else if self.tags.len() < MAX_HINTS {
                self.tags.insert(*tag, Some(route));
            } else {
                if self.overflow.is_empty() {
                    self.overflow.resize(OVERFLOW_WORDS, 0);
                }
                for (word, mask) in bits(tag) {
                    self.overflow[word] |= mask;
                }
            }
        }
    }

    fn advance(&mut self, tags: &[(u32, [u8; 32])]) {
        for (_, tag) in tags {
            if self.work.all {
                return;
            }
            match self.tags.get(tag) {
                Some(Some(route)) => {
                    self.work.targets.insert(*tag, *route);
                    self.work.all = self.work.targets.len() > MAX_TARGETS;
                }
                Some(None) => self.work.all = true,
                None if !self.overflow.is_empty() => {
                    self.work.all = bits(tag).all(|(word, mask)| self.overflow[word] & mask != 0);
                }
                None => {}
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Rescans {
    hints: Mutex<Hints>,
    wake: tokio::sync::Notify,
}

impl Rescans {
    pub(super) fn observe(&self, event: ScanEvent<'_>) {
        match event {
            ScanEvent::Probed(record, tags) => {
                if let Some(route) = Route::of(record) {
                    self.hints.lock().unwrap().remember(route, tags);
                }
            }
            ScanEvent::Advanced(consumed, tags) => {
                let mut hints = self.hints.lock().unwrap();
                // A later slot in the same batch can settle an earlier hit
                // before the indexer has had to read another shard.
                hints.work.targets.remove(consumed);
                let pending = hints.work.pending();
                hints.advance(tags);
                if !pending && hints.work.pending() {
                    self.wake.notify_one();
                }
            }
        }
    }

    pub(super) fn all(&self) {
        self.hints.lock().unwrap().work.all = true;
        self.wake.notify_one();
    }

    pub(super) fn pending(&self) -> bool {
        self.hints.lock().unwrap().work.pending()
    }

    // Only the indexer takes work. Cancellation of this select branch
    // cannot lose it, and a mobile barrier may take it before the deadline.
    pub(super) async fn due(&self) {
        loop {
            let deadline = {
                let hints = self.hints.lock().unwrap();
                hints.work.pending().then_some(hints.last)
            };
            match deadline {
                Some(last) => {
                    if let Some(last) = last {
                        tokio::time::sleep_until(last + RESCAN_MIN_GAP).await;
                    }
                    return;
                }
                None => self.wake.notified().await,
            }
        }
    }

    pub(super) async fn take(&self, state: &Arc<AppState>, ms: &ChannelState) -> Scan {
        let work = {
            let mut hints = self.hints.lock().unwrap();
            hints.last = Some(Instant::now());
            std::mem::take(&mut hints.work)
        };
        work.scan(state, ms).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::{
        flush_mobile_mail, index_records, mail_xite, now_ms, run_channel_indexer, test_support,
        week_of_ms, IndexBatch, MAIL_BARRIER,
    };
    use epix_channel::ChannelDb;
    use epix_envelope::{
        prepare_control, prepare_send, Dest, IdentitySecret, LocalIdentity, ProcessContext,
        SendRequest,
    };
    use epix_pairwise_engine::PairwiseEngine;
    use serde_json::json;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    fn channel() -> Arc<ChannelState> {
        Arc::new(ChannelState::for_test(
            Arc::new(ChannelDb::memory().unwrap()),
            Arc::new(PairwiseEngine),
            mail_xite().into(),
        ))
    }

    fn spawn_indexer(state: Arc<AppState>, ms: Arc<ChannelState>) -> tokio::task::JoinHandle<()> {
        let (tx, requests) = tokio::sync::mpsc::channel(1);
        state.install_capability(MAIL_BARRIER, Arc::new(tx));
        let records = state.subscribe_pool_deltas();
        tokio::spawn(async move { run_channel_indexer(&state, &ms, records, requests).await })
    }

    #[tokio::test]
    async fn mobile_barrier_joins_boot_and_drains_coalesced_work() {
        let home = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("boot-scan", home.path());
        let ms = channel();
        let task = spawn_indexer(state.clone(), ms.clone());
        // Discovery is still pending. Do not block an OS wake waiting for peers.
        assert!(
            !tokio::time::timeout(Duration::from_secs(2), flush_mobile_mail(&state))
                .await
                .unwrap()
        );
        ms.channel_ready.store(true, Ordering::Release);
        let (entered, started) = tokio::sync::oneshot::channel();
        let (finish, wait) = tokio::sync::oneshot::channel();
        let boot = {
            let ms = ms.clone();
            tokio::spawn(async move {
                ms.initial_scan
                    .get_or_init(|| async {
                        entered.send(()).unwrap();
                        wait.await.unwrap();
                        ms.rescans.all();
                    })
                    .await;
            })
        };
        started.await.unwrap();
        let flush = flush_mobile_mail(&state);
        tokio::pin!(flush);
        assert!(tokio::time::timeout(Duration::from_millis(25), &mut flush)
            .await
            .is_err());
        // Force the rescan into the future. The already pending mobile wake
        // must consume the work before acknowledging, without a detached timer.
        ms.rescans.hints.lock().unwrap().last = Some(Instant::now() + Duration::from_secs(30));
        finish.send(()).unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(2), flush)
            .await
            .unwrap());
        boot.await.unwrap();
        assert_eq!(ms.full_rescans.load(Ordering::Relaxed), 1);
        assert!(!ms.rescans.pending());
        task.abort();
    }

    #[test]
    fn hints_are_bounded_and_ambiguous_routes_do_not_hide_a_record() {
        let mut hints = Hints::default();
        let route = Route {
            epoch: 42,
            first: 5,
        };
        for n in 0..=MAX_HINTS {
            let mut tag = [0; 32];
            tag[..8].copy_from_slice(&(n as u64).to_be_bytes());
            hints.remember(route, &[tag]);
        }
        assert_eq!(hints.tags.len(), MAX_HINTS);
        assert_eq!(hints.overflow.len(), OVERFLOW_WORDS);
        let mut overflow = [0; 32];
        overflow[..8].copy_from_slice(&(MAX_HINTS as u64).to_be_bytes());
        hints.advance(&[(0, overflow)]);
        assert!(std::mem::take(&mut hints.work).all);
        hints.remember(Route { first: 2, ..route }, &[[0; 32]]);
        hints.advance(&[(0, [0; 32])]);
        assert!(hints.work.all);
    }

    #[tokio::test]
    async fn a_control_advancing_the_window_finds_earlier_mail_in_an_unchanged_shard() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("mail");
        std::fs::create_dir_all(&root).unwrap();
        let state = AppState::with_data_dir("cross-shard", home.path());
        let ms = channel();
        let now = now_ms();
        let rule = json!({
            "dir":"pool", "class":"epix-pool-2", "since_week":week_of_ms(now), "fanout":16,
            "pow_bits":0, "pad_buckets":[20480], "max_record_bytes":200000,
            "max_shard_bytes":6000000
        });
        state.set_pool_floors(None).await;
        state
            .add_xite(
                &ms.xite,
                epix_ui::state::XiteEntry {
                    storage: epix_xite::XiteStorage::new(&root),
                    content: Some(json!({"address":ms.xite, "pool":{"channels":rule}})),
                },
            )
            .await;
        let rule = state.pool_rules_for(&ms.xite).await.remove(0);
        let sender = ChannelDb::memory().unwrap();
        let alice = IdentitySecret::new([7; 32]);
        let sender_id = sender
            .upsert_identity("alice.epix", "epix1alice", 0, None)
            .unwrap();
        let auth = "epix1bob";
        let id = ms
            .identity_db
            .upsert_identity("bob.epix", auth, 0, None)
            .unwrap();
        assert_eq!(
            ms.db.upsert_identity("bob.epix", auth, 0, None).unwrap(),
            id
        );
        let bob = IdentitySecret::new(state.derive_consumer_seed("channel", auth).await);
        let (bundle, key, exp) =
            test_support::signed_bundle_with_key(bob.seed, "bob.epix", &epix_crypt::new_seed(), 1);
        let destination = Dest::open(&PairwiseEngine, &bundle).unwrap();
        let send = || {
            let prepared = prepare_send(
                &sender,
                &PairwiseEngine,
                &SendRequest {
                    identity_id: sender_id,
                    id_secret: &alice,
                    my_xid: "alice.epix",
                    my_inst: &[7; 16],
                    members: &["alice.epix".into(), "bob.epix".into()],
                    dests: std::slice::from_ref(&destination),
                    conv_id: [3; 16],
                    subject: "cross-shard",
                    body: "hello",
                    now_ms: now,
                    next_attempt_ms: now,
                    rule: &rule,
                    record_own: false,
                    mail_origin: None,
                    rln_prover: None,
                },
            )
            .unwrap();
            sender.commit_outbound(&prepared.commit).unwrap();
            prepared.commit
        };
        let opener = send();
        let local = LocalIdentity::new(&PairwiseEngine, id, bob, "bob.epix", &[(key, exp)]);
        let published = test_support::signed_bundle(alice.seed, "alice.epix");
        let ctx = ProcessContext {
            channel: &rule.channel,
            now_ms: now,
            resolve_bundle: |_: &str| vec![published.clone()],
            peer_active: |_: &str, _: &str| Some(true),
        };
        let indexed = epix_envelope::process_record(
            ms.db.as_ref(),
            ms.identity_db.as_ref(),
            &PairwiseEngine,
            &[local],
            &opener.record,
            &ctx,
        )
        .unwrap();
        assert!(matches!(
            indexed.as_slice(),
            [epix_envelope::ProcessOutcome::Indexed { .. }]
        ));
        for _ in 1..64 {
            send();
        }
        let session = sender
            .session_for_tag(&opener.sessions[0].recv_tags[0].1)
            .unwrap()
            .unwrap();
        let control = prepare_control(&PairwiseEngine, &session, 1, &rule, now, now, None).unwrap();
        sender.commit_outbound(&control.commit).unwrap();
        // Only slots 65 and 129 survived. Put them in different shards,
        // so neither can be rescued by scan_batch's same-file retry.
        let later = send();
        for _ in 66..129 {
            send();
        }
        let mut last = send();
        if last.shard_path == later.shard_path {
            let first = Route::of(&later.record).unwrap().first ^ 1;
            let route = [first; 32];
            last.record["tag"] = json!(base64::engine::general_purpose::STANDARD.encode(route));
            last.record["sign"] = json!(epix_crypt::sign(
                &pool::signed_data(&last.record, &rule),
                &last.recovery.author_private_key,
            )
            .unwrap());
            last.shard_path = pool::shard_path(&rule, pool::epoch_now(now), &route);
        }
        assert_ne!(last.shard_path, later.shard_path);
        for held in [later, last] {
            let path = root.join(&held.shard_path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let file = pool::make_pool_container(&rule, vec![held.record]);
            std::fs::write(path, serde_json::to_vec(&file).unwrap()).unwrap();
        }
        ms.channel_ready.store(true, Ordering::Release);
        assert!(super::super::ensure_initial_scan(&state, &ms).await);
        assert_eq!(
            ms.db.thread_and_message_counts().unwrap().1,
            1,
            "slot 65 is outside the window"
        );
        assert!(!ms.rescans.pending());
        let scan = Scan::Batch(IndexBatch::Records(vec![control.commit.record]));
        assert!(index_records(&state, &ms, scan).await);
        assert!(ms.rescans.pending());
        assert_eq!(
            ms.db.thread_and_message_counts().unwrap().1,
            1,
            "a control is invisible"
        );
        ms.rescans.hints.lock().unwrap().last = Some(Instant::now() + Duration::from_secs(30));
        let task = spawn_indexer(state.clone(), ms.clone());
        assert!(
            tokio::time::timeout(Duration::from_secs(5), flush_mobile_mail(&state))
                .await
                .unwrap()
        );
        assert_eq!(ms.db.thread_and_message_counts().unwrap().1, 3);
        assert_eq!(ms.full_rescans.load(Ordering::Relaxed), 0);
        assert!(!ms.rescans.pending());
        assert!(flush_mobile_mail(&state).await);
        assert_eq!(ms.db.thread_and_message_counts().unwrap().1, 3);
        task.abort();
    }
}
