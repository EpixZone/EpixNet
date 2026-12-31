//! Retry an explicit publication using only the exact signed revision that
//! the author offered. Keep names and digests in private storage. Never
//! persist command arguments, keys, patches, or copies of file contents.

use super::{canonical_address, AppState, PublishOptions, UpdatePayload, XiteStorage};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{watch, Notify},
    time::Instant,
};

const FILE: &str = "publish-queue.json";
const ROOT: &str = "content.json";
const MAX_JOBS: usize = 1024;
const MAX_BYTES: u64 = 8 * 1024 * 1024;
const FIRST_RETRY: Duration = Duration::from_secs(15);
const MAX_DELAY: Duration = Duration::from_secs(30 * 60);
const MIN_WAKE_INTERVAL: Duration = Duration::from_secs(5);

/// Shared only with the WebSocket that made this particular request. A
/// restart restores pending work but never restores a socket's authority.
#[derive(Clone, Debug)]
pub(crate) struct PendingPublication(Arc<watch::Sender<Option<bool>>>);

impl PendingPublication {
    fn new() -> Self {
        Self(Arc::new(watch::channel(None).0))
    }

    pub(crate) fn delivered(&self) -> Option<bool> {
        *self.0.borrow()
    }

    fn resolve(&self, delivered: bool) {
        self.0.send_replace(Some(delivered));
    }
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    address: String,
    path: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    target: Target,
    sha512: String,
    merge: Option<String>,
}

fn digest_valid(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Job {
    fn valid(&self) -> bool {
        let path = &self.target.path;
        epix_crypt::is_xite_address(&self.target.address)
            && path.len() <= 1024
            && (path == ROOT || epix_content::verify::is_child_manifest_path(path))
            && digest_valid(&self.sha512)
            && self
                .merge
                .as_deref()
                .is_none_or(|hash| path != ROOT && digest_valid(hash))
    }
}

/// Merge records can change without a different manifest. Compute this over
/// sorted, length-prefixed path and payload pairs to bind the requested set.
fn merge_digest(deltas: &HashMap<String, Vec<u8>>) -> Option<String> {
    if deltas.is_empty() {
        return None;
    }
    let mut records = deltas.iter().collect::<Vec<_>>();
    records.sort_unstable_by_key(|(path, _)| *path);
    let mut hash = blake3::Hasher::new();
    for (path, data) in records {
        for bytes in [path.as_bytes(), data.as_slice()] {
            hash.update(&(bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
    }
    Some(hash.finalize().to_hex().to_string())
}

struct Retry {
    job: Job,
    next: Instant,
    earliest_wake: Instant,
    delay: Duration,
}

impl Retry {
    fn new(job: Job, initial: Duration) -> Self {
        let now = Instant::now();
        Self {
            job,
            next: now + initial,
            earliest_wake: now,
            delay: FIRST_RETRY,
        }
    }
}

struct Slot {
    registration: String,
    status: PendingPublication,
    // None while an explicit command is in progress. Older commands and
    // background workers cannot replace the new command's result.
    retry: Option<Retry>,
}

type Slots = BTreeMap<Target, Slot>;

pub(super) struct Queue {
    private: Option<PathBuf>,
    slots: Mutex<Slots>,
    wake: Notify,
    worker: tokio::sync::Mutex<()>,
}

impl Queue {
    pub(super) fn load(root: Option<&Path>) -> Self {
        let mut private = root.map(|root| root.join("private"));
        let mut slots = Slots::new();
        if let Some(dir) = &private {
            match Self::read(dir) {
                Some(restored) => slots = restored,
                None => {
                    // Do not overwrite a damaged journal or publish any
                    // entries from a partial or ambiguous load.
                    eprintln!(
                        "[ERROR] Cannot load the publication queue. Automatic retries disabled."
                    );
                    private = None;
                }
            }
        }
        Self {
            private,
            slots: Mutex::new(slots),
            wake: Notify::new(),
            worker: Default::default(),
        }
    }

    fn read(dir: &Path) -> Option<Slots> {
        let storage = XiteStorage::new(dir);
        let mut slots = Slots::new();
        let Some(_) = storage.regular_file_size(FILE).ok()? else {
            return Some(slots);
        };
        let bytes = storage.read_bounded(FILE, MAX_BYTES).ok()?;
        let jobs: Vec<Job> = serde_json::from_slice(&bytes).ok()?;
        if jobs.len() > MAX_JOBS {
            return None;
        }
        for job in jobs {
            if !job.valid() || slots.contains_key(&job.target) {
                return None;
            }
            slots.insert(
                job.target.clone(),
                Slot {
                    registration: job.target.address.clone(),
                    status: PendingPublication::new(),
                    retry: Some(Retry::new(job, Duration::ZERO)),
                },
            );
        }
        Some(slots)
    }

    // Serialize mutations and durable replacement together. No queue lock
    // spans a network request or a wait for Xite state.
    fn save(&self, slots: &Slots) -> bool {
        let Some(private) = &self.private else {
            return false;
        };
        let jobs: Vec<_> = slots
            .values()
            .filter_map(|slot| slot.retry.as_ref().map(|r| &r.job))
            .collect();
        let bytes = serde_json::to_vec(&jobs)
            .ok()
            .filter(|v| v.len() as u64 <= MAX_BYTES);
        if bytes.is_some_and(|bytes| {
            AppState::write_durable_private_file(&private.join(FILE), &bytes).is_ok()
        }) {
            return true;
        }
        eprintln!("[ERROR] Could not save the publication queue.");
        false
    }

    fn begin(
        &self,
        target: Target,
        registration: &str,
        generation: u64,
        merge: Option<String>,
    ) -> Option<Ticket<'_>> {
        self.private.as_ref()?;
        let mut slots = self.slots.lock().unwrap();
        if let Some(old) = slots.remove(&target) {
            old.status.resolve(false);
            if old.retry.is_some() && !self.save(&slots) {
                return None;
            }
        }
        if slots.len() >= MAX_JOBS {
            return None;
        }
        let status = PendingPublication::new();
        slots.insert(
            target.clone(),
            Slot {
                registration: registration.to_owned(),
                status: status.clone(),
                retry: None,
            },
        );
        Some(Ticket {
            queue: self,
            target,
            status,
            registration: registration.to_owned(),
            generation,
            merge,
        })
    }

    fn resolve(&self, target: &Target, status: &PendingPublication, delivered: bool) {
        let mut slots = self.slots.lock().unwrap();
        if slots
            .get(target)
            .is_some_and(|s| Arc::ptr_eq(&s.status.0, &status.0))
        {
            slots.remove(target);
            status.resolve(delivered);
            self.save(&slots);
        }
    }

    fn delay(&self) -> Option<Duration> {
        self.slots
            .lock()
            .unwrap()
            .values()
            .filter_map(|entry| entry.retry.as_ref().map(|r| r.next))
            .min()
            .map(|time| time.saturating_duration_since(Instant::now()))
    }
}

/// Dropping a cancelled or failed command only releases its own reservation.
pub(super) struct Ticket<'a> {
    queue: &'a Queue,
    target: Target,
    status: PendingPublication,
    registration: String,
    generation: u64,
    merge: Option<String>,
}

impl Ticket<'_> {
    fn enqueue(&self, digest: &str) -> Option<PendingPublication> {
        let job = Job {
            target: self.target.clone(),
            sha512: digest.to_owned(),
            merge: self.merge.clone(),
        };
        if !job.valid() {
            return None;
        }
        let mut slots = self.queue.slots.lock().unwrap();
        let slot = slots.get_mut(&self.target)?;
        if !Arc::ptr_eq(&slot.status.0, &self.status.0) {
            return None;
        }
        slot.retry = Some(Retry::new(job, FIRST_RETRY));
        if !self.queue.save(&slots) {
            slots.remove(&self.target);
            return None;
        }
        self.queue.wake.notify_one();
        Some(self.status.clone())
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        let mut slots = self.queue.slots.lock().unwrap();
        if slots
            .get(&self.target)
            .is_some_and(|s| s.retry.is_none() && Arc::ptr_eq(&s.status.0, &self.status.0))
        {
            slots.remove(&self.target);
        }
    }
}

impl AppState {
    pub(super) async fn begin_publication(
        &self,
        address: &str,
        path: &str,
        payload: &UpdatePayload,
    ) -> Option<Ticket<'_>> {
        self.publish_queue.private.as_ref()?;
        let (canonical, generation) = {
            let sites = self.xites.read().await;
            let site = sites.get(address)?;
            (
                canonical_address(site.content.as_ref(), address),
                site.membership_generation,
            )
        };
        self.publish_queue.begin(
            Target {
                address: canonical,
                path: path.to_owned(),
            },
            address,
            generation,
            merge_digest(&payload.merge_deltas),
        )
    }

    pub(super) async fn finish_publication(
        &self,
        ticket: Option<Ticket<'_>>,
        digest: &str,
        delivered: usize,
    ) -> Option<PendingPublication> {
        let ticket = ticket?;
        if delivered > 0 {
            return None;
        }
        let current = self
            .local_verified_manifest(
                &ticket.registration,
                &ticket.target.path,
                epix_edx::fetch::MAX_SIGNED_BYTES as u64,
            )
            .await
            .ok()??;
        if XiteStorage::hash_bytes(current.as_bytes()) != digest
            || self.xite_membership_generation(&ticket.registration).await
                != Some(ticket.generation)
        {
            return None;
        }
        ticket.enqueue(digest)
    }

    pub(crate) fn publish_pending(&self, address: &str) -> bool {
        self.publish_queue
            .slots
            .lock()
            .unwrap()
            .iter()
            .any(|(target, slot)| {
                target.path == ROOT
                    && slot.retry.is_some()
                    && (target.address == address || slot.registration == address)
            })
    }

    pub(crate) fn cancel_publish_retries(&self, address: &str) {
        let queue = &self.publish_queue;
        let mut slots = queue.slots.lock().unwrap();
        let count = slots.len();
        slots.retain(|target, slot| {
            if target.address != address && slot.registration != address {
                return true;
            }
            slot.status.resolve(false);
            false
        });
        if slots.len() != count {
            queue.save(&slots);
        }
    }

    pub(crate) fn wake_publish_retry(&self, address: &str) {
        let mut slots = self.publish_queue.slots.lock().unwrap();
        let now = Instant::now();
        for (target, slot) in slots.iter_mut() {
            if target.address != address && slot.registration != address {
                continue;
            }
            if let Some(retry) = &mut slot.retry {
                retry.next = retry.next.min(now.max(retry.earliest_wake));
                self.publish_queue.wake.notify_one();
            }
        }
    }

    /// The runtime starts this after restoring memberships and installing
    /// the transport. Idle nodes wait for a new job or a peer notification.
    pub async fn publish_retry_loop(self: Arc<Self>) {
        loop {
            let wake = self.publish_queue.wake.notified();
            match self.publish_queue.delay() {
                None => wake.await,
                Some(delay) if delay.is_zero() => self.retry_publications().await,
                Some(delay) => tokio::select! {
                    _ = wake => {},
                    _ = tokio::time::sleep(delay) => {},
                },
            }
        }
    }

    pub(crate) async fn retry_publications(self: &Arc<Self>) {
        let _worker = self.publish_queue.worker.lock().await;
        let due = {
            let now = Instant::now();
            let mut slots = self.publish_queue.slots.lock().unwrap();
            let mut jobs = slots
                .values_mut()
                .filter_map(|slot| {
                    let retry = slot.retry.as_mut()?;
                    (retry.next <= now).then_some((retry, slot.status.clone()))
                })
                .collect::<Vec<_>>();
            jobs.sort_unstable_by_key(|(retry, _)| retry.next);
            jobs.into_iter()
                .take(8)
                .map(|(retry, status)| {
                    retry.earliest_wake = now + MIN_WAKE_INTERVAL;
                    retry.next = now + retry.delay;
                    retry.delay = (retry.delay * 2).min(MAX_DELAY);
                    (retry.job.clone(), status)
                })
                .collect::<Vec<_>>()
        };
        use futures_util::StreamExt;
        futures_util::stream::iter(due)
            .for_each_concurrent(2, |(job, status)| async move {
                let mut cancelled = status.0.subscribe();
                let outcome = tokio::select! {
                    biased;
                    _ = cancelled.wait_for(Option::is_some) => return,
                    outcome = self.retry_publication(&job) => outcome,
                };
                if let Some(success) = outcome {
                    self.publish_queue.resolve(&job.target, &status, success);
                    self.push_xite_info(&job.target.address).await;
                }
            })
            .await;
    }

    // None keeps a valid entry for another attempt. Some(false) means the
    // request was superseded or its registration or signed bytes disappeared.
    async fn retry_publication(self: &Arc<Self>, job: &Job) -> Option<bool> {
        let canonical = &job.target.address;
        let path = &job.target.path;
        let (registration, generation, serving, storage) = {
            let sites = self.xites.read().await;
            let Some((key, site)) = sites.get_key_value(canonical).or_else(|| {
                sites.iter().find(|(key, site)| {
                    key.ends_with(".epix")
                        && canonical_address(site.content.as_ref(), key) == *canonical
                })
            }) else {
                return Some(false);
            };
            if canonical_address(site.content.as_ref(), key) != *canonical {
                return Some(false);
            }
            (
                key.clone(),
                site.membership_generation,
                site.settings.serving,
                site.storage.clone(),
            )
        };
        if !serving {
            return None;
        }
        let limit = epix_edx::fetch::MAX_SIGNED_BYTES as u64;
        // A changed working tree cancels the old request. Missing verified
        // indexes or xID lookups during startup are transient, so defer them.
        let raw = super::read_regular_xite_file_bounded(&storage, path, limit).ok();
        if raw.is_none_or(|bytes| XiteStorage::hash_bytes(&bytes) != job.sha512) {
            return Some(false);
        }
        let (merge_deltas, receipts) = if job.merge.is_some() {
            self.merge_deltas(&registration, path).await.ok()?
        } else {
            Default::default()
        };
        if merge_digest(&merge_deltas) != job.merge {
            return Some(false);
        }
        let bytes = self
            .edx_read_verified_signed(&registration, path, limit)
            .await?;
        if XiteStorage::hash_bytes(&bytes) != job.sha512
            || self.xite_membership_generation(&registration).await != Some(generation)
        {
            return Some(false);
        }
        let payload = UpdatePayload {
            merge_deltas,
            ..Default::default()
        };
        let run = self
            .publish_body_to(
                &registration,
                path,
                bytes,
                payload,
                PublishOptions {
                    confirm: true,
                    limit: 4,
                    exhaustive: false,
                    expected_modified: None,
                    progress: None,
                },
            )
            .await
            .ok()?;
        if !run.delivered() {
            return None;
        }
        if run.payload_aware > 0 {
            self.acknowledge_merge_snapshots(&registration, receipts)
                .await;
        }
        Some(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn target(path: &str) -> Target {
        Target {
            address: super::super::DASHBOARD_XITE_ADDRESS.into(),
            path: path.to_owned(),
        }
    }

    fn pending(path: &str) -> Job {
        Job {
            target: target(path),
            sha512: "a".repeat(64),
            merge: None,
        }
    }

    #[test]
    fn journal_rejects_ambiguous_invalid_and_oversized_entries() {
        let root = tempdir().unwrap();
        let dir = root.path().join("private");
        std::fs::create_dir(&dir).unwrap();
        let valid = pending(ROOT);
        let mut wrong_address = valid.clone();
        wrong_address.target.address = "../private".into();
        let mut short = valid.clone();
        short.sha512.truncate(63);
        for rows in [
            vec![valid.clone(), valid.clone()],
            vec![valid.clone(), pending("../content.json")],
            vec![wrong_address],
            vec![short],
            vec![pending("index.html")],
            vec![valid.clone(); MAX_JOBS + 1],
        ] {
            let bytes = serde_json::to_vec(&rows).unwrap();
            std::fs::write(dir.join(FILE), &bytes).unwrap();
            let queue = Queue::load(Some(root.path()));
            assert!(queue.private.is_none());
            assert_eq!(std::fs::read(dir.join(FILE)).unwrap(), bytes);
        }
    }

    #[test]
    fn failed_storage_or_full_queue_does_not_claim_durability_or_evict_work() {
        let root = tempdir().unwrap();
        let dir = root.path().join("private");
        std::fs::create_dir(&dir).unwrap();
        let queue = Queue::load(Some(root.path()));
        let job = pending(ROOT);
        let address = &job.target.address;
        let attempt = queue.begin(job.target.clone(), address, 1, None).unwrap();
        std::fs::create_dir(dir.join(FILE)).unwrap();
        assert!(attempt.enqueue(&job.sha512).is_none());
        drop(attempt);
        assert!(queue.slots.lock().unwrap().is_empty());

        let waiting: Vec<_> = (0..MAX_JOBS)
            .map(|i| {
                queue
                    .begin(target(&format!("{i}/content.json")), address, 1, None)
                    .unwrap()
            })
            .collect();
        assert!(queue.begin(job.target.clone(), address, 1, None).is_none());
        assert_eq!(queue.slots.lock().unwrap().len(), MAX_JOBS);
        drop(waiting);
        assert!(queue.slots.lock().unwrap().is_empty());
    }

    #[test]
    fn a_superseded_attempt_cannot_clear_or_restore_the_new_receipt() {
        let root = tempdir().unwrap();
        std::fs::create_dir(root.path().join("private")).unwrap();
        let queue = Queue::load(Some(root.path()));
        let job = pending(ROOT);
        let begin = || {
            queue
                .begin(job.target.clone(), &job.target.address, 1, None)
                .unwrap()
        };
        let old = begin();
        let current = begin();
        assert!(old.enqueue(&job.sha512).is_none());
        drop(old);
        let pending = current.enqueue(&job.sha512).unwrap();
        drop(current);
        assert_eq!(pending.delivered(), None);
        let newer = begin().enqueue(&"b".repeat(64)).unwrap();
        assert_eq!(pending.delivered(), Some(false));
        queue.resolve(&job.target, &pending, true);
        assert_eq!(pending.delivered(), Some(false));
        assert_eq!(newer.delivered(), None);
        let slots = Queue::read(&root.path().join("private")).unwrap();
        let retry = slots[&job.target].retry.as_ref().unwrap();
        assert_eq!(retry.job.sha512, "b".repeat(64));
        assert!(!Arc::ptr_eq(&slots[&job.target].status.0, &newer.0));
    }

    #[test]
    fn merge_digest_binds_paths_and_bytes_independently_of_map_order() {
        let mut records = HashMap::from([
            ("one".into(), b"ab".to_vec()),
            ("two".into(), b"cd".to_vec()),
        ]);
        let expected = merge_digest(&records);
        assert!(expected.is_some());
        let other = HashMap::from([
            ("two".into(), b"cd".to_vec()),
            ("one".into(), b"ab".to_vec()),
        ]);
        assert_eq!(merge_digest(&other), expected);
        records.insert("one".into(), b"new unrelated draft".to_vec());
        assert_ne!(merge_digest(&records), expected);
        records.remove("one");
        records.insert("onea".into(), b"b".to_vec());
        assert_ne!(merge_digest(&records), expected);
    }
}
