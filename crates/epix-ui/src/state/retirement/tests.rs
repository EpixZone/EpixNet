use crate::state::{AppState, InboundUpdate, UpdatePayload, XiteEntry};
use epix_blob::{
    bitfield::GROUP_BYTES,
    store::{Store, StoreConfig},
    verified, Ns, ObjId,
};
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};

const ROOT: &str = "content.json";

fn entry(bytes: &[u8]) -> Value {
    json!({
        "size": bytes.len(),
        "sha512": XiteStorage::hash_bytes(bytes),
        "b3": ObjId::of(bytes).to_string(),
    })
}

struct Replica {
    state: Arc<AppState>,
    store: Arc<Store>,
    storage: XiteStorage,
    site: String,
    key: String,
    _dir: tempfile::TempDir,
}

impl Replica {
    async fn new(unit: &str, listing: Value, local: &[(&str, &[u8])]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = epix_crypt::new_seed();
        let site = epix_crypt::privatekey_to_address(&key).unwrap();
        let data = dir.path().join("data");
        let storage = XiteStorage::new(data.join(&site));
        for (path, bytes) in local {
            storage.write(path, bytes).unwrap();
        }
        let mut root = json!({"address": site, "modified": 1.0, "files": {}});
        if unit == ROOT {
            root["files_optional"] = listing;
        } else {
            root["includes"] = json!({(unit): {}});
            let mut child = json!({
                "address": site, "inner_path": unit, "modified": 1.0,
                "files": {}, "files_optional": listing,
            });
            epix_content::sign(&mut child, &key).unwrap();
            storage
                .write(unit, epix_content::dumps_content(&child).as_bytes())
                .unwrap();
        }
        epix_content::sign(&mut root, &key).unwrap();
        storage
            .write(ROOT, epix_content::dumps_content(&root).as_bytes())
            .unwrap();

        let state = AppState::new("test");
        let store = Arc::new(
            Store::open_with(
                dir.path().join("store"),
                StoreConfig {
                    xite_root: Some(data),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        state.set_edx_store(store.clone()).await.unwrap();
        state
            .add_xite(
                &site,
                XiteEntry {
                    storage: storage.clone(),
                    content: Some(root),
                },
            )
            .await;
        assert!(!state.xite_owned(&site).await);
        Self {
            state,
            store,
            storage,
            site,
            key,
            _dir: dir,
        }
    }

    async fn update(&self, unit: &str, remaining: Value) {
        let mut document = json!({
            "address": self.site, "modified": 2.0, "files": {}, "files_optional": remaining,
        });
        if unit != ROOT {
            document["inner_path"] = json!(unit);
        }
        epix_content::sign(&mut document, &self.key).unwrap();
        let bytes = epix_content::dumps_content(&document).into_bytes();
        let outcome = self
            .state
            .apply_inbound_update(
                &self.site,
                unit,
                Some(bytes.clone()),
                Some(2.0),
                None,
                None,
                UpdatePayload::default(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(outcome, InboundUpdate::Applied);
        assert_eq!(self.storage.read(unit).unwrap(), bytes);
    }

    async fn wait_for_cleanup(&self) {
        wait_for(|| self.state.retirements.is_empty()).await;
        // The worker releases this lock after accounting for removed files.
        let _tree = self.state.tree_mutation_lock(&self.site).lock_owned().await;
    }
}

async fn wait_for(condition: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        while !condition() {
            tick.tick().await;
        }
    })
    .await
    .expect("retirement worker did not make progress");
}

#[tokio::test]
async fn inbound_root_removes_full_and_unclaimed_partial_but_keeps_unchanged_files() {
    const PARTIAL: &str = "data/public/Trips/movie.mp4";
    let full = vec![1; 200 * 1024];
    let movie = vec![2; 200 * 1024];
    let keep = vec![3; 200 * 1024];
    let peer = Replica::new(
        ROOT,
        json!({"old.bin": entry(&full), (PARTIAL): entry(&movie), "keep.bin": entry(&keep)}),
        &[("old.bin", &full), ("keep.bin", &keep)],
    )
    .await;
    let full_id = ObjId::of(&full);
    let keep_id = ObjId::of(&keep);
    assert!(peer.store.is_extern(full_id).unwrap());
    assert!(peer.store.manifest_claimed(full_id).unwrap());

    // A seek fetched only one verified group. It has no manifest owner.
    let outboard = verified::OutboardBytes::from_slice(&movie);
    let id = outboard.root;
    let ranges = [GROUP_BYTES..2 * GROUP_BYTES];
    let mut encoded = Vec::new();
    verified::encode_slice(&movie[..], &outboard, &ranges, &mut encoded).unwrap();
    peer.store
        .ensure_sparse(id, Ns::Plain, outboard.size, 1)
        .unwrap();
    peer.store
        .write_slice(id, &ranges, &encoded[..], 1)
        .unwrap();
    assert!(!peer.store.is_complete(id).unwrap());
    assert!(!peer.store.manifest_claimed(id).unwrap());
    assert_eq!(peer.store.present_bits(id).unwrap().count(), 1);
    let preview = peer.storage.path(PARTIAL).unwrap();
    peer.storage
        .mirror_verified_range(
            PARTIAL,
            &XiteStorage::hash_bytes(&movie),
            outboard.size,
            GROUP_BYTES,
            &movie[GROUP_BYTES as usize..(2 * GROUP_BYTES) as usize],
        )
        .unwrap();
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    assert!(preview.exists());

    peer.update(ROOT, json!({"keep.bin": entry(&keep)})).await;
    peer.wait_for_cleanup().await;
    assert!(!peer.storage.path("old.bin").unwrap().exists());
    assert!(!preview.exists());
    for removed in [full_id, id] {
        assert!(!peer.store.contains(removed).unwrap());
        assert!(peer.state.edx_object_path(&removed).is_none());
    }
    let advertised =
        epix_xite::Hashfield::from_bytes(&peer.state.hashfield_bytes(&peer.site).await.unwrap());
    assert!(!advertised.has_hash(&XiteStorage::hash_bytes(&full)));
    assert!(advertised.has_hash(&XiteStorage::hash_bytes(&keep)));
    assert_eq!(
        peer.state.xites.read().await[&peer.site]
            .settings
            .optional_downloaded,
        keep.len() as i64
    );
    assert_eq!(peer.storage.read("keep.bin").unwrap(), keep);
    assert_eq!(peer.store.read_bytes(keep_id, 3).unwrap(), keep);
    assert!(peer.store.manifest_claimed(keep_id).unwrap());
}

#[tokio::test]
async fn inbound_child_retries_a_held_object_after_cleaning_its_sibling() {
    const CHILD: &str = "media/content.json";
    let held = vec![4; 32_000];
    let free = vec![5; 32_000];
    let peer = Replica::new(
        CHILD,
        json!({"busy.bin": entry(&held), "free.bin": entry(&free)}),
        &[("media/busy.bin", &held), ("media/free.bin", &free)],
    )
    .await;
    let id = ObjId::of(&held);
    let sibling = ObjId::of(&free);
    assert!(peer.store.manifest_claimed(id).unwrap());
    let hold = peer.store.hold_eviction(id);
    peer.update(CHILD, json!({})).await;

    // Wait for the first pass to finish while the object is still held.
    wait_for(|| !peer.state.retirements.contains(&sibling)).await;
    assert!(peer.state.retirements.contains(&id));
    assert!(!peer.storage.exists("media/free.bin"));
    assert!(!peer.store.contains(sibling).unwrap());
    assert!(peer.storage.exists("media/busy.bin"));
    assert!(peer.store.contains(id).unwrap());

    drop(hold);
    peer.wait_for_cleanup().await;
    assert!(!peer.storage.exists("media/busy.bin"));
    assert!(!peer.store.contains(id).unwrap());
}

#[tokio::test]
async fn inbound_removal_preserves_a_shared_object_and_same_size_local_edit() {
    let original = b"published";
    let edited = b"new draft";
    let shared = vec![6; 200 * 1024];
    let peer = Replica::new(
        ROOT,
        json!({"a.bin": entry(&shared), "b.bin": entry(&shared), "draft.bin": entry(original)}),
        &[
            ("a.bin", &shared),
            ("b.bin", &shared),
            ("draft.bin", original),
        ],
    )
    .await;
    peer.storage.write("draft.bin", edited).unwrap();
    peer.update(ROOT, json!({"b.bin": entry(&shared)})).await;
    peer.wait_for_cleanup().await;
    assert!(!peer.storage.exists("a.bin"));
    assert_eq!(peer.storage.read("b.bin").unwrap(), shared);
    assert_eq!(
        peer.store.read_bytes(ObjId::of(&shared), 3).unwrap(),
        shared
    );
    let advertised =
        epix_xite::Hashfield::from_bytes(&peer.state.hashfield_bytes(&peer.site).await.unwrap());
    assert!(advertised.has_hash(&XiteStorage::hash_bytes(&shared)));
    assert!(!advertised.has_hash(&XiteStorage::hash_bytes(original)));
    assert_eq!(peer.storage.read("draft.bin").unwrap(), edited);
    assert!(!peer.store.contains(ObjId::of(original)).unwrap());
}

#[tokio::test]
async fn restart_resumes_a_retirement_blocked_by_an_active_download() {
    let busy = vec![7; 256 * 1024];
    let keep = vec![8; 32_000];
    let mut peer = Replica::new(
        ROOT,
        json!({"busy.bin": entry(&busy), "keep.bin": entry(&keep)}),
        &[("busy.bin", &busy), ("keep.bin", &keep)],
    )
    .await;
    let dir = peer._dir.path();
    peer.state = AppState::with_data_dir("test", dir);
    peer.state
        .add_xite(
            &peer.site,
            XiteEntry {
                storage: peer.storage.clone(),
                content: Some(serde_json::from_slice(&peer.storage.read(ROOT).unwrap()).unwrap()),
            },
        )
        .await;
    peer.state.set_edx_store(peer.store.clone()).await.unwrap();
    peer.state.persist_xites().await;

    let id = ObjId::of(&busy);
    assert!(peer.store.is_extern(id).unwrap());
    assert_eq!(peer.store.ref_delta(id, 1).unwrap(), 2);
    let hold = peer.store.hold_eviction(id);
    peer.update(ROOT, json!({"keep.bin": entry(&keep)})).await;
    let journal = peer.state.retirement_file(&peer.site).unwrap();
    assert!(journal.is_file());
    assert!(peer.state.retirements.contains(&id));

    // Keep the hold until the first worker can no longer complete the job.
    let previous = Arc::downgrade(&peer.state);
    drop(peer.state);
    wait_for(|| previous.upgrade().is_none()).await;
    drop(hold);
    drop(peer.store);
    assert!(peer.storage.exists("busy.bin"));
    assert!(journal.is_file());

    peer.state = AppState::with_data_dir("test", dir);
    assert_eq!(peer.state.restore_xites().await, 1);
    peer.store = Arc::new(
        Store::open_with(
            dir.join("store"),
            StoreConfig {
                xite_root: Some(dir.join("data")),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    peer.state.set_edx_store(peer.store.clone()).await.unwrap();
    peer.wait_for_cleanup().await;
    assert!(!journal.exists());
    assert!(!peer.storage.exists("busy.bin"));
    // The independent reference survives without keeping the Xite path.
    assert!(!peer.store.is_extern(id).unwrap());
    assert!(!peer.store.manifest_claimed(id).unwrap());
    assert_eq!(peer.store.read_bytes(id, 3).unwrap(), busy);
    assert_eq!(peer.storage.read("keep.bin").unwrap(), keep);
}

#[tokio::test]
async fn a_locally_owned_original_is_not_a_disposable_cache_entry() {
    let bytes = b"locally authored";
    let peer = Replica::new(ROOT, json!({"my.bin":entry(bytes)}), &[("my.bin", bytes)]).await;
    peer.state
        .user
        .write()
        .await
        .set_xite_privatekey(&peer.site, &peer.key)
        .unwrap();
    peer.update(ROOT, json!({})).await;
    peer.wait_for_cleanup().await;
    assert_eq!(peer.storage.read("my.bin").unwrap(), bytes);
    assert!(peer
        .state
        .hashfield_bytes(&peer.site)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn equal_integral_sizes_preserve_a_live_revision() {
    let bytes = b"abcdef";
    let peer = Replica::new(ROOT, json!({"file":entry(bytes)}), &[("file", bytes)]).await;
    let mut updated = entry(bytes);
    updated["size"] = json!(6.0);
    peer.update(ROOT, json!({"file":updated})).await;
    peer.wait_for_cleanup().await;
    assert_eq!(peer.storage.read("file").unwrap(), bytes);
}
