use super::{Loc, Ns, ObjId, Store, MAX_BYTES, MAX_FILES};
use crate::store::{SparseWriteGuard, StoreConfig};
use std::fs;

#[test]
fn a_batch_bounds_pending_objects_and_checks_every_duplicate() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let mut batch = store.small_manifest_batch(1);
    let first = ObjId::of(&0u32.to_le_bytes());
    for number in 0..MAX_FILES as u32 {
        let bytes = number.to_le_bytes().to_vec();
        assert!(batch.add(ObjId::of(&bytes), bytes).unwrap());
    }
    assert!(batch.add(first, 0u32.to_le_bytes().to_vec()).unwrap());
    assert!(!batch.add(first, b"bad!".to_vec()).unwrap());
    assert!(!store.contains(first).unwrap());
    let empty = ObjId::of(&[]);
    assert!(batch.add(empty, vec![]).unwrap());
    assert_eq!(store.manifest_owned_ids().unwrap().len(), MAX_FILES);
    assert!(!store.contains(empty).unwrap());
    batch.finish().unwrap();
    assert_eq!(store.manifest_owned_ids().unwrap().len(), MAX_FILES + 1);
    assert_eq!(store.required(first).unwrap().refcount, 1);
    assert!(store.read_bytes(empty, 2).unwrap().is_empty());
}

#[test]
fn byte_limit_flushes_before_count_limit_and_seals_the_slab() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(
        dir.path(),
        StoreConfig {
            slab_seal_bytes: MAX_BYTES as u64,
            ..Default::default()
        },
    )
    .unwrap();
    let mut batch = store.small_manifest_batch(1);
    let size = 64 * 1024;
    let count = MAX_BYTES / size;
    for number in 0..count {
        let bytes = vec![number as u8; size];
        assert!(batch.add(ObjId::of(&bytes), bytes).unwrap());
    }
    let next = ObjId::of(b"next");
    assert!(batch.add(next, b"next".to_vec()).unwrap());
    assert_eq!(store.manifest_owned_ids().unwrap().len(), count);
    batch.finish().unwrap();
    drop(store);
    let reopened = Store::open(dir.path()).unwrap();
    assert_eq!(
        reopened.required(next).unwrap().loc,
        Loc::Slab { slab: 1, off: 0 }
    );
    assert_eq!(reopened.read_bytes(next, 2).unwrap(), b"next");
    for number in 0..count {
        let bytes = vec![number as u8; size];
        assert_eq!(reopened.read_bytes(ObjId::of(&bytes), 2).unwrap(), bytes);
    }
}

#[test]
fn warm_scan_rechecks_bytes_repairs_corruption_and_leaves_other_stamps_alone() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let first = ObjId::of(b"one");
    let second = ObjId::of(b"two");
    let register = |time| {
        let mut batch = store.small_manifest_batch(time);
        assert!(batch.add(first, b"one".to_vec()).unwrap());
        assert!(batch.add(second, b"two".to_vec()).unwrap());
        batch.finish().unwrap();
    };
    register(1);
    assert!(store.claim_feed(first).unwrap());
    let before = store.required(first).unwrap();
    let Loc::Slab { slab, off } = before.loc else {
        panic!("expected a slab")
    };
    let path = store.slab_path(slab);
    let mut bytes = fs::read(&path).unwrap();
    bytes[off as usize] ^= 1;
    fs::write(&path, bytes).unwrap();
    register(2);
    register(3);
    assert_eq!(store.required(second).unwrap().last_access, 1);
    assert_eq!(store.required(first).unwrap().last_access, 2);
    assert_eq!(store.required(first).unwrap().refcount, 2);
    assert_eq!(store.required(second).unwrap().refcount, 1);
    assert_eq!(fs::metadata(path).unwrap().len(), 9);
    assert_eq!(store.read_bytes(first, 4).unwrap(), b"one");
    assert_eq!(store.read_bytes(second, 4).unwrap(), b"two");
}

#[test]
fn interrupted_group_leaves_no_visible_rows_or_offset_drift_on_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let held = ObjId::of(b"held");
    store.insert_bytes(held, Ns::Plain, b"held", 1).unwrap();
    let files = [
        (ObjId::of(b"one"), b"one".as_slice()),
        (ObjId::of(b"two"), b"two".as_slice()),
    ];
    // Model a stop after the slab sync but before the index commit.
    store.write_slab_files(0, 4, &files).unwrap();
    store
        .index_slab_files(0, 4..10, &files, Ns::Plain, 2)
        .unwrap()
        .abort()
        .unwrap();
    drop(store);
    let reopened = Store::open(dir.path()).unwrap();
    assert_eq!(fs::metadata(reopened.slab_path(0)).unwrap().len(), 4);
    let mut batch = reopened.small_manifest_batch(3);
    for (id, bytes) in files {
        assert!(!reopened.contains(id).unwrap());
        batch.add(id, bytes.to_vec()).unwrap();
    }
    batch.finish().unwrap();
    assert_eq!(reopened.read_bytes(held, 4).unwrap(), b"held");
    for (id, bytes) in files {
        assert_eq!(reopened.read_bytes(id, 4).unwrap(), bytes);
    }
}

#[test]
fn active_sparse_writer_survives_a_mixed_batch_and_retry() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let complete = ObjId::of(b"ready");
    let partial = ObjId::of(b"partial");
    store.ensure_sparse(partial, Ns::Plain, 7, 1).unwrap();
    let register = || {
        let mut batch = store.small_manifest_batch(2);
        assert!(batch.add(complete, b"ready".to_vec()).unwrap());
        assert!(batch.add(partial, b"partial".to_vec()).unwrap());
        batch.finish()
    };
    let writer = SparseWriteGuard::register(&store, partial);
    assert_eq!(
        register().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(store.manifest_claimed(complete).unwrap());
    assert!(!store.manifest_claimed(partial).unwrap());
    assert!(!store.is_complete(partial).unwrap());
    drop(writer);
    register().unwrap();
    assert_eq!(store.required(complete).unwrap().refcount, 1);
    assert_eq!(store.required(partial).unwrap().refcount, 1);
    assert_eq!(store.read_bytes(partial, 3).unwrap(), b"partial");
}

#[test]
fn overlapping_manifests_in_opposite_order_share_one_pin_and_one_copy() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let files: Vec<_> = (0u32..64).map(|n| n.to_le_bytes().to_vec()).collect();
    let register = |reverse| {
        let mut batch = store.small_manifest_batch(1);
        for i in 0..files.len() {
            let bytes = &files[if reverse { files.len() - 1 - i } else { i }];
            batch.add(ObjId::of(bytes), bytes.clone()).unwrap();
        }
        batch.finish().unwrap();
    };
    std::thread::scope(|s| {
        s.spawn(|| register(true));
        register(false);
    });
    assert_eq!(fs::metadata(store.slab_path(0)).unwrap().len(), 256);
    for bytes in files {
        let id = ObjId::of(&bytes);
        assert_eq!(store.required(id).unwrap().refcount, 1);
        assert_eq!(store.read_bytes(id, 2).unwrap(), bytes);
    }
}

#[test]
fn finishing_after_a_flush_error_does_not_retry_the_group() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let partial = ObjId::of(b"partial");
    store.ensure_sparse(partial, Ns::Plain, 7, 1).unwrap();
    let writer = SparseWriteGuard::register(&store, partial);
    let mut batch = store.small_manifest_batch(2);
    batch.add(partial, b"partial".to_vec()).unwrap();
    for n in 1..MAX_FILES as u32 {
        let bytes = n.to_le_bytes().to_vec();
        batch.add(ObjId::of(&bytes), bytes).unwrap();
    }
    let next = ObjId::of(b"next");
    let error = batch.add(next, b"next".to_vec()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    drop(writer);
    batch.finish().unwrap();
    assert!(!store.is_complete(partial).unwrap());
    assert!(!store.manifest_claimed(partial).unwrap());
    assert!(!store.contains(next).unwrap());
}
