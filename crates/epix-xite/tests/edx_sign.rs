//! Phase A gate: signing stamps the EDX manifest fields, re-signing keeps
//! bundle assignment stable, and the migration pass registers existing
//! local files into the store with no re-download.

use epix_blob::store::Store;
use epix_blob::{manifest, ObjId};
use epix_core::Address;
use epix_xite::{Xite, XiteStorage};
use serde_json::Value;

const PRIVKEY: &str = "11b913374fe145476b2798a4f6b88753c6228d8ea950f905723bcdbb343df0e7";

fn make_xite(dir: &std::path::Path) -> Xite {
    let address = epix_crypt::privatekey_to_address(PRIVKEY).unwrap();
    let storage = XiteStorage::new(dir);
    // Small bundleable files + one big unbundled file.
    storage.write("index.html", &vec![b'h'; 2_000]).unwrap();
    storage.write("css/all.css", &vec![b'c'; 3_000]).unwrap();
    storage.write("js/app.js", &vec![b'j'; 4_000]).unwrap();
    storage
        .write("big.bin", &(0..300_000usize).map(|i| (i % 251) as u8).collect::<Vec<u8>>())
        .unwrap();
    Xite::new(Address::parse(address).unwrap(), storage)
}

fn signed_content(xite: &Xite) -> Value {
    serde_json::from_slice(&xite.storage.read("content.json").unwrap()).unwrap()
}

#[test]
fn sign_stamps_edx_fields_and_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let mut xite = make_xite(dir.path());
    xite.sign(PRIVKEY, 1000.0).unwrap();
    let content = signed_content(&xite);

    // The signature itself still verifies (EDX fields are inside it).
    let addr = epix_crypt::privatekey_to_address(PRIVKEY).unwrap();
    assert!(epix_content::verify_signer(&content, &addr), "signature covers EDX fields");

    assert_eq!(manifest::edx_version(&content), Some(1));
    assert!(content.get("files_merkle_root").is_some());

    // Small files: b3 + bundle refs; entries resolve against declared bundles.
    for path in ["index.html", "css/all.css", "js/app.js"] {
        let e = manifest::edx_entry(&content, path).expect(path);
        assert!(e.bundle.is_some(), "{path} should be bundled");
        // b3 is the file's OWN hash, not the bundle's.
        let bytes = xite.storage.read(path).unwrap();
        assert_eq!(e.b3, ObjId::of(&bytes), "{path}");
    }
    // The three small files fit one 256 KiB bundle.
    assert_eq!(manifest::bundles(&content).len(), 1);

    // The big file: b3 but no bundle; legacy sha512 still present.
    let big = manifest::edx_entry(&content, "big.bin").unwrap();
    assert!(big.bundle.is_none());
    assert!(content["files"]["big.bin"]["sha512"].is_string());
}

#[test]
fn resign_keeps_untouched_bundles_stable() {
    let dir = tempfile::tempdir().unwrap();
    let mut xite = make_xite(dir.path());
    // Enough 100 KiB files for several bundles.
    for i in 0..12 {
        xite.storage
            .write(&format!("media/f{i:02}.bin"), &vec![i as u8; 100_000])
            .unwrap();
    }
    xite.sign(PRIVKEY, 1000.0).unwrap();
    let before = signed_content(&xite);
    let bundles_before = manifest::bundles(&before);
    assert!(bundles_before.len() >= 4, "want several bundles, got {}", bundles_before.len());

    // Edit ONE small file and re-sign.
    xite.storage.write("media/f03.bin", &vec![0xEE; 100_000]).unwrap();
    xite.sign(PRIVKEY, 1001.0).unwrap();
    let after = signed_content(&xite);
    let bundles_after = manifest::bundles(&after);

    // Only the edited file's bundle re-minted.
    let victim_bundle = manifest::edx_entry(&before, "media/f03.bin").unwrap().bundle.unwrap().id;
    let surviving: Vec<_> =
        bundles_before.keys().filter(|id| bundles_after.contains_key(id)).collect();
    assert_eq!(
        surviving.len(),
        bundles_before.len() - 1,
        "exactly one bundle may re-mint; before={bundles_before:?} after={bundles_after:?}"
    );
    assert!(!bundles_after.contains_key(&victim_bundle), "edited bundle must have a new id");
}

#[test]
fn resign_adding_a_small_file_only_changes_the_tail() {
    let dir = tempfile::tempdir().unwrap();
    let mut xite = make_xite(dir.path());
    // Eleven 100 KiB files pack into several bundles with a tail that has
    // room, so a new small file appends to the tail (not a fresh bundle).
    for i in 0..11 {
        xite.storage
            .write(&format!("media/f{i:02}.bin"), &vec![i as u8; 100_000])
            .unwrap();
    }
    xite.sign(PRIVKEY, 1000.0).unwrap();
    let before = signed_content(&xite);
    let bundles_before = manifest::bundles(&before);
    assert!(bundles_before.len() >= 2, "want several bundles, got {}", bundles_before.len());

    // The tail bundle is the one with the highest creation seq.
    let tail_before = before["bundles"]
        .as_object()
        .unwrap()
        .iter()
        .max_by_key(|(_, m)| m["seq"].as_u64().unwrap())
        .map(|(hex, _)| ObjId::from_hex(hex).unwrap())
        .unwrap();

    // Add ONE new small file and re-sign.
    xite.storage.write("media/z-new.txt", &vec![0xAB; 1_000]).unwrap();
    xite.sign(PRIVKEY, 1001.0).unwrap();
    let after = signed_content(&xite);
    let bundles_after = manifest::bundles(&after);

    // Every earlier bundle kept its id; only the tail re-minted.
    let surviving: Vec<_> =
        bundles_before.keys().filter(|id| bundles_after.contains_key(id)).collect();
    assert_eq!(
        surviving.len(),
        bundles_before.len() - 1,
        "only the tail may change; before={bundles_before:?} after={bundles_after:?}"
    );
    assert!(
        !bundles_after.contains_key(&tail_before),
        "the tail bundle must have re-minted"
    );
}

#[test]
fn edx_register_populates_the_store_without_refetch() {
    let dir = tempfile::tempdir().unwrap();
    let mut xite = make_xite(dir.path());
    xite.sign(PRIVKEY, 1000.0).unwrap();
    let content = signed_content(&xite);

    let store_dir = tempfile::tempdir().unwrap();
    // The store adopts big files where they lie instead of copying them in,
    // so it has to know which tree they are allowed to live in.
    let store = Store::open_with(
        store_dir.path(),
        epix_blob::store::StoreConfig {
            xite_root: Some(dir.path().to_path_buf()),
            ..Default::default()
        },
    )
    .unwrap();
    let (registered, skipped) = xite.edx_register(&store, 1).unwrap();
    // 4 files (content.json isn't in files) + 1 bundle.
    assert_eq!((registered, skipped), (5, 0));

    // The big file was adopted in place: one copy, in the xite tree, with
    // only its outboard kept beside it in the store.
    let big_entry = manifest::edx_entry(&content, "big.bin").unwrap();
    assert!(store.is_extern(big_entry.b3).unwrap(), "big.bin reads through to the tree");
    assert!(
        !store_dir.path().join("sparse").join(big_entry.b3.to_string()).exists(),
        "no second copy of the bytes under sparse/"
    );

    // Every declared object is now present and complete.
    for path in ["index.html", "css/all.css", "js/app.js", "big.bin"] {
        let e = manifest::edx_entry(&content, path).unwrap();
        assert!(store.is_complete(e.b3).unwrap(), "{path} in store");
    }
    for id in manifest::bundles(&content).keys() {
        assert!(store.is_complete(*id).unwrap(), "bundle {id} in store");
    }

    // The adopted big file serves a verified slice (the store really can
    // serve without ever having 'downloaded' anything).
    let big = manifest::edx_entry(&content, "big.bin").unwrap();
    let mut slice = Vec::new();
    store.encode_slice(big.b3, &[100_000..150_000], &mut slice, 2).unwrap();
    assert!(!slice.is_empty());

    // Idempotent: a second pass dedups everything.
    let (again, skipped2) = xite.edx_register(&store, 3).unwrap();
    assert_eq!((again, skipped2), (5, 0), "second pass is all dedup hits, no errors");
}

#[test]
#[ignore = "hashes 257 MiB and opens two stores"]
fn signed_large_optional_file_streams_and_reseeds_only_the_requested_tail() {
    use std::io::{Seek, SeekFrom, Write};

    let dir = tempfile::tempdir().unwrap();
    let address = epix_crypt::privatekey_to_address(PRIVKEY).unwrap();
    let root = dir.path().join(&address);
    let mut xite = Xite::new(Address::parse(address).unwrap(), XiteStorage::new(&root));
    xite.content = Some(serde_json::json!({"optional": "data/public/.*"}));

    let path = "data/public/test.bin";
    let tail = b"abcde0123456789xz";
    let start = 257_u64 << 20;
    let size = start + tail.len() as u64;
    std::fs::create_dir_all(root.join("data/public")).unwrap();
    let mut file = std::fs::File::create(root.join(path)).unwrap();
    file.seek(SeekFrom::Start(start)).unwrap();
    file.write_all(tail).unwrap();
    drop(file);

    xite.sign(PRIVKEY, 1.0).unwrap();
    let content = signed_content(&xite);
    let entry = &content["files_optional"][path];
    assert_eq!(entry["size"].as_u64(), Some(size));
    let id = ObjId::from_hex(entry["b3"].as_str().unwrap()).unwrap();
    let seed = Store::open_with(
        dir.path().join("seed"),
        epix_blob::store::StoreConfig {
            xite_root: Some(dir.path().to_owned()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(xite.edx_register(&seed, 1).unwrap(), (1, 0));
    assert!(seed.is_extern(id).unwrap());

    let range = start..size;
    let ranges = std::slice::from_ref(&range);
    let mut encoded = Vec::new();
    seed.encode_slice(id, ranges, &mut encoded, 2).unwrap();
    let reader = Store::open(dir.path().join("reader")).unwrap();
    reader.ensure_sparse(id, epix_blob::Ns::Plain, size, 3).unwrap();
    reader.write_slice(id, ranges, encoded.as_slice(), 4).unwrap();
    assert!(!reader.is_complete(id).unwrap());
    assert_eq!(reader.read_verified_range(id, size, range.clone(), 5).unwrap(), tail);
    let mut relayed = Vec::new();
    reader.encode_slice(id, ranges, &mut relayed, 6).unwrap();
    assert_eq!(relayed, encoded);
}

#[test]
fn signed_optional_files_cross_batches_and_recheck_sources_on_restart() {
    let dir = tempfile::tempdir().unwrap();
    let address = epix_crypt::privatekey_to_address(PRIVKEY).unwrap();
    let root = dir.path().join(&address);
    let mut xite = Xite::new(Address::parse(address).unwrap(), XiteStorage::new(&root));
    xite.content = Some(serde_json::json!({"optional": "data/public/.*"}));
    std::fs::create_dir_all(root.join("data/public")).unwrap();
    let path = |n| format!("data/public/report{n:04}.txt");
    let data = |n| format!("Report {n:04}");
    for n in 0..520 {
        std::fs::write(root.join(path(n)), data(n)).unwrap();
    }
    xite.sign(PRIVKEY, 1.0).unwrap();
    let content = signed_content(&xite);
    assert_eq!(content["files_optional"].as_object().unwrap().len(), 520);
    let register = |store: &Store, now| {
        xite.edx_register_verified_manifest(store, "content.json", &content, now).unwrap()
    };
    let store = Store::open(dir.path().join("store")).unwrap();
    assert_eq!(register(&store, 1), (520, 0));
    drop(store);

    // Even a cache hit cannot make a local draft count as verified.
    std::fs::write(root.join(path(2)), b"not trusted").unwrap();
    std::fs::remove_file(root.join(path(501))).unwrap();
    let reopened = Store::open(dir.path().join("store")).unwrap();
    assert_eq!(register(&reopened, 2), (518, 2));
    assert!(!reopened.contains(ObjId::of(b"not trusted")).unwrap());
    assert_eq!(reopened.manifest_owned_ids().unwrap().len(), 520);
    for n in [0, 2, 255, 256, 501, 519] {
        let bytes = data(n).into_bytes();
        let id = ObjId::of(&bytes);
        assert_eq!(reopened.read_bytes(id, 3).unwrap(), bytes);
        assert!(reopened.release_manifest_and_delete_unowned(id).unwrap());
    }
}
