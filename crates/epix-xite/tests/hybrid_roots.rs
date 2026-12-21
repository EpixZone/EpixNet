use epix_core::Address;
use epix_xite::{SignOpts, Xite, XiteStorage};
use serde_json::json;

#[test]
fn native_restart_checks_the_address_even_if_the_local_root_has_no_publisher() {
    let home = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(home.path());
    let key = epix_crypt::new_private_key();
    let account = epix_crypt::privatekey_to_address(&key).unwrap();
    let master = "native restart";
    let address = epix_crypt::new_xite_address(master, &key).unwrap();
    let seed = epix_crypt::pq_publisher_seed(master, &account);
    let open = || Xite::new(Address::parse(address.clone()).unwrap(), storage.clone());
    let mut owner = open();
    assert!(owner.sign(&key, 1.0).is_err());
    assert!(!storage.exists("content.json"));
    owner
        .sign_hybrid_opts(&key, &seed, 1.0, SignOpts::default())
        .unwrap();
    assert!(open().load_content_local());
    let bytes = storage.read("content.json").unwrap();
    assert!(owner
        .prepare_child_archive_update("content.json", &bytes, &Default::default())
        .is_err());

    let mut stripped = owner.content.unwrap();
    stripped
        .as_object_mut()
        .unwrap()
        .remove(epix_content::publisher::POLICY);
    let mut replacement = stripped.clone();
    replacement["address"] = json!(account);
    epix_content::sign(&mut replacement, &key).unwrap();
    for candidate in [stripped, replacement] {
        storage
            .write("content.json", &serde_json::to_vec(&candidate).unwrap())
            .unwrap();
        let mut restarted = open();
        assert!(restarted.load_content().is_err());
        assert!(!restarted.load_content_local());
        assert!(restarted.content.is_none());
    }

    // siteSign reads the operator's draft directly, without first trusting
    // it as a served root. Both keys must approve its edits before reopening.
    let draft = json!({"address":address, "inner_path":"content.json", "title":"Edited locally"});
    storage
        .write("content.json", &serde_json::to_vec(&draft).unwrap())
        .unwrap();
    let mut view = open();
    assert!(!view.load_content_local());
    view.content = Some(draft);
    assert!(view.sign(&key, 2.0).is_err());
    view.sign_hybrid_opts(&key, &seed, 2.0, SignOpts::default())
        .unwrap();
    let mut restarted = open();
    assert!(restarted.load_content().unwrap());
    assert_eq!(restarted.content.unwrap()["title"], "Edited locally");
}

#[test]
fn signing_and_promoting_roots_preserve_the_pinned_publisher_across_restarts() {
    let home = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(home.path());
    let key = epix_crypt::new_private_key();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let open = || Xite::new(Address::parse(address.clone()).unwrap(), storage.clone());
    let mut xite = open();
    xite.sign(&key, 1.0).unwrap();
    // A legacy root prepared before enrollment must not promote afterwards.
    let old = xite
        .prepare_sign_opts(&key, 10.0, SignOpts::default())
        .unwrap();
    let pending = xite
        .prepare_root_archive_update(old.bytes(), i64::MAX)
        .unwrap();
    xite.sign_hybrid_opts(&key, &[1; 32], 2.0, SignOpts::default())
        .unwrap();
    let pinned = storage.read("content.json").unwrap();
    assert_eq!(xite.content.as_ref().unwrap()["address"], address);
    assert!(xite.commit_prepared_archive_update(pending).is_err());
    assert_eq!(storage.read("content.json").unwrap(), pinned);

    let mut restarted = open();
    assert!(restarted.load_content().unwrap());
    assert!(restarted.sign(&key, 3.0).is_err());
    assert!(restarted
        .sign_hybrid_opts(&key, &[2; 32], 3.0, SignOpts::default())
        .is_err());
    assert!(open().stage_content(old.bytes()).is_err());
    assert_eq!(storage.read("content.json").unwrap(), pinned);
    restarted
        .sign_hybrid_opts(&key, &[1; 32], 3.0, SignOpts::default())
        .unwrap();
    let signed = storage.read("content.json").unwrap();
    assert_ne!(signed, pinned);
    assert!(open().load_content().unwrap());
    let mut malformed = restarted.content.clone().unwrap();
    malformed["modified"] = serde_json::json!(4);
    storage
        .write("content.json", &serde_json::to_vec(&malformed).unwrap())
        .unwrap();
    assert!(!open().load_content_local());
    storage.write("content.json", old.bytes()).unwrap();
    assert!(!restarted.load_content_local());
}

#[test]
fn a_peer_that_downloads_an_enrolled_xite_refuses_a_new_key_or_classical_root() {
    let key = epix_crypt::new_private_key();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let home = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(home.path());
    let mut peer = Xite::new(Address::parse(address.clone()).unwrap(), storage.clone());
    let mut root = serde_json::json!({"address":address, "inner_path":"content.json", "modified":1, "files":{}});
    epix_content::publisher::sign(&mut root, &key, &[6; 32]).unwrap();
    let signed = serde_json::to_vec(&root).unwrap();
    peer.set_content(&signed).unwrap();
    root.as_object_mut()
        .unwrap()
        .remove(epix_content::publisher::POLICY);
    root["modified"] = serde_json::json!(2);
    epix_content::sign(&mut root, &key).unwrap();
    assert!(peer
        .set_content(&serde_json::to_vec(&root).unwrap())
        .is_err());
    epix_content::publisher::sign(&mut root, &key, &[7; 32]).unwrap();
    assert!(peer
        .set_content(&serde_json::to_vec(&root).unwrap())
        .is_err());
    assert_eq!(storage.read("content.json").unwrap(), signed);
}
