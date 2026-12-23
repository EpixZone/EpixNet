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

struct PublishedRoot(serde_json::Value);

impl epix_content::VerifyContext for PublishedRoot {
    fn xite_address(&self) -> &str {
        self.0["address"].as_str().unwrap()
    }

    fn loaded_content(&self, path: &str) -> Option<serde_json::Value> {
        (path == "content.json").then(|| self.0.clone())
    }
}

#[test]
fn developers_and_owner_can_replace_a_revoked_edition() {
    use epix_content::{delegation, publisher};
    use epix_crypt::hybrid;
    use epix_xite::xite::ChildSigner;

    let home = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(home.path());
    let master = "directory owner";
    let key = epix_crypt::new_private_key();
    let account = epix_crypt::privatekey_to_address(&key).unwrap();
    let owner_seed = epix_crypt::pq_publisher_seed(master, &account);
    let address = epix_crypt::new_xite_address(master, &key).unwrap();
    let mut peer = Xite::new(Address::parse(address.clone()).unwrap(), storage.clone());
    let path = "web/content.json";
    let mut root = PublishedRoot(json!({
        "address": address, "inner_path": "content.json", "modified": 1, "files": {},
        "includes": {(path): {"hybrid_owner":true, (delegation::POLICY):{}}}
    }));
    let first = [21; 32];
    let second = [22; 32];
    let [first_id, second_id] = [first, second].map(|seed| {
        let public = hybrid::public_key(&seed);
        let id = hybrid::fingerprint(&public).unwrap();
        root.0["includes"][path][delegation::POLICY][&id] =
            json!({"ml_dsa_65":public, "grant":format!("{:02x}", seed[0]).repeat(32)});
        id
    });
    publisher::sign(&mut root.0, &key, &owner_seed).unwrap();
    peer.set_content(&serde_json::to_vec(&root.0).unwrap())
        .unwrap();
    storage.write("web/index.html", b"first").unwrap();
    storage.write("web/css/style.css", b"body{}").unwrap();
    storage.write("website/index.html", b"outside").unwrap();

    // The grant reserves its exact subtree even if no child has arrived.
    let candidate = peer
        .prepare_hybrid_sign_opts(&key, &owner_seed, 2.0, SignOpts::default())
        .unwrap();
    let owned = candidate.content()["files"].as_object().unwrap();
    assert_eq!(owned.len(), 1);
    assert!(owned.contains_key("website/index.html"));

    let child = peer
        .prepare_directory_sign(path, &first, 2.0, &root)
        .unwrap();
    let files = child.content()["files"].as_object().unwrap();
    assert_eq!(files.len(), 2);
    assert!(files.contains_key("index.html") && files.contains_key("css/style.css"));
    assert!(child.content()["signs"][&first_id].is_string());
    assert!(!storage.exists(path));
    assert!(peer
        .prepare_directory_sign("website/content.json", &first, 2.0, &root)
        .is_err());
    peer.verify_child_content(path, child.bytes(), &Default::default())
        .unwrap();
    storage.write(path, child.bytes()).unwrap();

    root.0["includes"][path][delegation::POLICY]
        .as_object_mut()
        .unwrap()
        .remove(&first_id);
    root.0["modified"] = json!(3);
    publisher::sign(&mut root.0, &key, &owner_seed).unwrap();
    peer.set_content(&serde_json::to_vec(&root.0).unwrap())
        .unwrap();
    assert!(peer
        .verify_child_content(path, child.bytes(), &Default::default())
        .is_err());
    assert!(peer
        .prepare_directory_sign(path, &first, 4.0, &root)
        .is_err());
    assert_eq!(storage.read(path).unwrap(), child.bytes());

    // Both can replace the revoked edition with the old invalid proof on disk.
    storage.write("web/index.html", b"replacement").unwrap();
    let remaining = peer
        .prepare_directory_sign(path, &second, 4.0, &root)
        .unwrap();
    assert!(remaining.content()["signs"][&second_id].is_string());
    assert!(remaining.content()["signs"].get(&first_id).is_none());
    let owner = peer
        .prepare_child_sign_with_staged_files(
            path,
            ChildSigner {
                private_key: &key,
                publisher_seed: Some(&owner_seed),
                user_seed: None,
            },
            5.0,
            &Default::default(),
            &root,
            &Default::default(),
        )
        .unwrap();
    assert!(owner.content()[publisher::POLICY].is_object());
    assert!(owner.content()["signs"].get(&first_id).is_none());
    storage.write(path, owner.bytes()).unwrap();
    let next = peer
        .prepare_directory_sign(path, &second, 6.0, &root)
        .unwrap();
    assert!(next.content().get(publisher::POLICY).is_none());
    assert!(next.content()["signs"][&second_id].is_string());
    peer.verify_child_content(path, next.bytes(), &Default::default())
        .unwrap();
}
