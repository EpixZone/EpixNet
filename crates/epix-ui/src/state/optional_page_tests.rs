#[tokio::test]
async fn changing_a_page_pin_withholds_old_ranges_then_retires_only_removed_siblings() {
    const PAGE: &str = "media/content.json";
    const OLD: &str = "media/a.bin";
    const KEEP: &str = "media/b.bin";
    let dir = tempdir().unwrap();
    let storage = XiteStorage::new(dir.path().join("xite"));
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let entry = |data: &[u8]| {
        json!({
            "sha512": XiteStorage::hash_bytes(data),
            "size": data.len(),
            "b3": epix_blob::ObjId::of(data).to_string(),
        })
    };
    let a = vec![21; 256 * 1024];
    let b = vec![35; 256 * 1024];
    storage.write(OLD, &a).unwrap();
    storage.write(KEEP, &b).unwrap();
    // Equal timestamps. Only the exact revision pinned by the root is valid.
    let page = |files: Value| {
        let mut doc = json!({
            "address":address,"inner_path":PAGE,"files":{},"modified":1.0,
            "files_optional":files
        });
        epix_content::sign(&mut doc, &key).unwrap();
        epix_content::dumps_content(&doc).into_bytes()
    };
    let before = page(json!({"a.bin":entry(&a),"b.bin":entry(&b)}));
    let after = page(json!({"b.bin":entry(&b)}));
    let rule = |bytes: &[u8]| {
        json!({
            "optional_page":true, "files_allowed":"^$", "includes_allowed":false,
            "page_sha512":XiteStorage::hash_bytes(bytes)
        })
    };
    let root = |version: i64, bytes: &[u8]| {
        let mut doc = json!({
            "address":address,"files":{},"modified":version,
            "includes":{(PAGE):rule(bytes),"unopened/content.json":rule(bytes)}
        });
        epix_content::sign(&mut doc, &key).unwrap();
        doc
    };
    let original = root(1, &before);
    storage
        .write("content.json", &serde_json::to_vec(&original).unwrap())
        .unwrap();
    storage.write(PAGE, &before).unwrap();
    let state = AppState::new("test");
    state
        .add_xite(
            &address,
            XiteEntry {
                storage: storage.clone(),
                content: Some(original),
            },
        )
        .await;
    let store = Arc::new(
        epix_blob::store::Store::open_with(
            dir.path().join("store"),
            epix_blob::store::StoreConfig {
                xite_root: Some(dir.path().to_path_buf()),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    state.set_edx_store(store.clone()).await.unwrap();
    let old = epix_blob::ObjId::of(&a);
    let sibling = epix_blob::ObjId::of(&b);
    assert!(store.contains(old).unwrap());
    let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
    state
        .set_edx_fetcher(Arc::new(HardeningFetcher {
            page_requests: Some(send),
            ..Default::default()
        }))
        .await;
    let inbound = |path, bytes| {
        state.apply_inbound_update(
            &address,
            path,
            Some(bytes),
            None,
            None,
            None,
            Default::default(),
            Vec::new(),
        )
    };
    inbound(
        "content.json",
        serde_json::to_vec(&root(2, &after)).unwrap(),
    )
    .await
    .unwrap();
    let (requested, reply) =
        tokio::time::timeout(std::time::Duration::from_secs(5), receive.recv())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(requested, vec![PAGE]);
    assert!(storage.exists(OLD));
    let field = epix_xite::Hashfield::from_bytes(&state.hashfield_bytes(&address).await.unwrap());
    assert!(!field.has_hash(&XiteStorage::hash_bytes(&a)));
    assert!(!field.has_hash(&XiteStorage::hash_bytes(&b)));
    assert!(state
        .optional_file_list(&address, "", "", 0)
        .await
        .unwrap()
        .is_empty());
    assert!(!state.object_sharing_allowed(&old));
    assert!(state.edx_resolve(&address, OLD).await.is_none());
    assert!(inbound(PAGE, before).await.is_err());
    assert!(state
        .verified_manifest_content_locked(&address, PAGE)
        .is_none());
    reply
        .send(HashMap::from([(PAGE.to_owned(), after.clone())]))
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !state.retirements.is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(!storage.exists(OLD));
    assert!(!store.contains(old).unwrap());
    assert!(store.contains(sibling).unwrap());
    assert!(state.object_sharing_allowed(&sibling));
    let field = epix_xite::Hashfield::from_bytes(&state.hashfield_bytes(&address).await.unwrap());
    assert!(!field.has_hash(&XiteStorage::hash_bytes(&a)));
    assert!(field.has_hash(&XiteStorage::hash_bytes(&b)));
    assert_eq!(storage.read(KEEP).unwrap(), b);
    assert_eq!(storage.read(PAGE).unwrap(), after);
    assert!(receive.try_recv().is_err());
}
