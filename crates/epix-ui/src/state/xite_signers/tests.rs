use super::*;
use crate::command::{CommandRegistry, WsSession, WRAPPER_ID_BASE};

struct Fixture {
    _temp: tempfile::TempDir,
    state: Arc<AppState>,
    conn: WsSession,
    registry: CommandRegistry,
    owner: String,
    key: String,
    delegate: String,
    developer_key: String,
    storage: XiteStorage,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("signer-test", dir.path());
        let key = epix_crypt::new_private_key();
        let owner = epix_crypt::privatekey_to_address(&key).unwrap();
        let storage = XiteStorage::new(dir.path().join("data").join(&owner));
        storage.write("index.html", b"first").unwrap();
        let mut xite = Xite::new(Address::parse(owner.clone()).unwrap(), storage.clone());
        xite.sign(&key, 1000.0).unwrap();
        state
            .add_xite(
                &owner,
                XiteEntry {
                    storage: storage.clone(),
                    content: xite.content,
                },
            )
            .await;
        let (delegate, developer_key) = {
            let mut user = state.user.write().await;
            user.set_xite_privatekey(&owner, &key).unwrap();
            let (signer, developer) = user.generate_new_identity_address().unwrap();
            user.add_identity("developer", &signer, "test", None)
                .unwrap();
            user.select_identity(&owner, Some(&signer)).unwrap();
            (signer, developer)
        };
        Self {
            _temp: dir,
            conn: WsSession::new_wrapper(state.clone(), Some(owner.clone())),
            state,
            owner,
            key,
            delegate,
            developer_key,
            storage,
            registry: CommandRegistry::with_defaults(),
        }
    }
    fn root(&self) -> Value {
        serde_json::from_slice(&self.storage.read("content.json").unwrap()).unwrap()
    }
    async fn invoke(&self, name: &str, p: Value) -> Result<Value, String> {
        self.registry
            .dispatch(&self.conn, name, &p, WRAPPER_ID_BASE + 1)
            .await
    }
    async fn change(&self, action: &str, rev: &Value) -> Result<Value, String> {
        self.invoke(
            "siteSignerChange",
            json!({"action":action,"revision":rev,"signer":self.delegate}),
        )
        .await
    }
    async fn add(&self) -> Value {
        let current = self.invoke("siteSignerList", json!({})).await.unwrap();
        self.change("add", &current["revision"]).await.unwrap()
    }
}

#[tokio::test]
async fn signer_commands_only_accept_bound_wrapper_requests() {
    let f = Fixture::new().await;
    let mut page = WsSession::new(f.state.clone(), Some(f.owner.clone()));
    page.admin = true;
    for &name in COMMANDS {
        assert!(f.registry.has(name));
        for (conn, id) in [(&page, WRAPPER_ID_BASE), (&f.conn, 999)] {
            let e = f
                .registry
                .dispatch(conn, name, &json!({}), id)
                .await
                .unwrap_err();
            assert!(e.contains("wrapper authority"), "{name}: {e}");
        }
        let e = f
            .invoke("as", json!([f.owner, name, {}]))
            .await
            .unwrap_err();
        assert!(e.contains("through as"), "{name}: {e}");
    }
    for statement in [
        "1:epix1developer,epix1owner",
        "EpixNet-signers-v1\0x",
        "EpixNet-content-v1\0x",
        r#"{"address":"owner","files":{}}"#,
    ] {
        let e = f
            .invoke("siteSignMessage", json!({"message":statement}))
            .await
            .unwrap_err();
        assert!(e.contains("Use the wrapper"), "{e}");
        let e = f
            .invoke("ecdsaSign", json!({"data":statement}))
            .await
            .unwrap_err();
        assert!(e.contains("does not sign"), "{e}");
    }
    let challenge = r#"{"challenge":"example"}"#;
    let sig = f
        .invoke("siteSignMessage", json!({"message":challenge}))
        .await
        .unwrap();
    assert!(epix_crypt::verify(
        challenge,
        &f.owner,
        sig.as_str().unwrap()
    ));
    f.state.config_set("ui_restrict", json!(true)).await;
    for &name in COMMANDS {
        let e = f.invoke(name, json!({})).await.unwrap_err();
        assert!(e.contains("wrapper authority"), "{e}");
    }
}

#[tokio::test]
async fn owner_changes_and_developer_signs_without_obtaining_ownership() {
    let f = Fixture::new().await;
    let initial = f.invoke("siteSignerList", json!({})).await.unwrap();
    assert_eq!(initial["owner"], f.owner);
    assert_eq!(initial["identity"], f.delegate);
    assert_eq!(initial["can_manage"], true);
    assert_eq!(initial["can_sign"], false);
    assert!(!initial.to_string().contains(&f.key));
    assert!(!initial.to_string().contains(&f.developer_key));
    for bad in [&f.owner, "wrong", &f.delegate.to_ascii_uppercase()] {
        assert!(f
            .invoke(
                "siteSignerChange",
                json!({"signer":bad,"action":"add","revision":initial["revision"]})
            )
            .await
            .is_err());
    }
    let root = f.root();
    let added = f.add().await;
    assert_eq!(added["signers"], json!([f.delegate]));
    assert_eq!(added["can_sign"], true);
    assert!(f.change("add", &added["revision"]).await.is_err());
    assert!(f.change("remove", &initial["revision"]).await.is_err());
    assert_eq!(f.root()["files"], root["files"]);
    assert!(epix_content::verify_signer(&f.root(), &f.owner));
    // Simulate the developer's node, with an active identity but no owner key.
    f.state
        .user
        .write()
        .await
        .set_xite_privatekey(&f.owner, "")
        .unwrap();
    assert!(!f.state.xite_owned(&f.owner).await);
    assert!(f.change("remove", &added["revision"]).await.is_err());
    f.storage
        .write("index.html", b"new from developer")
        .unwrap();
    assert!(f
        .invoke(
            "siteSignerSign",
            json!({"identity":f.owner,"revision":added["revision"]})
        )
        .await
        .is_err());
    let signed = f
        .invoke(
            "siteSignerSign",
            json!({"identity":f.delegate,"revision":added["revision"]}),
        )
        .await
        .unwrap();
    assert_eq!(signed["can_manage"], false);
    let delegated = f.root();
    assert_ne!(delegated["files"], root["files"]);
    assert!(epix_content::verify_signer(&delegated, &f.delegate));
    assert!(!epix_content::verify_signer(&delegated, &f.owner));
    assert!(!f.state.xite_owned(&f.owner).await);
    assert!(f.state.xite_privatekey(&f.owner).await.is_none());
    assert!(f.state.sign_xite(&f.owner, &f.developer_key).await.is_err());
    f.state
        .user
        .write()
        .await
        .set_xite_privatekey(&f.owner, &f.key)
        .unwrap();
    let mut announced = delegated.clone();
    announced["modified"] = json!(now_secs() + 30);
    announced["files"]["index.html"]["size"] = json!(9999);
    epix_content::sign_domain(&mut announced, &f.developer_key, &f.owner).unwrap();
    f.state.pending_updates.lock().unwrap().insert(
        f.owner.clone(),
        PendingUpdate {
            content: announced.clone(),
            bytes: serde_json::to_vec(&announced).unwrap(),
            keys: vec![f.owner.clone()],
            tries: 0,
        },
    );
    let removed = f.change("remove", &signed["revision"]).await.unwrap();
    assert!(f.root()["modified"].as_f64().unwrap() > announced["modified"].as_f64().unwrap());
    assert_eq!(f.root()["files"], delegated["files"]);
    assert!(!f
        .state
        .pending_updates
        .lock()
        .unwrap()
        .contains_key(&f.owner));
    assert_eq!(removed["signers"], json!([]));
    assert_eq!(removed["can_sign"], false);
    assert!(f
        .invoke(
            "siteSignerSign",
            json!({"identity":f.delegate,"revision":removed["revision"]})
        )
        .await
        .is_err());
    assert!(epix_content::verify_signer(&f.root(), &f.owner));
    // A removed developer can re-sign their old list with any timestamp,
    // but cannot replay that authority or fabricate a later revision.
    let revoked = f.storage.read("content.json").unwrap();
    for mode in ["replay", "strip", "forge"] {
        let mut replay = delegated.clone();
        replay["modified"] = json!(now_secs() + 60);
        if mode == "strip" {
            replay.as_object_mut().unwrap().remove(signers::POLICY);
        }
        if mode == "forge" {
            replay[signers::POLICY]["revision"] = json!(3);
        }
        epix_content::sign(&mut replay, &f.developer_key).unwrap();
        let bytes = serde_json::to_vec(&replay).unwrap();
        let mut peer = Xite::new(Address::parse(f.owner.clone()).unwrap(), f.storage.clone());
        assert!(peer.stage_content(&bytes).is_err(), "{mode}");
        assert!(
            peer.prepare_root_archive_update(&bytes, i64::MAX).is_err(),
            "{mode}"
        );
        f.storage.write("content.json", &bytes).unwrap();
        let err = f
            .invoke("sitePublish", json!({"sign":false}))
            .await
            .unwrap_err();
        assert!(err.contains("Sign or revert"), "{mode}: {err}");
        assert!(
            f.invoke("siteSign", json!({"privatekey":"stored"}))
                .await
                .is_err(),
            "{mode}"
        );
        f.storage.write("content.json", &revoked).unwrap();
    }
    // A subsequent owner signature preserves the revocation.
    f.state.sign_xite(&f.owner, &f.key).await.unwrap();
    assert_eq!(f.root()[signers::POLICY]["revision"], 2);
}

#[tokio::test]
async fn detached_wallet_is_bound_to_socket_files_revision_and_key() {
    let f = Fixture::new().await;
    let pubkey = hex::encode(epix_crypt::private_to_compressed_pubkey(&f.developer_key).unwrap());
    let identity = f
        .invoke("siteSignerAddress", json!({"pubkey":pubkey}))
        .await
        .unwrap();
    assert_eq!(identity, f.delegate);
    let initial = f.invoke("siteSignerList", json!({})).await.unwrap();
    assert!(f
        .invoke(
            "siteSignerPrepare",
            json!({"pubkey":pubkey,"revision":initial["revision"]})
        )
        .await
        .is_err());
    let added = f.add().await;
    let params = json!({"revision":added["revision"],"pubkey":pubkey});
    let mut unexpected = params.clone();
    unexpected["payload"] = json!("not a root");
    assert!(f.invoke("siteSignerPrepare", unexpected).await.is_err());
    let prompt = f.invoke("siteSignerPrepare", params.clone()).await.unwrap();
    let payload = prompt["payload"].as_str().unwrap();
    assert!(payload.starts_with(&format!("EpixNet-content-v1\0{}\0", f.owner)));
    let signature = epix_crypt::sign(payload, &f.developer_key).unwrap();
    let submit = json!({"pubkey":pubkey,"signature":signature,"revision":prompt["revision"],"modified":prompt["modified"]});
    let other = WsSession::new_wrapper(f.state.clone(), Some(f.owner.clone()));
    assert!(f
        .registry
        .dispatch(&other, "siteSignerComplete", &submit, WRAPPER_ID_BASE)
        .await
        .is_err());
    let old = f.root();
    f.storage
        .write("index.html", b"changed after review")
        .unwrap();
    let error = f.invoke("siteSignerComplete", submit).await.unwrap_err();
    assert!(error.contains("Files changed"), "{error}");
    assert_eq!(f.root(), old);
    let wallet = |p: &Value, key: &str| {
        let sig = epix_crypt::sign(p["payload"].as_str().unwrap(), key).unwrap();
        json!({"pubkey":pubkey,"signature":sig,"revision":p["revision"],"modified":p["modified"]})
    };
    let wrong = f.invoke("siteSignerPrepare", params.clone()).await.unwrap();
    assert!(f
        .invoke("siteSignerComplete", wallet(&wrong, &f.key))
        .await
        .is_err());
    let again = f.invoke("siteSignerPrepare", params).await.unwrap();
    let valid = wallet(&again, &f.developer_key);
    let updated = f.invoke("siteSignerComplete", valid.clone()).await.unwrap();
    assert_ne!(updated["revision"], added["revision"]);
    assert!(epix_content::verify_signer(&f.root(), &f.delegate));
    assert!(f.invoke("siteSignerComplete", valid).await.is_err());
    let stale = f
        .invoke(
            "siteSignerPrepare",
            json!({"pubkey":pubkey,"revision":updated["revision"]}),
        )
        .await
        .unwrap();
    f.change("remove", &updated["revision"]).await.unwrap();
    assert!(f
        .invoke("siteSignerComplete", wallet(&stale, &f.developer_key))
        .await
        .is_err());
    assert!(epix_content::verify_signer(&f.root(), &f.owner));
}

#[tokio::test]
async fn evx_developer_proposal_requires_matching_edits_and_owner_countersignature() {
    let f = Fixture::new().await;
    let mut root = f.root();
    root["evx"] = json!({"version":1,"programs":{},"jobs":{}});
    f.storage
        .write("content.json", &serde_json::to_vec(&root).unwrap())
        .unwrap();
    f.state.sign_xite(&f.owner, &f.key).await.unwrap();
    let state = f.add().await;
    assert_eq!(state["owner_required"], true);
    let base = f.root();
    let revision = &state["revision"];
    f.state
        .user
        .write()
        .await
        .set_xite_privatekey(&f.owner, "")
        .unwrap();
    f.storage.write("index.html", b"reviewed").unwrap();
    let result = f
        .invoke(
            "siteSignerSign",
            json!({"identity":f.delegate,"revision":revision}),
        )
        .await
        .unwrap();
    assert_eq!(f.root(), base);
    let proposal = result["proposal"].as_str().unwrap();
    assert!(proposal.len() < 4096);
    let import = json!({"revision":revision,"proposal":proposal});
    assert!(f.invoke("siteSignerReview", import.clone()).await.is_err());
    // The independent wallet path yields a detached proposal as well.
    let pubkey = hex::encode(epix_crypt::private_to_compressed_pubkey(&f.developer_key).unwrap());
    let prepared = f
        .invoke(
            "siteSignerPrepare",
            json!({"revision":revision,"pubkey":pubkey}),
        )
        .await
        .unwrap();
    let signature =
        epix_crypt::sign(prepared["payload"].as_str().unwrap(), &f.developer_key).unwrap();
    let via_wallet = f
        .invoke(
            "siteSignerComplete",
            json!({"revision":revision,"pubkey":pubkey,
        "modified":prepared["modified"],"signature":signature}),
        )
        .await
        .unwrap();
    assert!(via_wallet["proposal"].is_string());
    assert_eq!(f.root(), base);
    // Even a correctly signed developer root is not sufficient for EVX.
    for drop_evx in [false, true] {
        let mut edited = base.clone();
        if drop_evx {
            edited.as_object_mut().unwrap().remove("evx");
        }
        epix_content::sign_domain(&mut edited, &f.developer_key, &f.owner).unwrap();
        let mut peer = Xite::new(Address::parse(f.owner.clone()).unwrap(), f.storage.clone());
        assert!(peer
            .stage_content(&serde_json::to_vec(&edited).unwrap())
            .is_err());
    }
    f.state
        .user
        .write()
        .await
        .set_xite_privatekey(&f.owner, &f.key)
        .unwrap();
    f.storage.write("index.html", b"first").unwrap();
    assert!(f.invoke("siteSignerReview", import.clone()).await.is_err());
    f.storage.write("index.html", b"reviewed").unwrap();
    let review = f.invoke("siteSignerReview", import.clone()).await.unwrap();
    assert_eq!(review["identity"], f.delegate);
    assert_eq!(review["changes"], json!(["index.html"]));
    let approval = json!({"revision":revision,"proposal":proposal,"digest":review["digest"]});
    let independent = WsSession::new_wrapper(f.state.clone(), Some(f.owner.clone()));
    assert!(f
        .registry
        .dispatch(
            &independent,
            "siteSignerApprove",
            &approval,
            WRAPPER_ID_BASE
        )
        .await
        .is_err());
    f.storage.write("index.html", b"late edits").unwrap();
    assert!(f
        .invoke("siteSignerApprove", approval.clone())
        .await
        .is_err());
    assert_eq!(f.root(), base);
    f.storage.write("index.html", b"reviewed").unwrap();
    f.invoke("siteSignerReview", import.clone()).await.unwrap();
    let applied = f.invoke("siteSignerApprove", approval).await.unwrap();
    assert_ne!(applied["revision"], *revision);
    let current = f.root();
    assert_eq!(current["evx"], base["evx"]);
    assert_eq!(current["signers"], base["signers"]);
    assert!(epix_content::verify_signer(&current, &f.owner));
    assert!(epix_content::verify_signer(&current, &f.delegate));
    assert!(f
        .invoke(
            "siteSignerReview",
            json!({"revision":applied["revision"],"proposal":proposal})
        )
        .await
        .is_err());
    // Ordinary owner edits can still be signed after delegating.
    let mut edit = current;
    edit["title"] = json!("Edited by owner");
    f.storage
        .write("content.json", &serde_json::to_vec(&edit).unwrap())
        .unwrap();
    f.state.sign_xite(&f.owner, &f.key).await.unwrap();
    assert_eq!(f.root()["title"], "Edited by owner");
    assert!(epix_content::verify_signer(&f.root(), &f.owner));
    assert_eq!(f.root()[signers::POLICY], base[signers::POLICY]);
}
