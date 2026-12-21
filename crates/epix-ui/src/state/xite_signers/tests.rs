use super::{domain, Request, COMMANDS};
use crate::command::{CommandRegistry, WsSession, WRAPPER_ID_BASE};
use crate::state::{now_secs, AppState, PendingUpdate, XiteEntry};
use epix_content::signers;
use epix_core::Address;
use epix_xite::{Xite, XiteStorage};
use serde_json::{json, Value};
use std::sync::Arc;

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
    async fn with_evx() -> Self {
        let f = Self::new().await;
        let mut root = f.root();
        root["evx"] = json!({"version":1,"programs":{},"jobs":{}});
        f.storage
            .write("content.json", &serde_json::to_vec(&root).unwrap())
            .unwrap();
        f.state.sign_xite(&f.owner, &f.key).await.unwrap();
        // The owner signed the fixture, but the developer starts unowned.
        f.state.set_owned_checked(&f.owner, false).await.unwrap();
        f
    }
    fn root(&self) -> Value {
        serde_json::from_slice(&self.storage.read("content.json").unwrap()).unwrap()
    }
    async fn is_publisher(&self, signed: &Value) -> bool {
        let xites = self.state.xites.read().await;
        let active = xites.get(&self.owner).unwrap().content.as_ref();
        signers::verifies_publisher(&self.owner, signed, active)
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
async fn signer_list_preserves_wire_format_and_rejects_unexpected_fields() {
    let f = Fixture::new().await;
    let list = f.invoke("siteSignerList", json!({})).await.unwrap();
    for params in [Value::Null, json!([])] {
        assert_eq!(f.invoke("siteSignerList", params).await.unwrap(), list);
    }
    let error = f
        .invoke("siteSignerList", json!({"extra": true}))
        .await
        .unwrap_err();
    assert!(error.contains("Invalid xite signer parameters"), "{error}");
    assert!(serde_json::from_value::<Request>(json!({"List": {}})).is_err());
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
        "2:epix1developer,epix1owner",
        "10:epix1developer,epix1owner",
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
    exercise_local_signer(Fixture::new().await).await;
}

#[tokio::test]
async fn evx_developer_signs_directly_and_owner_can_revoke_over_pending_changes() {
    exercise_local_signer(Fixture::with_evx().await).await;
}

async fn exercise_local_signer(f: Fixture) {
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
    assert_ne!(signed["revision"], added["revision"]);
    let delegated = f.root();
    assert_eq!(delegated.get("evx"), root.get("evx"));
    assert_eq!(delegated["signers"], json!([f.delegate]));
    assert!(f.is_publisher(&delegated).await);
    assert_ne!(delegated["files"], root["files"]);
    assert!(epix_content::verify_signer(&delegated, &f.delegate));
    let sig = delegated["signs"][&f.delegate].as_str().unwrap();
    assert!(epix_crypt::verify_keccak(
        &domain(&f.owner, &delegated),
        &f.delegate,
        sig
    ));
    assert!(!epix_crypt::verify(
        &domain(&f.owner, &delegated),
        &f.delegate,
        sig
    ));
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
    assert!(!f.is_publisher(&delegated).await);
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
    // Ordinary owner edits are still signable and preserve the revocation.
    let mut edit = f.root();
    edit["title"] = json!("Edited by owner");
    f.storage
        .write("content.json", &serde_json::to_vec(&edit).unwrap())
        .unwrap();
    f.state.sign_xite(&f.owner, &f.key).await.unwrap();
    assert_eq!(f.root()["title"], "Edited by owner");
    assert!(epix_content::verify_signer(&f.root(), &f.owner));
    assert_eq!(f.root()[signers::POLICY]["revision"], 2);
}

#[tokio::test]
async fn detached_wallet_is_bound_to_socket_files_revision_and_key() {
    exercise_wallet_signer(Fixture::new().await).await;
}

#[tokio::test]
async fn evx_wallet_signs_directly_and_revocation_cancels_an_open_prompt() {
    exercise_wallet_signer(Fixture::with_evx().await).await;
}

fn wallet_account(address: &str) -> String {
    format!(
        "0x{}",
        hex::encode(epix_crypt::address_to_hash160(address).unwrap())
    )
}

fn wallet_hex(signature: &str) -> String {
    use base64::Engine as _;
    let mut bytes = base64::engine::general_purpose::STANDARD
        .decode(signature)
        .unwrap();
    bytes.rotate_left(1);
    format!("0x{}", hex::encode(bytes))
}

fn personal_signature(payload: &str, key: &str) -> String {
    let envelope = format!("\x19Ethereum Signed Message:\n{}{payload}", payload.len());
    wallet_hex(&epix_crypt::sign_keccak(&envelope, key).unwrap())
}

async fn exercise_wallet_signer(f: Fixture) {
    let account = wallet_account(&f.delegate);
    let identity = f
        .invoke("siteSignerAddress", json!({"account":account}))
        .await
        .unwrap();
    assert_eq!(identity, f.delegate);
    let initial = f.invoke("siteSignerList", json!({})).await.unwrap();
    assert!(f
        .invoke(
            "siteSignerPrepare",
            json!({"account":account,"revision":initial["revision"]})
        )
        .await
        .is_err());
    let added = f.add().await;
    f.state
        .user
        .write()
        .await
        .set_xite_privatekey(&f.owner, "")
        .unwrap();
    let params = json!({"revision":added["revision"],"account":account});
    let mut unexpected = params.clone();
    unexpected["payload"] = json!("not a root");
    assert!(f.invoke("siteSignerPrepare", unexpected).await.is_err());
    let prompt = f.invoke("siteSignerPrepare", params.clone()).await.unwrap();
    let payload = prompt["payload"].as_str().unwrap();
    assert!(payload.starts_with(&format!(
        "EpixNet Xite update v1\nXite: {}\nSigner: {}\nSHA-256: ",
        f.owner, f.delegate
    )));
    assert!(!payload.contains('\0'));
    let signature = personal_signature(payload, &f.developer_key);
    let submit = json!({"account":account,"signature":signature,"revision":prompt["revision"],"modified":prompt["modified"]});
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
        let sig = personal_signature(p["payload"].as_str().unwrap(), key);
        json!({"account":account,"signature":sig,"revision":p["revision"],"modified":p["modified"]})
    };
    let wrong = f.invoke("siteSignerPrepare", params.clone()).await.unwrap();
    assert!(f
        .invoke("siteSignerComplete", wallet(&wrong, &f.key))
        .await
        .is_err());
    // A fresh prompt only accepts personal_sign over the exact approval.
    for kind in [
        "classic",
        "raw_keccak",
        "changed_domain",
        "wrong_digest",
        "bad_header",
        "malformed",
    ] {
        let prompt = f.invoke("siteSignerPrepare", params.clone()).await.unwrap();
        let payload = prompt["payload"].as_str().unwrap();
        let mut submission = wallet(&prompt, &f.developer_key);
        let invalid = match kind {
            "classic" => wallet_hex(&epix_crypt::sign(payload, &f.developer_key).unwrap()),
            "raw_keccak" => {
                wallet_hex(&epix_crypt::sign_keccak(payload, &f.developer_key).unwrap())
            }
            "changed_domain" => personal_signature(&payload.replace("v1", "v2"), &f.developer_key),
            "wrong_digest" => personal_signature(&format!("{payload}0"), &f.developer_key),
            "bad_header" => format!("{}1f", &submission["signature"].as_str().unwrap()[..130]),
            _ => "!".repeat(132),
        };
        submission["signature"] = json!(invalid);
        assert!(
            f.invoke("siteSignerComplete", submission).await.is_err(),
            "{kind}"
        );
        assert_eq!(f.root(), old);
    }
    let again = f.invoke("siteSignerPrepare", params).await.unwrap();
    let valid = wallet(&again, &f.developer_key);
    let updated = f.invoke("siteSignerComplete", valid.clone()).await.unwrap();
    assert_ne!(updated["revision"], added["revision"]);
    let current = f.root();
    assert_eq!(current.get("evx"), old.get("evx"));
    assert_eq!(current[signers::POLICY], old[signers::POLICY]);
    assert!(f.is_publisher(&current).await);
    assert_ne!(current["files"], old["files"]);
    assert!(epix_content::verify_signer(&current, &f.delegate));
    let sig = epix_crypt::normalize_wallet_signature(valid["signature"].as_str().unwrap()).unwrap();
    assert_eq!(current["signs"][&f.delegate], sig);
    let signed = domain(&f.owner, &current);
    assert_eq!(
        epix_content::wallet_root_message(&signed, &f.delegate).unwrap(),
        again["payload"].as_str().unwrap()
    );
    assert!(epix_content::verify_wallet_root(&signed, &f.delegate, &sig));
    assert!(!epix_content::verify_signer(&current, &f.owner));
    assert!(!f.state.xite_owned(&f.owner).await);
    assert!(f.invoke("siteSignerComplete", valid).await.is_err());
    let stale = f
        .invoke(
            "siteSignerPrepare",
            json!({"account":account,"revision":updated["revision"]}),
        )
        .await
        .unwrap();
    f.state
        .user
        .write()
        .await
        .set_xite_privatekey(&f.owner, &f.key)
        .unwrap();
    let revoked = f.change("remove", &updated["revision"]).await.unwrap();
    assert!(!f.is_publisher(&current).await);
    assert!(f
        .invoke(
            "siteSignerPrepare",
            json!({"account":account,"revision":revoked["revision"]})
        )
        .await
        .is_err());
    assert!(f
        .invoke("siteSignerComplete", wallet(&stale, &f.developer_key))
        .await
        .is_err());
    assert!(epix_content::verify_signer(&f.root(), &f.owner));
}

#[tokio::test]
async fn legacy_evx_delegation_requires_explicit_reauthorization_before_signing() {
    let f = Fixture::with_evx().await;
    let mut root = f.root();
    root["signers"] = json!([f.delegate]);
    root["signers_sign"] =
        json!(epix_crypt::sign(&format!("1:{},{}", f.delegate, f.owner), &f.key).unwrap());
    f.storage
        .write("content.json", &serde_json::to_vec(&root).unwrap())
        .unwrap();
    f.state.sign_xite(&f.owner, &f.key).await.unwrap();
    let listed = f.invoke("siteSignerList", json!({})).await.unwrap();
    assert_eq!(listed["signers"], json!([f.delegate]));
    assert_eq!(listed["can_sign"], false);
    assert_eq!(listed["legacy_evx"], true);
    let account = wallet_account(&f.delegate);
    for (command, params) in [
        (
            "siteSignerSign",
            json!({"identity":f.delegate,"revision":listed["revision"]}),
        ),
        (
            "siteSignerPrepare",
            json!({"account":account,"revision":listed["revision"]}),
        ),
    ] {
        assert!(f
            .invoke(command, params)
            .await
            .unwrap_err()
            .contains("remove and re-add"));
    }
    let cleared = f.change("remove", &listed["revision"]).await.unwrap();
    assert_eq!(cleared["legacy_evx"], false);
    let updated = f.add().await;
    assert_eq!(updated["legacy_evx"], false);
    assert_eq!(updated["can_sign"], true);
}

#[tokio::test]
async fn epix_wallet_owner_signs_without_installing_a_key_and_verifies_only_bound_roots() {
    let f = Fixture::new().await;
    f.state
        .user
        .write()
        .await
        .set_xite_privatekey(&f.owner, "")
        .unwrap();
    let account = wallet_account(&f.owner);
    let initial = f.invoke("siteSignerList", json!({})).await.unwrap();
    let prompt = f
        .invoke(
            "siteSignerPrepare",
            json!({"account":account,"revision":initial["revision"]}),
        )
        .await
        .unwrap();
    let payload = prompt["payload"].as_str().unwrap();
    let signature = personal_signature(payload, &f.key);
    let updated = f
        .invoke(
            "siteSignerComplete",
            json!({"account":account,"revision":prompt["revision"],
         "modified":prompt["modified"],"signature":signature}),
        )
        .await
        .unwrap();
    assert_eq!(updated["can_manage"], false);
    assert!(f.state.xite_privatekey(&f.owner).await.is_none());
    let root = f.root();
    let signed = domain(&f.owner, &root);
    let canonical = epix_crypt::normalize_wallet_signature(&signature).unwrap();
    assert_eq!(root["signs"][&f.owner], canonical);
    assert_eq!(
        epix_content::wallet_root_message(&signed, &f.owner).unwrap(),
        payload
    );
    assert!(epix_content::verify_signer(&root, &f.owner));
    assert!(f.is_publisher(&root).await);
    assert_eq!(
        f.invoke("ecdsaVerify", json!([signed, f.owner, canonical]))
            .await
            .unwrap(),
        true
    );

    let data = epix_content::signed_data(&root);
    for invalid in [
        payload.to_owned(),
        signed.replace("v1", "v2"),
        "arbitrary message".to_owned(),
        data.clone(),
        epix_content::domain_signed_data(&f.delegate, &data),
        epix_content::domain_signed_data(&f.owner, "not a root"),
        epix_content::domain_signed_data(&f.owner, &format!(" {data}")),
        epix_content::domain_signed_data(&f.owner, &epix_content::dumps_sorted(&root)),
    ] {
        let sig = personal_signature(&invalid, &f.key);
        for alternate in [
            canonical.clone(),
            epix_crypt::sign_keccak(&invalid, &f.key).unwrap(),
            epix_crypt::normalize_wallet_signature(&sig).unwrap(),
        ] {
            assert_eq!(
                f.invoke("ecdsaVerify", json!([invalid, f.owner, alternate]))
                    .await
                    .unwrap(),
                false
            );
        }
    }
    let old = epix_crypt::sign("ordinary challenge", &f.key).unwrap();
    assert_eq!(
        f.invoke("ecdsaVerify", json!(["ordinary challenge", f.owner, old]))
            .await
            .unwrap(),
        true
    );
}

impl Fixture {
    async fn threshold(&self, active: &Value, required: u64) -> Result<Value, String> {
        self.invoke(
            "siteSignerChange",
            json!({"action":"threshold","required":required,"revision":active["revision"]}),
        )
        .await
    }

    async fn sign_update(&self, active: &Value, signer: &str) -> Result<Value, String> {
        self.invoke("siteSignerSign",json!({"identity":signer,"revision":active["revision"],"bundle":active["pending"]["bundle"]})).await
    }

    async fn review(&self, active: &Value, bundle: &Value) -> Result<Value, String> {
        self.invoke(
            "siteSignerReview",
            json!({"revision":active["revision"],"bundle":bundle}),
        )
        .await
    }

    async fn sign_wallet(&self, active: &Value, address: &str, key: &str) -> Result<Value, String> {
        let account = wallet_account(address);
        let prompt = self.invoke("siteSignerPrepare",json!({
            "account":account,"revision":active["revision"],"bundle":active["pending"]["bundle"]
        })).await?;
        let signature = personal_signature(prompt["payload"].as_str().unwrap(), key);
        self.invoke("siteSignerComplete",json!({
            "account":account,"revision":active["revision"],"modified":prompt["modified"],"signature":signature
        })).await
    }
}

#[tokio::test]
async fn threshold_changes_require_real_approvals_and_never_absorb_edits() {
    let f = Fixture::with_evx().await;
    let initial = f.add().await;
    let original = f.root();
    for invalid in [0, 3, u64::MAX] {
        assert!(f.threshold(&initial, invalid).await.is_err());
    }
    f.storage.write("index.html", b"pending").unwrap();
    assert!(f
        .threshold(&initial, 2)
        .await
        .unwrap_err()
        .contains("missing or changed"));
    assert_eq!(f.root(), original);
    f.storage.write("index.html", b"first").unwrap();
    f.storage.write("unpublished.txt", b"pending").unwrap();
    let change = f.threshold(&initial, 2).await.unwrap();
    assert_eq!(change["revision"], initial["revision"]);
    assert_eq!(change["pending"]["approved"], json!([f.owner]));
    assert_eq!(change["pending"]["signs_required"], 2);
    assert_eq!(f.root(), original);
    let bundle = &change["pending"]["bundle"];
    let mut tampered: Value = serde_json::from_str(bundle.as_str().unwrap()).unwrap();
    tampered["policy"]["signs_required"] = json!(1);
    assert!(f
        .review(&initial, &json!(tampered.to_string()))
        .await
        .is_err());
    tampered["policy"]["signs_required"] = json!(2);
    tampered["policy"]["title"] = json!("unreviewed");
    assert!(f
        .review(&initial, &json!(tampered.to_string()))
        .await
        .is_err());
    let reviewed = f.review(&initial, bundle).await.unwrap();
    assert_eq!(reviewed["pending"], change["pending"]);
    assert!(f.sign_wallet(&reviewed, &f.owner, &f.key).await.is_err());
    f.storage.write("index.html", b"other edit").unwrap();
    assert!(f
        .sign_wallet(&reviewed, &f.delegate, &f.developer_key)
        .await
        .is_err());
    assert_eq!(f.root(), original);
    f.storage.write("index.html", b"first").unwrap();
    let updated = f
        .sign_wallet(&reviewed, &f.delegate, &f.developer_key)
        .await
        .unwrap();
    assert_eq!(updated["signs_required"], 2);
    assert_eq!(f.root()["files"], original["files"]);
    assert!(f.is_publisher(&f.root()).await);
    assert!(f.review(&updated, bundle).await.is_err());
    assert!(f.change("remove", &updated["revision"]).await.is_err());

    // The owner manages policy independently. Lowering it explicitly still
    // signs only the last committed files and invalidates outstanding approvals.
    let draft = f.sign_update(&updated, &f.delegate).await.unwrap();
    let lowered = f.threshold(&updated, 1).await.unwrap();
    assert_eq!(lowered["signs_required"], 1);
    assert_eq!(f.root()["files"], original["files"]);
    assert!(f.sign_update(&draft, &f.owner).await.is_err());
}

#[tokio::test]
async fn separate_signers_must_approve_the_same_files_and_revision() {
    let f = Fixture::new().await;
    let initial = f.add().await;
    let requested = f.threshold(&initial, 2).await.unwrap();
    let active = f.sign_update(&requested, &f.delegate).await.unwrap();
    let original = f.root();
    f.storage.write("index.html", b"second").unwrap();
    let first = f.sign_update(&active, &f.owner).await.unwrap();
    assert_eq!(first["pending"]["approved"], json!([f.owner]));
    assert_eq!(f.root(), original);
    assert!(f.sign_update(&first, &f.owner).await.is_err());
    let bundle = &first["pending"]["bundle"];
    let mut forged: Value = serde_json::from_str(bundle.as_str().unwrap()).unwrap();
    forged["signatures"][&f.delegate] = forged["signatures"][&f.owner].take();
    assert!(f.review(&active, &json!(forged.to_string())).await.is_err());
    let verified = f.review(&active, bundle).await.unwrap();
    f.storage.write("index.html", b"unexpected edit").unwrap();
    assert!(f.sign_update(&verified, &f.delegate).await.is_err());
    assert!(f.review(&active, bundle).await.is_err());
    assert_eq!(f.root(), original);
    f.storage.write("index.html", b"second").unwrap();
    let complete = f.sign_update(&first, &f.delegate).await.unwrap();
    assert_ne!(complete["revision"], active["revision"]);
    assert!(complete.get("pending").is_none());
    let signed = f.root();
    assert_ne!(signed["files"], original["files"]);
    assert!(epix_content::verify_signer(&signed, &f.owner));
    assert!(epix_content::verify_signer(&signed, &f.delegate));
    assert!(f.sign_update(&first, &f.delegate).await.is_err());
}

#[tokio::test]
async fn three_signers_can_pass_two_approvals_and_publish_once() {
    let f = Fixture::new().await;
    let initial = f.add().await;
    let third_key = epix_crypt::new_private_key();
    let third = epix_crypt::privatekey_to_address(&third_key).unwrap();
    let setup = f
        .invoke(
            "siteSignerChange",
            json!({"revision":initial["revision"],"action":"add","signer":third}),
        )
        .await
        .unwrap();
    let original = f.root();
    let owner = f.threshold(&setup, 3).await.unwrap();
    let pair = f.sign_wallet(&owner, &third, &third_key).await.unwrap();
    assert_eq!(pair["pending"]["approved"].as_array().unwrap().len(), 2);
    assert_eq!(f.root(), original);
    let active = f.sign_update(&pair, &f.delegate).await.unwrap();
    assert_eq!(active["signs_required"], 3);
    assert_eq!(f.root()["signs"].as_object().unwrap().len(), 3);
    let lower = f.threshold(&active, 2).await.unwrap();
    let two = f.sign_update(&lower, &f.delegate).await.unwrap();
    let first = f.sign_wallet(&two, &third, &third_key).await.unwrap();
    let published = f.sign_update(&first, &f.delegate).await.unwrap();
    assert_eq!(published["signs_required"], 2);
    assert!(f.root()["signs"].get(&f.owner).is_none());
    assert!(f.is_publisher(&f.root()).await);
}

#[tokio::test]
async fn first_delegate_can_join_without_ever_getting_sole_signing_power() {
    let f = Fixture::new().await;
    let prior = f.root();
    let current = f.invoke("siteSignerList", json!({})).await.unwrap();
    let pending = f
        .invoke(
            "siteSignerChange",
            json!({
                "revision":current["revision"], "action":"add", "signer":f.delegate, "required":2
            }),
        )
        .await
        .unwrap();
    assert_eq!(f.root(), prior);
    assert!(!pending["can_sign"].as_bool().unwrap());
    assert!(f.sign_update(&current, &f.delegate).await.is_err());
    let review = f
        .review(&current, &pending["pending"]["bundle"])
        .await
        .unwrap();
    let committed = f.sign_update(&review, &f.delegate).await.unwrap();
    assert_eq!(committed["signs_required"], 2);
    assert_eq!(f.root()[signers::POLICY]["revision"], 1);
    assert_eq!(f.root()["signs"].as_object().unwrap().len(), 2);
}

#[tokio::test]
async fn native_publisher_is_mandatory_when_a_delegate_approves_first() {
    let mut f = Fixture::new().await;
    (f.owner, f.key) = f.state.create_xite().await.unwrap();
    f.state.identity_select(&f.owner, Some(&f.delegate)).await.unwrap();
    f.storage = XiteStorage::new(f.state.xite_dir(&f.owner).unwrap());
    f.conn = WsSession::new_wrapper(f.state.clone(), Some(f.owner.clone()));
    let list = f.add().await;
    let before = f.root();
    assert_eq!(before["epix_publisher"]["v"], 2);
    f.storage.write("index.html", b"a native update").unwrap();
    let partial = f.sign_update(&list, &f.delegate).await.unwrap();
    assert_eq!(partial["pending"]["approved"], json!([f.delegate]));
    assert_eq!(f.root(), before);
    f.sign_update(&partial, &f.owner).await.unwrap();
    let updated = f.root();
    assert_ne!(updated["files"], before["files"]);
    assert_eq!(updated["epix_publisher"], before["epix_publisher"]);
    assert!(epix_content::verify_signer(&updated, &f.owner));
    assert!(epix_content::verify_signer(&updated, &f.delegate));
}

#[tokio::test]
async fn native_directory_grants_coexist_with_epix_wallet_root_approvals() {
    let mut f = Fixture::new().await;
    (f.owner, f.key) = f.state.create_xite().await.unwrap();
    f.storage = XiteStorage::new(f.state.xite_dir(&f.owner).unwrap());
    f.conn = WsSession::new_wrapper(f.state.clone(), Some(f.owner.clone()));
    let keys = f.invoke("siteDirectoryList", json!({})).await.unwrap();
    let grant = f
        .invoke(
            "siteDirectoryChange",
            json!({"action":"grant","directory":"web",
                "public_key":keys["public_key"],"revision":keys["revision"]}),
        )
        .await
        .unwrap();
    let before = f.root();
    let list = f.add().await;
    let partial = f.threshold(&list, 2).await.unwrap();
    let required = f
        .sign_wallet(&partial, &f.delegate, &f.developer_key)
        .await
        .unwrap();
    assert_eq!(required["signs_required"], 2);
    let active = f.invoke("siteDirectoryList", json!({})).await.unwrap();
    assert_ne!(grant["revision"], active["revision"]);
    assert_eq!(active["can_manage"], false);
    assert_eq!(active["directories"][0]["can_sign"], true);
    assert!(f
        .invoke(
            "siteDirectoryChange",
            json!({"action":"revoke","directory":"web",
                "fingerprint":keys["fingerprint"],"revision":active["revision"]}),
        )
        .await
        .is_err());
    f.storage.write("index.html", b"wallet co-approved").unwrap();
    let wallet = f
        .sign_wallet(&required, &f.delegate, &f.developer_key)
        .await
        .unwrap();
    assert_eq!(wallet["pending"]["approved"], json!([f.delegate]));
    assert_eq!(f.root()["files"], before["files"]);
    f.sign_update(&wallet, &f.owner).await.unwrap();
    let signed = f.root();
    assert_eq!(signed["includes"], before["includes"]);
    assert_ne!(signed["files"], before["files"]);
    assert!(epix_content::verify_signer(&signed, &f.owner));
    assert!(epix_content::verify_signer(&signed, &f.delegate));
    let updated = f.invoke("siteDirectoryList", json!({})).await.unwrap();
    f.storage.write("web/demo.html", b"directory edition").unwrap();
    f.invoke(
        "siteDirectorySign",
        json!({"directory":"web","revision":updated["revision"]}),
    )
    .await
    .unwrap();
    assert_eq!(f.root(), signed);
}
