use super::{AppState, POLICY};
use crate::command::{CommandRegistry, WsSession, WRAPPER_ID_BASE};
use crate::state::{InboundUpdate, XiteEntry};
use epix_core::Address;
use epix_xite::{Xite, XiteStorage};
use serde_json::{json, Value};
use std::sync::Arc;

const CHILD: &str = "web/content.json";
const FILE: &str = "web/nested/index.html";
const ROOT: &str = "content.json";

struct Profile {
    _dir: tempfile::TempDir,
    state: Arc<AppState>,
    address: String,
    storage: XiteStorage,
}

impl Profile {
    async fn new(owner: Option<&Self>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("directory-publishing-test", dir.path());
        let address = match owner {
            None => state.create_xite().await.unwrap().0,
            Some(site) => site.address.clone(),
        };
        let storage = XiteStorage::new(state.xite_dir(&address).unwrap());
        if let Some(site) = owner {
            let root = site.json(ROOT);
            for name in root["files"]
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .chain([ROOT])
            {
                storage.write(name, &site.bytes(name)).unwrap();
            }
            state
                .add_xite(
                    &address,
                    XiteEntry {
                        storage: storage.clone(),
                        content: Some(root),
                    },
                )
                .await;
        }
        Self {
            _dir: dir,
            state,
            address,
            storage,
        }
    }

    async fn invoke(&self, name: &str, params: Value) -> Result<Value, String> {
        let session = WsSession::new_wrapper(self.state.clone(), Some(self.address.clone()));
        CommandRegistry::with_defaults()
            .dispatch(&session, name, &params, WRAPPER_ID_BASE + 1)
            .await
    }

    async fn list(&self) -> Value {
        self.invoke("siteDirectoryList", json!({})).await.unwrap()
    }
    fn bytes(&self, name: &str) -> Vec<u8> {
        self.storage.read(name).unwrap()
    }
    fn json(&self, name: &str) -> Value {
        serde_json::from_slice(&self.bytes(name)).unwrap()
    }

    async fn send_to(&self, receiver: &Self, name: &str) -> Result<InboundUpdate, String> {
        receiver
            .state
            .apply_inbound_update(
                &self.address,
                name,
                Some(self.bytes(name)),
                None,
                None,
                None,
                Default::default(),
                Vec::new(),
            )
            .await
    }
    async fn grant(&self, directory: &str, key: &Value) -> Result<Value, String> {
        let active = self.list().await;
        self.invoke(
            "siteDirectoryChange",
            json!({"action":"grant","directory":directory,
            "public_key":key,"revision":active["revision"]}),
        )
        .await
    }
    async fn revoke(&self, id: &Value) -> Value {
        let active = self.list().await;
        self.invoke(
            "siteDirectoryChange",
            json!({"action":"revoke","directory":"web",
            "fingerprint":id,"revision":active["revision"]}),
        )
        .await
        .unwrap()
    }
    async fn sign(&self, directory: &str, list: &Value, as_owner: bool) -> Result<Value, String> {
        self.invoke(
            "siteDirectorySign",
            json!({"directory":directory,"revision":list["revision"],"as_owner":as_owner}),
        )
        .await
    }
}

#[tokio::test]
async fn independent_profiles_publish_receive_revoke_and_recover() {
    let owner = Profile::new(None).await;
    let developer = Profile::new(Some(&owner)).await;
    let before = developer.list().await;
    assert_eq!(before["can_manage"], false);
    let id = &before["fingerprint"];
    let key = &before["public_key"];
    assert_eq!(
        owner
            .invoke("siteDirectoryFingerprint", json!({"public_key":key}))
            .await
            .unwrap(),
        *id
    );
    assert!(developer.grant("web", key).await.is_err());
    assert!(developer.sign("web", &before, false).await.is_err());
    let allowed = owner.grant("web", key).await.unwrap();
    assert_eq!(allowed["directories"][0]["can_sign"], false);
    assert_eq!(
        owner.send_to(&developer, ROOT).await.unwrap(),
        InboundUpdate::Applied
    );
    let active = developer.list().await;
    assert_eq!(active["directories"][0]["can_sign"], true);
    assert!(developer.sign("web", &before, false).await.is_err());
    assert!(developer.sign("web", &active, true).await.is_err());
    for path in ["", "web/nested", "other", "../web"] {
        assert!(developer.sign(path, &active, false).await.is_err());
    }
    // Start with the owner edition so the child timestamp advances.
    developer.storage.write(CHILD, &owner.bytes(CHILD)).unwrap();
    developer.storage.write(FILE, b"developer edition").unwrap();
    let signed_root = developer.bytes(ROOT);
    assert_eq!(developer.sign("web", &active, false).await.unwrap(), "ok");
    assert_eq!(signed_root, developer.bytes(ROOT));
    let proof = developer.bytes(CHILD);
    assert!(developer.json(CHILD)["signs"][id.as_str().unwrap()]
        .as_str()
        .unwrap()
        .starts_with("ml-dsa-65-v1:"));
    assert!(developer
        .state
        .xite_privatekey(&owner.address)
        .await
        .is_none());
    // The peer already fetched the required file. The inbound handler still
    // verifies and promotes the manifest using the owner's active root.
    owner.storage.write(FILE, &developer.bytes(FILE)).unwrap();
    assert_eq!(
        developer.send_to(&owner, CHILD).await.unwrap(),
        InboundUpdate::Applied
    );
    assert_eq!(proof, owner.bytes(CHILD));
    let revoked = owner.revoke(id).await;
    assert_eq!(revoked["directories"][0]["delegates"], json!([]));
    assert_eq!(owner.json(ROOT)["includes"][CHILD]["hybrid_owner"], true);
    // An offline developer can still sign their old copy. The current peer
    // rejects it, and the developer also refuses once the new root arrives.
    developer.sign("web", &active, false).await.unwrap();
    assert!(developer.send_to(&owner, CHILD).await.is_err());
    assert_eq!(
        owner.send_to(&developer, ROOT).await.unwrap(),
        InboundUpdate::Applied
    );
    assert!(developer
        .sign("web", &developer.list().await, false)
        .await
        .is_err());
    let retry = developer
        .invoke("sitePublish", json!({"inner_path":CHILD,"sign":false}))
        .await
        .unwrap_err();
    assert!(
        retry.contains("unverified content cannot publish"),
        "{retry}"
    );
    assert!(super::verify_publication(&developer.json(ROOT), CHILD, &proof).is_err());
    owner.sign("web", &revoked, true).await.unwrap();
    assert!(epix_content::verify_signer(
        &owner.json(CHILD),
        &owner.address
    ));
    owner.grant("web", key).await.unwrap();
    let view = Xite::new(
        Address::parse(owner.address.clone()).unwrap(),
        owner.storage.clone(),
    );
    assert!(view
        .verify_child_content(CHILD, &proof, &Default::default())
        .is_err());
}

#[tokio::test]
async fn first_grant_preserves_signed_files_and_clones_drop_access() {
    let owner = Profile::new(None).await;
    owner.storage.write(FILE, b"published").unwrap();
    owner
        .storage
        .write("website/keep.txt", b"another directory")
        .unwrap();
    let key = owner.state.xite_privatekey(&owner.address).await.unwrap();
    owner.state.sign_xite(&owner.address, &key).await.unwrap();
    let before = owner.json(ROOT);
    owner
        .storage
        .write("web/draft.txt", b"unpublished")
        .unwrap();
    let developer = Profile::new(Some(&owner)).await;
    let identity = developer.list().await;
    owner.grant("web", &identity["public_key"]).await.unwrap();
    let root = owner.json(ROOT);
    assert_eq!(
        root["files"]["website/keep.txt"]["sha512"],
        before["files"]["website/keep.txt"]["sha512"]
    );
    assert!(root["files"].get(FILE).is_none());
    let child = owner.json(CHILD);
    assert_eq!(
        child["files"]["nested/index.html"]["sha512"],
        before["files"][FILE]["sha512"]
    );
    assert!(child["files"].get("draft.txt").is_none());
    assert!(epix_content::verify_signer(&child, &owner.address));
    let clone = owner
        .state
        .clone_xite(&owner.address, "", None)
        .await
        .unwrap();
    let cloned = owner.state.content(&clone).await.unwrap();
    assert!(cloned["includes"][CHILD].get(POLICY).is_none());
    assert_eq!(cloned["includes"][CHILD]["hybrid_owner"], true);
}

#[tokio::test]
async fn grants_are_validated_independent_and_bound_to_the_reviewed_root() {
    let owner = Profile::new(None).await;
    let initial = owner.list().await;
    let own = &initial["public_key"];
    let developer = Profile::new(Some(&owner)).await;
    let key = developer.list().await;
    assert_ne!(own, &key["public_key"]);
    let another = Profile::new(None).await;
    assert_ne!(own, &another.list().await["public_key"]);
    assert!(owner.grant("web", &json!("invalid")).await.is_err());
    assert!(owner
        .grant("web", &owner.json(ROOT)["epix_publisher"]["ml_dsa_65"])
        .await
        .is_err());
    assert!(owner.grant("web/..", own).await.is_err());
    owner
        .storage
        .write("other/content.json", b"unmanaged")
        .unwrap();
    assert!(owner.grant("other", own).await.is_err());
    assert_eq!(owner.bytes("other/content.json"), b"unmanaged");
    owner.grant("web", own).await.unwrap();
    assert!(owner.grant("web", own).await.is_err());
    assert!(owner.grant("web/images", own).await.is_err());
    assert!(owner
        .invoke(
            "siteDirectoryChange",
            json!({"action":"revoke","directory":"web",
        "fingerprint":initial["fingerprint"],"revision":initial["revision"]})
        )
        .await
        .is_err());
    let both = owner.grant("web", &key["public_key"]).await.unwrap();
    assert_eq!(
        both["directories"][0]["delegates"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let after = owner.revoke(&key["fingerprint"]).await;
    assert_eq!(after["directories"][0]["can_sign"], true);
    assert!(owner
        .invoke(
            "siteDirectorySign",
            json!({"directory":"web","revision":after["revision"],"address":another.address})
        )
        .await
        .is_err());
    owner.sign("web", &after, false).await.unwrap();
}

#[tokio::test]
async fn ordinary_signing_cannot_adopt_an_edited_grant_or_reverse_a_revocation() {
    let owner = Profile::new(None).await;
    let dev = owner.list().await;
    let original = owner.bytes(ROOT);
    owner.grant("web", &dev["public_key"]).await.unwrap();
    let granted = owner.bytes(ROOT);
    owner.revoke(&dev["fingerprint"]).await;
    let revoked = owner.bytes(ROOT);
    let key = owner.state.xite_privatekey(&owner.address).await.unwrap();
    for edit in [original, granted] {
        owner.storage.write(ROOT, &edit).unwrap();
        let err = owner
            .state
            .sign_xite(&owner.address, &key)
            .await
            .unwrap_err();
        assert!(err.contains("Directory publishing"), "{err}");
        assert_eq!(owner.bytes(ROOT), edit);
    }
    owner.storage.write(ROOT, &revoked).unwrap();
    owner.state.sign_xite(&owner.address, &key).await.unwrap();
    assert_eq!(owner.json(ROOT)["includes"][CHILD][POLICY], json!({}));
}

async fn restore_from_seed(site: &Profile, original: &Profile) -> Profile {
    let restored = Profile::new(Some(site)).await;
    let seed = zeroize::Zeroizing::new(original.state.master_seed().await);
    // Reconstruct only the user identity, without copying any Xite settings,
    // signing keys, grants or private files from the original profile.
    *restored.state.user.write().await = epix_user::User::from_seed(&seed).unwrap();
    restored
}

#[tokio::test]
async fn restored_developer_seed_recreates_only_the_key_for_the_same_xite() {
    let owner = Profile::new(None).await;
    let original = Profile::new(Some(&owner)).await;
    let key = original.list().await;
    owner.grant("web", &key["public_key"]).await.unwrap();
    let wrong = Profile::new(Some(&owner)).await;
    let unknown = wrong.list().await;
    assert_ne!(unknown["public_key"], key["public_key"]);
    assert!(wrong.sign("web", &unknown, false).await.is_err());
    let other = Profile::new(None).await;
    let different = restore_from_seed(&other, &original).await;
    assert_ne!(different.list().await["public_key"], key["public_key"]);

    let restored = restore_from_seed(&owner, &original).await;
    assert!(restored
        .state
        .xite_privatekey(&owner.address)
        .await
        .is_none());
    let active = restored.list().await;
    assert_eq!(active["public_key"], key["public_key"]);
    assert_eq!(active["fingerprint"], key["fingerprint"]);
    assert_eq!(active["directories"][0]["can_sign"], true);
    restored.storage.write(CHILD, &owner.bytes(CHILD)).unwrap();
    restored.storage.write(FILE, b"restored developer").unwrap();
    restored.sign("web", &active, false).await.unwrap();
    owner.storage.write(FILE, &restored.bytes(FILE)).unwrap();
    assert_eq!(
        restored.send_to(&owner, CHILD).await.unwrap(),
        InboundUpdate::Applied
    );
    owner.revoke(&key["fingerprint"]).await;
    let after = restore_from_seed(&owner, &original).await;
    let revoked = after.list().await;
    assert_eq!(revoked["public_key"], key["public_key"]);
    assert_eq!(revoked["directories"][0]["can_sign"], false);
    assert!(after.sign("web", &revoked, false).await.is_err());
}

#[tokio::test]
async fn restored_owner_seed_recovers_both_keys_for_indexed_native_xites() {
    let owner = Profile::new(None).await;
    let original = owner.json(ROOT);
    let restored = restore_from_seed(&owner, &owner).await;
    assert_eq!(restored.list().await["can_manage"], false);
    assert_eq!(
        restored.state.recover_privatekey(&restored.address).await,
        "ok"
    );
    let recovered = restored.list().await;
    assert_eq!(recovered["can_manage"], true);
    assert_ne!(
        original["epix_publisher"]["ml_dsa_65"],
        recovered["public_key"]
    );
    restored
        .grant("web", &recovered["public_key"])
        .await
        .unwrap();
    let signed = restored.json(ROOT);
    assert_eq!(signed["epix_publisher"], original["epix_publisher"]);
    assert!(epix_content::verify_signer(&signed, &owner.address));
}
