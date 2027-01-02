use super::*;
use crate::command::{CommandRegistry, WRAPPER_ID_BASE};
use base64::Engine as _;

const SOURCE: &str = "epix18c9p9yndy6yrnjweq98t7yv7629xvauesc08vg9uykh7eye4adzssg3m5n";
const READER: &str = "epix1x8g58j92atv2qt8g3akakh6vufu95ps2v9vvfs";

fn subject() -> Value {
    json!({"source": SOURCE, "scope":"example.article-v1", "id":"Story_1", "revision":"ab".repeat(32)})
}

fn personal_sign(payload: &str, key: &str) -> String {
    let envelope = format!("\x19Ethereum Signed Message:\n{}{payload}", payload.len());
    let sig = epix_crypt::sign_keccak(&envelope, key).unwrap();
    let mut raw = base64::engine::general_purpose::STANDARD
        .decode(sig)
        .unwrap();
    raw.rotate_left(1);
    format!("0x{}", hex::encode(raw))
}

async fn check_mutations(reader: &WsSession, input: &Value) {
    for (path, value) in [
        ("/subject/source", json!(READER)),
        ("/subject/id", json!("Story_2")),
        ("/subject/scope", json!("example.video-v1")),
        ("/subject/revision", json!("cd".repeat(32))),
        ("/proof/signature", json!("")),
        ("/proof/v", json!(1)),
        ("/proof/kind", json!("unknown")),
    ] {
        let mut changed = input.clone();
        *changed.pointer_mut(path).unwrap() = value;
        assert!(!verify(&reader.state, &changed).await, "{path}");
    }
    let mut extra = input.clone();
    extra["proof"]["alias"] = json!("deceptive.epix");
    assert!(!verify(&reader.state, &extra).await);
}

#[tokio::test]
async fn wallet_creator_needs_no_xid_and_verifies_on_another_xite() {
    let registry = CommandRegistry::with_defaults();
    let owner = WsSession::new_wrapper(AppState::new("test"), Some(SOURCE.into()));
    let reader = WsSession::new(AppState::new("test"), Some(READER.into()));
    let key = epix_crypt::new_private_key();
    let signer = epix_crypt::privatekey_to_address(&key).unwrap();
    let bytes = epix_crypt::address_to_hash160(&signer).unwrap();
    let account = format!("0x{}", hex::encode(bytes));
    let request = json!({"kind":"wallet","subject":subject(),"account":format!("0x{}",hex::encode_upper(bytes))});
    let prepared = registry
        .dispatch(&owner, "creatorPrepare", &request, WRAPPER_ID_BASE)
        .await
        .unwrap();
    assert_eq!(prepared["account"], account);
    assert_eq!(prepared["identity"], signer);
    let payload = prepared["payload"].as_str().unwrap();
    assert_eq!(payload, format!("EpixNet creator proof v2\nSource: {SOURCE}\nScope: example.article-v1\nItem: Story_1\nRevision SHA-256: {}\nWallet: {account}", "ab".repeat(32)));
    let signature = personal_sign(payload, &key);
    let mut input = json!({"subject":subject(),"proof":{"v":2,"kind":"wallet","account":account,"signature":signature}});
    assert_eq!(
        registry
            .dispatch(&reader, "creatorVerify", &input, 1)
            .await
            .unwrap(),
        true
    );
    check_mutations(&reader, &input).await;
    input["proof"]["signature"] = json!(personal_sign(payload, &epix_crypt::new_private_key()));
    assert!(!verify(&reader.state, &input).await);
    input["proof"]["signature"] = json!(signature);
    input["proof"]["account"] = json!(format!("0x{}", "01".repeat(20)));
    assert!(!verify(&reader.state, &input).await);
}

#[tokio::test]
async fn xid_creator_must_be_the_selected_linked_identity() {
    let registry = CommandRegistry::with_defaults();
    let owner = WsSession::new_wrapper(AppState::new("test"), Some(SOURCE.into()));
    let reader = WsSession::new(AppState::new("test"), Some(READER.into()));
    let author = owner.state.test_link_identity("creatorcheck").await;
    let params =
        json!({"kind":"xid","subject":subject(),"xid":"creatorcheck.epix","author":author});
    let proof = registry
        .dispatch(&owner, "creatorSign", &params, WRAPPER_ID_BASE)
        .await
        .unwrap();
    let mut input = json!({"subject":subject(),"proof":proof});
    assert_eq!(
        registry
            .dispatch(&reader, "creatorVerify", &input, 1)
            .await
            .unwrap(),
        true
    );
    check_mutations(&reader, &input).await;
    input["proof"]["xid"] = json!("unrelated.epix");
    assert!(!verify(&reader.state, &input).await);
    let next = owner.state.test_link_identity("anothercreator").await;
    owner
        .state
        .identity_select(SOURCE, Some(&next))
        .await
        .unwrap();
    assert!(registry
        .dispatch(&owner, "creatorSign", &params, WRAPPER_ID_BASE)
        .await
        .is_err());
    let message = format!("{DOMAIN}Source: {SOURCE}");
    assert!(registry
        .dispatch(&owner, "ecdsaSign", &json!([message]), 1)
        .await
        .is_err());
}

#[tokio::test]
async fn signing_requires_local_wrapper_authority_and_a_scoped_source() {
    let registry = CommandRegistry::with_defaults();
    let page = WsSession::new(AppState::new("test"), Some(SOURCE.into()));
    let wrapper = WsSession::new_wrapper(page.state.clone(), Some(SOURCE.into()));
    let params =
        json!({"kind":"wallet","subject":subject(),"account":format!("0x{}", "ab".repeat(20))});
    for cmd in ["creatorPrepare", "creatorSign", "purchasePrepare", "purchaseRegister", "purchaseSync"] {
        for (session, id) in [(&page, WRAPPER_ID_BASE), (&wrapper, 1)] {
            let error = registry
                .dispatch(session, cmd, &params, id)
                .await
                .unwrap_err();
            assert!(error.contains("wrapper authority"));
        }
    }
    for (path, value) in [
        ("/subject/source", json!(READER)),
        ("/subject/scope", json!("article\nWallet: untrusted")),
        ("/subject/id", json!(".")),
        ("/subject/id", json!("a".repeat(129))),
        ("/subject/revision", json!("AA".repeat(32))),
        ("/account", json!(format!("0x{}", "00".repeat(20)))),
        ("/account", json!(SOURCE)),
    ] {
        let mut invalid = params.clone();
        *invalid.pointer_mut(path).unwrap() = value;
        assert!(
            registry
                .dispatch(&wrapper, "creatorPrepare", &invalid, WRAPPER_ID_BASE)
                .await
                .is_err(),
            "{path}"
        );
    }
    let mut extra = params;
    extra["payload"] = json!("untrusted");
    assert!(registry
        .dispatch(&wrapper, "creatorPrepare", &extra, WRAPPER_ID_BASE)
        .await
        .is_err());
}
