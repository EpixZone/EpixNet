//! App-scoped keys. Callers choose a message and purpose, never the origin,
//! private key, protocol transcript, or signing role.
use super::{WsCommand, WsSession};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use epix_crypt::{
    hybrid::{fingerprint, Proof},
    sealed,
};
use serde_json::{json, Value};
use zeroize::Zeroizing;

const RECIPIENT: &str = "XWing-v1";
const NO_ACCESS: &str = "Hybrid key access requires the bound local wrapper or operator";
pub(super) struct Hybrid(pub &'static str);

fn text<'a>(p: &'a Value, key: &str) -> Result<&'a str, String> {
    p[key].as_str().ok_or_else(|| format!("Missing {key}"))
}

fn proof(p: &Value) -> Result<Proof, String> {
    serde_json::from_value(p["proof"].clone()).map_err(|_| "Malformed hybrid proof".to_owned())
}

async fn origin(s: &WsSession) -> Result<String, String> {
    let canonical = s.state.local_profile_canonical(s.address()?).await?;
    let scope = s.state.application_scope(&canonical).await;
    if s.local_profile_scope.get_or_init(|| scope.clone()) != &scope {
        return Err("The local user or Xite changed. Reopen this page.".into());
    }
    Ok(canonical)
}

async fn local(s: &WsSession) -> Result<(), String> {
    if !s.trusted && (!s.wrapper || s.admin || s.state.ui_restrict().await) {
        return Err(NO_ACCESS.into());
    }
    Ok(())
}

async fn identity_seed(
    s: &WsSession,
    site: &str,
    signer: &str,
    domain: &str,
) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(
        s.state
            .derive_consumer_seed(domain, &format!("{site}/{signer}"))
            .await,
    )
}

async fn box_seed(s: &WsSession, site: &str, signer: &str) -> Zeroizing<[u8; 32]> {
    identity_seed(s, site, signer, "epix/app/recipient/x-wing/v1").await
}

async fn consent(
    s: &WsSession,
    site: &str,
    signer: &str,
    purpose: &str,
    message: &str,
) -> Result<(), String> {
    if s.trusted {
        return Ok(());
    }
    // Escape markup, controls and direction overrides in text shown by the wrapper.
    let display: String = message
        .escape_default()
        .collect::<String>()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let prompt = format!("Sign for {site} as {signer}? Purpose {purpose}. Message \"{display}\"");
    if !s
        .state
        .confirm_to(Some(s.id), s.address()?, &prompt, "Sign")
        .await
    {
        return Err("Signature declined".into());
    }
    if origin(s).await? != site
        || s.state.ui_restrict().await
        || s.state.user_auth_address(s.address()?).await? != signer
    {
        return Err("The signing identity or Xite changed".into());
    }
    Ok(())
}

fn output(item: Proof) -> Value {
    json!({"fingerprint":fingerprint(&item.ml_dsa_65),"proof":item})
}

async fn sign(s: &WsSession, site: &str, p: &Value, role: &str) -> Result<Value, String> {
    local(s).await?;
    let key = Zeroizing::new(if role == "publisher" {
        s.state
            .xite_privatekey(s.address()?)
            .await
            .ok_or("This node lacks the publisher key")?
    } else {
        s.state.user_cert_auth_privatekey(s.address()?).await?
    });
    let signer = epix_crypt::privatekey_to_address(&key)?;
    let seed = if role == "publisher" {
        s.state.publisher_seed(site, &signer).await
    } else {
        identity_seed(s, site, &signer, "epix/app/sign/ml-dsa-65/v1").await
    };
    if role == "recipient" {
        let encryption_key = sealed::public_key(&*box_seed(s, site, &signer).await);
        let mut out = output(Proof::sign(
            &key,
            &seed,
            site,
            role,
            RECIPIENT,
            &encryption_key,
        )?);
        out["encryption_key"] = json!(encryption_key);
        return Ok(out);
    }
    let purpose = text(p, "purpose")?;
    let message = challenge(p)?;
    let item = Proof::sign(&key, &seed, site, role, purpose, message)?;
    if role == "publisher" {
        let root = s.state.content(s.address()?).await.ok_or("Missing root")?;
        if epix_content::publisher::public_key(&root)? != Some(item.ml_dsa_65.as_str()) {
            return Err("Enroll the local publisher key with siteSign --hybrid first".into());
        }
    } else {
        consent(s, site, &signer, purpose, message).await?;
    }
    Ok(output(item))
}

fn challenge(p: &Value) -> Result<&str, String> {
    let message = text(p, "message")?;
    if message.len() > 4096 || message.is_empty() {
        return Err("Supply a challenge of 1 to 4096 bytes".into());
    }
    Ok(message)
}

fn encrypt(site: &str, p: &Value) -> Result<Value, String> {
    let public = text(p, "encryption_key")?;
    let signer = text(p, "signer")?;
    let pin = text(p, "expected_fingerprint")?;
    if !proof(p)?.verify(site, signer, "recipient", RECIPIENT, public, pin) {
        return Err("Recipient credential does not match the expected signer and pin".into());
    }
    let message = text(p, "message")?;
    let bytes = sealed::seal(
        public,
        format!("epix/app/v1/{site}/{signer}").as_bytes(),
        message.as_bytes(),
    )?;
    Ok(Value::String(STANDARD.encode(bytes)))
}

async fn decrypt(s: &WsSession, site: &str, p: &Value) -> Result<Value, String> {
    local(s).await?;
    let encoded = text(p, "ciphertext")?;
    if encoded.len() > (sealed::MAX_PLAINTEXT + sealed::OVERHEAD).div_ceil(3) * 4 {
        return Err("Oversized ciphertext".into());
    }
    let bytes = STANDARD.decode(encoded).map_err(|_| "Invalid ciphertext")?;
    let signer = s.state.user_auth_address(s.address()?).await?;
    let seed = box_seed(s, site, &signer).await;
    let result = sealed::open(
        &seed,
        format!("epix/app/v1/{site}/{signer}").as_bytes(),
        &bytes,
    )?;
    Ok(Value::String(
        String::from_utf8(result).map_err(|_| "Invalid text")?,
    ))
}

#[async_trait]
impl WsCommand for Hybrid {
    fn name(&self) -> &'static str {
        self.0
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let p = p.as_array().and_then(|a| a.first()).unwrap_or(p);
        // A directory checks a public proof for the listed Xite. No session
        // rebinding, target lookup, or private credential access is involved.
        if self.0 == "hybridVerifyPublisher" {
            return Ok(Value::Bool(proof(p)?.verify_native_publisher(
                text(p, "address")?,
                text(p, "purpose")?,
                challenge(p)?,
            )));
        }
        let site = origin(s).await?;
        match self.0 {
            "hybridSign" => sign(s, &site, p, "identity").await,
            "siteSignHybridMessage" => sign(s, &site, p, "publisher").await,
            "hybridRecipient" => sign(s, &site, p, "recipient").await,
            "hybridVerify" => Ok(Value::Bool(proof(p)?.verify(
                &site,
                text(p, "signer")?,
                text(p, "role")?,
                text(p, "purpose")?,
                text(p, "message")?,
                text(p, "expected_fingerprint")?,
            ))),
            "hybridEncrypt" => encrypt(&site, p),
            "hybridDecrypt" => decrypt(s, &site, p).await,
            _ => Err("Unknown hybrid command".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Hybrid, WsCommand, WsSession};
    use crate::{
        command::{CommandRegistry, WRAPPER_ID_BASE},
        state::AppState,
    };
    use serde_json::{json, Value};

    fn enrollment(key: &str) -> Value {
        json!({"inner_path":"content.json","privatekey":key,"update_changed_files":true})
    }

    #[tokio::test]
    async fn hybrid_enrollment_requires_local_wrapper_authority_even_for_admin() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("hybrid", dir.path());
        let (site, key) = state.create_legacy_xite().await.unwrap();
        state.add_permission(&site, "ADMIN").await;
        assert!(state.xite_has_admin(&site).await);
        let registry = CommandRegistry::with_defaults();
        let wrapper = WsSession::new_wrapper(state.clone(), Some(site.clone()));
        let unbound = WsSession::new_wrapper(state.clone(), None);
        let page = WsSession::new(state.clone(), Some(site.clone()));
        let operator = WsSession::new_trusted(state.clone(), Some(site.clone()));
        let params = enrollment(&key);
        let cmd = "siteSignHybrid";
        let elevated = WRAPPER_ID_BASE;
        for (caller, id) in [
            (&wrapper, elevated - 1),
            (&page, elevated),
            (&page, i64::MAX),
            (&unbound, elevated),
        ] {
            assert!(registry.dispatch(caller, cmd, &params, id).await.is_err());
        }
        let rebound = json!([site, cmd, params]);
        for caller in [&wrapper, &operator] {
            assert!(registry
                .dispatch(caller, "as", &rebound, elevated)
                .await
                .is_err());
        }
        state.config_set("ui_restrict", json!(true)).await;
        assert!(registry
            .dispatch(&wrapper, cmd, &params, elevated)
            .await
            .is_err());
        assert!(state
            .content(&site)
            .await
            .unwrap()
            .get("epix_publisher")
            .is_none());
        // Only the filesystem-guarded admin socket can enroll on a gateway.
        assert_eq!(
            registry.dispatch(&operator, cmd, &params, 1).await.unwrap(),
            "hybrid-v1"
        );
    }

    #[tokio::test]
    async fn hybrid_enrollment_requires_the_exact_bound_root_and_owner_key() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("hybrid", dir.path());
        let (site, key) = state.create_legacy_xite().await.unwrap();
        let (other, other_key) = state.create_legacy_xite().await.unwrap();
        let registry = CommandRegistry::with_defaults();
        let wrapper = WsSession::new_wrapper(state.clone(), Some(site.clone()));
        let original = state.content(&site).await.unwrap();
        let cmd = "siteSignHybrid";
        for bad in [
            json!({"privatekey": key}),
            json!({"inner_path":"content.json"}),
            json!({"inner_path":"data/users/content.json","privatekey":key}),
            json!({"inner_path":format!("merged-Test/{other}/content.json"),"privatekey":other_key}),
            json!({"inner_path":format!("cors-{other}/content.json"),"privatekey":other_key}),
            json!({"inner_path":"content.json","address":other,"privatekey":key}),
            enrollment(&other_key),
        ] {
            assert!(registry
                .dispatch(&wrapper, cmd, &bad, WRAPPER_ID_BASE)
                .await
                .is_err());
        }
        assert_eq!(state.content(&site).await.unwrap(), original);
        assert!(state
            .content(&other)
            .await
            .unwrap()
            .get("epix_publisher")
            .is_none());
        let result = registry
            .dispatch(&wrapper, cmd, &enrollment(&key), WRAPPER_ID_BASE)
            .await;
        assert_eq!(result.unwrap(), "hybrid-v1");
    }

    #[tokio::test]
    async fn hybrid_enrollment_updates_the_wrapper_and_cannot_be_toggled_off() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("hybrid", dir.path());
        let (site, key) = state.create_legacy_xite().await.unwrap();
        state.set_xite_privatekey(&site, &key).await.unwrap();
        let registry = CommandRegistry::with_defaults();
        let wrapper = WsSession::new_wrapper(state.clone(), Some(site.clone()));
        let mut events = state.subscribe_events();
        let mut params = enrollment("stored");
        assert_eq!(
            registry
                .dispatch(&wrapper, "siteSignHybrid", &params, WRAPPER_ID_BASE)
                .await
                .unwrap(),
            "hybrid-v1"
        );
        let first = state.content(&site).await.unwrap();
        assert!(epix_content::publisher::public_key(&first)
            .unwrap()
            .is_some());
        assert!(epix_content::verify_signer(&first, &site));
        assert!(std::iter::from_fn(|| events.try_recv().ok()).any(|event| {
            let payload: Value = serde_json::from_str(&event.payload).unwrap();
            event.target.as_ref() == Some(&site)
                && payload["cmd"] == "setSiteInfo"
                && payload["params"]["content"]["epix_publisher"] == first["epix_publisher"]
        }));

        params["hybrid"] = json!(false);
        assert_eq!(
            registry
                .dispatch(&wrapper, "siteSign", &params, WRAPPER_ID_BASE + 1)
                .await
                .unwrap(),
            "ok"
        );
        let next = state.content(&site).await.unwrap();
        assert_eq!(next["epix_publisher"], first["epix_publisher"]);
        assert_ne!(next["signs"], first["signs"]);
        assert!(epix_content::verify_signer(&next, &site));
    }

    #[tokio::test]
    async fn publisher_enrollment_is_explicit_and_persists_on_normal_signing() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("hybrid", dir.path());
        let (site, key) = state.create_legacy_xite().await.unwrap();
        state.set_xite_privatekey(&site, &key).await.unwrap();
        let registry = CommandRegistry::with_defaults();
        let local = WsSession::new_trusted(state.clone(), Some(site.clone()));
        let wrapper = WsSession::new_wrapper(state.clone(), Some(site.clone()));
        let challenge = json!({"purpose":"listing","message":"confirm-123"});
        let enroll = json!({"privatekey":"stored","hybrid":true});
        assert!(registry
            .dispatch(&wrapper, "siteSign", &enroll, 1)
            .await
            .is_err());
        assert!(registry
            .dispatch(&local, "siteSignHybridMessage", &challenge, 1)
            .await
            .is_err());
        assert_eq!(
            registry
                .dispatch(&local, "siteSign", &enroll, 2)
                .await
                .unwrap(),
            "hybrid-v1"
        );
        let first = state.content(&site).await.unwrap();
        let signed = registry
            .dispatch(&local, "siteSignHybridMessage", &challenge, 3)
            .await
            .unwrap();
        let verify = json!({"purpose":"listing","message":"confirm-123","signer":site,
            "role":"publisher","proof":signed["proof"],"expected_fingerprint":signed["fingerprint"]});
        assert_eq!(
            registry
                .dispatch(&wrapper, "hybridVerify", &verify, 4)
                .await
                .unwrap(),
            true
        );
        // Even an enrolled legacy publisher requires a separately trusted pin.
        let unpinned = json!({"address":site, "purpose":"listing", "message":"confirm-123",
            "proof":signed["proof"]});
        assert_eq!(
            registry
                .dispatch(&wrapper, "hybridVerifyPublisher", &unpinned, 5)
                .await
                .unwrap(),
            false
        );
        state.sign_xite(&site, &key).await.unwrap();
        let next = state.content(&site).await.unwrap();
        assert!(first["epix_publisher"].is_object());
        assert_eq!(first["epix_publisher"], next["epix_publisher"]);
        assert_ne!(first["signs"], next["signs"]);
        for policy in ["epix_publisher", "epix_record_keys"] {
            let mut changed = next.clone();
            changed[policy] = json!({});
            let result = state
                .write_file_unchecked(
                    &site,
                    "content.json",
                    &serde_json::to_vec(&changed).unwrap(),
                )
                .await;
            assert!(result.is_err());
            assert_eq!(state.content(&site).await.unwrap(), next);
        }
        assert!(epix_content::verify_signer(&next, &site));
    }

    #[tokio::test]
    async fn new_xite_and_clone_can_sign_publisher_challenges_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("hybrid", dir.path());
        let (site, _) = state.create_xite().await.unwrap();
        let cloned = state.clone_xite(&site, "", None).await.unwrap();
        let challenge = json!({"purpose":"listing","message":"confirm-123"});
        let mut pins = Vec::new();
        for address in [site, cloned] {
            assert!(epix_crypt::is_pq_xite(&address));
            let local = WsSession::new_trusted(state.clone(), Some(address.clone()));
            let signed = Hybrid("siteSignHybridMessage")
                .handle(&local, &challenge)
                .await
                .unwrap();
            let verify = json!({"purpose":"listing","message":"confirm-123","signer":address,
                "role":"publisher","proof":signed["proof"],"expected_fingerprint":signed["fingerprint"]});
            assert_eq!(
                Hybrid("hybridVerify")
                    .handle(&local, &verify)
                    .await
                    .unwrap(),
                true
            );
            pins.push(signed["fingerprint"].clone());
        }
        assert_ne!(pins[0], pins[1]);
    }

    #[tokio::test]
    async fn directory_can_verify_a_native_publisher_without_the_listed_xite() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("hybrid", dir.path());
        let (directory, _) = state.create_legacy_xite().await.unwrap();
        let page = WsSession::new_wrapper(state.clone(), Some(directory.clone()));
        let registry = CommandRegistry::with_defaults();
        let publisher_dir = tempfile::tempdir().unwrap();
        let publisher = AppState::with_data_dir("hybrid", publisher_dir.path());
        let (site, _) = publisher.create_xite().await.unwrap();
        let local = WsSession::new_trusted(publisher, Some(site.clone()));
        let challenge = json!({"purpose":"listing", "message":"claim:alice"});
        let packet = registry
            .dispatch(&local, "siteSignHybridMessage", &challenge, 1)
            .await
            .unwrap();
        let params = json!({"address":site, "purpose":"listing", "message":"claim:alice", "proof":packet["proof"]});
        let cmd = "hybridVerifyPublisher";
        assert_eq!(
            registry.dispatch(&page, cmd, &params, 2).await.unwrap(),
            true
        );
        assert!(state.content(&site).await.is_none());

        // Scope comes from the listing, never from the supplied proof.
        let (other, _) = state.create_xite().await.unwrap();
        for (field, changed) in [
            ("address", other.as_str()),
            ("address", directory.as_str()),
            ("purpose", "login"),
            ("message", "claim:bob"),
        ] {
            let mut altered = params.clone();
            altered[field] = json!(changed);
            assert_eq!(
                registry.dispatch(&page, cmd, &altered, 3).await.unwrap(),
                false
            );
        }
        for field in ["signature", "secp256k1", "role", "signer", "xite"] {
            let mut altered = params.clone();
            altered["proof"][field] = json!("invalid");
            assert_eq!(
                registry.dispatch(&page, cmd, &altered, 4).await.unwrap(),
                false
            );
        }
        let mut invalid = params.clone();
        invalid["message"] = json!("x".repeat(4097));
        assert!(registry.dispatch(&page, cmd, &invalid, 5).await.is_err());
        let mut malformed = params;
        malformed["proof"] = json!(null);
        assert!(registry.dispatch(&page, cmd, &malformed, 6).await.is_err());
    }

    #[tokio::test]
    async fn messages_and_recipient_keys_are_scoped_to_one_xite() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("hybrid", dir.path());
        let (first, _) = state.create_xite().await.unwrap();
        let (second, _) = state.create_xite().await.unwrap();
        let alice = state.test_support_link_identity("alice").await;
        for site in [&first, &second] {
            state.identity_select(site, Some(&alice)).await.unwrap();
        }
        let local = WsSession::new_trusted(state.clone(), Some(first.clone()));
        let other = WsSession::new_wrapper(state.clone(), Some(second));
        let page = WsSession::new_wrapper(state.clone(), Some(first.clone()));
        let bare = WsSession::new(state.clone(), Some(first));
        let challenge = json!({"purpose":"login","message":"nonce"});
        let signed = Hybrid("hybridSign")
            .handle(&local, &challenge)
            .await
            .unwrap();
        let mut verify = json!({"purpose":"login","message":"nonce","signer":alice,
            "role":"identity","proof":signed["proof"],"expected_fingerprint":signed["fingerprint"]});
        assert_eq!(
            Hybrid("hybridVerify").handle(&page, &verify).await.unwrap(),
            true
        );
        assert_eq!(
            Hybrid("hybridVerify")
                .handle(&other, &verify)
                .await
                .unwrap(),
            false
        );
        verify["message"] = json!("different");
        assert_eq!(
            Hybrid("hybridVerify").handle(&page, &verify).await.unwrap(),
            false
        );
        assert!(Hybrid("hybridSign")
            .handle(&bare, &challenge)
            .await
            .is_err());
        let mut recipient = Hybrid("hybridRecipient")
            .handle(&page, &Value::Null)
            .await
            .unwrap();
        recipient["message"] = json!("private");
        recipient["signer"] = json!(alice);
        recipient["expected_fingerprint"] = signed["fingerprint"].clone();
        let ciphertext = Hybrid("hybridEncrypt")
            .handle(&page, &recipient)
            .await
            .unwrap();
        let encrypted = json!({"ciphertext":ciphertext});
        assert_eq!(
            Hybrid("hybridDecrypt")
                .handle(&page, &encrypted)
                .await
                .unwrap(),
            "private"
        );
        assert!(Hybrid("hybridDecrypt")
            .handle(&other, &encrypted)
            .await
            .is_err());
        recipient["expected_fingerprint"] = json!("untrusted");
        assert!(Hybrid("hybridEncrypt")
            .handle(&page, &recipient)
            .await
            .is_err());
        state.config_set("ui_restrict", json!(true)).await;
        assert!(Hybrid("hybridDecrypt")
            .handle(&page, &encrypted)
            .await
            .is_err());
    }
}
