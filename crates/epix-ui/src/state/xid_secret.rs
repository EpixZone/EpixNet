//! Small secrets scoped to one signed Xite, setting and selected xID signer.
//! A manager needs a live grant on the target. Every open also needs consent.
use super::html_escape;
use super::merger_setting::{valid_key, Approval};
use crate::command::{WsCommand, WsSession};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

pub(crate) const COMMANDS: &[&str] = &["xidSeal", "xidOpen"];
pub(crate) const UNAVAILABLE: &str = "Select a linked xID in the local Xite wrapper";
const INVALID: &str = "Invalid xID secret or scope";
const DENIED: &str = "Access to this xID secret was not approved";
const DOMAIN: &str = "EpixNet/xid-secret/XChaCha20Poly1305/v1";
const VERSION: u8 = 1;
const MAX_TEXT: usize = 1024;
const NONCE: usize = 24;
const OVERHEAD: usize = 1 + NONCE + 16;

pub(crate) enum XidSecret {
    Seal,
    Open,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    address: &'a str,
    key: &'a str,
    signer: &'a str,
    value: &'a str,
}

impl Request<'_> {
    fn context(&self) -> Result<Vec<u8>, String> {
        // Use the target address so its own wrapper and an approved manager
        // can open the same setting. Never bind to an alias or display name.
        serde_json::to_vec(&[DOMAIN, self.address, self.key, self.signer])
            .map_err(|_| INVALID.into())
    }

    async fn scope(&self, session: &WsSession) -> Result<Approval, String> {
        let caller = session.address()?;
        let scope = Approval::snapshot(&session.state, session.id, caller, self.address, self.key)
            .await
            .map_err(|_| UNAVAILABLE)?;
        if self.signer != scope.signer || session.state.xite_has_admin(self.address).await {
            return Err(UNAVAILABLE.into());
        }
        Ok(scope)
    }

    async fn confirm(&self, session: &WsSession, scope: &Approval) -> Result<(), String> {
        let caller = session.address()?;
        let question = format!(
            concat!(
                "<strong>Unlock this secret once?</strong><br>",
                "<bdi>{}</bdi> will receive the decrypted value of <bdi>{}</bdi> ",
                "for <bdi>{}</bdi> on <bdi>{}</bdi>.<br>Signing address <bdi>{}</bdi>"
            ),
            html_escape(caller),
            html_escape(self.key),
            html_escape(&scope.xid),
            html_escape(self.address),
            html_escape(self.signer),
        );
        if !session
            .state
            .confirm_to(Some(session.id), caller, &question, "Unlock once")
            .await
            || &self.scope(session).await? != scope
        {
            return Err(DENIED.into());
        }
        Ok(())
    }
}

// Both WIF and hex encode the same 32 secret bytes. Validate the held key
// against the selected signer and never return key parser errors to a page.
fn cipher(identity: &epix_user::Identity) -> Result<XChaCha20Poly1305, String> {
    let private = &identity.auth_privatekey;
    if epix_crypt::privatekey_to_address(private).map_err(|_| UNAVAILABLE)? != identity.auth_address
    {
        return Err(UNAVAILABLE.into());
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    if private.len() == 64 {
        hex::decode_to_slice(private, bytes.as_mut()).map_err(|_| UNAVAILABLE)?;
    } else {
        *bytes = epix_crypt::wif_to_private(private).map_err(|_| UNAVAILABLE)?;
    }
    let key = Zeroizing::new(blake3::derive_key(DOMAIN, bytes.as_ref()));
    Ok(XChaCha20Poly1305::new((&*key).into()))
}

fn seal(cipher: &XChaCha20Poly1305, aad: &[u8], msg: &[u8]) -> Result<String, String> {
    let mut nonce = XNonce::default();
    getrandom::fill(&mut nonce).map_err(|_| "Random source unavailable")?;
    let body = cipher
        .encrypt(&nonce, Payload { msg, aad })
        .map_err(|_| INVALID)?;
    Ok(STANDARD.encode([&[VERSION][..], nonce.as_slice(), &body].concat()))
}

fn decode(text: &str) -> Result<Vec<u8>, String> {
    if text.len() > (MAX_TEXT + OVERHEAD).div_ceil(3) * 4 {
        return Err(INVALID.into());
    }
    let bytes = STANDARD.decode(text).map_err(|_| INVALID)?;
    if !(OVERHEAD + 1..=OVERHEAD + MAX_TEXT).contains(&bytes.len()) || bytes[0] != VERSION {
        return Err(INVALID.into());
    }
    Ok(bytes)
}

fn open(cipher: &XChaCha20Poly1305, aad: &[u8], packet: &[u8]) -> Result<String, String> {
    let (nonce, msg) = packet[1..].split_at(NONCE);
    let nonce = <&XNonce>::try_from(nonce).map_err(|_| INVALID)?;
    let bytes = Zeroizing::new(
        cipher
            .decrypt(nonce, Payload { msg, aad })
            .map_err(|_| INVALID)?,
    );
    Ok(std::str::from_utf8(&bytes).map_err(|_| INVALID)?.to_owned())
}

#[async_trait]
impl WsCommand for XidSecret {
    fn name(&self) -> &'static str {
        match self {
            Self::Seal => COMMANDS[0],
            Self::Open => COMMANDS[1],
        }
    }

    async fn handle(&self, session: &WsSession, params: &Value) -> Result<Value, String> {
        if !session.wrapper || session.trusted || session.admin || !params.is_object() {
            return Err(UNAVAILABLE.into());
        }
        let request = Request::deserialize(params).map_err(|_| INVALID)?;
        if !valid_key(request.key) || !epix_crypt::is_valid_address(request.signer) {
            return Err(INVALID.into());
        }
        let packet = match self {
            Self::Seal if (1..=MAX_TEXT).contains(&request.value.len()) => None,
            Self::Seal => return Err(INVALID.into()),
            Self::Open => Some(decode(request.value)?),
        };
        // The connection's one grant cannot be replaced while considering
        // this request. No global locks or secret key material span a prompt.
        let slot = session.merger_setting.lock().await;
        let scope = request.scope(session).await?;
        let caller = session.address()?;
        if request.address != caller && slot.as_ref() != Some(&scope) {
            return Err(DENIED.into());
        }
        if packet.is_some() {
            request.confirm(session, &scope).await?;
        }
        let state = &session.state;
        let _metadata = state.metadata_persistence_lock.lock().await;
        let user = state.user.read().await;
        if !scope.current(state) || state.conn_xite(session.id).as_deref() != Some(caller) {
            return Err(UNAVAILABLE.into());
        }
        let identity = scope.check_user(&user).map_err(|_| UNAVAILABLE)?;
        let cipher = cipher(identity)?;
        let aad = request.context()?;
        let result = match packet {
            Some(bytes) => open(&cipher, &aad, &bytes)?,
            None => seal(&cipher, &aad, request.value.as_bytes())?,
        };
        Ok(Value::String(result))
    }
}
