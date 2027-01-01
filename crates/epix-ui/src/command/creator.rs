//! Creator claims are detached signatures. Only the wrapper can request one.
//! A reader recomputes the subject from the item before verifying a claim.
use super::{require_xite_permission, AppState, WsCommand, WsSession};
use crate::state::linked_signer::{canonical_xid, linked};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub(super) const DOMAIN: &str = "EpixNet creator proof v2\n";
const INVALID: &str = "Invalid creator signing request";
const CHANGED: &str = "Select the active xID that will sign this creator proof";

pub(super) enum Command {
    Prepare,
    Sign,
    Verify,
}

pub(super) fn wrapper_only(name: &str) -> bool {
    matches!(name, "creatorPrepare" | "creatorSign")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Subject {
    source: String,
    scope: String,
    id: String,
    revision: String,
}

fn identifier(text: &str, limit: usize) -> bool {
    !text.is_empty()
        && text.len() <= limit
        && text
            .bytes()
            .enumerate()
            .all(|(i, c)| c.is_ascii_alphanumeric() || (i != 0 && b"._-".contains(&c)))
}

impl Subject {
    fn valid(&self) -> bool {
        epix_crypt::is_xite_address(&self.source)
            && self.source == self.source.to_ascii_lowercase()
            && identifier(&self.scope, 64)
            && self.scope == self.scope.to_ascii_lowercase()
            && identifier(&self.id, 128)
            && self.revision.len() == 64
            && self
                .revision
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    }

    fn message(&self, signer: &str) -> String {
        format!(
            "{DOMAIN}Source: {}\nScope: {}\nItem: {}\nRevision SHA-256: {}\n{signer}",
            self.source, self.scope, self.id, self.revision
        )
    }

    fn xid_message(&self, xid: &str, author: &str) -> String {
        self.message(&format!("xID: {xid}\nSigner: {author}"))
    }

    fn wallet_message(&self, account: &str) -> String {
        self.message(&format!("Wallet: {account}"))
    }

    async fn authorize(&self, session: &WsSession) -> Result<(), String> {
        if !self.valid() {
            return Err(INVALID.into());
        }
        require_xite_permission(session, &self.source).await
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum Request {
    Wallet {
        subject: Subject,
        account: String,
    },
    Xid {
        subject: Subject,
        xid: String,
        author: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verification {
    subject: Subject,
    proof: Proof,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum Proof {
    Wallet {
        v: u8,
        account: String,
        signature: String,
    },
    Xid {
        v: u8,
        xid: String,
        author: String,
        signature: String,
    },
}

fn valid_signer(xid: &str, author: &str) -> bool {
    canonical_xid(xid)
        && author.len() == 43
        && author == author.to_ascii_lowercase()
        && epix_crypt::is_valid_address(author)
}

async fn active(state: &AppState, xid: &str, author: &str) -> bool {
    linked(state, xid, &BTreeSet::from([author]))
        .await
        .unwrap_or(false)
}

async fn sign(
    session: &WsSession,
    subject: Subject,
    xid: String,
    author: String,
) -> Result<Value, String> {
    subject.authorize(session).await?;
    let caller = session.address()?;
    if !valid_signer(&xid, &author)
        || session.state.user_auth_address(caller).await? != author
        || !active(&session.state, &xid, &author).await
    {
        return Err(CHANGED.into());
    }
    // Re-read the selected key after the chain request. Do not yield between
    // observing the selection and signing with that same key.
    let selected = session
        .state
        .identity_for(caller)
        .await
        .filter(|i| i.xid() == xid && i.auth_address == author)
        .ok_or(CHANGED)?;
    let payload = subject.xid_message(&xid, &author);
    let signature = epix_crypt::sign(&payload, &selected.auth_privatekey).map_err(|_| INVALID)?;
    if !epix_crypt::verify(&payload, &author, &signature) {
        return Err(INVALID.into());
    }
    Ok(json!({"v":2, "kind":"xid", "xid":xid, "author":author, "signature":signature}))
}

fn verify_wallet(subject: &Subject, account: &str, signature: &str) -> bool {
    if signature.len() != 132 || signature != signature.to_ascii_lowercase() {
        return false;
    }
    if account.len() != 42 || account != account.to_ascii_lowercase() {
        return false;
    }
    let Ok(identity) = epix_crypt::signer_address(account) else {
        return false;
    };
    let Ok(compact) = epix_crypt::normalize_wallet_signature(signature) else {
        return false;
    };
    epix_content::verify_personal_signature(&subject.wallet_message(account), &identity, &compact)
}

pub(super) async fn verify(state: &AppState, params: &Value) -> bool {
    let Ok(Verification { subject, proof }) = serde_json::from_value(params.clone()) else {
        return false;
    };
    if !subject.valid() {
        return false;
    }
    match proof {
        Proof::Wallet {
            v: 2,
            account,
            signature,
        } => verify_wallet(&subject, &account, &signature),
        Proof::Xid {
            v: 2,
            xid,
            author,
            signature,
        } => {
            valid_signer(&xid, &author)
                && signature.len() == 88
                && epix_crypt::is_canonical_recoverable_signature(&signature)
                && epix_crypt::verify(&subject.xid_message(&xid, &author), &author, &signature)
                && active(state, &xid, &author).await
        }
        _ => false,
    }
}

#[async_trait]
impl WsCommand for Command {
    fn name(&self) -> &'static str {
        match self {
            Self::Prepare => "creatorPrepare",
            Self::Sign => "creatorSign",
            Self::Verify => "creatorVerify",
        }
    }

    async fn handle(&self, s: &WsSession, params: &Value) -> Result<Value, String> {
        if matches!(self, Self::Verify) {
            return Ok(Value::Bool(verify(&s.state, params).await));
        }
        let request = serde_json::from_value(params.clone()).map_err(|_| INVALID)?;
        match (self, request) {
            (Self::Prepare, Request::Wallet { subject, account }) => {
                subject.authorize(s).await?;
                let identity = epix_crypt::signer_address(&account)?;
                let account = account.to_ascii_lowercase();
                let payload = subject.wallet_message(&account);
                Ok(json!({"account":account, "identity":identity, "payload":payload}))
            }
            (
                Self::Sign,
                Request::Xid {
                    subject,
                    xid,
                    author,
                },
            ) => sign(s, subject, xid, author).await,
            _ => Err(INVALID.into()),
        }
    }
}

#[cfg(test)]
#[path = "tests/creator.rs"]
mod tests;
