//! An owner change signs only the moderation policy of the verified directory.
//! No editable draft, file scan, signing key or vote is accepted from the page.
use super::{store::Authority, Policy, INVALID, UNAVAILABLE};
use crate::{
    command::WsSession,
    state::{now_secs, xite_signers::SigningRoot},
    AppState,
};
use epix_content::{dumps_content, publisher};
use epix_xite::Xite;
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

const OWNER: &str = "The directory owner key is required to change community voting";
const CHANGED: &str = "The directory changed. Refresh before changing community voting.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetModeration {
    enabled: bool,
    expected: bool,
}

pub(super) async fn can_change(session: &WsSession, a: &Authority) -> bool {
    let state = &session.state;
    if (!session.trusted && state.ui_restrict().await) || !state.xite_owned(&a.index).await {
        return false;
    }
    let Some(root) = state.content(&a.index).await else {
        return false;
    };
    Xite::require_single_signer(&root).is_ok() && state.xite_privatekey(&a.index).await.is_some()
}

pub(super) async fn change(
    session: &WsSession,
    path: &str,
    a: Authority,
    params: Value,
) -> Result<Value, String> {
    let setting: SetModeration = serde_json::from_value(params).map_err(|_| INVALID)?;
    if !can_change(session, &a).await {
        return Err(OWNER.into());
    }
    if setting.expected != a.policy.moderation || setting.enabled == setting.expected {
        return Err(CHANGED.into());
    }
    let (target, inner, caller) = session.resolve_write_target(path).await?;
    if target != a.index || inner != "content.json" || session.address()? != caller {
        return Err(UNAVAILABLE.into());
    }
    let state = session.state.clone();
    // Keep the signed transaction alive if the page disconnects during commit.
    tokio::spawn(async move { state.set_community_moderation(a, setting.enabled).await })
        .await
        .map_err(|_| "Could not update community voting")??;
    Ok(json!("ok"))
}

impl AppState {
    async fn set_community_moderation(&self, a: Authority, enabled: bool) -> Result<(), String> {
        let mut current = self.lock_signing_root(&a.index).await?;
        self.current_index(&a).await?;
        Xite::require_single_signer(&current.root)?;
        if !self.xite_owned(&a.index).await
            || self.pending_updates.lock().unwrap().contains_key(&a.index)
        {
            return Err(CHANGED.into());
        }
        let key = Zeroizing::new(self.xite_privatekey(&a.index).await.ok_or(OWNER)?);
        let account = publisher::classical_owner(&current.root)?;
        if epix_crypt::privatekey_to_address(&key)? != account {
            return Err(OWNER.into());
        }
        let seed = self.publisher_seed(&a.index, &account).await;
        let policy = &mut current.root["settings"]["communityIndex"];
        if enabled {
            // Omission is the original, enabled v1 policy.
            policy.as_object_mut().ok_or(INVALID)?.remove("moderation");
        } else {
            // A peer joining while voting is paused must still reject replayed
            // listings. Carry forward only opaque keys, never listing metadata.
            let snapshot = self.read_snapshot(&a, &self.directory()?).await?;
            policy["blocked"] = json!(snapshot.blocked(&a.policy));
            policy["moderation"] = json!(false);
        }
        Policy::parse(&current.root)?;
        let signed = tokio::task::spawn_blocking(move || sign(current, &key, &seed))
            .await
            .map_err(|_| "Could not sign community voting settings")??;
        let SigningRoot {
            view,
            root,
            bytes,
            locks,
        } = signed;
        self.commit_signing_root(&a.index, &a.index, &view.storage, root, &bytes, locks)
            .await
    }
}

fn sign(mut current: SigningRoot, key: &str, seed: &[u8; 32]) -> Result<SigningRoot, String> {
    let SigningRoot {
        view, root, bytes, ..
    } = &mut current;
    if view
        .storage
        .read("content.json")
        .map_err(|e| e.to_string())?
        != *bytes
    {
        return Err(CHANGED.into());
    }
    let previous = root["modified"].as_f64().ok_or(INVALID)?;
    root["modified"] = json!((now_secs() as f64).max(previous + 1.0) as i64);
    if publisher::public_key(root)?.is_some() || epix_crypt::is_pq_xite(view.address.as_str()) {
        publisher::sign(root, key, seed)?;
    } else {
        epix_content::sign(root, key).map_err(|e| e.to_string())?;
    }
    *bytes = dumps_content(root).into_bytes();
    view.stage_content(bytes).map_err(|e| e.to_string())?;
    Ok(current)
}
