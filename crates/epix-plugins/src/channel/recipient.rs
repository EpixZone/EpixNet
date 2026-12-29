//! Per-identity X-Wing public keys in the signed xID directory. Keep the
//! v6 Mail bundle byte-compatible and bind the companion file to both
//! permanent device signatures. A caller never needs an inbox or a pool.
use super::{
    candidate_bundle, channels_enabled, published_identity_snapshot, signing, ChannelState,
    PublishedBundles, CHANNEL_CAP,
};
use async_trait::async_trait;
use epix_chain::XidIdentityStatus::Active;
use epix_crypt::sealed::{public_key, XID_RECIPIENT_DOMAIN};
use epix_pairwise_engine::bundle::recipient;
use epix_ui::{state::AppState, WsCommand, WsSession};
use serde_json::{json, Value};
use std::sync::Arc;

fn filename(signer: &str) -> String {
    format!("data-key{signer}.json")
}

fn slot(name: &str, signer: &str) -> String {
    format!("data/users/{name}/{}", filename(signer))
}

async fn local_key(state: &AppState, signer: &str) -> String {
    let seed = epix_envelope::IdentitySecret::new(
        state
            .derive_consumer_seed(XID_RECIPIENT_DOMAIN, signer)
            .await,
    );
    public_key(&seed.seed)
}

type Files = Vec<(String, Vec<u8>)>;

fn read<'a>(files: &'a Files, name: &str, signer: &str) -> Option<&'a [u8]> {
    let expected = slot(name, signer);
    files
        .iter()
        .find(|(path, _)| *path == expected)
        .map(|(_, data)| data.as_slice())
}

/// A node upgraded after its channel bundle was published also needs to
/// enroll. Check the signed set, not an unsigned draft on disk.
pub(crate) async fn current(
    state: &AppState,
    ms: &ChannelState,
    identity: &epix_user::Identity,
    row: &epix_channel::IdentityRow,
) -> bool {
    let name = identity.xid();
    let auth = &identity.auth_address;
    let files = state.xid_bundle_files(&ms.directory, &name).await;
    let Some(device) = row
        .bundle_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
    else {
        return false;
    };
    let Some(credential) = read(&files, &name, auth).and_then(|b| serde_json::from_slice(b).ok())
    else {
        return false;
    };
    device["xid"] == name
        && device["auth"] == *auth
        && recipient::verify(&device, &credential) == Some(local_key(state, auth).await.as_str())
}

pub(crate) async fn publish(
    state: &AppState,
    ms: &ChannelState,
    identity: &epix_user::Identity,
    seed: &[u8; 32],
    bundle: &Value,
) -> Result<(), String> {
    let signer = &identity.auth_address;
    let key = local_key(state, signer).await;
    let credential = recipient::issue(seed, &identity.auth_privatekey, bundle, &key)
        .ok_or("Could not sign the encryption key for this linked identity")?;
    let bytes = serde_json::to_vec(&credential).map_err(|e| e.to_string())?;
    let previous = state
        .read_xite_file_bounded(
            &ms.directory,
            &slot(&identity.xid(), signer),
            epix_content::xid::DIRECTORY_BYTES,
        )
        .await
        .ok();
    if previous.as_ref() != Some(&bytes) {
        state
            .write_identity_file_signed(
                &ms.directory,
                identity,
                &filename(signer),
                &bytes,
                previous,
            )
            .await?;
    }
    Ok(())
}

pub(super) struct Lookup;

fn request(params: &Value) -> Result<&str, String> {
    params
        .as_object()
        .filter(|p| p.len() == 1)
        .and_then(|p| p.get("name")?.as_str())
        .filter(|name| epix_content::xid::valid_name(name))
        .ok_or_else(|| "Enter one canonical xID name.".into())
}

async fn lookup(state: &Arc<AppState>, ms: &ChannelState, name: &str) -> Result<Value, String> {
    // Sync only this name. A complete signed cached set can be used when
    // directory peers are offline. A fresh finalized link is still required.
    let _ = state
        .sync_xid_names(&ms.directory, &[name.to_owned()])
        .await;
    let files = state.xid_bundle_files(&ms.directory, name).await;
    let snapshot = published_identity_snapshot(state, name)
        .await
        .map_err(|_| "Could not verify the linked identities.")?
        .filter(|s| s.finality.is_some() && s.canonical_name == name)
        .ok_or("No finalized xID record.")?;
    let devices = files
        .iter()
        .filter_map(|(path, bytes)| {
            let device = candidate_bundle(name, path, bytes)?;
            let signer = device.get("auth")?.as_str()?;
            if snapshot.status_for(signer) != Some(Active) {
                return None;
            }
            signing::Device::verified(ms, name, device)
        })
        .collect();
    let trusted = signing::trusted_devices(
        ms,
        name,
        devices,
        Some(&snapshot),
        &mut PublishedBundles::default(),
        &mut Vec::new(),
    )?;
    let mut identities = Vec::new();
    for device in trusted {
        let Some(signer) = device["auth"].as_str() else {
            continue;
        };
        let Some(bytes) = read(&files, name, signer) else {
            continue;
        };
        let credential =
            serde_json::from_slice(bytes).map_err(|_| "Invalid encryption credential.")?;
        let key =
            recipient::verify(&device, &credential).ok_or("Unverified xID encryption key.")?;
        identities.push(json!({"address": signer, "encryption_key": key}));
    }
    Ok(json!({"name": name, "identities": identities}))
}

#[async_trait]
impl WsCommand for Lookup {
    fn name(&self) -> &'static str {
        "xidKeyLookup"
    }

    async fn handle(&self, s: &WsSession, params: &Value) -> Result<Value, String> {
        let name = request(params)?;
        let address = s.address()?;
        if !s.trusted
            && (!s.wrapper
                || s.state.ui_restrict().await
                || s.state.conn_xite(s.id).as_deref() != Some(address)
                || !s.state.has_xite(address).await)
        {
            return Err("Use a local Xite to look up an encryption key.".into());
        }
        let ms = s
            .state
            .capability::<ChannelState>(CHANNEL_CAP)
            .filter(|ms| {
                ms.directory_ready
                    .load(std::sync::atomic::Ordering::Acquire)
            })
            .ok_or("Waiting for the xID directory.")?;
        if !channels_enabled(&s.state).await {
            return Err("Private Channels is disabled.".into());
        }
        lookup(&s.state, &ms, name).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_request_and_slot_are_accepted() {
        for invalid in [
            json!({"name":"../test.epix"}),
            json!({"name":"Alice.epix"}),
            json!({"name":"alice.epix", "address":"other"}),
            json!(["alice.epix"]),
        ] {
            assert!(request(&invalid).is_err());
        }
        assert_eq!(
            request(&json!({"name":"alice.epix"})).unwrap(),
            "alice.epix"
        );
        let files = vec![(slot("alice.epix", "signer1"), vec![1])];
        assert!(read(&files, "bob.epix", "signer1").is_none());
        assert!(read(&files, "alice.epix", "signer2").is_none());
    }
}
