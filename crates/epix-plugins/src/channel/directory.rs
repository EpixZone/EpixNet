//! Look up exactly the names this operation needs, without enumerating
//! directory users or trusting the contents of a new envelope.
use super::{
    candidate_bundle, classify_published_name, norm_xid, normalized_recipients, now_ms,
    published_auth_bindings, registry, signing, ChannelState, PublishedBundleSources,
    PublishedBundles, SessionPeerMap,
};
use epix_channel::ChannelDb;
use epix_content::xid::{valid_name, LOOKUP_LIMIT};
use epix_envelope::EnvelopeStore;
use epix_ui::state::AppState;
use epix_ui::{WsCommand, WsSession};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

pub(super) fn requested_names(values: &[Value]) -> Result<Vec<String>, String> {
    let names = normalized_recipients(values);
    if names.len() > LOOKUP_LIMIT {
        return Err(format!("at most {LOOKUP_LIMIT} xID names per request"));
    }
    if !names.iter().all(|name| valid_name(name)) {
        return Err("invalid xID name".into());
    }
    Ok(names)
}

pub(super) enum BundleQuery<'a> {
    Requested(&'a [String]),
    Scan,
    Pending(&'a PendingClaims),
}

#[derive(Default)]
pub(super) struct PendingClaims {
    keys: HashMap<String, HashSet<String>>,
    senders: HashMap<i64, BTreeSet<String>>,
    local: BTreeSet<String>,
}

impl PendingClaims {
    /// Only the bounded private quarantine supplies candidates. Never use
    /// visible pool metadata or the conversation roster inside a message.
    pub(super) fn read(db: &ChannelDb, now: i64) -> Result<Self, String> {
        let mut claims = Self::default();
        if !db.has_pending_openers().map_err(|e| e.to_string())? {
            return Ok(claims);
        }
        let tags = db.pending_opener_tags(now).map_err(|e| e.to_string())?;
        let active: HashMap<_, _> = db
            .identities()
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|row| row.enabled)
            .map(|row| (row.identity_id, norm_xid(&row.xid)))
            .collect();
        for tag in tags {
            // Retry reports individual damaged rows without blocking others.
            let Ok(Some(row)) = db.pending_opener(&tag) else {
                continue;
            };
            let Some(local) = active.get(&row.identity_id) else {
                continue;
            };
            let (Some(sender), Some(session)) = (row.sender_xid, row.new_session) else {
                continue;
            };
            let name = norm_xid(&sender);
            if valid_name(&name) {
                claims.local.insert(local.clone());
                claims
                    .senders
                    .entry(row.identity_id)
                    .or_default()
                    .insert(name.clone());
                claims.keys.entry(name).or_default().insert(session.peer_ik);
            }
        }
        Ok(claims)
    }

    pub(super) async fn for_channel(ms: &ChannelState) -> Result<Self, String> {
        let db = ms.db.clone();
        tokio::task::spawn_blocking(move || Self::read(&db, now_ms()))
            .await
            .map_err(|e| format!("pending mail task failed: {e}"))?
    }

    pub(super) fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    fn matches(&self, name: &str, devices: &[signing::Device]) -> bool {
        self.keys.get(name).is_some_and(|keys| {
            devices
                .iter()
                .any(|device| keys.contains(&hex::encode(device.keys.ik)))
        })
    }
}

/// Even if an established peer's bundle has disappeared, we must still
/// classify that session against fresh chain revocations.
struct Targets {
    selected: BTreeSet<String>,
    sessions: SessionPeerMap,
    local: BTreeSet<String>,
}

impl Targets {
    fn for_query(db: &ChannelDb, query: &BundleQuery<'_>) -> Result<Self, String> {
        let mut local = BTreeSet::new();
        let mut selected: BTreeSet<_> = match query {
            BundleQuery::Requested(names) => names.iter().cloned().collect(),
            BundleQuery::Scan => {
                for row in db.identities().map_err(|e| e.to_string())? {
                    if row.enabled {
                        local.insert(norm_xid(&row.xid));
                    }
                }
                local.clone()
            }
            BundleQuery::Pending(claims) => {
                local.clone_from(&claims.local);
                local.iter().chain(claims.keys.keys()).cloned().collect()
            }
        };
        let mut sessions = SessionPeerMap::new();
        for peer in db.session_peers().map_err(|e| e.to_string())? {
            let name = norm_xid(&peer.xid);
            if matches!(query, BundleQuery::Scan) {
                selected.insert(name.clone());
            }
            if selected.contains(&name) {
                sessions.entry(name).or_default().push(peer);
            }
        }
        selected.retain(|name| valid_name(name));
        Ok(Self {
            selected,
            sessions,
            local,
        })
    }

    /// A name alone never makes a sender known. In manual mode only a
    /// handshake matching an established key may refresh a contact.
    fn known(&self, name: &str, query: &BundleQuery<'_>) -> bool {
        if self.local.contains(name) {
            return true;
        }
        let Some(peers) = self.sessions.get(name) else {
            return false;
        };
        match query {
            BundleQuery::Pending(claims) => claims
                .keys
                .get(name)
                .is_some_and(|keys| peers.iter().any(|peer| keys.contains(&peer.peer_ik))),
            _ => true,
        }
    }

    fn refresh(&self, query: &BundleQuery<'_>) -> Vec<String> {
        self.selected
            .iter()
            .filter(|name| match query {
                BundleQuery::Requested(_) => true,
                // Avoid refreshing the entire address book on a pool delta.
                // Existing ratchets need chain status, not a fresh prekey.
                BundleQuery::Scan => {
                    self.local.contains(*name)
                        || self
                            .sessions
                            .get(*name)
                            .is_some_and(|peers| peers.iter().any(|p| p.peer_auth.is_none()))
                }
                BundleQuery::Pending(_) => self.known(name, query),
            })
            .cloned()
            .collect()
    }

    /// No automatic lookups from pool metadata or other recipients. Only
    /// a locally opened first message can request its claimed sender's keys.
    fn unknown_senders(&self, query: &BundleQuery<'_>) -> Vec<String> {
        if !matches!(query, BundleQuery::Pending(_)) {
            return Vec::new();
        }
        self.selected
            .iter()
            .filter(|name| !self.known(name, query))
            .cloned()
            .collect()
    }

    fn needs_snapshot(
        &self,
        query: &BundleQuery<'_>,
        name: &str,
        devices: &[signing::Device],
    ) -> bool {
        if self.known(name, query) {
            return true;
        }
        match query {
            BundleQuery::Pending(claims) => claims.matches(name, devices),
            _ => !devices.is_empty(),
        }
    }
}

async fn read_devices(
    state: &AppState,
    ms: &ChannelState,
    name: &str,
    out: &mut PublishedBundles,
) -> Vec<signing::Device> {
    let mut devices = Vec::new();
    for (path, bytes) in state.xid_bundle_files(&ms.directory, name).await {
        let Some(bundle) = candidate_bundle(name, &path, &bytes) else {
            continue;
        };
        if let Some(device) = signing::Device::verified(ms, name, bundle) {
            devices.push(device);
        } else {
            out.untrusted.insert(name.to_owned());
        }
    }
    devices
}

pub(super) async fn load_published_bundles(
    state: &Arc<AppState>,
    ms: &ChannelState,
    query: BundleQuery<'_>,
) -> Result<PublishedBundles, String> {
    let targets = Targets::for_query(&ms.db, &query)?;
    for names in targets.refresh(&query).chunks(LOOKUP_LIMIT) {
        // On peer outages the signed local cache is still useful. The normal
        // finality, pin and revocation checks below apply regardless.
        let _ = state.sync_xid_names(&ms.directory, names).await;
    }
    for names in targets.unknown_senders(&query).chunks(LOOKUP_LIMIT) {
        let _ = state.sync_unknown_senders(&ms.directory, names).await;
    }
    let mut out = PublishedBundles::default();
    let mut newly_revoked = Vec::new();
    let sources = PublishedBundleSources {
        state,
        ms,
        sessions_by_name: &targets.sessions,
    };
    for name in &targets.selected {
        let devices = read_devices(state, ms, name, &mut out).await;
        if targets.needs_snapshot(&query, name, &devices) {
            classify_published_name(
                &sources,
                name.clone(),
                devices,
                &mut out,
                &mut newly_revoked,
            )
            .await?;
        }
    }
    // Never bind a legacy session to a directory file rejected by pinning.
    let bindings = published_auth_bindings(ms.engine.as_ref(), &out.active);
    ms.db
        .backfill_session_peer_auth(&bindings)
        .map_err(|e| e.to_string())?;
    ms.db
        .remember_revoked_devices(&newly_revoked, now_ms())
        .map_err(|e| e.to_string())?;
    if !newly_revoked.is_empty() {
        registry::share_revocations(state, &newly_revoked)?;
    }
    Ok(out)
}

/// Render claimed names only on the node's Config page. No subject, body,
/// peer key or sender claim is delivered to a Xite before verification.
pub(crate) async fn append_pending_actions(
    state: &Arc<AppState>,
    row: &epix_channel::IdentityRow,
    status: &mut Value,
) {
    let Some(actions) = status["actions"].as_array_mut() else {
        return;
    };
    let previous = actions.len();
    let automatic = state.auto_verify_senders().await;
    let label = if automatic {
        "Retry verification for"
    } else {
        "Verify unconfirmed sender"
    };
    for ms in super::active_channels(state).await {
        let Ok(claims) = PendingClaims::for_channel(&ms).await else {
            continue;
        };
        for name in claims.senders.get(&row.identity_id).into_iter().flatten() {
            actions.push(json!({
                "cmd": VERIFY_SENDER,
                "params": [{"channel": ms.xite, "auth_address": row.auth_address, "sender": name}],
                "label": format!("{label} {name}"),
            }));
        }
    }
    if actions.len() != previous {
        let detail = status["detail"].as_str().unwrap_or_default();
        let message = if automatic {
            "A message is waiting for verification. EpixNet will retry automatically."
        } else {
            "A message is waiting for verification. Approve a sender below to look up their keys."
        };
        status["detail"] = json!(format!(
            "{detail}. {message} Directory peers can see the requested name."
        ));
    }
}

const VERIFY_SENDER: &str = "channelVerifySender";

pub(super) struct ChannelVerifySender;

#[async_trait::async_trait]
impl WsCommand for ChannelVerifySender {
    fn name(&self) -> &'static str {
        VERIFY_SENDER
    }

    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        if !s.trusted {
            return Err("Only the node operator can verify pending senders".into());
        }
        let sender = p[0]["sender"]
            .as_str()
            .filter(|name| valid_name(name))
            .ok_or("Invalid sender name")?;
        let ms = super::channel_state(s, p).await?;
        let ctx = super::require_identity(s, &ms, p).await?;
        let pending = |claims: &PendingClaims| {
            claims
                .senders
                .get(&ctx.identity_id)
                .is_some_and(|names| names.contains(sender))
        };
        if !super::channel_active(&s.state, &ms).await
            || !pending(&PendingClaims::for_channel(&ms).await?)
        {
            return Err("There is no pending message for that identity and sender".into());
        }
        // The name is the only input to the ordinary directory lookup. No
        // address or peer nominated by the message can influence routing.
        let _ = s
            .state
            .sync_xid_names(&ms.directory, &[sender.to_owned()])
            .await;
        let retry = super::Scan::Batch(super::IndexBatch::PendingOpeners);
        super::index_and_prune(&s.state, &ms, retry).await?;
        if pending(&PendingClaims::for_channel(&ms).await?) {
            return Err("The sender could not be verified. The message remains pending.".into());
        }
        Ok(json!({"ok": true}))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        signing, AppState, Arc, BundleQuery, ChannelDb, ChannelState, HashSet, PendingClaims,
        Targets, WsCommand, WsSession, LOOKUP_LIMIT,
    };
    use crate::channel::test_support::{device_seed, signed_bundle};
    use crate::channel::{ChannelKeyLookup, CHANNEL_CAP, DIRECTORY_XITE};
    use epix_ui::state::{ContentSyncer, XiteEntry};
    use serde_json::json;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Lookups(Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl ContentSyncer for Lookups {
        async fn sync_user_content(&self, _: &str) -> (u64, Vec<String>) {
            panic!("a channel lookup must not request every user's directory");
        }

        async fn sync_xid_names(&self, directory: &str, names: &[String]) -> Result<(), String> {
            assert_eq!(directory, DIRECTORY_XITE);
            self.0.lock().unwrap().extend_from_slice(names);
            Ok(())
        }
    }

    #[tokio::test]
    async fn xid_key_lookup_fetches_only_authorized_requested_names() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new("lookup");
        let ms = Arc::new(ChannelState::for_test(
            Arc::new(ChannelDb::memory().unwrap()),
            Arc::new(epix_pairwise_engine::PairwiseEngine),
            DIRECTORY_XITE.into(),
        ));
        ms.db
            .upsert_identity("local.epix", "epix1local", 0, None)
            .unwrap();
        state.install_capability(CHANNEL_CAP, ms);
        state
            .add_xite(
                DIRECTORY_XITE,
                XiteEntry {
                    storage: epix_xite::XiteStorage::new(dir.path()),
                    content: None,
                },
            )
            .await;
        let lookups = Arc::new(Lookups::default());
        state.set_content_syncer(lookups.clone()).await;

        let operator = WsSession::new_trusted(state.clone(), None);
        let other = WsSession::new(state, Some("unauthorized".into()));
        let args = json!([["ALICE", "alice.epix", "Bob.EPIX"]]);
        assert!(ChannelKeyLookup.handle(&other, &args).await.is_err());
        let excessive: Vec<_> = (0..=LOOKUP_LIMIT).map(|id| format!("name{id}")).collect();
        for invalid in [json!([["../eve"]]), json!([excessive])] {
            assert!(ChannelKeyLookup.handle(&operator, &invalid).await.is_err());
        }
        assert!(lookups.0.lock().unwrap().is_empty());
        let result = ChannelKeyLookup.handle(&operator, &args).await.unwrap();
        assert_eq!(result.as_object().unwrap().len(), 2);
        assert_eq!(result["alice.epix"]["has_bundle"], false);
        assert_eq!(*lookups.0.lock().unwrap(), ["alice.epix", "bob.epix"]);
    }

    #[test]
    fn xid_pending_sender_requires_a_matching_handshake_key_before_chain_lookup() {
        let ms = ChannelState::for_test(
            Arc::new(ChannelDb::memory().unwrap()),
            Arc::new(epix_pairwise_engine::PairwiseEngine),
            DIRECTORY_XITE.into(),
        );
        let name = "alice.epix";
        let bundle = signed_bundle(device_seed(), name);
        let device = signing::Device::verified(&ms, name, bundle).unwrap();
        let mut claims = PendingClaims::default();
        claims.local.insert("bob.epix".into());
        claims
            .keys
            .insert(name.to_owned(), HashSet::from(["wrong".into()]));
        let devices = [device];
        let query = BundleQuery::Pending(&claims);
        let mut targets = Targets::for_query(&ms.db, &query).unwrap();
        assert_eq!(targets.refresh(&query), ["bob.epix"]);
        assert_eq!(targets.unknown_senders(&query), [name]);
        assert!(!targets.needs_snapshot(&query, name, &devices));
        targets.sessions.insert(
            name.to_owned(),
            vec![epix_channel::SessionPeer {
                xid: name.into(),
                peer_ik: hex::encode(devices[0].keys.ik),
                peer_auth: Some(devices[0].auth.clone()),
            }],
        );
        assert_eq!(targets.refresh(&query), ["bob.epix"]);
        assert_eq!(targets.unknown_senders(&query), [name]);
        assert!(!targets.needs_snapshot(&query, name, &devices));
        claims
            .keys
            .get_mut(name)
            .unwrap()
            .insert(hex::encode(devices[0].keys.ik));
        let query = BundleQuery::Pending(&claims);
        assert_eq!(targets.refresh(&query), ["alice.epix", "bob.epix"]);
        assert!(targets.unknown_senders(&query).is_empty());
        assert!(targets.unknown_senders(&BundleQuery::Scan).is_empty());
        assert!(targets
            .unknown_senders(&BundleQuery::Requested(&[]))
            .is_empty());
        assert!(targets.needs_snapshot(&query, name, &devices));
        targets.sessions.clear();
        assert!(targets.needs_snapshot(&query, name, &devices));
    }
}
