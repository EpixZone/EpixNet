//! Device trust is shared across channel Xites. A generation number alone
//! cannot pin a device: replacing its permanent IK would start a new counter.
//! Only a finalized, active xID link can enroll a remote signing key. A
//! directory refresh (including a newer generation) never replaces it.

use super::{now_ms, week_of_ms, ChannelState, PublishedBundles};
use epix_chain::{XidIdentitySnapshot, XidIdentityStatus};
use epix_envelope::BundleInfo;
use serde_json::Value;
use std::collections::HashMap;

pub(super) fn matches_pin(
    ms: &ChannelState,
    name: &str,
    auth: &str,
    keys: &BundleInfo,
    enroll: bool,
) -> Result<bool, String> {
    ms.identity_db
        .check_signing_pin(name, auth, &keys.ik, &keys.signing_key_hash, enroll)
        .map_err(|e| e.to_string())
}

// Several generations signed by the same device may coexist. If two
// different keys claim it at first use, file order cannot decide trust.
type DeviceKeys = ([u8; 32], [u8; 32]);

#[derive(Default)]
struct Candidates {
    by_auth: HashMap<String, Option<DeviceKeys>>,
    by_ik: HashMap<[u8; 32], Option<String>>,
}

fn record<K: Eq + std::hash::Hash, V: Eq>(map: &mut HashMap<K, Option<V>>, key: K, value: V) {
    map.entry(key)
        .and_modify(|old| {
            if old.as_ref() != Some(&value) {
                *old = None;
            }
        })
        .or_insert(Some(value));
}

impl Candidates {
    fn add(&mut self, auth: &str, keys: &BundleInfo) {
        record(
            &mut self.by_auth,
            auth.to_owned(),
            (keys.ik, keys.signing_key_hash),
        );
        record(&mut self.by_ik, keys.ik, auth.to_owned());
    }

    fn unique(&self, auth: &str, keys: &BundleInfo) -> bool {
        self.by_auth.get(auth) == Some(&Some((keys.ik, keys.signing_key_hash)))
            && self.by_ik.get(&keys.ik).and_then(Option::as_deref) == Some(auth)
    }
}

// A revoked signer cannot bind a new IK to itself. Remember its IK only if
// the binding already existed. The address itself is always tombstoned by
// record_snapshot_revocations, even when no directory file is available.
fn allowed_by_chain(
    ms: &ChannelState,
    name: &str,
    device: &Device,
    snapshot: Option<&XidIdentitySnapshot>,
    out: &mut PublishedBundles,
    newly_revoked: &mut Vec<epix_channel::RevokedDevice>,
) -> Result<bool, String> {
    let Some(view) = snapshot else {
        return Ok(true);
    };
    if view.canonical_name != name {
        return Ok(false);
    }
    match view.status_for(&device.auth) {
        Some(XidIdentityStatus::Active) => Ok(true),
        Some(XidIdentityStatus::Revoked) => {
            if matches_pin(ms, name, &device.auth, &device.keys, false)? {
                let peer_ik = hex::encode(device.keys.ik);
                out.revoked_devices
                    .insert((name.to_owned(), peer_ik.clone()));
                newly_revoked.push(epix_channel::RevokedDevice {
                    xid: name.to_owned(),
                    auth_address: device.auth.clone(),
                    peer_ik,
                });
            }
            Ok(false)
        }
        None => Ok(false),
    }
}

pub(super) struct Device {
    pub(super) auth: String,
    pub(super) keys: BundleInfo,
    bundle: Value,
}

impl Device {
    pub(super) fn verified(ms: &ChannelState, name: &str, bundle: Value) -> Option<Self> {
        if !super::bundle_xid_matches_directory(&bundle, name) || !ms.engine.verify_bundle(&bundle)
        {
            return None;
        }
        Some(Self {
            auth: bundle["auth"].as_str()?.to_owned(),
            keys: ms.engine.bundle_info(&bundle)?,
            bundle,
        })
    }
}

/// Authenticate and pin before IK deduplication, session backfill or
/// advancing the separate prekey-generation counters.
pub(super) fn trusted_devices(
    ms: &ChannelState,
    name: &str,
    devices: Vec<Device>,
    snapshot: Option<&XidIdentitySnapshot>,
    out: &mut PublishedBundles,
    newly_revoked: &mut Vec<epix_channel::RevokedDevice>,
) -> Result<Vec<Value>, String> {
    let week = week_of_ms(now_ms());
    let mut candidates = Candidates::default();
    let mut eligible = Vec::new();
    for device in devices {
        if !allowed_by_chain(ms, name, &device, snapshot, out, newly_revoked)? {
            continue;
        }
        let ik = hex::encode(device.keys.ik);
        if ms
            .db
            .is_device_revoked(name, Some(&device.auth), &ik)
            .map_err(|e| e.to_string())?
        {
            continue;
        }
        if snapshot.is_some_and(|view| view.finality.is_some())
            && epix_pairwise_engine::bundle::may_open_in_week(device.keys.exp, week)
        {
            candidates.add(&device.auth, &device.keys);
        }
        eligible.push(device);
    }
    let mut trusted = Vec::new();
    for Device { auth, keys, bundle } in eligible {
        let enroll = candidates.unique(&auth, &keys);
        if matches_pin(ms, name, &auth, &keys, enroll)? {
            trusted.push(bundle);
        } else {
            out.untrusted.insert(name.to_owned());
        }
    }
    Ok(super::refine_device_bundles(trusted, &[]))
}

#[cfg(test)]
mod tests {
    use super::{
        now_ms, trusted_devices, week_of_ms, ChannelState, Device, PublishedBundles,
        XidIdentitySnapshot, XidIdentityStatus,
    };
    use crate::channel::test_support::{device_seed, signed_bundle_until, signed_bundle_with_key};
    use epix_chain::{XidFinalityBinding, XidIdentityAuth};
    use epix_channel::{ChannelDb, IdentityDb};
    use epix_pairwise_engine::PairwiseEngine;
    use serde_json::Value;
    use std::sync::Arc;

    const NAME: &str = "alice.epix";

    fn channel(db: Arc<IdentityDb>, xite: &str) -> ChannelState {
        ChannelState::new(
            Arc::new(ChannelDb::memory().unwrap()),
            db,
            Arc::new(PairwiseEngine),
            "directory".into(),
            xite.into(),
        )
    }

    fn view(bundle: &Value) -> XidIdentitySnapshot {
        XidIdentitySnapshot {
            canonical_name: NAME.into(),
            identities: vec![XidIdentityAuth {
                auth_address: bundle["auth"].as_str().unwrap().into(),
                status: XidIdentityStatus::Active,
                revoked_at: 0,
                revoked_at_time: 0,
            }],
            finality: Some(XidFinalityBinding {
                height: 7,
                digest: [1; 32],
            }),
        }
    }

    fn accept(
        ms: &ChannelState,
        bundles: &[&Value],
        snapshot: Option<&XidIdentitySnapshot>,
    ) -> Vec<Value> {
        let devices = bundles
            .iter()
            .filter_map(|b| Device::verified(ms, NAME, (*b).clone()))
            .collect();
        trusted_devices(
            ms,
            NAME,
            devices,
            snapshot,
            &mut PublishedBundles::default(),
            &mut vec![],
        )
        .unwrap()
    }

    #[test]
    fn chain_status_signatures_and_expiry_gate_first_use() {
        let ms = channel(Arc::new(IdentityDb::memory().unwrap()), "one");
        let key = epix_crypt::new_seed();
        let seed = device_seed();
        let bundle = signed_bundle_with_key(seed, NAME, &key, 1).0;
        let active = view(&bundle);
        let mut unconfirmed = active.clone();
        unconfirmed.finality = None;
        assert!(accept(&ms, &[&bundle], None).is_empty());
        assert!(accept(&ms, &[&bundle], Some(&unconfirmed)).is_empty());
        let mut wrong = active.clone();
        wrong.canonical_name = "bob.epix".into();
        assert!(accept(&ms, &[&bundle], Some(&wrong)).is_empty());
        let mut missing = active.clone();
        missing.identities.clear();
        assert!(accept(&ms, &[&bundle], Some(&missing)).is_empty());
        let mut revoked = active.clone();
        revoked.identities[0].status = XidIdentityStatus::Revoked;
        assert!(accept(&ms, &[&bundle], Some(&revoked)).is_empty());
        let expired = signed_bundle_until(seed, NAME, &key, 1, week_of_ms(now_ms()) - 1).0;
        assert!(accept(&ms, &[&expired], Some(&active)).is_empty());
        for field in ["auth_sig", "dsa_sig"] {
            let mut invalid = bundle.clone();
            invalid[field] = Value::Null;
            assert!(accept(&ms, &[&invalid], Some(&active)).is_empty());
        }
        assert!(accept(&ms, &[&bundle], None).is_empty(), "no premature pin");
        assert_eq!(
            accept(&ms, &[&bundle], Some(&active)),
            std::slice::from_ref(&bundle)
        );
        assert!(accept(&ms, &[&bundle], Some(&revoked)).is_empty());
        ms.db
            .remember_revoked_device(NAME, bundle["auth"].as_str(), "", now_ms())
            .unwrap();
        assert!(accept(&ms, &[&bundle], None).is_empty());
        assert!(accept(&ms, &[&bundle], Some(&active)).is_empty());
    }

    #[test]
    fn both_signatures_cannot_replace_a_pinned_device_across_xites_or_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.db");
        let key = epix_crypt::new_seed();
        let seed = device_seed();
        let first = signed_bundle_with_key(seed, NAME, &key, 1).0;
        let rotated = signed_bundle_with_key(seed, NAME, &key, 2).0;
        let different = signed_bundle_with_key(device_seed(), NAME, &key, 99).0;
        let active = view(&first);
        {
            let ms = channel(Arc::new(IdentityDb::open(&path).unwrap()), "one");
            assert!(ms.engine.verify_bundle(&different));
            // Two otherwise valid devices claim the same linked address.
            assert!(accept(&ms, &[&different, &first], Some(&active)).is_empty());
            assert!(accept(&ms, &[&first, &different], Some(&active)).is_empty());
            assert_eq!(
                accept(&ms, &[&first], Some(&active)),
                std::slice::from_ref(&first)
            );
        }
        let ms = channel(Arc::new(IdentityDb::open(&path).unwrap()), "two");
        assert!(accept(&ms, &[&different], None).is_empty());
        assert!(accept(&ms, &[&different], Some(&active)).is_empty());
        assert_eq!(
            accept(&ms, &[&different, &first, &rotated], Some(&active)),
            std::slice::from_ref(&rotated)
        );
        assert_eq!(
            accept(&ms, &[&rotated], None),
            std::slice::from_ref(&rotated)
        );
        let other = epix_crypt::new_seed();
        let rebound = signed_bundle_with_key(seed, NAME, &other, 100).0;
        assert!(accept(&ms, &[&rebound], Some(&view(&rebound))).is_empty());
        let sibling = signed_bundle_with_key(device_seed(), NAME, &other, 1).0;
        assert_eq!(
            accept(&ms, &[&sibling], Some(&view(&sibling))),
            std::slice::from_ref(&sibling)
        );
    }
}
