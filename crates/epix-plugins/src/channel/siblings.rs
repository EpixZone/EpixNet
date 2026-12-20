//! A device checks that the other devices of its name can still be written
//! to, as far as its own copy of the name's folder tells.
//!
//! Every device of a name writes its bundle into one folder of the directory,
//! and that folder has one signer at a time: whoever signs it signs its own
//! copy of every file. Two devices that sign close together each sign over an
//! old copy of the other's bundle. When one signature is later than the other
//! it wins everywhere, the losing device then finds its own bundle replaced by
//! an older one and publishes again, and the folder is whole.
//!
//! When both sign in the same second neither version replaces the other. Each
//! device holds its own version, in which its own bundle is current and its
//! sibling's is old, and the rest of the network holds one of the two. A
//! sender that holds one version cannot write to the device of the other.
//! Nothing in a device's own files says so, except this: its sibling's bundle
//! is one that no sender can use.
//!
//! So a device that sees such a sibling bundle signs the folder again, a few
//! times at most and at random moments. A later signature wins everywhere, and
//! a sibling that is alive then repairs its own bundle in it. A sibling that
//! is gone costs these few signatures and no more.

use super::{bundle_path_parts, ChannelState};
use epix_envelope::Engine;
use epix_ui::state::AppState;
use serde_json::Value;
use std::sync::Arc;

/// How often a device signs its folder again for one state of its siblings.
pub(crate) const NUDGES: u32 = 3;
/// The wait before the first of them, and the unit the later waits grow by.
/// A publish reaches the peers of the directory within seconds, so a sibling
/// bundle that is still old after this long is not on its way.
pub(crate) const NUDGE_AFTER_MS: i64 = 15 * 1000;

/// The bundle files in one name's folder that belong to another device and
/// that no sender can use in `week`: of a version this build does not read,
/// not validly signed, or past their `exp`. Named with a digest of their
/// bytes, so that a changed file is a new state. Empty when there are none.
///
/// `files` are the folder's bundle files, each with its name and bytes. A file
/// that does not say whose it is counts for nothing.
pub(crate) fn unusable_siblings(
    engine: &dyn Engine,
    my_auth: &str,
    week: i64,
    files: &[(String, Vec<u8>)],
) -> String {
    use sha2::Digest as _;
    let mut found: Vec<String> = files
        .iter()
        .filter_map(|(name, bytes)| {
            let bundle = serde_json::from_slice::<Value>(bytes).ok()?;
            let auth = bundle.get("auth").and_then(Value::as_str)?;
            if auth == my_auth {
                return None;
            }
            let usable = engine.verify_bundle(&bundle)
                && engine
                    .bundle_info(&bundle)
                    .is_some_and(|info| epix_pairwise_engine::bundle::may_open_in_week(info.exp, week));
            (!usable).then(|| {
                let digest = hex::encode(sha2::Sha256::digest(bytes));
                format!("{name}:{}", &digest[..16])
            })
        })
        .collect();
    found.sort();
    found.join(",")
}

/// When a device signs its folder again for what [`unusable_siblings`] found.
#[derive(Default)]
pub(crate) struct Nudge {
    evidence: String,
    attempts: u32,
    next_ms: i64,
}

impl Nudge {
    /// Whether to sign again now. `evidence` is what [`unusable_siblings`]
    /// returned; `jitter_ms` is a random time below [`NUDGE_AFTER_MS`], which
    /// keeps two devices that started together from signing together again.
    pub(crate) fn due(&mut self, evidence: &str, now_ms: i64, jitter_ms: i64) -> bool {
        if evidence.is_empty() {
            *self = Nudge::default();
            return false;
        }
        if self.evidence != evidence {
            *self = Nudge {
                evidence: evidence.to_string(),
                attempts: 0,
                next_ms: now_ms + NUDGE_AFTER_MS + jitter_ms,
            };
            return false;
        }
        if self.attempts >= NUDGES || now_ms < self.next_ms {
            return false;
        }
        self.attempts += 1;
        self.next_ms = now_ms + (NUDGE_AFTER_MS << self.attempts) + jitter_ms;
        true
    }

    /// How many times this state of the siblings has been signed for.
    pub(crate) fn attempts(&self) -> u32 {
        self.attempts
    }
}

/// Wake at the earliest scheduled repair. Rounding every device's jitter
/// to the 30-second setup tick can make simultaneous publishers tie again.
/// Ignore stale deadlines of disabled or held identities.
pub(crate) fn next_repair(ms: &ChannelState, now_ms: i64) -> Option<std::time::Duration> {
    let nudges = ms.sibling_nudges.lock().ok()?;
    nudges
        .values()
        .filter(|nudge| nudge.attempts < NUDGES && nudge.next_ms > now_ms)
        .map(|nudge| std::time::Duration::from_millis((nudge.next_ms - now_ms) as u64))
        .min()
}

/// The bundle files of the folder `data/users/<dir>/`, as this node holds
/// them.
async fn folder_bundle_files(
    state: &Arc<AppState>,
    directory: &str,
    dir: &str,
) -> Vec<(String, Vec<u8>)> {
    let content_path = format!("data/users/{dir}/content.json");
    let Some(content) = state
        .read_xite_file(directory, &content_path)
        .await
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
    else {
        return Vec::new();
    };
    let Some(declared) = content.get("files").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for name in declared.keys() {
        let path = format!("data/users/{dir}/{name}");
        if bundle_path_parts(&path).is_none() {
            continue;
        }
        if let Some(bytes) = state.read_xite_file(directory, &path).await {
            files.push((name.clone(), bytes));
        }
    }
    files
}

/// Whether the device of `identity_id` should sign its name's folder again
/// now, because a sibling's bundle in it is one no sender can use. `Some` with
/// the number of this attempt when it should.
pub(crate) async fn nudge_due(
    state: &Arc<AppState>,
    ms: &ChannelState,
    identity_id: i64,
    my_auth: &str,
    dir: &str,
    now_ms: i64,
) -> Option<u32> {
    let files = folder_bundle_files(state, &ms.directory, dir).await;
    let evidence = unusable_siblings(
        ms.engine.as_ref(),
        my_auth,
        super::week_of_ms(now_ms),
        &files,
    );
    let jitter = super::rand_u64_below(NUDGE_AFTER_MS as u64) as i64;
    let mut nudges = ms.sibling_nudges.lock().ok()?;
    let nudge = nudges.entry(identity_id).or_default();
    nudge
        .due(&evidence, now_ms, jitter)
        .then(|| nudge.attempts())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::test_support::signed_bundle_with_key;
    use crate::channel::{device_bundle_file, now_ms, week_of_ms};
    use epix_pairwise_engine::PairwiseEngine;
    use serde_json::json;

    fn file(name: &str, bundle: &Value) -> (String, Vec<u8>) {
        (name.to_string(), serde_json::to_vec(bundle).unwrap())
    }

    /// A legacy bundle from before the hybrid handshake.
    fn old_bundle(auth: &str, spk_idx: u64) -> Value {
        json!({
            "v": 3, "xid": "alice.epix", "auth": auth, "ik": "aWs=", "spk": "c3Br",
            "spk_idx": spk_idx, "auth_sig": "c2ln",
        })
    }

    #[test]
    fn a_sibling_bundle_that_no_sender_can_use_is_found_and_ones_own_is_not() {
        let engine = PairwiseEngine;
        let week = week_of_ms(now_ms());
        let (my_key, sibling_key) = (epix_crypt::new_seed(), epix_crypt::new_seed());
        let my_auth = epix_crypt::privatekey_to_address(&my_key).unwrap();
        let sibling_auth = epix_crypt::privatekey_to_address(&sibling_key).unwrap();
        let (mine, _, _) = signed_bundle_with_key([1u8; 32], "alice.epix", &my_key, 1);
        let (sibling, _, exp) = signed_bundle_with_key([2u8; 32], "alice.epix", &sibling_key, 1);
        let sibling_file = device_bundle_file(&sibling_auth);
        let find = |week: i64, files: &[(String, Vec<u8>)]| {
            unusable_siblings(&engine, &my_auth, week, files)
        };

        // Both devices current: nothing.
        let whole = [file("data.json", &mine), file(&sibling_file, &sibling)];
        assert_eq!(find(week, &whole), "");

        // The sibling still advertises the retired version of the handshake.
        let mut previous = sibling.clone();
        previous["v"] = json!(4);
        previous.as_object_mut().unwrap().remove("dsa_pk");
        previous.as_object_mut().unwrap().remove("dsa_sig");
        previous.as_object_mut().unwrap().remove("auth_sig");
        previous.as_object_mut().unwrap().sort_keys();
        let payload = format!("epix-channel/bundle-auth/v2\n{previous}");
        previous["auth_sig"] = json!(epix_crypt::sign_keccak(&payload, &sibling_key).unwrap());
        assert!(!find(week, &[file(&sibling_file, &previous)]).is_empty());
        assert!(!find(exp - 18, &whole).is_empty(), "too far ahead");

        // The sibling still has a pre-hybrid bundle.
        let split = [
            file("data.json", &mine),
            file(&sibling_file, &old_bundle(&sibling_auth, 5)),
        ];
        let evidence = find(week, &split);
        assert!(
            evidence.starts_with(&format!("{sibling_file}:")),
            "{evidence}"
        );

        // A different old file is a different state.
        let other = [
            file("data.json", &mine),
            file(&sibling_file, &old_bundle(&sibling_auth, 6)),
        ];
        assert_ne!(find(week, &other), evidence);
        assert!(!find(week, &other).is_empty());

        // This device's own old file is its own business (it republishes).
        let own_old = [
            file("data.json", &old_bundle(&my_auth, 5)),
            file(&sibling_file, &sibling),
        ];
        assert_eq!(find(week, &own_old), "");

        // A sibling bundle is usable through its `exp` week and not after.
        assert_eq!(find(exp, &whole), "");
        assert!(!find(exp + 1, &whole).is_empty());

        // A bundle whose signature does not hold is not usable either.
        let mut forged = sibling.clone();
        forged["pk_idx"] = json!(2);
        let tampered = [file("data.json", &mine), file(&sibling_file, &forged)];
        assert!(!find(week, &tampered).is_empty());

        // A file that names no device, or is no JSON, says nothing.
        let noise = [
            file("data.json", &json!({ "v": 2, "ik": "aWs=" })),
            ("data-x.json".to_string(), b"not json".to_vec()),
        ];
        assert_eq!(find(week, &noise), "");
    }

    #[test]
    fn setup_honours_the_earliest_jittered_repair_deadline() {
        let ms = ChannelState::for_test(
            Arc::new(epix_channel::ChannelDb::memory().unwrap()),
            Arc::new(PairwiseEngine),
            "lab".into(),
        );
        let now = 100_000;
        let mut nudge = Nudge::default();
        assert!(!nudge.due("old", now, 1234));
        let mut later = Nudge::default();
        assert!(!later.due("other", now, 5000));
        ms.sibling_nudges.lock().unwrap().extend([(1, nudge), (2, later)]);
        let wait = next_repair(&ms, now).unwrap();
        assert_eq!(wait.as_millis(), 16_234);
        assert!(next_repair(&ms, now + 30_000).is_none());
    }

    #[test]
    fn a_device_signs_again_three_times_at_most_for_one_state_of_its_siblings() {
        let mut nudge = Nudge::default();
        let t0 = 1_000_000;
        // Nothing found: nothing to do.
        assert!(!nudge.due("", t0, 0));
        // First seen: the wait starts, with the jitter on top.
        assert!(!nudge.due("a", t0, 500));
        assert!(!nudge.due("a", t0 + NUDGE_AFTER_MS + 499, 0));
        let t1 = t0 + NUDGE_AFTER_MS + 500;
        assert!(nudge.due("a", t1, 0));
        assert_eq!(nudge.attempts(), 1);
        // The waits grow: 2, then 4 times the unit.
        assert!(!nudge.due("a", t1 + 2 * NUDGE_AFTER_MS - 1, 0));
        let t2 = t1 + 2 * NUDGE_AFTER_MS;
        assert!(nudge.due("a", t2, 0));
        assert!(!nudge.due("a", t2 + 4 * NUDGE_AFTER_MS - 1, 0));
        let t3 = t2 + 4 * NUDGE_AFTER_MS;
        assert!(nudge.due("a", t3, 0));
        assert_eq!(nudge.attempts(), NUDGES);
        // And then no more, however long the sibling stays as it is.
        assert!(!nudge.due("a", t3 + 1000 * NUDGE_AFTER_MS, 0));

        // A changed sibling file starts the count again, after a new wait.
        assert!(!nudge.due("b", t3, 0));
        assert!(nudge.due("b", t3 + NUDGE_AFTER_MS, 0));
        // A sibling that is whole again clears it.
        assert!(!nudge.due("", t3 + NUDGE_AFTER_MS, 0));
        assert_eq!(nudge.attempts(), 0);
    }
}
