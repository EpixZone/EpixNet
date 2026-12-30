//! A publisher answers a fresh challenge for its own verified content.json.
//! A relay can forward that proof but cannot mint one from cached root bytes.

use super::{AppState, VerifiedAuthorityContext};
use epix_edx::{fetch::MAX_SIGNED_BYTES, proof};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

const ROOT: &str = "content.json";
const BUDGET: &str = "edx.root-freshness.budget";

pub(super) fn nonce() -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes)
}

fn canonical(site: &str) -> bool {
    epix_crypt::is_xite_address(site) && !site.bytes().any(|b| b.is_ascii_uppercase())
}

fn challenge(site: &str, bytes: &[u8], nonce: [u8; 32]) -> String {
    format!(
        "EpixNet/EDX/ROOT-FRESHNESS/v1\n{site}\n{}\n{}",
        hex::encode(nonce),
        epix_blob::ObjId::of(bytes)
    )
}

/// Verify both the reply and the signed root. The caller still enforces
/// transitions from any previously accepted publisher or signer policy.
pub(super) fn verify(site: &str, bytes: &[u8], nonce: [u8; 32], reply: &[u8]) -> bool {
    if reply.len() != proof::LEN || bytes.len() > MAX_SIGNED_BYTES || !canonical(site) {
        return false;
    }
    let Ok(root) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    if root["address"] != site || root.get("inner_path").is_some_and(|path| path != ROOT) {
        return false;
    }
    // A native address commits to both keys. A legacy publisher can also
    // pin its ML-DSA key in the signed root. Malformed pins fail closed.
    let Ok(pin) = epix_content::publisher::public_key(&root) else {
        return false;
    };
    if proof::verify_xite(&challenge(site, bytes, nonce), site, reply, pin).is_none() {
        return false;
    }
    let context = VerifiedAuthorityContext {
        canonical: site,
        contents: &Default::default(),
        xid_map: &Default::default(),
        storage: None,
        staged: None,
    };
    epix_content::verify_content_file(ROOT, &root, bytes.len() as i64, &context).is_ok()
}

// Bound work across all links and Xite names on this node. Allow eight
// replies in a burst, then eight per second, with two operations in flight.
struct Budget {
    next: Mutex<Option<Instant>>,
    slots: Arc<Semaphore>,
}

impl Budget {
    fn new() -> Self {
        Self {
            next: Mutex::new(None),
            slots: Arc::new(Semaphore::new(2)),
        }
    }

    fn admit(&self, now: Instant) -> Option<OwnedSemaphorePermit> {
        let slot = self.slots.clone().try_acquire_owned().ok()?;
        let mut budget = self.next.lock().ok()?;
        let next = budget.unwrap_or(now).max(now);
        if next.duration_since(now) > Duration::from_millis(7 * 125) {
            return None;
        }
        *budget = Some(next + Duration::from_millis(125));
        Some(slot)
    }
}

impl AppState {
    fn freshness_slot(&self) -> Option<OwnedSemaphorePermit> {
        let budget = self
            .capabilities
            .write()
            .ok()?
            .entry(BUDGET.to_owned())
            .or_insert_with(|| Arc::new(Budget::new()))
            .clone()
            .downcast::<Budget>()
            .ok()?;
        budget.admit(Instant::now())
    }

    async fn publisher_registration(&self, site: &str) -> Option<(String, u64, u64)> {
        if self.offline_by_policy() || self.pending_updates.lock().ok()?.contains_key(site) {
            return None;
        }
        let xites = self.xites.read().await;
        let (name, entry) = xites.get_key_value(site).or_else(|| {
            xites
                .iter()
                .find(|(_, item)| item.registered_address.as_deref() == Some(site))
        })?;
        if !entry.settings.own
            || !entry.settings.serving
            || entry.registered_address.as_deref() != Some(site)
            || entry.content.as_ref()?["address"] != site
        {
            return None;
        }
        Some((
            name.clone(),
            entry.membership_generation,
            self.verified_index_epoch(site),
        ))
    }

    /// The requester supplies only an address and nonce. Read the exact
    /// accepted root locally, never a peer-supplied digest or signing payload.
    pub async fn answer_root_freshness(&self, address: &str, nonce: [u8; 32]) -> Option<Vec<u8>> {
        if !canonical(address) {
            return None;
        }
        let registration = self.publisher_registration(address).await?;
        let permit = self.freshness_slot()?;
        let key = Zeroizing::new(self.xite_privatekey(address).await?);
        // Native sign_xite checks the pair. Legacy signing alone does not
        // enforce an address match, so check its account before signing.
        if !epix_crypt::is_pq_xite(address)
            && epix_crypt::privatekey_to_address(&key).ok()? != address
        {
            return None;
        }
        let seed = self.evx_owner_seed(address, &key).await?;
        let bytes = self
            .edx_read_verified_signed(&registration.0, ROOT, MAX_SIGNED_BYTES as u64)
            .await?;
        let site = address.to_owned();
        let response = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            proof::sign_xite(&challenge(&site, &bytes, nonce), &site, &key, &seed)
        })
        .await
        .ok()?
        .ok()?;
        // Discard a reply if signing raced a pause, re-registration or new
        // verified generation.
        (self.publisher_registration(address).await? == registration).then_some(response)
    }
}

#[cfg(test)]
pub(super) fn test_proof(
    site: &str,
    bytes: &[u8],
    nonce: [u8; 32],
    key: &str,
    seed: &[u8; 32],
) -> Vec<u8> {
    proof::sign_xite(&challenge(site, bytes, nonce), site, key, seed).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_proof_binds_the_site_nonce_protocol_and_exact_signed_bytes() {
        let key = epix_crypt::new_seed();
        let site = epix_crypt::privatekey_to_address(&key).unwrap();
        let seed = nonce().unwrap();
        let n = nonce().unwrap();
        let mut root = json!({"address": site, "modified": 1.0, "files": {}});
        epix_content::sign(&mut root, &key).unwrap();
        let bytes = epix_content::dumps_content(&root).into_bytes();
        let reply = test_proof(&site, &bytes, n, &key, &seed);
        assert!(verify(&site, &bytes, n, &reply));
        assert!(!verify(&site, &bytes, nonce().unwrap(), &reply));
        let other = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        assert!(!verify(&other, &bytes, n, &reply));
        assert!(!verify(&site.to_uppercase(), &bytes, n, &reply));
        assert!(!verify(&site, &bytes, n, &reply[1..]));
        let ping = format!("EpixNet/EDX/EVX-PING/v2\n{site}\n{}", hex::encode(n));
        let different_role = proof::sign_xite(&ping, &site, &key, &seed).unwrap();
        assert!(!verify(&site, &bytes, n, &different_role));

        let mut reformatted = bytes.clone();
        reformatted.push(b'\n');
        assert!(!verify(&site, &reformatted, n, &reply));
        root["modified"] = json!(2.0);
        let draft = epix_content::dumps_content(&root).into_bytes();
        let reply = test_proof(&site, &draft, n, &key, &seed);
        assert!(!verify(&site, &draft, n, &reply));
    }

    #[test]
    fn legacy_enrollment_requires_the_pinned_publisher_key() {
        let key = epix_crypt::new_seed();
        let site = epix_crypt::privatekey_to_address(&key).unwrap();
        let seed = nonce().unwrap();
        let n = nonce().unwrap();
        let mut root = json!({
            "address": site, "inner_path": ROOT, "modified": 1.0, "files": {},
        });
        epix_content::publisher::sign(&mut root, &key, &seed).unwrap();
        let bytes = epix_content::dumps_content(&root).into_bytes();
        let reply = test_proof(&site, &bytes, n, &key, &seed);
        assert!(verify(&site, &bytes, n, &reply));
        let unrelated = test_proof(&site, &bytes, n, &key, &nonce().unwrap());
        assert!(!verify(&site, &bytes, n, &unrelated));
    }

    #[tokio::test]
    async fn only_a_serving_owner_answers_for_the_verified_root() {
        for native in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let owner = AppState::with_data_dir("freshness", directory.path());
            let (site, _) = if native {
                owner.create_xite().await.unwrap()
            } else {
                owner.create_legacy_xite().await.unwrap()
            };
            let storage = owner.xite_storage(&site).await.unwrap();
            let bytes = storage.read(ROOT).unwrap();
            let n = nonce().unwrap();
            let reply = owner.answer_root_freshness(&site, n).await.unwrap();
            assert!(verify(&site, &bytes, n, &reply));
            assert!(owner.answer_root_freshness("alias.epix", n).await.is_none());
            owner.set_offline_by_policy(true);
            assert!(owner.answer_root_freshness(&site, n).await.is_none());
            owner.set_offline_by_policy(false);
            owner.set_owned_checked(&site, false).await.unwrap();
            assert!(owner.answer_root_freshness(&site, n).await.is_none());
            owner.set_owned_checked(&site, true).await.unwrap();
            storage.write(ROOT, b"{}").unwrap();
            assert!(owner.answer_root_freshness(&site, n).await.is_none());
            storage.write(ROOT, &bytes).unwrap();
            assert!(owner.answer_root_freshness(&site, n).await.is_some());
            owner.set_serving_checked(&site, false).await.unwrap();
            assert!(owner.answer_root_freshness(&site, n).await.is_none());
        }
    }

    #[tokio::test]
    async fn owner_flag_without_matching_keys_cannot_issue_a_proof() {
        let directory = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("freshness", directory.path());
        let (site, _) = state.create_legacy_xite().await.unwrap();
        // Model an inconsistent local registration without bypassing the
        // cryptographic checks made by the responder.
        for wrong in [epix_crypt::new_seed(), String::new()] {
            state
                .user
                .write()
                .await
                .set_xite_privatekey(&site, &wrong)
                .unwrap();
            assert!(state
                .answer_root_freshness(&site, nonce().unwrap())
                .await
                .is_none());
        }
    }

    #[test]
    fn issuance_caps_concurrent_signing_and_refills_without_an_unbounded_queue() {
        let budget = Budget::new();
        let now = Instant::now();
        let first = budget.admit(now).unwrap();
        let second = budget.admit(now).unwrap();
        assert!(budget.admit(now).is_none());
        drop((first, second));
        for _ in 2..8 {
            assert!(budget.admit(now).is_some());
        }
        assert!(budget.admit(now).is_none());
        assert!(budget.admit(now + Duration::from_millis(125)).is_some());
        assert!(budget.admit(now + Duration::from_millis(125)).is_none());
    }
}
