//! Read a synced contribution using its signed version and chain-backed xID.
use super::{now_secs, read_regular_xite_file_bounded, AppState};
use epix_xite::XiteStorage;

const MAX_LIST: u64 = 64 * 1024;

fn tracker_user(path: &str) -> Option<&str> {
    let user = path
        .strip_prefix("data/users/")?
        .strip_suffix("/content.json")?;
    (!user.is_empty() && !user.contains('/')).then_some(user)
}

impl AppState {
    /// Select again on every call, so an already running reader follows new
    /// versions. A named source considers only keys linked to that xID.
    pub async fn user_tracker_list<T>(
        &self,
        address: &str,
        trusted_xid: Option<&str>,
        parse: impl Fn(&[u8]) -> Option<T>,
    ) -> Option<T> {
        let (_, contents, _) = self.verified_manifest_snapshot(address).await?;
        let parent = contents.get("data/users/content.json")?;
        let now = now_secs() as f64;
        let mut candidates: Vec<_> = contents
            .iter()
            .filter_map(|(path, child)| {
                let user = tracker_user(path)?;
                let xid = epix_content::verify::chain_cert_xid_name(parent, child)?;
                let modified = child["modified"].as_f64()?;
                let size = child["files"]["trackers.txt"]["size"].as_u64()?;
                if trusted_xid.is_some_and(|name| !xid.eq_ignore_ascii_case(name))
                    || modified <= 0.0
                    || modified > now
                    || size == 0
                    || size > MAX_LIST
                {
                    return None;
                }
                Some((modified, path, user, xid, child))
            })
            .collect();
        // On equal timestamps, every reader chooses the same directory.
        candidates.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(b.1)));
        for (_, path, user, xid, child) in candidates {
            let Ok(authority) = self.verified_signed_manifest_authority(address, path).await else {
                continue;
            };
            let _activation = self.xite_activation_gate.clone().read_owned().await;
            let Ok(_manifest) = self
                .acquire_manifest_mutex(&authority.canonical, path)
                .await
            else {
                continue;
            };
            let _tree = self
                .tree_mutation_lock(&authority.canonical)
                .lock_owned()
                .await;
            if self
                .verify_signed_manifest_authority_locked(&authority)
                .ok()
                .as_ref()
                != Some(child)
            {
                continue;
            }
            // Bind both the certificate and the actual manifest signature to
            // the selected name. An owner signature or a displayed name alone
            // cannot substitute for the contributor's signature.
            let Some(identities) = authority.xid_map.get(&xid) else {
                continue;
            };
            let Some(name) = child["cert_user_id"]
                .as_str()
                .and_then(|id| id.strip_suffix("@xid.epix"))
            else {
                continue;
            };
            let Some(cert) = child["cert_sign"].as_str() else {
                continue;
            };
            let signed = epix_content::signed_data(child);
            if !identities.iter().any(|key| {
                let Some(signature) = child["signs"][&key.address].as_str() else {
                    return false;
                };
                key.active
                    && (user == key.address || user == xid)
                    && (epix_crypt::verify(&signed, &key.address, signature)
                        || epix_crypt::verify_keccak(&signed, &key.address, signature))
                    && epix_crypt::verify_keccak(
                        &format!("{}#xid/{name}", key.address),
                        &key.address,
                        cert,
                    )
            }) {
                continue;
            }
            let entry = &child["files"]["trackers.txt"];
            let inner = format!("data/users/{user}/trackers.txt");
            let Ok(bytes) = read_regular_xite_file_bounded(&authority.storage, &inner, MAX_LIST)
            else {
                continue;
            };
            if entry["size"].as_u64() != Some(bytes.len() as u64)
                || entry["sha512"].as_str() != Some(XiteStorage::hash_bytes(&bytes).as_str())
                || entry.get("b3").is_some_and(|id| {
                    id.as_str() != Some(epix_blob::ObjId::of(&bytes).to_string().as_str())
                })
            {
                continue;
            }
            if let Some(value) = parse(&bytes) {
                return Some(value);
            }
        }
        None
    }
}
