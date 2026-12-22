//! User signatures belong to the authenticated signing account on this hub.
//! Existing posts keep their original bytes, clocks, and OR-set identities.
use super::*;
use epix_content::user_proof::{LEGACY, PINS, PROOF};

pub(super) fn check_manifest_edit(
    storage: &XiteStorage,
    path: &str,
    replacement: Option<&[u8]>,
) -> Result<(), String> {
    if !path
        .rsplit('/')
        .next()
        .is_some_and(|name| crate::page_path::same_name(name, "content.json"))
    {
        return Ok(());
    }
    let old = if storage.exists(path) {
        let bytes = storage.read(path).map_err(|e| e.to_string())?;
        serde_json::from_slice::<Value>(&bytes).ok()
    } else {
        None
    };
    let draft = replacement.and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok());
    for field in [PROOF, PINS, LEGACY] {
        if old.as_ref().and_then(|m| m.get(field)) != draft.as_ref().and_then(|m| m.get(field)) {
            return Err("User signing credentials can only change through verified signing".into());
        }
    }
    Ok(())
}

impl AppState {
    pub(super) fn check_user_transition(
        &self,
        canonical: &str,
        path: &str,
        content: &Value,
    ) -> Result<(), String> {
        if let Some(accepted) = self.verified_manifest_content_locked(canonical, path) {
            epix_content::user_proof::check_transition(&accepted, content)?;
        }
        Ok(())
    }

    /// Freeze exact classical history on the first dual-signed publication.
    /// A timestamp would allow a backdated edit. No previously signed record
    /// needs to be re-signed or assigned to the identity doing the upgrade.
    pub(super) fn prepare_user_history(
        &self,
        path: &str,
        xite: &Xite,
        context: &VerifiedAuthorityContext<'_>,
        extend: &mut serde_json::Map<String, Value>,
    ) -> Result<(), String> {
        let Some(old) = self.verified_manifest_content_locked(context.canonical, path) else {
            return Ok(());
        };
        if old.get(PROOF).is_some() {
            return Ok(());
        }
        let signers = epix_content::verify::valid_signers(path, &old, context);
        let mut snapshot = serde_json::Map::new();
        for relative in epix_content::declared_merge_files(&old) {
            let full = Self::child_merge_full_path(path, &relative);
            let bytes = xite
                .storage
                .read_bounded(&full, MAX_MERGE_DELTA_OBJECT_BYTES)
                .map_err(|_| format!("Sync {full} before upgrading this user's signing keys"))?;
            let records = epix_content::RecordContext::of(
                context.canonical,
                &full,
                context.contents.get("content.json"),
            );
            let (verified, _) = Self::verify_merge_copy(&bytes, &signers, &records)?;
            let digests: std::collections::BTreeSet<_> = epix_content::records_of(&verified)
                .iter()
                .filter(|r| r.get(epix_content::record::hybrid::PROOF).is_none())
                .map(epix_content::record::hybrid::legacy_digest)
                .collect();
            if !digests.is_empty() {
                snapshot.insert(relative, json!(digests));
            }
        }
        if !snapshot.is_empty() {
            extend.insert(LEGACY.to_owned(), Value::Object(snapshot));
        }
        Ok(())
    }
}
