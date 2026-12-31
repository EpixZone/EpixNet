//! Optional sparse previews use the same signed declaration and mutation
//! locks as full EDX materialization. Never stamp or advertise a preview.

use super::{AppState, EdxObjectRef, VerifiedDeclarationSection};
use crate::command::file_join::public_path;

impl AppState {
    pub(crate) async fn mirror_verified_range(
        &self,
        address: &str,
        path: &str,
        hash: &str,
        object: EdxObjectRef,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), String> {
        if !public_path(path)
            || self.xite_file_exists(address, path).await
            || self.xite_owned(address).await
            || !self.optional_fetch_allowed(address).await
            || !self.is_serving(address).await
        {
            return Ok(());
        }
        let (site, storage, permit) = self
            .edx_materialize_permit(address, path, object.id, None)
            .await?;
        let declared = self
            .verified_file_declaration(&site, path, VerifiedDeclarationSection::File)
            .ok_or("No signed optional file")?;
        if !declared.optional
            || declared.entry["sha512"].as_str() != Some(hash)
            || declared.entry["size"].as_u64() != Some(object.size)
        {
            return Err("Signed file revision changed".into());
        }
        if self.xite_owned(address).await || storage.exists(path) {
            return Ok(());
        }
        // The same object may have been downloaded under another name.
        // Install it through normal completion bookkeeping under the same
        // locks, without fetching it again or leaving a permanent preview.
        let store = self.edx_store().await.ok_or("EDX unavailable")?;
        if store.info(object.id).map_err(|_| "EDX unavailable")? == Some((object.size, true)) {
            let permit = (site, storage, permit);
            if epix_blob::bundle::is_bundleable(object.size) {
                let data = store
                    .read_verified_range(
                        object.id,
                        object.size,
                        0..object.size,
                        super::now_secs().max(0) as u64,
                    )
                    .map_err(|_| "Verified file unavailable")?;
                return self
                    .install_permitted_bytes(address, path, &data, permit)
                    .await;
            }
            return self
                .install_permitted_object(address, path, object.id, permit)
                .await;
        }
        let path = path.to_owned();
        let hash = hash.to_owned();
        let bytes = bytes.to_vec();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            storage
                .mirror_verified_range(&path, &hash, object.size, offset, &bytes)
                .map_err(|_| "Could not save a verified preview range".to_string())
        })
        .await
        .map_err(|_| "Preview worker stopped")?
    }
}
