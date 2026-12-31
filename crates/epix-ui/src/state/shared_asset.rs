//! A provider can export specific installed scripts and styles to other Xites.
//! This read never installs a provider, fetches a file, or changes permissions.
use super::{AppState, VerifiedDeclarationSection, XiteStorage};
use crate::command::{WsCommand, WsSession};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;

pub(crate) const COMMAND: &str = "sharedAssetGet";
pub(crate) const UNAVAILABLE: &str = "Shared asset unavailable";
const ROOT: &str = "content.json";
const MAX_BYTES: u64 = 2 * 1024 * 1024;

pub(crate) struct SharedAssetGet;

#[async_trait]
impl WsCommand for SharedAssetGet {
    fn name(&self) -> &'static str {
        COMMAND
    }

    async fn handle(&self, session: &WsSession, params: &Value) -> Result<Value, String> {
        let asset = params["url"]
            .as_str()
            .and_then(Asset::parse)
            .ok_or(UNAVAILABLE)?;
        let bytes = asset.read(&session.state).await.ok_or(UNAVAILABLE)?;
        Ok(Value::String(STANDARD.encode(bytes)))
    }
}

struct Asset<'a> {
    address: &'a str,
    path: &'a str,
    digest: &'a str,
}

impl<'a> Asset<'a> {
    fn parse(url: &'a str) -> Option<Self> {
        let (address, rest) = url.strip_prefix("epix://")?.split_once('/')?;
        let (path, digest) = rest.split_once("?sha512=")?;
        if !epix_crypt::is_xite_address(address)
            || address.bytes().any(|c| c.is_ascii_uppercase())
            || digest.len() != 64
            || !digest
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || !asset_path(path)
        {
            return None;
        }
        Some(Self {
            address,
            path,
            digest,
        })
    }

    async fn read(&self, state: &AppState) -> Option<Vec<u8>> {
        let _activation = state.xite_activation_gate.clone().read_owned().await;
        let (key, generation) = state.live_registration(self.address).await?;
        if state.siteblock_reason(self.address).await.is_some()
            || (key != self.address && state.siteblock_reason(&key).await.is_some())
        {
            return None;
        }
        let _manifest = state
            .acquire_manifest_mutex(self.address, ROOT)
            .await
            .ok()?;
        let _tree = state.tree_mutation_lock(self.address).lock_owned().await;
        let xites = state.xites.read().await;
        let provider = xites.get(&key)?;
        let root = state.verified_manifest_content_locked(self.address, ROOT)?;
        if !provider.settings.serving
            || provider.membership_generation != generation
            || provider.content.as_ref() != Some(&root)
            || root["address"] != self.address
        {
            return None;
        }
        let size = self.export_size(&root)?;
        let file = state.verified_file_declaration(
            self.address,
            self.path,
            VerifiedDeclarationSection::File,
        )?;
        if file.optional || file.governing != ROOT || file.entry != root["files"][self.path] {
            return None;
        }
        // A local draft can change the on-disk root before it is signed and
        // accepted. Only the active verified revision can export an asset.
        let raw = provider.storage.read_bounded(ROOT, 4 * 1024 * 1024).ok()?;
        if serde_json::from_slice::<Value>(&raw).ok()? != root {
            return None;
        }
        let bytes = provider.storage.read_bounded(self.path, size).ok()?;
        (bytes.len() as u64 == size && XiteStorage::hash_bytes(&bytes) == self.digest)
            .then_some(bytes)
    }

    fn export_size(&self, root: &Value) -> Option<u64> {
        let exports = root["shared_assets"].as_array()?;
        if !exports.iter().all(Value::is_string) || !exports.iter().any(|path| path == self.path) {
            return None;
        }
        let file = &root["files"][self.path];
        let size = file["size"].as_u64()?;
        ((1..=MAX_BYTES).contains(&size) && file["sha512"] == self.digest).then_some(size)
    }
}

fn asset_path(path: &str) -> bool {
    if path.len() > 256 || !epix_content::verify::is_valid_relative_path(path) {
        return false;
    }
    let (dir, file) = path.rsplit_once('/').unwrap_or(("", path));
    // Only static asset folders, never virtual paths, data or user directories.
    if !dir.is_empty()
        && !dir.split('/').all(|part| {
            matches!(
                part,
                "assets" | "css" | "dist" | "js" | "lib" | "scripts" | "styles" | "vendor"
            )
        })
    {
        return false;
    }
    (file.ends_with(".js") || file.ends_with(".css"))
        && file.as_bytes()[0].is_ascii_alphanumeric()
        && file
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}
