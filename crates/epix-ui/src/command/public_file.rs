//! One digest-pinned, signed file per selected xID. A public file store is
//! a selective Xite, never a read grant for the rest of its directory.
use super::{b64_decode, b64_encode, AppState, WsCommand, WsSession};
use crate::state::{PUBLIC_IMAGE_STORE, XID_XITE_ADDRESS};
use async_trait::async_trait;
use epix_content::xid;
use epix_xite::XiteStorage;
use serde_json::{json, Value};
use std::io::Cursor;

pub(super) const COMMANDS: &[&str] = &["publicFileGet", "publicFileGetLocal", "publicFilePublish"];
const LIMIT: usize = 256 * 1024;
const INVALID: &str = "Invalid public file reference";
const UNAVAILABLE: &str = "Signed file unavailable";
const PNG_ERROR: &str = "Choose a static, square PNG up to 256 pixels and 256 KiB";

pub(super) fn read_limit(params: &Value) -> Result<Option<u64>, String> {
    params
        .get("max_bytes")
        .map(|n| n.as_u64().ok_or_else(|| "Invalid max_bytes".into()))
        .transpose()
}

pub(super) async fn read_local(
    state: &AppState,
    address: &str,
    path: &str,
    limit: Option<u64>,
) -> Result<Option<Vec<u8>>, String> {
    if let Some(local) = state.read_tree_page(address, path, limit).await {
        return local;
    }
    let Some(max) = limit else {
        return Ok(state.read_file(address, path).await);
    };
    if !state.xite_file_exists(address, path).await {
        return Ok(None);
    }
    state
        .read_xite_file_bounded(address, path, max)
        .await
        .map(Some)
}

pub(super) enum PublicFile {
    Get,
    GetLocal,
    Publish,
}

#[async_trait]
impl WsCommand for PublicFile {
    fn name(&self) -> &'static str {
        match self {
            Self::Get => "publicFileGet",
            Self::GetLocal => "publicFileGetLocal",
            Self::Publish => "publicFilePublish",
        }
    }

    async fn handle(&self, session: &WsSession, params: &Value) -> Result<Value, String> {
        match self {
            Self::Get | Self::GetLocal => {
                let (file, digest) = Slot::parse(text(params, "url")?)?;
                let prepare = params.get("prepare_only").map_or(Ok(false), |value| {
                    value.as_bool().ok_or("Invalid prepare_only")
                })?;
                // Older nodes ignore unknown flags on publicFileGet. A separate
                // command lets passive previews fail closed on those nodes.
                let fetch = matches!(self, Self::Get);
                file.authorized(session).await?;
                file.root(&session.state, fetch).await?;
                let data = file.read(&session.state, digest, fetch).await?;
                file.authorized(session).await?;
                // A browser can now load the same verified revision by URL.
                Ok(if prepare {
                    Value::Bool(true)
                } else {
                    Value::String(b64_encode(&data))
                })
            }
            Self::Publish => {
                let file = Slot::new(
                    text(params, "address")?,
                    text(params, "directory")?,
                    text(params, "filename")?,
                )?;
                let encoded = text(params, "content_base64")?;
                if encoded.len() > LIMIT.div_ceil(3) * 4 {
                    return Err("File exceeds 256 KiB".into());
                }
                let data = b64_decode(encoded).ok_or("Invalid file encoding")?;
                file.publish(session, data).await
            }
        }
    }
}

fn text<'a>(params: &'a Value, key: &str) -> Result<&'a str, String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("Missing {key}"))
}

/// Only the default public PNG slot is addressable without a Xite session.
/// An image embed may display an already prepared file, never initiate a sync.
pub(crate) async fn profile_image(
    state: &AppState,
    path: &str,
    query: &str,
    selected: bool,
) -> Option<Vec<u8>> {
    let url = format!("epix://{PUBLIC_IMAGE_STORE}/{path}?{query}");
    let (file, digest) = Slot::parse(&url).ok()?;
    if !file.default_read() {
        return None;
    }
    file.root(state, selected).await.ok()?;
    let data = file.read(state, digest, selected).await.ok()?;
    state
        .siteblock_reason(file.address)
        .await
        .is_none()
        .then_some(data)
}

struct Slot<'a> {
    address: &'a str,
    directory: &'a str,
    filename: &'a str,
}

impl<'a> Slot<'a> {
    fn new(address: &'a str, directory: &'a str, filename: &'a str) -> Result<Self, String> {
        if !epix_crypt::is_xite_address(address)
            || !xid::valid_name(directory)
            || filename.len() > 64
            || !filename.starts_with(|c: char| c.is_ascii_lowercase())
            || !filename
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
            || filename == "content.json"
        {
            return Err(INVALID.into());
        }
        Ok(Self {
            address,
            directory,
            filename,
        })
    }

    fn parse(url: &'a str) -> Result<(Self, &'a str), String> {
        let (address, path) = url
            .strip_prefix("epix://")
            .and_then(|rest| rest.split_once("/data/users/"))
            .ok_or(INVALID)?;
        let (directory, file) = path.split_once('/').ok_or(INVALID)?;
        let (filename, digest) = file.split_once("?sha512=").ok_or(INVALID)?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(INVALID.into());
        }
        Ok((Self::new(address, directory, filename)?, digest))
    }

    fn path(&self) -> String {
        format!("data/users/{}/{}", self.directory, self.filename)
    }

    fn default_read(&self) -> bool {
        self.address == PUBLIC_IMAGE_STORE && self.filename == "avatar.png"
    }

    async fn authorized(&self, s: &WsSession) -> Result<(), String> {
        let caller = s.address()?;
        if !self.default_read() && caller != self.address {
            s.cors_target(&format!("cors-{}/{}", self.address, self.path()))
                .await?;
        }
        if s.state.siteblock_reason(self.address).await.is_some() {
            return Err(UNAVAILABLE.into());
        }
        Ok(())
    }

    async fn root(&self, state: &AppState, fetch: bool) -> Result<Value, String> {
        if fetch && !state.ensure_xite(self.address).await {
            return Err(UNAVAILABLE.into());
        }
        if !state.is_serving(self.address).await {
            return Err(UNAVAILABLE.into());
        }
        let root = state
            .public_file_root(self.address)
            .await
            .ok_or(UNAVAILABLE)?;
        if root["public_file"]["filename"].as_str() != Some(self.filename) {
            return Err("This file is not shared by the Xite".into());
        }
        Ok(root)
    }

    async fn open_writer(&self, s: &WsSession) -> Result<(), String> {
        self.authorized(s).await?;
        let root = self.root(&s.state, true).await?;
        if root["public_file"]["writer"].as_str() != Some(s.address()?) {
            return Err("This Xite cannot publish to that directory".into());
        }
        Ok(())
    }

    // Publishing signs a user manifest. Require a signed, single-file
    // policy so the prompt cannot also approve siblings or optional data.
    async fn check_policy(&self, state: &AppState) -> Result<(), String> {
        let rules = "data/users/content.json";
        let read = || state.edx_read_verified_signed(self.address, rules, 512 * 1024);
        let bytes = match read().await {
            Some(bytes) => bytes,
            None => {
                state
                    .sync_user_directories(self.address, &[self.directory.to_owned()])
                    .await?;
                read().await.ok_or(UNAVAILABLE)?
            }
        };
        let doc: Value = serde_json::from_slice(&bytes).map_err(|_| UNAVAILABLE)?;
        let policy = &doc["user_contents"];
        let rules = &policy["permission_rules"];
        let slot = &rules[".*"];
        let allowed = format!("^{}$", self.filename.replace('.', r"\."));
        if policy["cert_signers"]["xid.epix"] != json!(["chain"])
            || policy["permissions"] != json!({})
            || !rules.as_object().is_some_and(|r| r.len() == 1)
            || slot["files_allowed"] != allowed
            || slot["files_allowed_optional"] != "^$"
            || slot["max_size_optional"] != 0
        {
            return Err("This Xite must allow only the selected public file".into());
        }
        Ok(())
    }

    async fn cached(&self, state: &AppState, digest: &str) -> Option<Vec<u8>> {
        let path = self.path();
        let (entry, optional) = state.file_info_any(self.address, &path).await?;
        let size = u64::try_from(entry.size).ok()?;
        if optional || size > LIMIT as u64 || entry.sha512 != digest {
            return None;
        }
        let bytes = state
            .read_xite_file_bounded(self.address, &path, size)
            .await
            .ok()?;
        (bytes.len() as u64 == size && XiteStorage::hash_bytes(&bytes) == digest).then_some(bytes)
    }

    async fn read(&self, state: &AppState, digest: &str, fetch: bool) -> Result<Vec<u8>, String> {
        let data = match self.cached(state, digest).await {
            Some(bytes) => bytes,
            None if !fetch => return Err(UNAVAILABLE.into()),
            None => {
                state
                    .sync_user_directories(self.address, &[self.directory.to_owned()])
                    .await?;
                self.cached(state, digest).await.ok_or(UNAVAILABLE)?
            }
        };
        self.validate(&data)?;
        Ok(data)
    }

    fn validate(&self, data: &[u8]) -> Result<(), String> {
        if data.is_empty() || data.len() > LIMIT {
            return Err("Public files must contain 1 to 262144 bytes".into());
        }
        if self.default_read() {
            validate_png(data)?;
        }
        Ok(())
    }

    async fn confirm(&self, s: &WsSession) -> Result<String, String> {
        let caller = s.address()?;
        if self.address == PUBLIC_IMAGE_STORE
            && (caller != XID_XITE_ADDRESS || !self.default_read())
        {
            return Err("Open xID to publish a profile picture".into());
        }
        self.authorized(s).await?;
        let identity = s
            .state
            .identity_for(caller)
            .await
            .filter(|id| id.xid() == self.directory)
            .ok_or("Select the matching linked xID")?;
        let body = format!("Publish {} for {} to {}? This replaces the public file. Peers can keep copies even if you cancel a later wallet transaction.",
            self.filename, self.directory, self.address);
        if !s.trusted
            && !s
                .state
                .confirm_to(Some(s.id), caller, &body, "Publish")
                .await
        {
            return Err("Publication cancelled".into());
        }
        Ok(identity.auth_address)
    }

    async fn publish(&self, s: &WsSession, data: Vec<u8>) -> Result<Value, String> {
        self.validate(&data)?;
        let author = self.confirm(s).await?;
        self.open_writer(s).await?;
        self.check_policy(&s.state).await?;
        self.authorized(s).await?;
        let path = self.path();
        let previous = read_local(&s.state, self.address, &path, Some(LIMIT as u64)).await?;
        let identity = s
            .state
            .identity_for(s.address()?)
            .await
            .filter(|id| id.auth_address == author && id.xid() == self.directory)
            .ok_or("Identity changed before publishing")?;
        let digest = XiteStorage::hash_bytes(&data);
        s.state
            .write_identity_file_signed(self.address, &identity, self.filename, &data, previous)
            .await?;
        if self.cached(&s.state, &digest).await.is_none() {
            return Err("The signed file changed before publication".into());
        }
        let manifest = format!("data/users/{}/content.json", self.directory);
        let peers = s
            .state
            .publish(self.address, &manifest, Some(s.id), true)
            .await
            .unwrap_or(0);
        let url = format!("epix://{}/{path}?sha512={digest}", self.address);
        Ok(json!({"url":url,"published":peers > 0,"peers":peers}))
    }
}

fn validate_png(data: &[u8]) -> Result<(), String> {
    let mut decoder = png::Decoder::new(Cursor::new(data));
    decoder.set_limits(png::Limits {
        bytes: 2 * 1024 * 1024,
    });
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    let mut reader = decoder.read_info().map_err(|_| PNG_ERROR)?;
    let info = reader.info();
    if !(1..=256).contains(&info.width)
        || info.width != info.height
        || info.animation_control.is_some()
    {
        return Err(PNG_ERROR.into());
    }
    let size = reader.output_buffer_size().ok_or(PNG_ERROR)?;
    reader
        .next_frame(&mut vec![0; size])
        .map_err(|_| PNG_ERROR)?;
    reader.finish().map_err(|_| PNG_ERROR)?;
    Ok(())
}
