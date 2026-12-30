//! A page stages a large upload with ordinary fileWrite calls. Only bytes
//! written on this connection, or an exact signed public revision of this
//! same owned Xite, can become a new public file.

use super::{require_file_permission, WsCommand, WsSession};
use async_trait::async_trait;
use epix_xite::{storage::VerifiedPart, XiteStorage};
use serde_json::Value;
use std::collections::VecDeque;

pub(super) const COMMAND: &str = "fileJoin";
const PART_SIZE: u64 = 1024 * 1024;
const MAX_PARTS: usize = 256;
const INVALID: &str = "Invalid file join";
const UNAVAILABLE: &str = "Stage the upload again on this connection";

#[derive(Default)]
pub(super) struct Receipts(VecDeque<(String, String, String)>);

fn staging_id(path: &str) -> Option<&str> {
    let (id, name) = path.strip_prefix("data/staging/")?.split_once('/')?;
    let index = name.strip_suffix(".bin")?.parse::<u8>().ok()?;
    (lower_hex(id, 32) && name == format!("{index}.bin")).then_some(id)
}

pub(super) fn lower_hex(text: &str, size: usize) -> bool {
    text.len() == size
        && text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub(super) fn record_staged_write(session: &WsSession, target: &str, path: &str, bytes: &[u8]) {
    if staging_id(path).is_none() || bytes.is_empty() || bytes.len() > PART_SIZE as usize {
        return;
    }
    let digest = XiteStorage::hash_bytes(bytes);
    let mut receipts = session.staging.lock().expect("staged writes");
    if receipts.0.len() == MAX_PARTS * 2 {
        receipts.0.pop_front();
    }
    receipts
        .0
        .push_back((target.to_owned(), path.to_owned(), digest));
}

pub(crate) fn public_path(path: &str) -> bool {
    path.starts_with("data/public/") && passive_path(path)
}

pub(super) fn passive_path(path: &str) -> bool {
    if path.len() > 2048
        || !epix_content::verify::is_valid_relative_path(path)
        || epix_content::verify::is_vcs_control_path(path)
        || path.split('/').any(|part| {
            part.starts_with('.')
                || part.len() > 255
                || crate::page_path::same_name(part, "content.json")
        })
        || path.chars().any(|c| {
            matches!(c, '\u{061c}' | '\u{200c}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}' | '\u{feff}')
        })
    {
        return false;
    }
    let Some((_, extension)) = path.rsplit_once('.') else {
        return false;
    };
    matches!(
        extension.to_ascii_lowercase().as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "webp"
            | "avif"
            | "gif"
            | "bmp"
            | "tif"
            | "tiff"
            | "ico"
            | "heic"
            | "heif"
            | "mp3"
            | "m4a"
            | "aac"
            | "ogg"
            | "oga"
            | "opus"
            | "wav"
            | "flac"
            | "webm"
            | "mp4"
            | "m4v"
            | "mov"
            | "ogv"
            | "mkv"
            | "avi"
            | "pdf"
            | "zip"
            | "7z"
            | "tar"
            | "gz"
            | "bz2"
            | "xz"
            | "rar"
            | "txt"
            | "md"
            | "csv"
            | "tsv"
            | "bin"
    )
}

fn checked_parts(
    session: &WsSession,
    target: &str,
    params: &Value,
) -> Result<Vec<VerifiedPart>, String> {
    let size = params["size"]
        .as_u64()
        .filter(|n| (1..=super::file_upload::MAX_EXACT_SIZE).contains(n))
        .ok_or(INVALID)?;
    let parts = params["parts"]
        .as_array()
        .filter(|a| (1..=MAX_PARTS).contains(&a.len()))
        .ok_or(INVALID)?;
    let first = parts[0].as_str().ok_or(INVALID)?;
    if let Some(hash) = params.get("sha512") {
        let hash = hash.as_str().filter(|s| lower_hex(s, 64)).ok_or(INVALID)?;
        if parts.len() != 1 || !public_path(first) {
            return Err(INVALID.into());
        }
        return Ok(vec![VerifiedPart {
            path: first.into(),
            size,
            sha512: hash.into(),
        }]);
    }
    if parts.len() as u64 != size.div_ceil(PART_SIZE) {
        return Err(INVALID.into());
    }
    let upload = staging_id(first).ok_or(INVALID)?;
    let receipts = session.staging.lock().expect("staged writes");
    let mut checked = Vec::with_capacity(parts.len());
    for (index, part) in parts.iter().enumerate() {
        let path = format!("data/staging/{upload}/{index}.bin");
        if part.as_str() != Some(path.as_str()) {
            return Err(INVALID.into());
        }
        let (_, _, digest) = receipts
            .0
            .iter()
            .rev()
            .find(|(site, file, _)| site == target && file == &path)
            .ok_or(UNAVAILABLE)?;
        let remaining = size - index as u64 * PART_SIZE;
        checked.push(VerifiedPart {
            path,
            size: remaining.min(PART_SIZE),
            sha512: digest.clone(),
        });
    }
    Ok(checked)
}

pub(super) struct FileJoin;

#[async_trait]
impl WsCommand for FileJoin {
    fn name(&self) -> &'static str {
        COMMAND
    }

    async fn handle(&self, s: &WsSession, params: &Value) -> Result<Value, String> {
        let route = params["inner_path"].as_str().ok_or(INVALID)?;
        if route.starts_with("cors-") || crate::page_path::canonical(route)? != route {
            return Err(INVALID.into());
        }
        let (target, destination, identity) = s.resolve_write_target(route).await?;
        if !public_path(&destination) || !s.state.xite_owned(&target).await {
            return Err(INVALID.into());
        }
        require_file_permission(s, &target, &destination, &identity).await?;
        let parts = checked_parts(s, &target, params)?;
        let size = parts.iter().map(|part| part.size).sum::<u64>();
        let digest = s
            .state
            .join_public_file(&target, &identity, &destination, parts)
            .await?;
        Ok(serde_json::json!({ "sha512": digest, "size": size }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        command::{b64_encode, CommandRegistry},
        state::AppState,
    };
    use serde_json::json;

    const PART: &str = "data/staging/0123456789abcdef0123456789abcdef/0.bin";
    const FILE: &str = "data/public/Shared Documents/read me.txt";

    #[test]
    fn public_paths_reject_metadata_active_content_and_aliases() {
        assert!(public_path(FILE));
        assert!(public_path("data/public/Été/image.JPG"));
        for path in [
            "data/users/alice/file.png",
            "data/staging/upload.bin",
            "data/public/.secret.jpg",
            "data/public/.git/image.jpg",
            "data/public/foo/../meta.md",
            "data/public/NUL.txt",
            "data/public/name.js",
            "data/public/vector.svg",
            "data/public/inline.html",
            "data/public/content.json",
            "data/public/Content.JSON/file.bin",
            "data/public/other.db",
            "data/public/control\u{202e}gpj.txt",
            "data/public/file:stream.png",
            "merged-Photos/site/data/public/pic.jpg",
            "cors-site/data/public/pic.jpg",
        ] {
            assert!(!public_path(path), "{path}");
        }
    }

    #[test]
    fn staged_parts_must_be_contiguous_scoped_and_bounded() {
        let s = WsSession::new_wrapper(AppState::new("test"), Some("site".into()));
        let second = PART.replace("/0.bin", "/1.bin");
        let different = PART.replace("0123", "4567");
        record_staged_write(&s, "site", PART, b"body");
        record_staged_write(&s, "site", &second, b"tail");
        record_staged_write(&s, "site", &different, b"other");
        let size = PART_SIZE + 1;
        let valid = json!({"parts":[PART, second], "size":size});
        let result = checked_parts(&s, "site", &valid).unwrap();
        assert_eq!(result[0].size, PART_SIZE);
        assert_eq!(result[1].size, 1);
        assert!(checked_parts(&s, "other", &valid).is_err());
        // A signed file copy has one source regardless of its byte length.
        let copy = json!({"parts":[FILE],"size":5_u64 << 30,"sha512":"a".repeat(64)});
        assert_eq!(
            checked_parts(&s, "site", &copy).unwrap()[0].size,
            5_u64 << 30
        );
        for request in [
            json!({"parts":[PART, different], "size":size}),
            json!({"parts":[second, PART], "size":size}),
            json!({"parts":[PART, PART], "size":size}),
            json!({"parts":[PART], "size":size}),
            json!({"parts":[PART], "size":0}),
            json!({"parts":[PART], "size":1, "sha512":"a".repeat(64)}),
            json!({"parts":[FILE], "size":1_u64 << 53, "sha512":"a".repeat(64)}),
            json!({"parts":[FILE], "size":42}),
        ] {
            assert!(checked_parts(&s, "site", &request).is_err(), "{request}");
        }
    }

    #[tokio::test]
    async fn join_requires_session_receipts_or_an_exact_signed_revision() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("test", dir.path());
        let (address, key) = state.create_xite().await.unwrap();
        let mut root = state.content(&address).await.unwrap();
        root["optional"] = json!("^data/public/.*");
        root["ignore"] = json!("^data/staging/.*");
        root["merged_type"] = json!("Files");
        state
            .write_file(
                &address,
                "content.json",
                &serde_json::to_vec(&root).unwrap(),
            )
            .await
            .unwrap();
        state.sign_xite(&address, &key).await.unwrap();
        let session = || WsSession::new_wrapper(state.clone(), Some(address.clone()));
        let page = session();
        let registry = CommandRegistry::with_defaults();
        let request = json!({"inner_path":FILE, "parts":[PART], "size":4});
        let stage = json!([PART, b64_encode(b"data")]);
        registry
            .dispatch(&page, "fileWrite", &stage, 1)
            .await
            .unwrap();
        assert!(registry
            .dispatch(&session(), COMMAND, &request, 2)
            .await
            .is_err());
        state.write_file(&address, PART, b"oops").await.unwrap();
        assert!(registry
            .dispatch(&page, COMMAND, &request, 3)
            .await
            .is_err());
        registry
            .dispatch(&page, "fileWrite", &stage, 4)
            .await
            .unwrap();
        let result = registry
            .dispatch(&page, COMMAND, &request, 5)
            .await
            .unwrap();
        assert_eq!(
            result,
            json!({"size":4, "sha512":XiteStorage::hash_bytes(b"data")})
        );
        assert_eq!(state.read_file(&address, PART).await.unwrap(), b"data");
        assert!(registry
            .dispatch(&page, COMMAND, &request, 6)
            .await
            .is_err());

        let copy = "data/public/Archive/copy.txt";
        let mut moving =
            json!({"inner_path":copy, "parts":[FILE], "size":4, "sha512":result["sha512"]});
        assert!(registry.dispatch(&page, COMMAND, &moving, 7).await.is_err());
        state.sign_xite(&address, &key).await.unwrap();
        moving["sha512"] = json!("0".repeat(64));
        assert!(registry.dispatch(&page, COMMAND, &moving, 8).await.is_err());
        moving["sha512"] = result["sha512"].clone();

        let (manager, _) = state.create_xite().await.unwrap();
        let merger = WsSession::new_wrapper(state.clone(), Some(manager.clone()));
        moving["inner_path"] = json!(format!("merged-Files/{address}/{copy}"));
        assert!(registry
            .dispatch(&merger, COMMAND, &moving, 9)
            .await
            .is_err());
        state.add_permission(&manager, "Merger:Files").await;
        assert_eq!(
            registry
                .dispatch(&merger, COMMAND, &moving, 10)
                .await
                .unwrap(),
            result
        );
        assert_eq!(state.read_file(&address, copy).await.unwrap(), b"data");
        assert_eq!(state.read_file(&address, FILE).await.unwrap(), b"data");
        state.set_owned(&address, false).await;
        moving["inner_path"] = json!("data/public/blocked.txt");
        assert!(registry
            .dispatch(&page, COMMAND, &moving, 11)
            .await
            .is_err());
    }
}
