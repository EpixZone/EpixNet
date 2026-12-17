//! Plugin toggles gate their features, not just their command groups:
//! ContentFilter's mutes/blocks stop applying while the plugin is off, and
//! the UiFileManager route disappears.

use epix_ui::state::{AppState, XiteEntry};
use epix_ui::UiServer;
use epix_xite::XiteStorage;
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn wrapper_bundles_follow_plugin_toggles_on_each_request() {
    use epix_ui::{CommandRegistry, MediaBundle, PluginMedia};

    let state = AppState::new("gate-test");
    let plugin = PluginMedia {
        name: "Sidebar".into(),
        append_js: b"// sidebar test script".to_vec(),
        append_css: b"/* sidebar test style */".to_vec(),
        ..Default::default()
    };
    let media = MediaBundle { plugins: vec![plugin] };
    let router = UiServer::with_registry_and_media(state.clone(), CommandRegistry::with_defaults(), media).router();
    for enabled in [true, false, true] {
        state.set_plugin_enabled("Sidebar", enabled).await;
        for (path, suffix) in [("all.js", "// sidebar test script"), ("all.css", "/* sidebar test style */")] {
            let request = axum::extract::Request::builder()
                .uri(format!("/uimedia/{path}"))
                .body(axum::body::Body::empty())
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(response.headers()["cache-control"], "no-cache");
            let body = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024).await.unwrap();
            assert_eq!(body.ends_with(suffix.as_bytes()), enabled, "{path}");
        }
    }
}

#[tokio::test]
async fn content_filter_toggle_gates_mutes_and_blocks() {
    let state = AppState::new("gate-test");
    state.mute_add("epix1baduser", "bad@epixid.epix", "spam").await;
    state.siteblock_add("epix1badsite", "scam").await;

    assert_eq!(state.muted_authors().await, vec!["epix1baduser".to_string()]);
    assert!(state.siteblock_reason("epix1badsite").await.is_some());

    // Toggled off: stored but no longer applied.
    state.set_plugin_enabled("ContentFilter", false).await;
    assert!(state.muted_authors().await.is_empty());
    assert!(state.siteblock_reason("epix1badsite").await.is_none());

    // Back on: enforcement resumes from the stored filters.
    state.set_plugin_enabled("ContentFilter", true).await;
    assert_eq!(state.muted_authors().await.len(), 1);
    assert!(state.siteblock_reason("epix1badsite").await.is_some());
}

#[tokio::test]
async fn file_manager_route_gated_by_toggle() {
    let state = AppState::new("gate-test");
    let dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(dir.path());
    storage.write("index.html", b"x").unwrap();
    state
        .add_xite("1Gate", XiteEntry { storage, content: Some(json!({ "address": "1Gate" })) })
        .await;
    let router = UiServer::new(state.clone()).router();
    let get = |uri: &str| {
        axum::extract::Request::builder()
            .uri(uri)
            .header("sec-fetch-mode", "navigate")
            .body(axum::body::Body::empty())
            .unwrap()
    };

    let resp = router.clone().oneshot(get("/list/1Gate/")).await.unwrap();
    assert_ne!(resp.status(), 404, "file manager serves while enabled");

    state.set_plugin_enabled("UiFileManager", false).await;
    let resp = router.oneshot(get("/list/1Gate/")).await.unwrap();
    assert_eq!(resp.status(), 404, "route gone while disabled");
}

// FilePack (`<pack>.zip/<entry>`, `<pack>.tar.gz/<entry>`)
// inflates the named entry into memory, so the inflated size must be bounded
// whatever the archive claims. Without a bound a xite ships a tiny archive
// that expands to gigabytes on `GET /raw/...` or `fileGet`, and the node
// process dies of memory exhaustion.

const F23_BOMB: u64 = 256 * 1024 * 1024;

async fn f23_pack_state(
    name: &str,
    archive: &[u8],
) -> (tempfile::TempDir, std::sync::Arc<AppState>) {
    let dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(dir.path());
    storage.write(name, archive).unwrap();
    let state = AppState::new("f23");
    state.add_xite("1Pack", XiteEntry { storage, content: None }).await;
    (dir, state)
}

fn f23_zip(entry_len: u64) -> Vec<u8> {
    use std::io::Write;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .large_file(true);
    zip.start_file("a", options).unwrap();
    let chunk = vec![0u8; 1024 * 1024];
    let mut left = entry_len;
    while left > 0 {
        let n = left.min(chunk.len() as u64) as usize;
        zip.write_all(&chunk[..n]).unwrap();
        left -= n as u64;
    }
    zip.finish().unwrap().into_inner()
}

fn f23_tar_gz(entry_len: u64) -> Vec<u8> {
    use std::io::Read;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    {
        let mut tar = tar::Builder::new(&mut gz);
        let mut header = tar::Header::new_gnu();
        header.set_size(entry_len);
        header.set_cksum();
        tar.append_data(&mut header, "a", std::io::repeat(0).take(entry_len)).unwrap();
        tar.finish().unwrap();
    }
    gz.finish().unwrap()
}

#[tokio::test]
async fn filepack_refuses_oversized_zip_entry() {
    let archive = f23_zip(F23_BOMB);
    assert!(archive.len() < 1024 * 1024, "the bomb is small: {} B", archive.len());
    let (_dir, state) = f23_pack_state("bomb.zip", &archive).await;
    let out = state.read_file("1Pack", "bomb.zip/a").await;
    assert!(
        out.is_none(),
        "a {} B zip inflated a {} B entry into memory",
        archive.len(),
        out.map_or(0, |bytes| bytes.len())
    );
    // The HTTP route reaches the same sink by a plain navigation.
    let router = UiServer::new(state.clone()).router();
    let resp = router
        .oneshot(
            axum::extract::Request::builder()
                .uri("/raw/1Pack/bomb.zip/a")
                .header("sec-fetch-mode", "navigate")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), 404, "GET /raw served the inflated bomb");
}

#[tokio::test]
async fn filepack_refuses_oversized_tar_gz_entry() {
    let archive = f23_tar_gz(F23_BOMB);
    assert!(archive.len() < 1024 * 1024, "the bomb is small: {} B", archive.len());
    let (_dir, state) = f23_pack_state("bomb.tar.gz", &archive).await;
    let out = state.read_file("1Pack", "bomb.tar.gz/a").await;
    assert!(
        out.is_none(),
        "a {} B tar.gz inflated a {} B entry into memory",
        archive.len(),
        out.map_or(0, |bytes| bytes.len())
    );
}

#[tokio::test]
async fn filepack_refuses_gnu_sparse_tar_entry() {
    // One GNU sparse header: no data, one hole up to `real`. The tar crate
    // expands the hole into zeros, so ~100 bytes of tar.gz yield `real` bytes.
    let real = 2 * F23_BOMB;
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::GNUSparse);
    header.set_path("a").unwrap();
    header.set_size(0);
    {
        let gnu = header.as_gnu_mut().unwrap();
        let octal = format!("{real:011o}\0");
        gnu.realsize.copy_from_slice(octal.as_bytes());
        gnu.sparse[0].offset.copy_from_slice(octal.as_bytes());
        gnu.sparse[0].numbytes.copy_from_slice(b"00000000000\0");
    }
    header.set_cksum();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    {
        use std::io::Write;
        gz.write_all(header.as_bytes()).unwrap();
        gz.write_all(&[0u8; 1024]).unwrap();
    }
    let archive = gz.finish().unwrap();
    assert!(archive.len() < 512, "the bomb is tiny: {} B", archive.len());
    let (_dir, state) = f23_pack_state("s.tar.gz", &archive).await;
    let out = state.read_file("1Pack", "s.tar.gz/a").await;
    assert!(
        out.is_none(),
        "a {} B tar.gz inflated a {} B entry into memory",
        archive.len(),
        out.map_or(0, |bytes| bytes.len())
    );
}

#[tokio::test]
async fn filepack_still_serves_ordinary_entries() {
    // The bound must not break real packs: an 8 MiB entry is still served
    // from both formats.
    let len = 8 * 1024 * 1024;
    let (_dir, state) = f23_pack_state("ok.zip", &f23_zip(len)).await;
    assert_eq!(state.read_file("1Pack", "ok.zip/a").await.map(|b| b.len() as u64), Some(len));
    let (_dir, state) = f23_pack_state("ok.tar.gz", &f23_tar_gz(len)).await;
    assert_eq!(state.read_file("1Pack", "ok.tar.gz/a").await.map(|b| b.len() as u64), Some(len));
}
