//! A wrapper URL loaded inside a frame escapes to the top window.
//!
//! The wrapper refuses every frame (`frame-ancestors 'none'`). Repository
//! start pages made by older Git Epix versions send their own frame to Git
//! Epix's repository page, a wrapper URL, so in the EpixNet Browser every
//! such repository opened to the browser's "Can't Open This Page". A framed
//! request for a wrapper page now gets a page with no content whose one
//! script moves the top window to the same URL. The wrapper itself is
//! unchanged, and the escape target comes only from the request's own path.

use epix_ui::{AppState, UiServer, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::json;

struct Node {
    addr: std::net::SocketAddr,
    canonical: String,
    wrapper_key: String,
    ajax_key: String,
    client: reqwest::Client,
    _dir: tempfile::TempDir,
}

/// A node serving one signed xite under the name `talk.epix`, through the
/// full serve() path (the proxy host rewrite included).
async fn node() -> Node {
    let dir = tempfile::tempdir().unwrap();
    let key = epix_crypt::new_seed();
    let canonical = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(dir.path().join("data").join(&canonical));
    let index = b"<h1>inner</h1>";
    storage.write("index.html", index).unwrap();
    storage.write("repo/index.html", index).unwrap();
    let mut content = json!({
        "address": canonical, "domain": "talk.epix", "title": "Talk", "modified": 1,
        "files": {
            "index.html": { "size": index.len(), "sha512": XiteStorage::hash_bytes(index) },
            "repo/index.html": { "size": index.len(), "sha512": XiteStorage::hash_bytes(index) },
        }
    });
    epix_content::sign(&mut content, &key).unwrap();
    storage
        .write(
            "content.json",
            epix_content::dumps_content(&content).as_bytes(),
        )
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    tokio::fs::write(
        dir.path().join("resolve-cache.json"),
        json!({ "talk.epix": { "address": canonical, "resolved_at": now } }).to_string(),
    )
    .await
    .unwrap();
    let state = AppState::with_data_dir("framed-wrapper-test", dir.path());
    state
        .add_xite(
            &canonical,
            XiteEntry {
                storage,
                content: Some(content),
            },
        )
        .await;
    let (wrapper_key, ajax_key) = state.wrapper_keys(&canonical).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let server = UiServer::new(state);
    tokio::spawn(async move {
        let _ = server.serve(addr).await;
    });
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    Node {
        addr,
        canonical,
        wrapper_key,
        ajax_key,
        client,
        _dir: dir,
    }
}

impl Node {
    async fn get(
        &self,
        host: Option<&str>,
        path: &str,
        dest: &str,
    ) -> (u16, reqwest::header::HeaderMap, String) {
        let mut request = self
            .client
            .get(format!("http://{}{path}", self.addr))
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-dest", dest);
        if let Some(host) = host {
            request = request.header("host", host);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        (status, headers, response.text().await.unwrap())
    }
}

fn header<'a>(headers: &'a reqwest::header::HeaderMap, name: &str) -> &'a str {
    headers.get(name).map(|v| v.to_str().unwrap()).unwrap_or("")
}

/// The escape page's target, when the body is one.
fn escape_target(body: &str) -> Option<String> {
    let start = body.find("top.location.replace(")? + "top.location.replace(".len();
    let end = body[start..].find(")}catch")? + start;
    serde_json::from_str(&body[start..end]).ok()
}

fn assert_escape(
    node: &Node,
    status: u16,
    headers: &reqwest::header::HeaderMap,
    body: &str,
    target: &str,
) {
    assert_eq!(status, 200, "{body} {:?}", headers.get("location"));
    assert_eq!(escape_target(body).as_deref(), Some(target), "{body}");
    let csp = header(headers, "content-security-policy");
    assert!(
        csp.contains("script-src 'sha256-"),
        "only its own script runs: {csp}"
    );
    assert!(
        !csp.contains("frame-ancestors"),
        "the escape page itself may be framed: {csp}"
    );
    assert!(headers.get("x-frame-options").is_none());
    assert_eq!(header(headers, "cache-control"), "no-store");
    assert!(header(headers, "vary").contains("Sec-Fetch-Dest"));
    for secret in [
        node.wrapper_key.as_str(),
        node.ajax_key.as_str(),
        "wrapper_nonce",
        "ajax_key",
        "wrapper_key",
        "<iframe",
    ] {
        assert!(
            !body.contains(secret),
            "the escape page carries no {secret}: {body}"
        );
    }
}

fn assert_wrapper(headers: &reqwest::header::HeaderMap, body: &str) {
    assert!(escape_target(body).is_none(), "{body}");
    let csp = header(headers, "content-security-policy");
    assert!(
        csp.split(';').any(|d| d.trim() == "frame-ancestors 'none'"),
        "{csp}"
    );
}

#[tokio::test]
async fn a_framed_wrapper_url_sends_the_top_window_there_in_host_mode() {
    let node = node().await;
    // What an old start page does inside the repository's frame, once its
    // request reached Git Epix's chrome host: the repository page, framed.
    let (status, headers, body) = node
        .get(Some("talk.epix"), "/repo/?index.html", "iframe")
        .await;
    assert_escape(&node, status, &headers, &body, "/repo/?index.html");
    let (status, headers, body) = node.get(Some("talk.epix"), "/", "frame").await;
    assert_escape(&node, status, &headers, &body, "/");
    // A nonce never travels to the top window.
    let (status, headers, body) = node
        .get(Some("talk.epix"), "/?a=1&wrapper_nonce=abc", "iframe")
        .await;
    assert_escape(&node, status, &headers, &body, "/?a=1");
    // The content host still hands document requests to the chrome host;
    // the frame follows and lands on the escape page there.
    let (status, headers, _) = node
        .get(Some("talk.content.epix"), "/repo/?index.html", "iframe")
        .await;
    assert_eq!(status, 307);
    assert_eq!(header(&headers, "location"), "//talk.epix/repo/?index.html");
    // The same URL at top level is the wrapper, as before.
    let (status, headers, body) = node
        .get(Some("talk.epix"), "/repo/?index.html", "document")
        .await;
    assert_eq!(status, 200);
    assert_wrapper(&headers, &body);
}

#[tokio::test]
async fn a_framed_wrapper_url_sends_the_top_window_there_in_path_mode() {
    let node = node().await;
    let (status, headers, body) = node
        .get(None, "/talk.epix/repo/?index.html", "iframe")
        .await;
    assert_escape(
        &node,
        status,
        &headers,
        &body,
        "/talk.epix/repo/?index.html",
    );
    let canonical = node.canonical.clone();
    let (status, headers, body) = node.get(None, &format!("/{canonical}/"), "iframe").await;
    assert_escape(&node, status, &headers, &body, &format!("/{canonical}/"));
    // A framed HTML file is the frame's own document, not a wrapper page.
    let (_, _, body) = node.get(None, "/talk.epix/repo/index.html", "iframe").await;
    assert!(escape_target(&body).is_none(), "{body}");
    let (status, headers, body) = node.get(None, "/talk.epix/repo/", "document").await;
    assert_eq!(status, 200);
    assert_wrapper(&headers, &body);
}

#[tokio::test]
async fn the_escape_never_leaves_the_node_or_breaks_out_of_its_script() {
    let node = node().await;
    // A path whose remainder starts with a slash would read as another host.
    let (_, _, body) = node
        .get(Some("talk.epix"), "//evil.example/", "iframe")
        .await;
    assert!(
        escape_target(&body).is_none(),
        "no escape to another host: {body}"
    );
    let (_, _, body) = node.get(None, "/talk.epix//evil.example/", "iframe").await;
    assert!(escape_target(&body).is_none(), "{body}");
    // A decoded first segment that is not a xite name never becomes a target.
    let (_, _, body) = node.get(None, "/%2F%2Fevil.example/repo/", "iframe").await;
    assert!(escape_target(&body).is_none(), "{body}");
    // Markup in the query stays inside the script's string.
    let (status, headers, body) = node
        .get(
            Some("talk.epix"),
            "/repo/?%3C/script%3E%3Cscript%3Ealert(1)%3C/script%3E",
            "iframe",
        )
        .await;
    assert_escape(
        &node,
        status,
        &headers,
        &body,
        "/repo/?%3C/script%3E%3Cscript%3Ealert(1)%3C/script%3E",
    );
    let (_, _, body) = node
        .get(Some("talk.epix"), "/repo/?</script><b>x", "iframe")
        .await;
    assert_eq!(body.matches("<script>").count(), 1, "{body}");
    assert!(!body.contains("</script><b>"), "{body}");
}

/// `target` sent byte for byte: an HTTP client turns a backslash in the path
/// into a slash, and the backslash is what this checks.
async fn raw_get(addr: std::net::SocketAddr, host: &str, target: &str) -> (u16, String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Mode: navigate\r\n\
         Sec-Fetch-Dest: iframe\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response).into_owned();
    let status = response
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let (head, body) = response.split_once("\r\n\r\n").unwrap_or((&response, ""));
    (status, head.to_ascii_lowercase(), body.to_string())
}

/// A browser resolves `/\evil.example/` against the frame's URL to the host
/// evil.example, so a path whose remainder starts with a backslash gets no
/// escape page, in host mode and in path mode.
#[tokio::test]
async fn a_backslash_never_turns_the_escape_into_another_host() {
    let node = node().await;
    let node_host = node.addr.to_string();
    for (host, target) in [
        ("talk.epix", "/\\evil.example/"),
        ("talk.epix", "/\\/evil.example/"),
        (node_host.as_str(), "/talk.epix/\\evil.example/"),
    ] {
        let (status, head, body) = raw_get(node.addr, host, target).await;
        assert_ne!(status, 0, "{target}: no HTTP answer");
        assert!(
            escape_target(&body).is_none(),
            "{host}{target} escaped: {body}"
        );
        // Whatever answers instead is no page a frame may show.
        assert!(
            status != 200 || head.contains("frame-ancestors 'none'"),
            "{host}{target}: {status} {head}"
        );
    }
    // The same probe with a plain path does escape, so it reaches the escape
    // code.
    let (status, _, body) = raw_get(node.addr, "talk.epix", "/repo/?index.html").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(escape_target(&body).as_deref(), Some("/repo/?index.html"));
}
