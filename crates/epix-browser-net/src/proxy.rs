//! The browser proxy Firefox points at.
//!
//! Firefox's PAC sends every `*.epix` request here. Two shapes arrive:
//!
//! - **`CONNECT dashboard.epix:443`** (https): we answer `200`, do a TLS
//!   handshake with an on-the-fly leaf cert for the SNI host (signed by the
//!   local CA Firefox trusts), then serve the node's UI app over TLS - so the
//!   page is `https://dashboard.epix/`, a real secure context.
//! - **`GET http://dashboard.epix/…`** (plain http): in secure mode we send the
//!   browser to `https://` instead (the CA makes `https://*.epix` a real secure
//!   context, so a xite must never load as an insecure http page); otherwise we
//!   serve the app directly.
//!
//! Either way the app is the same axum router the node serves on loopback, so
//! host routing, the wrapper, inner files, and the WebSocket all work
//! unchanged. We peek the first bytes to tell CONNECT from a plain request
//! without consuming them.

use crate::ca::{EpixCertResolver, LocalCa};
use axum::extract::Request;
use axum::response::IntoResponse;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use rustls::ServerConfig;
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(test)]
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;

/// Serve the browser proxy on `listener`: TLS-terminate `CONNECT` (https) and
/// serve plain http, both feeding `app` (the node's UI router, already wrapped
/// with the transparent-proxy host rewrite). The listener handles accept errors.
/// `secure` is shared with the launcher: it flips to `true` once the local CA is
/// confirmed trusted (so `https://*.epix` validates). While it is `false` we
/// must serve plain http, because the browser cannot complete the TLS handshake
/// yet; once true, plain-http xite loads are upgraded to https.
pub async fn serve<S>(
    mut listener: impl axum::serve::Listener<Io = tokio::net::TcpStream, Addr = std::net::SocketAddr>,
    app: S,
    ca: Arc<LocalCa>,
    secure: Arc<AtomicBool>,
) -> std::io::Result<()>
where
    S: Service<Request, Response = axum::response::Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    let resolver = Arc::new(EpixCertResolver::new(ca));
    // Prefer hybrid TLS on capable browsers independently of process defaults.
    let provider = Arc::new(epix_tls::provider());
    let mut tls_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::other(format!("tls versions: {e}")))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = TlsAcceptor::from(Arc::new(tls_config));

    loop {
        let (sock, _peer) = listener.accept().await;
        let _ = sock.set_nodelay(true);
        let app = app.clone();
        let tls = tls.clone();
        let secure = secure.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(sock, app, tls, secure).await {
                tracing_debug(&format!("proxy conn ended: {e}"));
            }
        });
    }
}

fn tracing_debug(_m: &str) {}

/// Per-connection proxy diagnostics, printed only when `EPIX_PROXY_LOG` is set
/// (any non-empty value except `0`). Off by default: these fire on every
/// connection, including routine client aborts, so they are debug aids, not
/// operational logging. Proved essential for diagnosing browser-side proxy
/// behaviour (which hosts CONNECT, SNI presence, TLS handshake fate).
fn proxy_debug(msg: &str) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let on = *ON.get_or_init(|| {
        std::env::var("EPIX_PROXY_LOG").map_or(false, |v| !v.is_empty() && v != "0")
    });
    if on {
        eprintln!("[epix-proxy] {msg}");
    }
}

async fn handle_conn<S>(
    mut sock: tokio::net::TcpStream,
    app: S,
    tls: TlsAcceptor,
    secure: Arc<AtomicBool>,
) -> Result<(), String>
where
    S: Service<Request, Response = axum::response::Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    // Peek the request line to classify without consuming it.
    let mut peek = [0u8; 8];
    let n = sock.peek(&mut peek).await.map_err(|e| e.to_string())?;
    let is_connect = n >= 7 && &peek[..7] == b"CONNECT";

    if is_connect {
        // Read + discard the CONNECT request head (up to the blank line).
        let head = consume_headers(&mut sock).await?;
        let target = String::from_utf8_lossy(&head)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        proxy_debug(&target);
        sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        // TLS handshake with a per-SNI leaf cert, then serve the app over it.
        let tls_stream = match tls.accept(sock).await {
            Ok(s) => {
                proxy_debug(&format!("TLS ok for: {target}"));
                s
            }
            Err(e) => {
                proxy_debug(&format!("TLS failed for {target}: {e}"));
                return Err(format!("tls: {e}"));
            }
        };
        let r = serve_app(TokioIo::new(tls_stream), app).await;
        if let Err(e) = &r {
            proxy_debug(&format!("serve error for {target}: {e}"));
        }
        r
    } else {
        // Plain http. In secure mode, redirect a xite's top-level GET to https
        // (so a typed `talk.epix`, or a redirect that resolved to http, never
        // leaves the user on an insecure page). Everything else - and every
        // request before the CA is trusted - is served directly.
        // 307 (temporary), never 301: browsers cache permanent redirects hard,
        // and a profile that later falls back to http mode (CA install failed)
        // must not be stuck with a cached forced-https redirect. The upgrade
        // itself costs one loopback round trip on the rare plain-http hit.
        if secure.load(Ordering::Relaxed) {
            if let Some(location) = https_upgrade_target(&sock).await {
                proxy_debug(&format!("plain-http upgrade -> {location}"));
                // Drain the request head before responding: the target was
                // only peeked, and closing a socket that still holds unread
                // received data sends a TCP RST instead of FIN - the RST can
                // destroy the in-flight 307 before the browser reads it,
                // surfacing as an intermittent "The connection was reset" on
                // plain-http xite loads. (GET/HEAD only, so the head is the
                // whole request.) The graceful shutdown then puts the FIN
                // after the response bytes.
                let _ = consume_headers(&mut sock).await;
                let resp = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\n\
                     Location: {location}\r\n\
                     Content-Length: 0\r\n\
                     Connection: close\r\n\r\n"
                );
                sock.write_all(resp.as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
                let _ = sock.shutdown().await;
                return Ok(());
            }
        }
        proxy_debug("plain-http serve");
        serve_app(TokioIo::new(sock), app).await
    }
}

/// For a plain-http proxy request, the `https://…` URL to redirect it to, or
/// `None` to serve it as-is. Peeks the request line (never consuming it, so a
/// non-match still serves normally) and upgrades only a top-level `GET`/`HEAD`
/// for a xite host - a `.epix` name or a bare bech32 `epix1…` address. A bare
/// address is upgraded to its dotted alias `<addr>.epix` (browsers
/// special-case single-label hosts, so the dotted form is the canonical
/// origin). Other methods (POST, WebSocket upgrades) and non-xite hosts are
/// left untouched.
async fn https_upgrade_target(sock: &tokio::net::TcpStream) -> Option<String> {
    let mut buf = [0u8; 4096];
    let n = sock.peek(&mut buf).await.ok()?;
    let head = &buf[..n];
    let line_end = head.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&head[..line_end]).ok()?;
    let mut parts = line.split(' ');
    let method = parts.next()?;
    if method != "GET" && method != "HEAD" {
        return None;
    }
    // Proxy plain-http requests are absolute-form: `GET http://talk.epix/p?q ...`.
    let rest = parts.next()?.strip_prefix("http://")?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let host = authority.split(':').next().unwrap_or(authority);
    let origin = canonical_xite_host(host)?;
    let slash = if path.starts_with('?') { "/" } else { "" };
    Some(format!("https://{origin}{slash}{path}"))
}

/// A redirect must validate address labels before folding host case: browsers
/// lowercase origins, which would otherwise repair an invalid mixed-case
/// Bech32 address. Certificate namespace policy remains independent of this.
fn canonical_xite_host(host: &str) -> Option<String> {
    if !crate::ca::is_epix_host(host) {
        return None;
    }
    let (label, dotted) = match host.rsplit_once('.') {
        Some((label, suffix)) if suffix.eq_ignore_ascii_case("epix") => (label, true),
        _ => (host, false),
    };
    match epix_core::classify_label(label) {
        epix_core::LabelClass::Address => Some(format!("{}.epix", label.to_ascii_lowercase())),
        epix_core::LabelClass::Name if dotted => Some(host.to_ascii_lowercase()),
        _ => None,
    }
}

/// Read bytes until the end of the HTTP request head (`\r\n\r\n`), returning
/// the consumed head (for logging the CONNECT target).
async fn consume_headers(sock: &mut tokio::net::TcpStream) -> Result<Vec<u8>, String> {
    let mut seen = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let r = sock.read(&mut byte).await.map_err(|e| e.to_string())?;
        if r == 0 {
            break;
        }
        seen.push(byte[0]);
        if seen.ends_with(b"\r\n\r\n") || seen.len() > 16 * 1024 {
            break;
        }
    }
    Ok(seen)
}

/// Serve the axum app over one connection (with WebSocket upgrades).
async fn serve_app<I, S>(io: I, app: S) -> Result<(), String>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    S: Service<Request, Response = axum::response::Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    // Bridge the tower service (axum router) to hyper, mapping the body type.
    let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
        let mut app = app.clone();
        async move {
            let req = req.map(axum::body::Body::new);
            if let Some(location) = canonical_xite_location(&req) {
                return Ok(axum::response::Redirect::temporary(&location).into_response());
            }
            let resp = app.call(req).await?;
            Ok::<_, Infallible>(resp)
        }
    });
    ConnBuilder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(io, svc)
        .await
        .map_err(|e| format!("serve: {e}"))
}

/// Path-form links must change origin even for iframe/file requests. Serving
/// another xite's HTML under a trusted host would inherit that host's wallet
/// permissions. The loopback UI keeps its existing path routing.
///
/// An opaque subresource is exempt: an image, font or media element loaded
/// from `dashboard.epix/epix1talk…/img/favicon.ico` is a byte stream, not a
/// document, so nothing in it can run under the host's origin. Redirecting it
/// broke every such load: the redirected request crosses origins, the inner
/// page's `referrer-policy: same-origin` strips its Referer, and the node's
/// cross-origin gate refuses an untraceable xite request - the dashboard's
/// favicons all fell back to their letter tiles. Served nested, the request
/// keeps its same-origin Referer and the gate applies its normal cross-xite
/// rule (the dashboard's ADMIN permission, or a `Cors:` grant).
fn canonical_xite_location(req: &Request) -> Option<String> {
    let host = req
        .headers()
        .get("host")?
        .to_str()
        .ok()?
        .split(':')
        .next()?;
    canonical_xite_host(host)?;
    if is_opaque_subresource(req) {
        return None;
    }
    let path = req.uri().path().trim_start_matches('/');
    let (target, rest) = path.split_once('/').unwrap_or((path, ""));
    let origin = canonical_xite_host(target)?;
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    Some(format!("//{origin}/{rest}{query}"))
}

/// Whether the browser is fetching bytes it will only display, never execute:
/// `Sec-Fetch-Dest` of an `<img>`, `@font-face`, `<audio>`/`<video>` or a
/// text track. Everything else - a document, frame, script, stylesheet,
/// worker, `fetch()`, or a client that sends no fetch metadata at all - keeps
/// the canonical redirect.
fn is_opaque_subresource(req: &Request) -> bool {
    req.headers()
        .get("sec-fetch-dest")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|dest| {
            matches!(
                dest.trim().to_ascii_lowercase().as_str(),
                "image" | "font" | "audio" | "video" | "track"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NATIVE: &str = "epix1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sam286y";

    #[tokio::test]
    async fn http_upgrades_fold_only_valid_xite_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(LocalCa::load_or_create(dir.path()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new().fallback(|| async { "unmodified request" });
        let secure = Arc::new(AtomicBool::new(true));
        let server = tokio::spawn(serve(listener, app, ca, secure.clone()));
        let dash = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        let upper = dash.to_ascii_uppercase();
        let mixed = format!("E{}", &dash[1..]);
        let typo = format!("{}q", &dash[..dash.len() - 1]);
        let path = "/Docs/Mixed%23%252F.HTML?Token=AbC%2fZ&Path=Keep%2FCase";
        let mut cases = vec![
            ("GET", format!("http://TaLk.EpIx:80{path}"),
                Some(format!("https://talk.epix{path}"))),
            ("HEAD", "http://EPiX1Shop.EPIX?Token=AbC%2FZ".into(),
                Some("https://epix1shop.epix/?Token=AbC%2FZ".into())),
            ("GET", format!("http://{upper}{path}"),
                Some(format!("https://{dash}.epix{path}"))),
            ("GET", format!("http://{upper}.EpIx{path}"),
                Some(format!("https://{dash}.epix{path}"))),
            ("GET", format!("http://{dash}.EPIX{path}"),
                Some(format!("https://{dash}.epix{path}"))),
            ("GET", "http://Unresolved.EPIX".into(),
                Some("https://unresolved.epix/".into())),
            ("GET", format!("http://example.com{path}"), None),
            ("POST", format!("http://TaLk.EPIX{path}"), None),
        ];
        for invalid in [mixed, typo, "-Bad.EPIX".into(), "Bad_.EPIX".into()] {
            cases.push(("GET", format!("http://{invalid}{path}"), None));
            if !invalid.contains('.') {
                cases.push(("GET", format!("http://{invalid}.EPIX{path}"), None));
            }
        }
        let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            for (method, target, expected) in cases {
                let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
                let host = target.strip_prefix("http://").unwrap().split(['/', '?']).next().unwrap();
                socket.write_all(format!(
                    "{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                ).as_bytes()).await.unwrap();
                let mut response = Vec::new();
                socket.read_to_end(&mut response).await.unwrap();
                let response = String::from_utf8(response).unwrap();
                if let Some(location) = expected {
                    assert!(response.starts_with("HTTP/1.1 307"), "{target}: {response}");
                    assert!(response.contains(&format!("\r\nLocation: {location}\r\n")),
                        "{target}: {response}");
                } else {
                    assert!(response.starts_with("HTTP/1.1 200"), "{target}: {response}");
                    assert!(response.contains("unmodified request"), "{target}: {response}");
                }
            }
            // A profile that has not trusted the CA must still serve plain HTTP.
            secure.store(false, Ordering::Relaxed);
            let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
            socket.write_all(
                b"GET http://TaLk.EPIX/ HTTP/1.1\r\nHost: TaLk.EPIX\r\nConnection: close\r\n\r\n"
            ).await.unwrap();
            let mut response = Vec::new();
            socket.read_to_end(&mut response).await.unwrap();
            assert!(response.starts_with(b"HTTP/1.1 200"));
        }).await;
        server.abort();
        result.expect("HTTP upgrade regression timed out");
    }

    #[test]
    fn canonical_redirects_preserve_paths_and_validate_original_address_case() {
        let request = |host: &str, path: &str| {
            Request::builder()
                .uri(path)
                .header("host", host)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        let dash = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        let upper = dash.to_ascii_uppercase();
        let rest = "/Docs/Mixed%23%252F.HTML?Token=AbC%2fZ&Path=Keep%2FCase";
        for (target, origin) in [
            ("TaLk.EpIx".into(), "talk.epix".into()),
            ("EPiX1Shop.EPIX".into(), "epix1shop.epix".into()),
            ("Unresolved.EPIX".into(), "unresolved.epix".into()),
            (NATIVE.into(), format!("{NATIVE}.epix")),
            (format!("{NATIVE}.epix"), format!("{NATIVE}.epix")),
            (upper.clone(), format!("{dash}.epix")),
            (format!("{upper}.EpIx"), format!("{dash}.epix")),
            (format!("{dash}.EPIX"), format!("{dash}.epix")),
        ] {
            assert_eq!(
                canonical_xite_location(&request("DashBoard.EPIX:443", &format!("/{target}{rest}"))),
                Some(format!("//{origin}{rest}")),
                "{target}"
            );
        }
        for invalid in [
            NATIVE.to_ascii_uppercase(),
            format!("{}q", &NATIVE[..NATIVE.len() - 1]),
            format!("E{}", &dash[1..]),
            format!("{}q", &dash[..dash.len() - 1]),
        ] {
            for target in [invalid.clone(), format!("{invalid}.EPIX")] {
                assert_eq!(
                    canonical_xite_location(&request("dashboard.epix", &format!("/{target}{rest}"))),
                    None,
                    "{target} must not become a valid origin by lowercasing"
                );
                assert_eq!(
                    canonical_xite_location(&request(&target, "/TaLk.EPIX/")),
                    None,
                    "an invalid source host must not initiate a canonical redirect"
                );
            }
        }
        for target in ["-Bad.EPIX", "Bad_.EPIX", "Talk.Example", "epix1shop"] {
            assert_eq!(
                canonical_xite_location(&request("dashboard.epix", &format!("/{target}{rest}"))),
                None
            );
        }
    }

    #[tokio::test]
    async fn tls_proxy_serves_only_private_origins_with_its_own_anchor() {
        use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
        use tokio::net::TcpStream;
        use tokio_rustls::TlsConnector;
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(LocalCa::load_or_create(dir.path()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new().route("/", axum::routing::get(|| async { "private xite" }));
        let server = tokio::spawn(serve(
            listener,
            app,
            ca.clone(),
            Arc::new(AtomicBool::new(true)),
        ));
        let mut roots = RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                ca.cert_der().to_vec(),
            ))
            .unwrap();
        let connector = |provider| {
            let config = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            TlsConnector::from(Arc::new(config))
        };
        let modern = connector(epix_tls::provider());
        let classical = connector(rustls::crypto::ring::default_provider());
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            use rustls::NamedGroup::{X25519, X25519MLKEM768};
            let wrapper = format!("{NATIVE}.epix");
            let content = format!("{NATIVE}.content.epix");
            for (host, client, expected) in [
                (wrapper.as_str(), &modern, Some(X25519MLKEM768)),
                (content.as_str(), &classical, Some(X25519)),
                ("dashboard.epix", &modern, Some(X25519MLKEM768)),
                ("dashboard.epix", &classical, Some(X25519)),
                ("example.com", &modern, None),
                ("epix1abcdefghijklmnopqrstuv.example", &modern, None),
            ] {
                let mut socket = TcpStream::connect(address).await.unwrap();
                socket
                    .write_all(
                        format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n")
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
                let response = consume_headers(&mut socket).await.unwrap();
                assert!(response.starts_with(b"HTTP/1.1 200"));
                let result = client
                    .connect(ServerName::try_from(host.to_string()).unwrap(), socket)
                    .await;
                let Some(group) = expected else {
                    assert!(result.is_err(), "must not issue certificates for {host}");
                    continue;
                };
                let mut tls =
                    result.expect("private origin must validate against the installation CA");
                let connection = tls.get_ref().1;
                assert_eq!(connection.negotiated_key_exchange_group().unwrap().name(), group);
                tls.write_all(
                    format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
                let mut response = Vec::new();
                tls.read_to_end(&mut response).await.unwrap();
                let text = String::from_utf8(response).unwrap();
                assert!(text.starts_with("HTTP/1.1 200"));
                assert!(text.contains("private xite"));
            }
        })
        .await
        .expect("TLS regression timed out");
        server.abort();
    }

    #[test]
    fn nested_xite_files_cannot_inherit_host_permissions() {
        let request = |host, path| {
            Request::builder()
                .uri(path)
                .header("host", host)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        for path in [
            "/evil.epix/",
            "/evil.epix/index.html",
            "/evil.epix/a%20b?q=a%2Fb",
        ] {
            assert_eq!(
                canonical_xite_location(&request("xid.epix", path)),
                Some(format!("/{}", path))
            );
        }
        assert_eq!(
            canonical_xite_location(&request("xid.epix", "//evil.epix/index.html")),
            Some("//evil.epix/index.html".into())
        );
        assert_eq!(
            canonical_xite_location(&request("dashboard.epix", "/dashboard.epix/")),
            Some("//dashboard.epix/".into())
        );
        for (host, path) in [
            ("127.0.0.1:43110", "/talk.epix/index.html"),
            ("talk.epix", "/index.html"),
            ("talk.epix", "/uimedia/all.js"),
            ("talk.epix", "/evil.example/index.html"),
        ] {
            assert_eq!(canonical_xite_location(&request(host, path)), None);
        }
    }

    /// The dashboard's favicon rows: `<img src="/epix1talk…/img/favicon.ico">`
    /// on `https://dashboard.epix/`. Served nested, not redirected, because an
    /// image cannot run under the host's origin, and a redirect lost the
    /// Referer the node's gate needs (see `canonical_xite_location`).
    #[test]
    fn opaque_subresources_are_served_nested_instead_of_redirected() {
        let request = |host: &str, path: &str, dest: &str| {
            Request::builder()
                .uri(path)
                .header("host", host)
                .header("sec-fetch-dest", dest)
                .header("sec-fetch-mode", "no-cors")
                .header("sec-fetch-site", "same-origin")
                .body(axum::body::Body::empty())
                .unwrap()
        };
        let talk = "epix1talk58lw26c0cyrtuu8axptne2p6zf33s7xxwu";
        for dest in ["image", "font", "audio", "video", "track", "Image"] {
            assert_eq!(
                canonical_xite_location(&request(
                    "dashboard.epix",
                    &format!("/{talk}/img/favicon.ico"),
                    dest
                )),
                None,
                "{dest} must be served nested"
            );
        }
        assert_eq!(
            canonical_xite_location(&request("dashboard.epix", "/talk.epix/img/logo.png", "image")),
            None
        );
    }

    /// Anything that can execute, embed a document, or be read by script keeps
    /// the redirect - including a client that sends no fetch metadata.
    #[test]
    fn executable_and_readable_requests_keep_the_canonical_redirect() {
        let talk = "epix1talk58lw26c0cyrtuu8axptne2p6zf33s7xxwu";
        let with_dest = |dest: &str| {
            Request::builder()
                .uri(format!("/{talk}/index.html"))
                .header("host", "dashboard.epix")
                .header("sec-fetch-dest", dest)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        for dest in ["document", "iframe", "frame", "script", "style", "empty", "worker", "object", "embed"] {
            assert_eq!(
                canonical_xite_location(&with_dest(dest)),
                Some(format!("//{talk}.epix/index.html")),
                "{dest} must redirect"
            );
        }
        let no_metadata = Request::builder()
            .uri(format!("/{talk}/img/favicon.ico"))
            .header("host", "dashboard.epix")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(
            canonical_xite_location(&no_metadata),
            Some(format!("//{talk}.epix/img/favicon.ico"))
        );
    }
}
