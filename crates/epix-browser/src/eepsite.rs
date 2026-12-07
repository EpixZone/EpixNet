//! The `.i2p` HTTP proxy (eepsite browsing). Firefox's PAC sends every `*.i2p`
//! host here; requests are carried over SAM streams through the node's I2P
//! router (embedded emissary, or an external one).
//!
//! Two shapes arrive, like the `.epix` proxy:
//!
//! - **`GET http://xite.i2p/…`** (absolute-form, the norm - eepsites are
//!   plain http): resolve the host to a destination, open a SAM stream, and
//!   forward the request in origin-form.
//! - **`CONNECT xite.i2p:443`** (the rare TLS eepsite, or an HTTPS-First
//!   probe): tunnel raw bytes over the SAM stream.
//!
//! Host resolution order: a `.b32.i2p` host is dialed as itself (it is
//! self-certifying, so no jump link re-points it) > an `?i2paddresshelper=`
//! jump-link destination (validated, then persisted once the user confirms it
//! on a page no other site can read or frame, so the xite works bare
//! afterwards) > the local addressbook > the router's naming service (plain
//! hostnames only if the router knows them). Unknown hosts get an explanatory
//! page instead of a dead socket, as do requests while I2P is disabled or
//! still starting.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Read cap for one request head; anything larger is hostile or broken.
const MAX_HEAD: usize = 32 * 1024;
/// Resolve + connect budget. Tunnel building through a fresh router is slow;
/// beyond this the user gets an error page instead of a hung tab.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Serve the eepsite proxy on `listener` until it errors. `state` supplies the
/// live I2P status (mode / phase / SAM port); `book_path` is the persisted
/// jump-link addressbook.
pub async fn serve(
    listener: TcpListener,
    state: Arc<epix_ui::AppState>,
    book_path: PathBuf,
) -> std::io::Result<()> {
    let dialer = epix_i2p::EepsiteDialer::new();
    let book = Arc::new(Addressbook::load(book_path).await);
    loop {
        let (sock, _peer) = listener.accept().await?;
        let _ = sock.set_nodelay(true);
        let state = state.clone();
        let dialer = dialer.clone();
        let book = book.clone();
        tokio::spawn(async move {
            let _ = handle_conn(sock, state, dialer, book).await;
        });
    }
}

async fn handle_conn(
    mut sock: TcpStream,
    state: Arc<epix_ui::AppState>,
    dialer: epix_i2p::EepsiteDialer,
    book: Arc<Addressbook>,
) -> Result<(), String> {
    let (head, leftover) = read_head(&mut sock).await?;
    let head_text = String::from_utf8_lossy(&head).to_string();
    let request_line = head_text.lines().next().unwrap_or("").to_string();
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();

    // I2P must be on and its SAM bridge up before anything can be dialed.
    let sam_port = match i2p_gate(&state).await {
        Ok(port) => port,
        Err(page) => return respond_html(&mut sock, &page.0, &page.1, &page.2).await,
    };

    if method == "CONNECT" {
        let host = target.split(':').next().unwrap_or("").to_ascii_lowercase();
        let dest = match resolve(&book, sam_port, &host).await {
            Ok(d) => d,
            Err(page) => return respond_html(&mut sock, &page.0, &page.1, &page.2).await,
        };
        let mut upstream = tokio::time::timeout(CONNECT_TIMEOUT, dialer.connect(sam_port, &dest))
            .await
            .map_err(|_| "connect timeout".to_string())?
            .map_err(|e| e.to_string())?;
        sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        if !leftover.is_empty() {
            upstream.write_all(&leftover).await.map_err(|e| e.to_string())?;
        }
        let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
        return Ok(());
    }

    // Absolute-form plain http.
    let Some((host, port, path_query)) = parse_absolute(&target) else {
        return respond_html(
            &mut sock,
            "502 Bad Gateway",
            "Unsupported request",
            "This proxy only serves .i2p sites.",
        )
        .await;
    };
    if !host.ends_with(".i2p") {
        return respond_html(
            &mut sock,
            "502 Bad Gateway",
            "Not an eepsite",
            &format!("{host} is not a .i2p host."),
        )
        .await;
    }

    // The "Save and continue" button of the confirmation page below.
    if method == "POST" && path_query.split('?').next() == Some(CONFIRM_PATH) {
        let body = read_form_body(&mut sock, &head_text, leftover).await?;
        let nonce = form_value(&body, "nonce").unwrap_or_default();
        let Some((dest, next)) = book.take_offer(&nonce, &host).await else {
            return respond_html(
                &mut sock,
                "403 Forbidden",
                "Address not saved",
                "This confirmation is unknown or has expired, so nothing was saved. Open the \
                 address-helper link again.",
            )
            .await;
        };
        book.put(&host, &dest).await;
        return redirect(&mut sock, "303 See Other", &format!("http://{host}{next}")).await;
    }

    // A jump link offers a destination for this host. Saving it decides
    // where the bare name leads from now on, so a new or different
    // destination is saved only after the user confirms on a page that no
    // other site can read or frame, as Java I2P does.
    if let Some((dest, clean)) = split_addresshelper(&path_query) {
        // A `.b32.i2p` host names its own destination: a helper never
        // re-points it, the clean URL just loads. Anything else is stored
        // only when it is a real destination, because the stored value later
        // reaches the SAM `STREAM CONNECT` line verbatim.
        if !host.ends_with(".b32.i2p") {
            if !is_destination(&dest) {
                return respond_html(
                    &mut sock,
                    "400 Bad Request",
                    "Invalid address helper",
                    "The ?i2paddresshelper= value in this link is not an I2P destination, so \
                     nothing was saved.",
                )
                .await;
            }
            let saved = book.get(&host).await.filter(|saved| is_destination(saved));
            if saved.as_deref() != Some(dest.as_str()) {
                let nonce = book.offer(&host, &dest, &clean).await;
                return confirm_page(&mut sock, &host, &dest, saved.as_deref(), &clean, &nonce).await;
            }
        }
        return redirect(&mut sock, "302 Found", &format!("http://{host}{clean}")).await;
    }

    let dest = match resolve(&book, sam_port, &host).await {
        Ok(d) => d,
        Err(page) => return respond_html(&mut sock, &page.0, &page.1, &page.2).await,
    };
    // A failed dial renders a page, not a dropped socket: the difference
    // between "xite down / stale saved address" and a browser network error.
    let mut upstream = match tokio::time::timeout(CONNECT_TIMEOUT, dialer.connect(sam_port, &dest))
        .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            return respond_html(
                &mut sock,
                "502 Bad Gateway",
                "Eepsite unreachable",
                &format!(
                    "{host} could not be reached over I2P: {e}. The site may be offline, or its \
                     saved address may be stale - opening a fresh ?i2paddresshelper= link \
                     replaces it."
                ),
            )
            .await;
        }
        Err(_) => {
            return respond_html(
                &mut sock,
                "504 Gateway Timeout",
                "Eepsite timed out",
                &format!(
                    "{host} did not answer within {}s. I2P tunnels may still be building - \
                     retry in a minute.",
                    CONNECT_TIMEOUT.as_secs()
                ),
            )
            .await;
        }
    };

    // Forward in origin-form with hop-by-hop headers stripped and the
    // connection forced closed (one request per SAM stream keeps this simple).
    let out_head = origin_head(&method, &path_query, &host, port, &head_text);
    upstream.write_all(out_head.as_bytes()).await.map_err(|e| e.to_string())?;
    if !leftover.is_empty() {
        upstream.write_all(&leftover).await.map_err(|e| e.to_string())?;
    }
    let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
    Ok(())
}

/// The SAM port when I2P can serve requests, else the error page to show:
/// `(status line, title, body)`.
async fn i2p_gate(state: &epix_ui::AppState) -> Result<u16, (String, String, String)> {
    let s = state.i2p_status().await;
    let get = |k: &str| s.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mode = get("mode");
    if mode.is_empty() || mode == "disable" {
        return Err((
            "503 Service Unavailable".into(),
            "I2P is disabled".into(),
            "Enable I2P on the Config page (dashboard.epix → Config), then try again.".into(),
        ));
    }
    let sam_port = s.get("sam_port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    if sam_port == 0 {
        let phase = get("phase");
        return Err((
            "503 Service Unavailable".into(),
            "I2P is starting".into(),
            format!("The I2P router is not ready yet ({phase}). Retry in a moment."),
        ));
    }
    Ok(sam_port)
}

/// Resolve `host` to something `STREAM CONNECT` accepts: the host itself for
/// `.b32.i2p` (self-certifying - the router does the leaseset lookup during
/// the connect; its `NAMING LOOKUP` only serves the local hosts file and
/// refuses b32 instantly, which is also how peer dials work), then the local
/// addressbook (jump-link destinations), then the naming service for plain
/// hostnames. An unknown plain hostname explains jump links.
async fn resolve(
    book: &Addressbook,
    sam_port: u16,
    host: &str,
) -> Result<String, (String, String, String)> {
    if host.ends_with(".b32.i2p") {
        return Ok(host.to_string());
    }
    // An entry saved before helpers were validated is skipped, never dialed.
    if let Some(dest) = book.get(host).await.filter(|dest| is_destination(dest)) {
        return Ok(dest);
    }
    match epix_i2p::EepsiteDialer::lookup(sam_port, host).await {
        Ok(dest) => Ok(dest),
        Err(_) => Err((
            "404 Not Found".into(),
            "Unknown eepsite name".into(),
            format!(
                "No I2P destination is known for {host}. Open it once through an address-helper \
                 link (a URL with ?i2paddresshelper=…, offered by I2P jump services) or use its \
                 .b32.i2p address - after that, the plain name works here."
            ),
        )),
    }
}

/// Read one HTTP request head; returns `(head bytes incl. blank line, any
/// body/pipeline bytes read past it)`.
async fn read_head(sock: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(end) = find_head_end(&buf) {
            let leftover = buf.split_off(end);
            return Ok((buf, leftover));
        }
        if buf.len() > MAX_HEAD {
            return Err("request head too large".into());
        }
        let n = sock.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("connection closed before request head".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Parse an absolute-form target `http://host[:port]/path?query` into
/// `(host lowercased, port, path?query)`.
fn parse_absolute(target: &str) -> Option<(String, u16, String)> {
    let rest = target.strip_prefix("http://")?;
    let (authority, path_query) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (authority, 80),
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_ascii_lowercase(), port, path_query))
}

/// Extract an `i2paddresshelper` destination from `path?query`; returns the
/// (percent-decoded) destination and the URL with that one parameter removed.
fn split_addresshelper(path_query: &str) -> Option<(String, String)> {
    let (path, query) = path_query.split_once('?')?;
    let mut dest = None;
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| match pair.split_once('=') {
            Some(("i2paddresshelper", v)) if !v.is_empty() => {
                dest.get_or_insert_with(|| percent_decode(v));
                false
            }
            _ => true,
        })
        .collect();
    let dest = dest?;
    let clean = if kept.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", kept.join("&"))
    };
    Some((dest, clean))
}

/// Whether a jump-link value may be stored and later dialed: a full I2P
/// base64 destination, or a `.b32.i2p` address. Both reach SAM verbatim, so
/// nothing outside their alphabets (spaces, line breaks) may pass.
fn is_destination(dest: &str) -> bool {
    if let Some(label) = dest.strip_suffix(".b32.i2p") {
        return label.len() >= 52
            && label.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b));
    }
    // 387 bytes (516 base64 characters) is the smallest destination.
    dest.len() >= 516
        && dest.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'~' | b'='))
        && epix_i2p::b32_address(dest).is_some()
}

/// Minimal percent-decoding (I2P destinations are base64 over `A-Za-z0-9-~`,
/// with `=` padding sometimes encoded as `%3D`). Invalid escapes pass through.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Rebuild the request head in origin-form: hop-by-hop headers stripped, Host
/// pinned, the connection forced closed.
fn origin_head(method: &str, path_query: &str, host: &str, port: u16, head_text: &str) -> String {
    const HOP: [&str; 7] = [
        "connection",
        "proxy-connection",
        "keep-alive",
        "te",
        "trailer",
        "proxy-authorization",
        "proxy-authenticate",
    ];
    let mut out = format!("{method} {path_query} HTTP/1.1\r\n");
    let host_header =
        if port == 80 { format!("Host: {host}\r\n") } else { format!("Host: {host}:{port}\r\n") };
    out.push_str(&host_header);
    for line in head_text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        let name = line.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        if name == "host" || HOP.contains(&name.as_str()) {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    out
}

/// Where the address-helper confirmation page posts its answer, on the
/// eepsite's own origin so only that page can carry the nonce.
const CONFIRM_PATH: &str = "/.epix-addresshelper-confirm";
/// How long an offered address waits for the user's answer.
const OFFER_TTL: std::time::Duration = std::time::Duration::from_secs(600);
/// At most this many unanswered offers are kept; the oldest go first.
const MAX_OFFERS: usize = 64;
/// Largest confirmation form body read.
const MAX_FORM: usize = 4096;

async fn redirect(sock: &mut TcpStream, status: &str, location: &str) -> Result<(), String> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(resp.as_bytes()).await.map_err(|e| e.to_string())
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// The short self-certifying form of a destination, as the user compares it
/// with what the jump service showed.
fn display_address(dest: &str) -> String {
    if dest.ends_with(".b32.i2p") {
        dest.to_string()
    } else {
        epix_i2p::b32_address(dest).unwrap_or_else(|| "(unreadable address)".into())
    }
}

/// The page that asks before a jump link saves a new or different address
/// for `host`. It may not be framed, and the nonce in its form is readable
/// only by a page of `host` itself, so another site can neither read it nor
/// submit the form for the user.
async fn confirm_page(
    sock: &mut TcpStream,
    host: &str,
    dest: &str,
    saved: Option<&str>,
    next: &str,
    nonce: &str,
) -> Result<(), String> {
    let host_html = html_escape(host);
    let offered = html_escape(&display_address(dest));
    let (lead, saved_html) = match saved {
        Some(saved) => (
            format!(
                "A link wants to <b>replace</b> the address saved for <b>{host_html}</b>. If you \
                 did not expect this, keep the saved address: the link may lead to an impostor."
            ),
            format!("<p>Saved address:<br><code>{}</code></p>", html_escape(&display_address(saved))),
        ),
        None => (
            format!(
                "A link offers an address for <b>{host_html}</b>. Save it only if you trust the \
                 site that gave you the link: from now on, {host_html} will open whatever this \
                 address serves."
            ),
            String::new(),
        ),
    };
    let next_html = html_escape(next);
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Save address for {host_html}?</title>\
         <style>body{{font-family:system-ui,sans-serif;background:#16171d;color:#e8e8ea;\
         display:grid;place-items:center;min-height:90vh;margin:0}}\
         main{{max-width:36rem;padding:2rem}}h1{{font-size:1.3rem}}\
         p{{color:#b9bac1;line-height:1.5;word-break:break-word}}code{{color:#e8e8ea}}\
         button,a.b{{font:inherit;padding:.5rem 1rem;margin-right:.5rem;border-radius:6px;\
         border:1px solid #555;background:#2a2b33;color:#e8e8ea;text-decoration:none;cursor:pointer}}\
         button{{background:#3b5bdb;border-color:#3b5bdb}}</style></head>\
         <body><main><h1>Save address for {host_html}?</h1><p>{lead}</p>\
         <p>Offered address:<br><code>{offered}</code></p>{saved_html}\
         <form method=\"post\" action=\"{CONFIRM_PATH}\">\
         <input type=\"hidden\" name=\"nonce\" value=\"{nonce}\">\
         <button type=\"submit\">Save and continue</button>\
         <a class=\"b\" href=\"{next_html}\">{}</a></form></main></body></html>",
        if saved.is_some() { "Keep the saved address" } else { "Don't save" },
    );
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
         X-Frame-Options: DENY\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; \
         form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
    sock.write_all(resp.as_bytes()).await.map_err(|e| e.to_string())
}

/// Read a small form body: what followed the head, then the rest up to
/// `Content-Length`.
async fn read_form_body(
    sock: &mut TcpStream,
    head_text: &str,
    mut body: Vec<u8>,
) -> Result<String, String> {
    let length = head_text
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if length > MAX_FORM {
        return Err("form too large".into());
    }
    let mut chunk = [0u8; 1024];
    while body.len() < length {
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), sock.read(&mut chunk))
            .await
            .map_err(|_| "form read timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(length);
    Ok(String::from_utf8_lossy(&body).into_owned())
}

fn form_value(body: &str, key: &str) -> Option<String> {
    body.split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| percent_decode(&v.replace('+', " ")))
}

async fn respond_html(
    sock: &mut TcpStream,
    status: &str,
    title: &str,
    body: &str,
) -> Result<(), String> {
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{title}</title>\
         <style>body{{font-family:system-ui,sans-serif;background:#16171d;color:#e8e8ea;\
         display:grid;place-items:center;min-height:90vh;margin:0}}\
         main{{max-width:34rem;padding:2rem}}h1{{font-size:1.3rem}}\
         p{{color:#b9bac1;line-height:1.5;word-break:break-word}}</style></head>\
         <body><main><h1>{title}</h1><p>{body}</p></main></body></html>"
    );
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nRetry-After: 5\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
    sock.write_all(resp.as_bytes()).await.map_err(|e| e.to_string())
}

/// The persisted jump-link addressbook: `{host: destination}` JSON, written
/// atomically on every addition. Local convenience state, not key material.
struct Addressbook {
    path: PathBuf,
    map: tokio::sync::Mutex<HashMap<String, String>>,
    /// Addresses jump links offered and the user has not answered yet:
    /// `nonce -> (host, destination, clean path, offered at)`. In memory only.
    offers: tokio::sync::Mutex<HashMap<String, Offer>>,
}

struct Offer {
    host: String,
    dest: String,
    next: String,
    at: std::time::Instant,
}

impl Addressbook {
    async fn load(path: PathBuf) -> Self {
        let map = tokio::fs::read(&path)
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self {
            path,
            map: tokio::sync::Mutex::new(map),
            offers: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Remember an offered address until the user answers; returns the
    /// unguessable nonce the confirmation form carries.
    async fn offer(&self, host: &str, dest: &str, next: &str) -> String {
        let nonce = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let mut offers = self.offers.lock().await;
        offers.retain(|_, offer| offer.at.elapsed() < OFFER_TTL);
        while offers.len() >= MAX_OFFERS {
            let Some(oldest) = offers.iter().min_by_key(|(_, o)| o.at).map(|(k, _)| k.clone()) else {
                break;
            };
            offers.remove(&oldest);
        }
        offers.insert(
            nonce.clone(),
            Offer {
                host: host.to_string(),
                dest: dest.to_string(),
                next: next.to_string(),
                at: std::time::Instant::now(),
            },
        );
        nonce
    }

    /// The offer `nonce` names, once, if it is fresh and for `host`.
    async fn take_offer(&self, nonce: &str, host: &str) -> Option<(String, String)> {
        let mut offers = self.offers.lock().await;
        let offer = offers.remove(nonce)?;
        (offer.host == host && offer.at.elapsed() < OFFER_TTL).then_some((offer.dest, offer.next))
    }

    async fn get(&self, host: &str) -> Option<String> {
        self.map.lock().await.get(host).cloned()
    }

    async fn put(&self, host: &str, dest: &str) {
        let mut map = self.map.lock().await;
        map.insert(host.to_string(), dest.to_string());
        let json = serde_json::to_vec_pretty(&*map).unwrap_or_default();
        drop(map);
        if let Some(parent) = self.path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let tmp = self.path.with_extension("json.tmp");
        if tokio::fs::write(&tmp, &json).await.is_ok() {
            let _ = tokio::fs::rename(&tmp, &self.path).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_form_parses_host_port_path() {
        assert_eq!(
            parse_absolute("http://web.telegram.i2p/a/b?x=1"),
            Some(("web.telegram.i2p".into(), 80, "/a/b?x=1".into()))
        );
        assert_eq!(
            parse_absolute("http://Site.I2P:8080"),
            Some(("site.i2p".into(), 8080, "/".into()))
        );
        assert_eq!(parse_absolute("https://site.i2p/"), None);
        assert_eq!(parse_absolute("/origin-form"), None);
    }

    #[test]
    fn addresshelper_is_extracted_and_stripped() {
        // The helper parameter is removed; other params survive.
        let (dest, clean) = split_addresshelper("/?i2paddresshelper=AAAA~-x%3D&q=1").unwrap();
        assert_eq!(dest, "AAAA~-x=");
        assert_eq!(clean, "/?q=1");
        // Alone, the query is dropped entirely.
        let (_, clean) = split_addresshelper("/page?i2paddresshelper=AAAA").unwrap();
        assert_eq!(clean, "/page");
        // No helper, no match.
        assert!(split_addresshelper("/page?q=1").is_none());
        assert!(split_addresshelper("/page").is_none());
    }

    #[test]
    fn origin_head_strips_hop_headers_and_pins_host() {
        let head = "GET http://site.i2p/x HTTP/1.1\r\nHost: proxyhost\r\n\
                    Proxy-Connection: keep-alive\r\nAccept: text/html\r\n\r\n";
        let out = origin_head("GET", "/x", "site.i2p", 80, head);
        assert!(out.starts_with("GET /x HTTP/1.1\r\nHost: site.i2p\r\n"));
        assert!(out.contains("Accept: text/html\r\n"));
        assert!(!out.to_lowercase().contains("proxy-connection"));
        assert!(out.ends_with("Connection: close\r\n\r\n"));
        // A non-default port rides in the Host header.
        let out = origin_head("GET", "/", "site.i2p", 8080, head);
        assert!(out.contains("Host: site.i2p:8080\r\n"));
    }

    #[test]
    fn head_end_detection_and_leftover_split() {
        let buf = b"GET / HTTP/1.1\r\n\r\nBODY";
        let end = find_head_end(buf).unwrap();
        assert_eq!(&buf[end..], b"BODY");
        assert_eq!(find_head_end(b"partial\r\n"), None);
    }

    #[tokio::test]
    async fn addressbook_persists_across_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eepsite-hosts.json");
        let book = Addressbook::load(path.clone()).await;
        assert_eq!(book.get("web.telegram.i2p").await, None);
        book.put("web.telegram.i2p", "XeeEcrjZ...").await;
        let reloaded = Addressbook::load(path).await;
        assert_eq!(reloaded.get("web.telegram.i2p").await.as_deref(), Some("XeeEcrjZ..."));
    }

    // ---- Jump links driven through the real proxy ----

    /// A syntactically valid I2P base64 destination (387 bytes) built from `seed`.
    fn test_destination(seed: u8) -> String {
        use base64::Engine as _;
        let raw: Vec<u8> = (0..387u32).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect();
        base64::engine::general_purpose::STANDARD
            .encode(raw)
            .replace('+', "-")
            .replace('/', "~")
    }

    /// A minimal SAM bridge: answers the handshake, records every line it is
    /// sent, and answers an accepted stream with a tiny HTTP page.
    async fn fake_sam() -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = lines.clone();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else { return };
                let seen = seen.clone();
                tokio::spawn(async move {
                    let (read, mut write) = sock.into_split();
                    let mut reader = BufReader::new(read);
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let line = line.trim_end().to_string();
                        seen.lock().unwrap().push(line.clone());
                        let reply = if line.starts_with("HELLO") {
                            "HELLO REPLY RESULT=OK VERSION=3.3\n".to_string()
                        } else if line.starts_with("SESSION CREATE") {
                            format!("SESSION STATUS RESULT=OK DESTINATION={}\n", test_destination(200))
                        } else if line.starts_with("NAMING LOOKUP") {
                            "NAMING REPLY RESULT=KEY_NOT_FOUND\n".to_string()
                        } else if line.starts_with("STREAM CONNECT") {
                            let _ = write.write_all(b"STREAM STATUS RESULT=OK\n").await;
                            // Collect whatever else rode in on this control line.
                            // One fresh String per line: a timed-out read_line
                            // drops what it had taken from its buffer.
                            loop {
                                let mut extra = String::new();
                                match tokio::time::timeout(
                                    std::time::Duration::from_millis(300),
                                    reader.read_line(&mut extra),
                                )
                                .await
                                {
                                    Ok(Ok(n)) if n > 0 => {
                                        seen.lock().unwrap().push(extra.trim_end().to_string())
                                    }
                                    _ => break,
                                }
                            }
                            let _ = write
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                                .await;
                            return;
                        } else {
                            continue;
                        };
                        if write.write_all(reply.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (port, lines)
    }

    /// Start the real eepsite proxy against the fake SAM bridge.
    async fn proxy_with_fake_sam(
        dir: &std::path::Path,
    ) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
        let (sam_port, lines) = fake_sam().await;
        let state = epix_ui::AppState::new("hardening");
        state
            .set_i2p_status(serde_json::json!({"mode": "embedded", "phase": "Starting", "sam_port": sam_port}))
            .await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, state, dir.join("eepsite-hosts.json")));
        (addr, lines)
    }

    /// Send one proxied `GET <url>` and return the whole response.
    async fn proxy_get(addr: std::net::SocketAddr, url: &str) -> String {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(format!("GET {url} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).await.unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(20), sock.read_to_end(&mut out))
            .await
            .expect("proxy answered")
            .unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    async fn proxy_post(addr: std::net::SocketAddr, url: &str, body: &str) -> String {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "POST {url} HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(20), sock.read_to_end(&mut out))
            .await
            .expect("proxy answered")
            .unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    /// The nonce of a confirmation page, which only a page of that host sees.
    fn page_nonce(page: &str) -> String {
        let start = page.find("name=\"nonce\" value=\"").expect("a confirmation form") + 20;
        page[start..].split('"').next().unwrap().to_string()
    }

    /// Open a jump link and press "Save and continue" on its confirmation.
    async fn open_and_confirm(addr: std::net::SocketAddr, host: &str, dest: &str) {
        let page = proxy_get(addr, &format!("http://{host}/?i2paddresshelper={dest}")).await;
        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        let nonce = page_nonce(&page);
        let resp = proxy_post(addr, &format!("http://{host}{CONFIRM_PATH}"), &format!("nonce={nonce}")).await;
        assert!(resp.starts_with("HTTP/1.1 303"), "{resp}");
    }

    fn stream_connects(lines: &std::sync::Mutex<Vec<String>>) -> Vec<String> {
        lines.lock().unwrap().iter().filter(|l| l.starts_with("STREAM CONNECT")).cloned().collect()
    }

    #[tokio::test]
    async fn valid_jump_link_still_saves_destination() {
        let dir = tempfile::tempdir().unwrap();
        let (addr, lines) = proxy_with_fake_sam(dir.path()).await;
        let dest = test_destination(1);
        open_and_confirm(addr, "forum.i2p", &dest).await;
        // The same link again changes nothing, so it just loads.
        let resp = proxy_get(addr, &format!("http://forum.i2p/?i2paddresshelper={dest}")).await;
        assert!(resp.starts_with("HTTP/1.1 302"), "{resp}");
        let resp = proxy_get(addr, "http://forum.i2p/").await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        let connects = stream_connects(&lines);
        assert_eq!(connects.len(), 1, "{connects:?}");
        assert!(connects[0].contains(&format!("DESTINATION={dest} ")), "{connects:?}");
    }

    #[tokio::test]
    async fn addresshelper_cannot_inject_sam_commands() {
        let dir = tempfile::tempdir().unwrap();
        let (addr, lines) = proxy_with_fake_sam(dir.path()).await;
        // %20 adds SAM parameters, %0A starts a second SAM command line.
        let payload = "AAAA%20TO_PORT=9%0ASESSION%20REMOVE%20ID=INJECTED";
        let first = proxy_get(addr, &format!("http://forum.i2p/?i2paddresshelper={payload}")).await;
        let second = proxy_get(addr, "http://forum.i2p/").await;
        let seen = lines.lock().unwrap().clone();
        eprintln!("first: {first}\nsecond: {second}\nSAM lines: {seen:#?}");
        assert!(
            !seen.iter().any(|l| l.contains("INJECTED")),
            "the SAM bridge received an injected command line: {seen:#?}\nfirst: {first}\nsecond: {second}"
        );
        assert!(
            !seen.iter().any(|l| l.contains("DESTINATION=AAAA TO_PORT=9")),
            "the helper added its own SAM parameters: {seen:#?}"
        );
        assert!(!first.starts_with("HTTP/1.1 302"), "an invalid helper was accepted: {first}");
    }

    #[tokio::test]
    async fn addresshelper_cannot_repoint_b32_address() {
        let dir = tempfile::tempdir().unwrap();
        let (addr, lines) = proxy_with_fake_sam(dir.path()).await;
        let real = test_destination(2);
        let host = epix_i2p::b32_address(&real).unwrap();
        let attacker = test_destination(3);
        proxy_get(addr, &format!("http://{host}/?i2paddresshelper={attacker}")).await;
        let resp = proxy_get(addr, &format!("http://{host}/")).await;
        let connects = stream_connects(&lines);
        assert_eq!(connects.len(), 1, "{connects:?}\n{resp}");
        assert!(
            !connects[0].contains(&attacker),
            "a self-certifying .b32.i2p host was dialed at the helper's destination: {}",
            connects[0]
        );
        assert!(connects[0].contains(&format!("DESTINATION={host} ")), "{connects:?}");
    }

    #[tokio::test]
    async fn poisoned_saved_entry_is_not_dialed() {
        // An addressbook written by an older build may already hold one.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("eepsite-hosts.json"),
            r#"{"forum.i2p": "AAAA TO_PORT=9\nSESSION REMOVE ID=INJECTED"}"#,
        )
        .unwrap();
        let (addr, lines) = proxy_with_fake_sam(dir.path()).await;
        let resp = proxy_get(addr, "http://forum.i2p/").await;
        let seen = lines.lock().unwrap().clone();
        assert!(!seen.iter().any(|l| l.contains("INJECTED") || l.contains("TO_PORT=9")), "{seen:#?}");
        assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
    }

    #[tokio::test]
    async fn addresshelper_cannot_silently_replace_saved_destination() {
        let dir = tempfile::tempdir().unwrap();
        let (addr, lines) = proxy_with_fake_sam(dir.path()).await;
        let real = test_destination(4);
        let attacker = test_destination(5);
        open_and_confirm(addr, "forum.i2p", &real).await;
        // A drive-by jump link gets the confirmation page, which shows both
        // addresses and cannot be framed; nothing changes until the user
        // presses "Save and continue".
        let page = proxy_get(addr, &format!("http://forum.i2p/?i2paddresshelper={attacker}")).await;
        eprintln!("drive-by replacement answered: {}", page.lines().next().unwrap_or(""));
        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        assert!(page.contains("X-Frame-Options: DENY") && page.contains("frame-ancestors 'none'"), "{page}");
        assert!(page.contains(&epix_i2p::b32_address(&attacker).unwrap()), "offered address shown");
        assert!(page.contains(&epix_i2p::b32_address(&real).unwrap()), "saved address shown");
        proxy_get(addr, "http://forum.i2p/").await;
        let connects = stream_connects(&lines);
        assert_eq!(connects.len(), 1, "{connects:?}");
        assert!(
            connects[0].contains(&format!("DESTINATION={real} ")),
            "a drive-by jump link silently replaced the saved destination: {}",
            connects[0]
        );
    }

    /// A NEW name is saved only after the user confirms; a forged or
    /// replayed nonce, or one from another host, saves nothing.
    #[tokio::test]
    async fn new_name_needs_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let (addr, lines) = proxy_with_fake_sam(dir.path()).await;
        let offered = test_destination(6);
        let page = proxy_get(addr, &format!("http://new.i2p/x?i2paddresshelper={offered}&a=1")).await;
        assert!(page.starts_with("HTTP/1.1 200"), "a new name was saved without asking: {page}");
        let nonce = page_nonce(&page);
        // Not saved yet: the bare name is still unknown.
        assert!(proxy_get(addr, "http://new.i2p/").await.starts_with("HTTP/1.1 404"));
        for (host, body) in [
            ("new.i2p", "nonce=0000".to_string()),
            ("other.i2p", format!("nonce={nonce}")),
            ("new.i2p", format!("nonce={nonce}")),
        ] {
            let resp = proxy_post(addr, &format!("http://{host}{CONFIRM_PATH}"), &body).await;
            assert!(resp.starts_with("HTTP/1.1 403"), "{host} {body}: {resp}");
        }
        assert!(proxy_get(addr, "http://new.i2p/").await.starts_with("HTTP/1.1 404"));
        // A fresh confirmation saves it and continues to the clean URL.
        let page = proxy_get(addr, &format!("http://new.i2p/x?i2paddresshelper={offered}&a=1")).await;
        let resp = proxy_post(addr, &format!("http://new.i2p{CONFIRM_PATH}"), &format!("nonce={}", page_nonce(&page))).await;
        assert!(resp.contains("Location: http://new.i2p/x?a=1"), "{resp}");
        assert!(proxy_get(addr, "http://new.i2p/").await.starts_with("HTTP/1.1 200"));
        assert!(stream_connects(&lines)[0].contains(&format!("DESTINATION={offered} ")));
    }
}
