//! The loopback forward proxy for command-line clients. It shares the node's
//! xID and network policy, but has no access to the browser CA or UI router.

mod outbound;
mod records;

use super::StartupNetworkPolicy;
use epix_transport::PeerStream;
use epix_ui::AppState;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

const OPEN_TIMEOUT: Duration = Duration::from_secs(60);
const SESSION_LIMIT: Duration = Duration::from_secs(3600);
type Failure = (StatusCode, &'static str);
type Body = UnsyncBoxBody<Bytes, hyper::Error>;

#[async_trait::async_trait]
trait Backend: Send + Sync {
    async fn open(&self, host: &str, port: u16) -> Result<PeerStream, Failure>;
}

struct Node {
    state: Arc<AppState>,
    policy: StartupNetworkPolicy,
}

#[async_trait::async_trait]
impl Backend for Node {
    async fn open(&self, host: &str, port: u16) -> Result<PeerStream, Failure> {
        if !outbound::available(&self.state, self.policy).await {
            return Err((StatusCode::SERVICE_UNAVAILABLE, "Network route unavailable"));
        }
        let target = records::resolve(host)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
        if target == records::Target::Xite {
            return Err((
                StatusCode::CONFLICT,
                "This name belongs to a xite. Use --export-xite to download its signed files.",
            ));
        }
        outbound::connect(&self.state, self.policy, target, port)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, e))
    }
}

pub(super) async fn start(
    state: Arc<AppState>,
    policy: StartupNetworkPolicy,
) -> std::io::Result<()> {
    if policy == StartupNetworkPolicy::Offline {
        return Ok(());
    }
    let listener = TcpListener::from_std(epix_core::ports::bind_loopback_listener(0)?)?;
    state
        .set_http_proxy_port(Some(listener.local_addr()?.port()))
        .await;
    tokio::spawn(serve(listener, Arc::new(Node { state, policy })));
    Ok(())
}

async fn serve(listener: TcpListener, backend: Arc<dyn Backend>) {
    let slots = Arc::new(Semaphore::new(64));
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let permit = Arc::new(permit);
        let backend = backend.clone();
        tokio::spawn(async move {
            let service =
                hyper::service::service_fn(move |req| handle(req, backend.clone(), permit.clone()));
            let conn = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .max_buf_size(32 * 1024)
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .serve_connection(TokioIo::new(socket), service)
                .with_upgrades();
            let _ = timeout(SESSION_LIMIT, conn).await;
        });
    }
}

struct Destination {
    host: String,
    port: u16,
}

// Some clients omit Host on CONNECT. If present it must agree with the
// request target. Only bodyless requests can enter the proxy.
fn valid_headers(headers: &HeaderMap, host: &str, explicit: &str) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    let consistent = hosts.next().is_none_or(|v| {
        let value = v.as_bytes();
        value.eq_ignore_ascii_case(host.as_bytes())
            || value.eq_ignore_ascii_case(explicit.as_bytes())
    });
    consistent
        && hosts.next().is_none()
        && !headers.contains_key(header::TRANSFER_ENCODING)
        && !headers.contains_key(header::UPGRADE)
        && headers.get(header::CONTENT_LENGTH).is_none_or(|v| v == "0")
}

fn destination<B>(req: &Request<B>) -> Result<Destination, Failure> {
    let bad = (StatusCode::BAD_REQUEST, "Expected a .epix proxy request");
    let uri = req.uri();
    let port = match *req.method() {
        Method::CONNECT if uri.scheme().is_none() && uri.path_and_query().is_none() => 443,
        Method::GET | Method::HEAD if uri.scheme_str() == Some("http") => 80,
        _ => return Err(bad),
    };
    let authority = uri.authority().ok_or(bad)?;
    let host = authority.host().to_ascii_lowercase();
    let explicit = format!("{host}:{port}");
    let raw = authority.as_str();
    if !records::valid_host(&host)
        || !(raw.eq_ignore_ascii_case(&explicit) || (port == 80 && raw.eq_ignore_ascii_case(&host)))
    {
        return Err((
            StatusCode::FORBIDDEN,
            "Only .epix HTTP and HTTPS are supported",
        ));
    }
    if !valid_headers(req.headers(), &host, &explicit) {
        return Err(bad);
    }
    Ok(Destination { host, port })
}

fn body(text: &'static str) -> Body {
    Full::new(Bytes::from_static(text.as_bytes()))
        .map_err(|never| match never {})
        .boxed_unsync()
}

async fn handle(
    req: Request<Incoming>,
    backend: Arc<dyn Backend>,
    permit: Arc<OwnedSemaphorePermit>,
) -> Result<Response<Body>, Infallible> {
    let result = timeout(OPEN_TIMEOUT, forward(req, backend, permit))
        .await
        .unwrap_or(Err((StatusCode::GATEWAY_TIMEOUT, "Connection timed out")));
    Ok(result.unwrap_or_else(|(status, message)| {
        let mut response = Response::new(body(message));
        *response.status_mut() = status;
        response
    }))
}

async fn forward(
    req: Request<Incoming>,
    backend: Arc<dyn Backend>,
    permit: Arc<OwnedSemaphorePermit>,
) -> Result<Response<Body>, Failure> {
    let Destination { host, port } = destination(&req)?;
    let mut stream = backend.open(&host, port).await?;
    if port == 443 {
        // The client negotiates TLS with the origin and verifies the original
        // .epix hostname. Keep the slot until the upgraded connection closes.
        let upgrade = hyper::upgrade::on(req);
        tokio::spawn(async move {
            let _permit = permit;
            let tunnel = async move {
                if let Ok(client) = upgrade.await {
                    let _ =
                        tokio::io::copy_bidirectional(&mut TokioIo::new(client), &mut stream).await;
                }
            };
            let _ = timeout(SESSION_LIMIT, tunnel).await;
        });
        return Ok(Response::new(body("")));
    }
    http(req, &host, stream).await
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let names: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|s| header::HeaderName::from_bytes(s.trim().as_bytes()).ok())
        .collect();
    for name in names {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

async fn http(
    mut req: Request<Incoming>,
    host: &str,
    stream: PeerStream,
) -> Result<Response<Body>, Failure> {
    let failed = (StatusCode::BAD_GATEWAY, "Invalid HTTP response from origin");
    let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
    let mut origin = Request::builder()
        .method(req.method())
        .uri(path)
        .header(header::HOST, host)
        .header(header::CONNECTION, "close");
    strip_hop_headers(req.headers_mut());
    // Rebuild a bodyless request. Never forward local proxy credentials or
    // let an alias change the HTTP origin.
    for name in [
        "accept",
        "accept-encoding",
        "accept-language",
        "user-agent",
        "range",
        "if-match",
        "if-none-match",
        "if-modified-since",
        "if-unmodified-since",
        "if-range",
        "cache-control",
        "pragma",
    ] {
        for value in req.headers().get_all(name) {
            origin = origin.header(name, value);
        }
    }
    let request = origin
        .body(Empty::<Bytes>::new())
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid request"))?;
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| failed)?;
    tokio::spawn(timeout(SESSION_LIMIT, conn));
    let mut response = tx.send_request(request).await.map_err(|_| failed)?;
    if matches!(
        response.status(),
        StatusCode::SWITCHING_PROTOCOLS | StatusCode::PROXY_AUTHENTICATION_REQUIRED
    ) {
        return Err(failed);
    }
    strip_hop_headers(response.headers_mut());
    Ok(response.map(BodyExt::boxed_unsync))
}

#[cfg(test)]
mod tests;
