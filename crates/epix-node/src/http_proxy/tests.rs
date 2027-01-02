use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

#[test]
fn only_standard_epix_web_requests_reach_the_backend() {
    for (method, uri) in [
        ("GET", "/"),
        ("GET", "https://news.epix/"),
        ("GET", "http://news.epix:8080/"),
        ("GET", "http://other@news.epix/"),
        ("GET", "http://news.org/"),
        ("GET", "http://127.0.0.1/"),
        ("GET", "http://content.epix/"),
        ("POST", "http://news.epix/"),
        ("CONNECT", "news.epix:80"),
        ("CONNECT", "news.epix:8443"),
        ("CONNECT", "news.org:443"),
        ("CONNECT", "https://news.epix:443/"),
    ] {
        let req = Request::builder().method(method).uri(uri).body(()).unwrap();
        assert!(destination(&req).is_err(), "{method} {uri}");
    }
    for (name, value) in [
        ("Host", "elsewhere.epix"),
        ("Host", "news.epix:443"),
        ("Transfer-Encoding", "chunked"),
        ("Content-Length", "40"),
        ("Upgrade", "websocket"),
    ] {
        let req = Request::builder()
            .uri("http://news.epix/")
            .header(name, value)
            .body(())
            .unwrap();
        assert!(destination(&req).is_err(), "{name}");
    }
    let req = Request::head("http://NEWS.epix:80/")
        .header("Host", "news.epix")
        .body(())
        .unwrap();
    assert_eq!(destination(&req).unwrap().host, "news.epix");
}

struct Fixture(mpsc::Sender<(String, u16, DuplexStream)>);

#[async_trait::async_trait]
impl Backend for Fixture {
    async fn open(&self, host: &str, port: u16) -> Result<PeerStream, Failure> {
        let (client, origin) = tokio::io::duplex(4096);
        self.0.send((host.into(), port, origin)).await.unwrap();
        Ok(Box::pin(client))
    }
}

async fn exchange(request: &[u8], port: u16) -> (TcpStream, DuplexStream) {
    let (tx, mut rx) = mpsc::channel(1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, Arc::new(Fixture(tx))));
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(request).await.unwrap();
    let (name, dest, origin) = timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(name, "news.epix");
    assert_eq!(dest, port);
    (client, origin)
}

async fn head(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(stream.read_u8().await.unwrap());
    }
    String::from_utf8(bytes).unwrap()
}

#[tokio::test]
async fn http_preserves_origin_and_range_without_leaking_proxy_headers() {
    let test = async {
        let (mut client, mut origin) = exchange(
            b"GET http://News.epix/a%20b?q=2 HTTP/1.1\r\nHost: news.epix\r\nRange: bytes=1-3\r\n\
              Proxy-Authorization: Basic abc\r\nConnection: Pragma\r\nPragma: private\r\n\r\n",
            80,
        )
        .await;
        let request = head(&mut origin).await;
        assert!(request.starts_with("GET /a%20b?q=2 HTTP/1.1\r\n"));
        assert!(request.contains("host: news.epix\r\n"));
        assert!(request.contains("range: bytes=1-3\r\n"));
        assert!(!request.contains("abc"));
        assert!(!request.contains("private"));
        origin.write_all(b"HTTP/1.1 206 Partial Content\r\nConnection: internal\r\nInternal: private\r\nContent-Length: 3\r\n\r\nxyz").await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 206 "));
        assert!(!response.contains("private"));
        assert!(response.ends_with("\r\n\r\nxyz"));
    };
    timeout(Duration::from_secs(10), test).await.unwrap();
}

#[tokio::test]
async fn https_passes_through_bytes_in_both_directions_including_buffered_data() {
    let test = async {
        let (mut client, mut origin) = exchange(
            b"CONNECT news.epix:443 HTTP/1.1\r\nHost: news.epix:443\r\n\r\nfirst",
            443,
        )
        .await;
        assert!(head(&mut client).await.starts_with("HTTP/1.1 200 "));
        let mut bytes = [0; 5];
        origin.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"first");
        origin.write_all(b"reply").await.unwrap();
        client.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"reply");
    };
    timeout(Duration::from_secs(10), test).await.unwrap();
}

#[tokio::test]
async fn a_xite_alias_never_uses_the_exit() {
    let state = AppState::new("test");
    state
        .set_tor_exit_transport(Some(Arc::new(crate::OfflineTransport)))
        .await;
    state.set_tor_status(true, "Always").await;
    let node = Node {
        state,
        policy: StartupNetworkPolicy::TorAlways,
    };
    let alias = "epix1talk58lw26c0cyrtuu8axptne2p6zf33s7xxwu.epix";
    for port in [80, 443] {
        assert!(matches!(
            node.open(alias, port).await,
            Err((StatusCode::CONFLICT, _))
        ));
    }
}

#[tokio::test]
async fn advertised_loopback_port_answers_and_fails_closed_while_tor_starts() {
    let state = AppState::new("test");
    start(state.clone(), StartupNetworkPolicy::Offline)
        .await
        .unwrap();
    assert_eq!(state.http_proxy_port().await, None);
    start(state.clone(), StartupNetworkPolicy::TorAlways)
        .await
        .unwrap();
    let ui = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let folder = tempfile::tempdir().unwrap();
    let warnings =
        crate::publish_nmh_endpoint(folder.path(), ui.local_addr().unwrap(), state.nmh_token());
    assert!(warnings.is_empty());
    tokio::spawn(epix_ui::UiServer::new(state).serve_on(ui));
    let url = crate::script::answer(crate::script::Request::PrintProxyUrl, folder.path())
        .await
        .unwrap()
        .unwrap();
    assert!(url.starts_with("http://127.0.0.1:"));
    let mut client = TcpStream::connect(url.strip_prefix("http://").unwrap())
        .await
        .unwrap();
    client
        .write_all(b"CONNECT news.epix:443 HTTP/1.1\r\nHost: news.epix\r\n\r\n")
        .await
        .unwrap();
    let response = timeout(Duration::from_secs(5), head(&mut client))
        .await
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 503 "));
}
