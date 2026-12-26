//! Stage 1 gate for the Phase C node integration: the assembled link
//! helpers (magic + Noise + Conn::start) establish a working EDX link over
//! a real TCP socket, on both clearnet and overlay
//! variants.

use std::sync::Arc;

use epix_blob::store::Store;
use epix_blob::{Ns, ObjId};
use epix_core::PeerAddr;
use epix_edx::link;
use epix_edx::msg::caps;
use epix_edx::server::{serve, ServeCtx, SignedProvider, UpdateSource};
use epix_edx::fetch;
use epix_transport::{TcpTransport, Transport};
use tempfile::TempDir;
use tokio::net::TcpListener;

const SERVER_KEY: &str = "11b913374fe145476b2798a4f6b88753c6228d8ea950f905723bcdbb343df0e7";
const CLIENT_KEY: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn temp_store() -> (Arc<Store>, TempDir) {
    let dir = tempfile::tempdir().unwrap();
    (Arc::new(Store::open(dir.path()).unwrap()), dir)
}

fn test_data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i.wrapping_mul(31) % 251) as u8).collect()
}

struct FixtureProvider;
#[async_trait::async_trait]
impl SignedProvider for FixtureProvider {
    async fn get_signed(&self, xite: &str, path: &str) -> Option<Vec<u8>> {
        (xite == "idle" && path == "content.json").then(|| b"root".to_vec())
    }
    async fn list_signed(&self, _x: &str, _s: u64) -> Vec<(String, u64, u64)> {
        Vec::new()
    }
    async fn xite_summary(&self, _x: &str) -> Option<(u64, u64, u64)> {
        None
    }
    async fn apply_update(
        &self,
        _x: &str,
        _p: &str,
        _s: &[u8],
        _i: &[(ObjId, Vec<u8>)],
        _m: f64,
        _d: &[(String, Vec<u8>)],
        _sp: &[String],
        _source: UpdateSource,
    ) -> Result<bool, String> {
        Ok(true)
    }
}

/// A TCP server that brings EDX up on every accepted socket, exactly as the
/// node's accept hook does.
async fn spawn_edx_server(store: Arc<Store>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ctx = Arc::new(ServeCtx::new(store, Arc::new(FixtureProvider), SERVER_KEY.into()));
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else { break };
            let ctx = ctx.clone();
            tokio::spawn(async move {
                let _ = sock.set_nodelay(true);
                let Ok(l) = link::accept(Box::pin(sock)).await else { return };
                serve(l.conn, l.incoming, ctx, Some(l.handshake_hash)).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn assembled_link_streams_a_verified_range_over_tcp() {
    let (server_store, _sg) = temp_store();
    let data = test_data(600_000);
    let id = ObjId::of(&data);
    server_store.insert_bytes(id, Ns::Plain, &data, 1).unwrap();

    let addr = spawn_edx_server(server_store).await;

    // Dial through the assembled helper: magic, Noise, mux, all in one call.
    let stream = TcpTransport.dial(&PeerAddr::Ip(addr)).await.unwrap();
    let l = link::dial(stream).await.unwrap();

    let (client_store, _cg) = temp_store();
    let cctx = ServeCtx {
        caps: caps::MESH,
        now: || 0,
        ..ServeCtx::new(client_store.clone(), Arc::new(FixtureProvider), CLIENT_KEY.into())
    };
    let id_srv = epix_edx::server::client_hello(&l.conn, &cctx, vec![], Some(l.handshake_hash))
        .await
        .unwrap();
    assert_eq!(
        id_srv.address,
        epix_crypt::privatekey_to_address(SERVER_KEY).unwrap(),
        "server identity is channel-bound to the link's Noise session"
    );

    client_store.ensure_sparse(id, Ns::Plain, data.len() as u64, 1).unwrap();
    let range = 300_000u64..350_000;
    let got = fetch::fetch_ranges(&l.conn, &client_store, id, data.len() as u64, &[range], 100, 2)
        .await
        .unwrap();
    assert!(got > 0, "the assembled link fetched and verified a mid-file range");
}

#[tokio::test]
async fn overlay_link_hybrid_noise_streams_a_verified_range() {
    check_overlay_range(false).await;
}

#[tokio::test]
async fn onion_redial_authenticates_and_streams_against_the_same_acceptor() {
    check_overlay_range(true).await;
}

async fn check_overlay_range(reconnect: bool) {
    // An ordinary stream exercises the same hybrid handshake as Tor, I2P or mesh.
    let (server_store, _sg) = temp_store();
    let data = test_data(500_000);
    let id = ObjId::of(&data);
    server_store.insert_bytes(id, Ns::Plain, &data, 1).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ctx = Arc::new(ServeCtx::new(server_store, Arc::new(FixtureProvider), SERVER_KEY.into()));
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else { break };
            let ctx = ctx.clone();
            tokio::spawn(async move {
                let _ = sock.set_nodelay(true);
                let Ok((conn, incoming)) = link::accept_overlay(Box::pin(sock)).await else {
                    return;
                };
                // The connection retains the transcript.
                serve(conn, incoming, ctx, None).await;
            });
        }
    });

    let stream = TcpTransport.dial(&PeerAddr::Ip(addr)).await.unwrap();
    let (conn, _in) = if reconnect {
        link::redial_onion(stream).await.unwrap()
    } else {
        link::dial_overlay(stream).await.unwrap()
    };
    let (client_store, _cg) = temp_store();
    let cctx = ServeCtx {
        caps: caps::MESH,
        now: || 0,
        ..ServeCtx::new(client_store.clone(), Arc::new(FixtureProvider), CLIENT_KEY.into())
    };
    // None preserves overlay reach and cannot disable the proof.
    let id_srv = epix_edx::server::client_hello(&conn, &cctx, vec![], None).await.unwrap();
    assert_eq!(id_srv.node_pk.len(), 33 + 32);
    assert_eq!(id_srv.address, epix_crypt::privatekey_to_address(SERVER_KEY).unwrap());

    client_store.ensure_sparse(id, Ns::Plain, data.len() as u64, 1).unwrap();
    let got = fetch::fetch_ranges(&conn, &client_store, id, data.len() as u64, &[100_000u64..160_000], 100, 2)
        .await
        .unwrap();
    assert!(got > 0, "the hybrid overlay link fetched and verified a range");
}

#[tokio::test]
async fn redial_flushes_only_the_public_opener_before_validating_the_marker() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
    use tokio::time::{timeout, Duration};

    let (local, mut remote) = tokio::io::duplex(4096);
    // Buffer until an explicit flush, as on an Arti stream. Withhold the
    // responder marker until the entire opening message has arrived.
    let attempt = link::redial_onion(Box::pin(BufWriter::new(local)));
    let inspect = async {
        let mut first = [0; 4 + 2 + 1600];
        remote.read_exact(&mut first).await.unwrap();
        assert_eq!(&first[..4], &epix_edx::MAGIC);
        assert_eq!(&first[4..6], &1600u16.to_le_bytes());
        remote.write_all(b"EDX1").await.unwrap();
        let mut rest = Vec::new();
        remote.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    };
    let (result, ()) = timeout(Duration::from_secs(5), async { tokio::join!(attempt, inspect) })
        .await.expect("the opener waited for the echo");
    assert_eq!(result.err().unwrap().kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn first_contact_still_sends_only_the_marker_to_a_non_edx_service() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (local, mut remote) = tokio::io::duplex(4096);
    let inspect = async {
        epix_edx::frame::read_magic(&mut remote).await.unwrap();
        remote.write_all(b"NOPE").await.unwrap();
        let mut rest = Vec::new();
        remote.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    };
    let (result, ()) = tokio::join!(link::dial_overlay(Box::pin(local)), inspect);
    assert_eq!(result.err().unwrap().kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn redial_handles_smaller_than_marker_buffers_in_both_directions() {
    use tokio::time::{timeout, Duration};

    let (client, server) = tokio::io::duplex(2);
    let (client, server) = timeout(Duration::from_secs(5), async {
        tokio::join!(link::redial_onion(Box::pin(client)), link::accept_overlay(Box::pin(server)))
    }).await.expect("the acceptor must be able to return its marker while the dialer writes");
    let (_client, _server) = (client.unwrap(), server.unwrap());
}

/// Give every byte the same transit time without charging a separate delay
/// for each write. Only a wait for a reply can add a round trip.
#[tokio::test(start_paused = true)]
async fn redial_saves_one_round_trip_through_verified_hello() {
    use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
    use tokio::time::{sleep_until, Duration, Instant};

    const TRANSIT: Duration = Duration::from_millis(300);

    fn forward(mut from: ReadHalf<DuplexStream>, mut to: WriteHalf<DuplexStream>) {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(Instant, Vec<u8>)>(16);
        tokio::spawn(async move {
            let mut buf = [0; 8192];
            while let Ok(n @ 1..) = from.read(&mut buf).await {
                let bytes = (Instant::now() + TRANSIT, buf[..n].to_vec());
                if tx.send(bytes).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some((due, bytes)) = rx.recv().await {
                sleep_until(due).await;
                if to.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        });
    }

    let (store, _dir) = temp_store();
    let server = Arc::new(ServeCtx::new(store.clone(), Arc::new(FixtureProvider), SERVER_KEY.into()));
    let client = ServeCtx::new(store, Arc::new(FixtureProvider), CLIENT_KEY.into());
    let mut times = Vec::new();
    for reconnect in [false, true] {
        let (dialer, left) = duplex(65536);
        let (right, acceptor) = duplex(65536);
        let (a, b) = split(left);
        let (c, d) = split(right);
        forward(a, d);
        forward(c, b);
        let ctx = server.clone();
        let serve_task = tokio::spawn(async move {
            let (conn, incoming) = link::accept_overlay(Box::pin(acceptor)).await.unwrap();
            serve(conn, incoming, ctx, None).await;
        });
        let start = Instant::now();
        let (conn, _incoming) = if reconnect {
            link::redial_onion(Box::pin(dialer)).await.unwrap()
        } else {
            link::dial_overlay(Box::pin(dialer)).await.unwrap()
        };
        let peer = epix_edx::server::client_hello(&conn, &client, vec![], None).await.unwrap();
        assert_eq!(peer.address, epix_crypt::privatekey_to_address(SERVER_KEY).unwrap());
        assert_eq!(peer.node_pk.len(), 33 + 32);
        times.push(start.elapsed());
        conn.shutdown();
        serve_task.abort();
    }
    assert_eq!(times[0], times[1] + TRANSIT * 2, "{times:?}");
}

#[tokio::test]
async fn combined_redial_preserves_identity_with_binary_and_text_peers() {
    use tokio::io::{duplex, BufWriter};
    use tokio::time::{timeout, Duration};
    let (store, _dir) = temp_store();
    let mut client = ServeCtx::new(store.clone(), Arc::new(FixtureProvider), CLIENT_KEY.into());
    client.caps |= caps::BINARY_HELLO;
    let mut previous = 0;
    let mut verified_key = None;
    for supports_binary in [false, true, true, false] {
        let mut server = ServeCtx::new(store.clone(), Arc::new(FixtureProvider), SERVER_KEY.into())
            .with_binding_seed([7; 32]);
        if supports_binary {
            server.caps |= caps::BINARY_HELLO;
        }
        // Even a two-byte transport must make progress when the finish
        // sits in the dialer's output buffer until the encrypted Hello.
        let (local, remote) = duplex(2);
        let acceptor = tokio::spawn(async move {
            let (conn, incoming) = link::accept_overlay(Box::pin(remote)).await.unwrap();
            serve(conn, incoming, Arc::new(server), None).await
        });
        let result = timeout(
            Duration::from_secs(5),
            link::redial_onion_authenticated(
                Box::pin(BufWriter::new(local)),
                &client,
                vec![],
                previous,
            ),
        )
        .await
        .unwrap();
        if previous & caps::BINARY_HELLO != 0 && !supports_binary {
            // A stale hint cannot turn a refusal into an authenticated link.
            assert!(result.is_err());
            assert!(acceptor.await.unwrap().is_none());
            continue;
        }
        let (conn, _incoming, peer) = result.unwrap();
        assert_eq!(
            peer.address,
            epix_crypt::privatekey_to_address(SERVER_KEY).unwrap()
        );
        assert_eq!(
            verified_key.get_or_insert(peer.node_pk.clone()),
            &peer.node_pk
        );
        previous = peer.caps;
        assert_eq!(previous & caps::BINARY_HELLO != 0, supports_binary);
        conn.shutdown();
        let caller = timeout(Duration::from_secs(5), acceptor)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            caller.address,
            epix_crypt::privatekey_to_address(CLIENT_KEY).unwrap()
        );
    }
}

#[tokio::test]
async fn cancelled_redial_releases_the_stream_even_if_hello_flush_is_blocked() {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
    use tokio::sync::oneshot;
    use tokio::time::{timeout, Duration};

    struct BlockHello {
        stream: DuplexStream,
        written: usize,
        blocked: Option<oneshot::Sender<usize>>,
        _dropped: oneshot::Sender<()>,
    }
    impl AsyncRead for BlockHello {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for BlockHello {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let result = Pin::new(&mut self.stream).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = result {
                self.written += n;
            }
            result
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.written > 1606 {
                if let Some(tx) = self.blocked.take() {
                    let _ = tx.send(self.written);
                }
                return Poll::Pending;
            }
            Pin::new(&mut self.stream).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }

    let (store, _dir) = temp_store();
    let mut client = ServeCtx::new(store, Arc::new(FixtureProvider), CLIENT_KEY.into());
    client.caps |= caps::BINARY_HELLO;
    for advertised in [0, caps::BINARY_HELLO] {
        let (stream, remote) = tokio::io::duplex(16384);
        let (tx, rx) = oneshot::channel();
        let (dropped, gone) = oneshot::channel();
        let tracked = BlockHello {
            stream,
            written: 0,
            blocked: Some(tx),
            _dropped: dropped,
        };
        let attempt =
            link::redial_onion_authenticated(Box::pin(tracked), &client, vec![], advertised);
        let peer = tokio::spawn(link::accept_overlay(Box::pin(remote)));
        let blocked_at = tokio::select! {
            _ = attempt => panic!("no HelloAck"),
            n = timeout(Duration::from_secs(5), rx) => n.unwrap().unwrap(),
        };
        // The finish and the entire Hello reached the same flush.
        let proof = if advertised == 0 { 7104 } else { 5326 };
        let overhead = blocked_at - (1606 + 66 + proof);
        assert!((70..120).contains(&overhead));
        // Dropping the attempt should abort the stuck pump without relying
        // on peer shutdown or the idle deadline. Sender drop closes gone.
        assert!(timeout(Duration::from_secs(1), gone)
            .await
            .unwrap()
            .is_err());
        peer.abort();
    }
}

/// Count both directions of the encrypted stream, including Noise and framing.
async fn measured_hello(
    client: &ServeCtx,
    server_caps: u32,
    seed: u8,
    mode: link::DialMode<'_>,
) -> (epix_edx::server::HelloHint, Vec<u8>, u64, u64) {
    use tokio::io::{copy_bidirectional, duplex};
    use tokio::time::{timeout, Duration};
    let mut server = ServeCtx::new(
        client.store.clone(),
        Arc::new(FixtureProvider),
        SERVER_KEY.into(),
    )
    .with_binding_seed([seed; 32]);
    server.caps = server_caps;
    let (local, mut outbound) = duplex(16384);
    let (mut inbound, remote) = duplex(16384);
    let count = tokio::spawn(async move {
        copy_bidirectional(&mut outbound, &mut inbound)
            .await
            .unwrap()
    });
    let accept = tokio::spawn(async move {
        let (conn, incoming) = link::accept_overlay(Box::pin(remote)).await.unwrap();
        let caller = serve(conn.clone(), incoming, Arc::new(server), None).await;
        conn.shutdown();
        caller.unwrap()
    });
    timeout(Duration::from_secs(5), async {
        let (conn, _incoming, peer, hint) =
            link::dial_authenticated(Box::pin(local), client, vec![], mode)
                .await
                .unwrap();
        assert_eq!(
            peer.address,
            epix_crypt::privatekey_to_address(SERVER_KEY).unwrap()
        );
        conn.shutdown();
        let caller = accept.await.unwrap();
        assert_eq!(
            caller.address,
            epix_crypt::privatekey_to_address(CLIENT_KEY).unwrap()
        );
        let (sent, received) = count.await.unwrap();
        (hint, peer.node_pk, sent, received)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn compact_reconnect_saves_bytes_and_refreshes_a_rotated_key_on_both_routes() {
    use link::DialMode::{First, Returning, ReturningOnion};
    let (store, _dir) = temp_store();
    let mut client = ServeCtx::new(store, Arc::new(FixtureProvider), CLIENT_KEY.into());
    // Keep every capability set at the same encoded width.
    let legacy = caps::BINARY_HELLO;
    let compact = legacy | caps::COMPACT_HELLO;
    client.caps = legacy;
    let (_, old_key, old_tx, old_rx) = measured_hello(&client, compact, 7, First).await;
    client.caps = compact;
    let (old_hint, _, tx, rx) = measured_hello(&client, legacy, 7, First).await;
    assert_eq!((tx, rx), (old_tx, old_rx));
    let (_, _, tx, rx) = measured_hello(&client, legacy, 7, Returning(&old_hint)).await;
    assert_eq!((old_tx - tx, old_rx - rx), (1778, 1778));

    let (first, key, tx, rx) = measured_hello(&client, compact, 7, First).await;
    assert_eq!(key, old_key);
    assert_eq!((old_tx - tx, old_rx - rx), (0, 1778));
    let (second, same, tx, rx) = measured_hello(&client, compact, 7, Returning(&first)).await;
    assert_eq!(key, same);
    assert_eq!((old_tx - tx, old_rx - rx), (1778 - 32, 1778 + 1952));
    let (third, new_key, tx, rx) =
        measured_hello(&client, compact, 8, ReturningOnion(&second)).await;
    assert_ne!(new_key, key);
    assert_eq!((old_tx - tx, old_rx - rx), (1778 - 32, 1778));
    let (_, same, tx, rx) = measured_hello(&client, compact, 8, ReturningOnion(&third)).await;
    assert_eq!(new_key, same);
    assert_eq!((old_tx - tx, old_rx - rx), (1778 - 32, 1778 + 1952));
}

#[tokio::test(start_paused = true)]
async fn only_an_exact_root_match_survives_the_next_five_minute_tick() {
    use epix_edx::server::{IDLE_TIMEOUT, MATCHED_ROOT_IDLE};
    use tokio::time::{advance, timeout, Duration};
    let (store, _dir) = temp_store();
    let mut client = ServeCtx::new(store.clone(), Arc::new(FixtureProvider), CLIENT_KEY.into());
    client.caps |= caps::CONDITIONAL_ROOT;
    for local_root in [b"old!", b"root"] {
        let mut server = ServeCtx::new(store.clone(), Arc::new(FixtureProvider), SERVER_KEY.into());
        server.caps |= caps::CONDITIONAL_ROOT;
        let (local, remote) = tokio::io::duplex(16384);
        let task = tokio::spawn(async move {
            let (conn, incoming) = link::accept_overlay(Box::pin(remote)).await.unwrap();
            serve(conn, incoming, Arc::new(server), None).await
        });
        let (conn, _incoming, _, _) =
            link::dial_authenticated(Box::pin(local), &client, vec![], link::DialMode::First)
                .await
                .unwrap();
        let change = fetch::check_root_bounded(&conn, "idle", local_root, 256)
            .await
            .unwrap();
        let matched = local_root == b"root";
        assert_eq!(change.is_none(), matched);
        advance(IDLE_TIMEOUT + Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(task.is_finished(), !matched);
        if matched {
            advance(MATCHED_ROOT_IDLE - IDLE_TIMEOUT).await;
        }
        assert!(timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .is_some());
    }
}
