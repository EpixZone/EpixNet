use super::*;
use crate::ReticulumTransport;
use epix_core::PeerAddr;
use epix_transport::Transport as PeerTransport;
use rand_core::OsRng;
use reticulum::destination::{link::LinkEvent, DestinationName, SingleInputDestination};
use reticulum::identity::PrivateIdentity;
use reticulum::iface::udp::UdpInterface;
use reticulum::transport::TransportConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

#[tokio::test]
async fn delivery_deadline_bounds_readiness_and_proof_cleanup() {
    let identity = PrivateIdentity::new_from_rand(OsRng);
    let config = TransportConfig::new("stalled-channel", &identity, false);
    let transport = Arc::new(Mutex::new(Transport::new(config)));
    let dest = SingleInputDestination::new(identity, DestinationName::new("epix", "node.v2"));
    let link = Arc::new(Mutex::new(Link::new(dest.desc, broadcast::channel(1).0)));
    let (channel, _incoming) = Channel::new(link.clone(), &transport).await.unwrap();
    let (_tx, mut outgoing) = mpsc::channel(1);

    // Poll is_ready first so it holds the outbound lock waiting for the link.
    // With room, the writer stalls at readiness. Without room it takes the
    // buffered proof immediately and stalls at forget_delivered instead.
    let _held = link.lock().await;
    tokio::select! {
        biased;
        _ = channel.is_ready() => panic!("the link lock should be held"),
        _ = async {
            for room in [true, false] {
                let (tx, proof) = broadcast::channel(1);
                tx.send(true).unwrap();
                let mut first = Delivery {
                    sequence: 1,
                    hash: Hash::new_empty(),
                    deadline: Instant::now() + Duration::from_millis(20),
                    proof: Some(proof),
                };
                let result = tokio::time::timeout(
                    Duration::from_secs(2),
                    first.wait_or_write(&channel, &mut outgoing, room),
                ).await.expect("writer ignored the delivery deadline");
                assert!(matches!(result, Err("mesh delivery timed out")));
            }
        } => {}
    }
}

// Distinct fragments make reordering or duplication visible in the byte stream.
fn fragments(count: usize) -> Vec<u8> {
    (0..count).flat_map(|i| [i as u8; PAYLOAD]).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn window_respects_channel_capacity_and_flush_waits_for_retried_bytes() {
    tokio::time::timeout(Duration::from_secs(15), early_send())
        .await
        .unwrap();
}

async fn early_send() {
    let identity = PrivateIdentity::new_from_rand(OsRng);
    let mut server = Transport::new(TransportConfig::new("startup-server", &identity, true));
    let destination = server
        .add_destination(identity, DestinationName::new("epix", "node.v2"))
        .await;
    let hash = destination.lock().await.desc.address_hash;
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(hash.as_slice());
    let server = Arc::new(Mutex::new(server));
    server.lock().await.iface_manager().lock().await.spawn(
        UdpInterface::new("127.0.0.1:52045", Some("127.0.0.1:52046"), false),
        UdpInterface::spawn,
    );
    let mut events = server.lock().await.in_link_events();
    let (bind_tx, bind_rx) = oneshot::channel();
    let (paused_tx, paused_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = oneshot::channel();
    let accept = tokio::spawn({
        let server = server.clone();
        async move {
            let id = loop {
                let event = events.recv().await.unwrap();
                if matches!(event.event, LinkEvent::Activated) {
                    break event.id;
                }
            };
            // The client sends immediately after Active. No Channel is bound
            // here yet, so Link must not ACK and lose those early bytes.
            bind_rx.await.unwrap();
            let link = server.lock().await.find_in_link(&id).await.unwrap();
            let mut stream = ReliableStream::wrap(server, link.clone(), id)
                .await
                .unwrap();
            let mut request = vec![0; (QUEUE + 2) * PAYLOAD];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, fragments(QUEUE + 2));
            stream.write_all(b"ready").await.unwrap();
            stream.flush().await.unwrap();
            // The channel has now grown beyond four. Pause processing on the
            // actual link so no proofs can free additional slots.
            let guard = link.lock().await;
            paused_tx.send(()).unwrap();
            resume_rx.await.unwrap();
            drop(guard);
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, fragments(QUEUE + 4));
            stream.shutdown().await.unwrap();
        }
    });
    let announce = tokio::spawn({
        let server = server.clone();
        async move {
            loop {
                server.lock().await.send_announce(&destination, None).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    });
    let identity = PrivateIdentity::new_from_rand(OsRng);
    let client = Arc::new(Mutex::new(Transport::new(TransportConfig::new(
        "startup-client",
        &identity,
        true,
    ))));
    client.lock().await.iface_manager().lock().await.spawn(
        UdpInterface::new("127.0.0.1:52046", Some("127.0.0.1:52045"), false),
        UdpInterface::spawn,
    );
    let mut stream = ReticulumTransport::new(client)
        .dial(&PeerAddr::Rns(bytes))
        .await
        .unwrap();
    // Two packets fit the initial Reticulum window before the queue fills.
    stream.write_all(&fragments(QUEUE + 2)).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), stream.flush())
            .await
            .is_err(),
        "unbound server cannot acknowledge delivery"
    );
    bind_tx.send(()).unwrap();
    stream.flush().await.unwrap();
    let mut response = [0; 5];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"ready");
    paused_rx.await.unwrap();
    stream.write_all(&fragments(QUEUE + 4)).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(40), stream.write(b"extra"))
            .await
            .is_err(),
        "a fifth outstanding packet would exceed the stream window"
    );
    resume_tx.send(()).unwrap();
    stream.shutdown().await.unwrap();
    assert!(stream.write(b"after finish").await.is_err());
    assert_eq!(stream.read(&mut response).await.unwrap(), 0);
    accept.await.unwrap();
    announce.abort();
}
