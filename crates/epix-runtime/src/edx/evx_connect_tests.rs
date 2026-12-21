use super::{
    edx_hook, enable_serving, enable_serving_with_sessions, AppState, ControlHandles, EdxFetcher,
    PeerAddr,
};
use epix_edx::evx::{Dial, MAX_DATA};
use epix_protocol::PeerServer;
use epix_transport::TcpTransport;
use epix_ui::state::XiteEntry;
use epix_xite::XiteStorage;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

#[tokio::test]
async fn evx_connect_real_peers_authenticate_owners_and_consume_each_request_once() {
    let first = tempfile::tempdir().unwrap();
    let owner = AppState::with_data_dir("listener", first.path());
    let (template, _) = owner.create_xite().await.unwrap();
    let to = owner.clone_xite(&template, "", None).await.unwrap();
    let key = epix_crypt::new_seed();
    let store = enable_serving(&owner, first.path(), key.clone(), None)
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = PeerAddr::Ip(listener.local_addr().unwrap());
    let server = PeerServer::new(edx_hook(
        owner.clone(),
        store,
        key,
        None,
        ControlHandles::detached(),
        false,
        None,
    ));
    let task = tokio::spawn(async move { server.serve(listener).await });

    let second = tempfile::tempdir().unwrap();
    let caller = AppState::with_data_dir("caller", second.path());
    let (from, _) = caller.create_xite().await.unwrap();
    assert!(epix_crypt::is_pq_xite(&from));
    assert!(epix_crypt::is_pq_xite(&to));
    let (other, _) = caller.create_xite().await.unwrap();
    let (_, fetcher) =
        enable_serving_with_sessions(&caller, second.path(), epix_crypt::new_seed(), None)
            .await
            .unwrap();
    caller.set_transport(Arc::new(TcpTransport)).await;
    let destination = to.clone();
    caller.set_evx_connect_responder(move |_, peer| peer == destination, |_, _, _| async { None });
    let storage = XiteStorage::new(second.path().join("data").join(&to));
    caller
        .add_xite(
            &to,
            XiteEntry {
                storage,
                content: None,
            },
        )
        .await;
    caller.add_peers(&to, [peer.clone()]).await;
    assert!(caller.evx_connect(&from, &to, vec![]).await.is_err());

    let live = Arc::new(AtomicBool::new(true));
    let enabled = live.clone();
    // The manual replay checks below use an independent native origin
    // with no installed root on the responder.
    let key = epix_crypt::new_seed();
    let origin = epix_crypt::pq_xite_address(
        &epix_crypt::private_to_compressed_pubkey(&key).unwrap(),
        &epix_crypt::hybrid::public_key(&[77; 32]),
    )
    .unwrap();
    let allowed = [from.clone(), origin.clone()];
    let listener = to.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    owner.set_evx_connect_responder(
        move |target, source| {
            enabled.load(Ordering::SeqCst)
                && target == listener
                && (source.is_empty() || allowed.iter().any(|name| source == name))
        },
        move |_, _, mut bytes| {
            count.fetch_add(1, Ordering::SeqCst);
            async move {
                if bytes == b"too large" {
                    return Some(vec![3; MAX_DATA + 1]);
                }
                bytes.reverse();
                Some(bytes)
            }
        },
    );
    let mut data: Vec<_> = (0..MAX_DATA).map(|i| i as u8).collect();
    let reply = caller.evx_connect(&from, &to, data.clone()).await.unwrap();
    data.reverse();
    assert_eq!(reply, data);
    assert!(caller.evx_connect(&other, &to, vec![2]).await.is_err());
    assert!(caller
        .evx_connect(&from, &to, vec![2; MAX_DATA + 1])
        .await
        .is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Send the exact same ciphertext twice over a real multiplexed link.
    let (dial, open) = Dial::start(&to).unwrap();
    let proof = fetcher.evx_exchange(peer.clone(), open).await.unwrap();
    let (reply, packet) = dial
        .verify(&proof, None)
        .unwrap()
        .request(&origin, &key, &[77; 32], b"abc")
        .unwrap();
    let (a, b) = tokio::join!(
        fetcher.evx_exchange(peer.clone(), packet.clone()),
        fetcher.evx_exchange(peer.clone(), packet)
    );
    assert_ne!(a.is_some(), b.is_some());
    assert_eq!(reply.read(&a.or(b).unwrap()).unwrap(), b"cba");
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let (dial, open) = Dial::start(&to).unwrap();
    let proof = fetcher.evx_exchange(peer.clone(), open).await.unwrap();
    let (_, packet) = dial
        .verify(&proof, None)
        .unwrap()
        .request(&origin, &key, &[77; 32], b"late")
        .unwrap();
    live.store(false, Ordering::SeqCst);
    assert!(fetcher.evx_exchange(peer, packet).await.is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    live.store(true, Ordering::SeqCst);
    assert!(caller
        .evx_connect(&from, &to, b"too large".to_vec())
        .await
        .is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    owner.set_offline_by_policy(true);
    assert!(caller.evx_connect(&from, &to, vec![]).await.is_err());
    owner.set_offline_by_policy(false);
    // A sender revoked during discovery cannot sign a request on the
    // newly verified channel.
    let checks = AtomicUsize::new(0);
    caller.set_evx_connect_responder(
        move |_, _| checks.fetch_add(1, Ordering::SeqCst) == 0,
        |_, _, _| async { None },
    );
    assert_eq!(
        caller.evx_connect(&from, &to, vec![7]).await.unwrap_err(),
        "EpixNet source unavailable"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    caller.set_evx_connect_responder(|_, _| true, |_, _, _| async { None });
    assert!(caller.set_serving(&from, false).await);
    assert!(caller.evx_connect(&from, &to, vec![]).await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    task.abort();
    let _ = task.await;
}
