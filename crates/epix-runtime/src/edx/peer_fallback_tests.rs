use super::{
    fetch_many_from_session, AppState, AppStateProvider, BatchProgress, Deadline, PeerIdentity,
    Reach, RuntimeEdxFetcher, ServeCtx, Session, SessionPeer,
};
use epix_blob::store::Store;
use epix_blob::{Ns, ObjId};
use epix_edx::conn::{Conn, Incoming};
use epix_edx::msg::{err, Frame, FrameBody, Req, Resp};
use epix_edx::sim::Class;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

struct PeerWire {
    conn: Conn,
    incoming: mpsc::Receiver<Incoming>,
}

fn duplex_peer(label: &str) -> (SessionPeer, PeerWire) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (conn, _) = Conn::start(client, true);
    let (server, incoming) = Conn::start(server, false);
    let peer = SessionPeer {
        conn,
        class: Class::Clearnet,
        label: label.to_owned(),
        node_pk: Vec::new(),
        reg: None,
    };
    (
        peer,
        PeerWire {
            conn: server,
            incoming,
        },
    )
}

impl PeerWire {
    async fn get_many(&mut self) -> (u64, Vec<ObjId>) {
        let incoming = self
            .incoming
            .recv()
            .await
            .expect("client keeps its link open");
        let Req::GetMany { objs } = incoming.req else {
            panic!("expected a GetMany request");
        };
        (incoming.stream, objs)
    }

    async fn answer(&self, stream: u64, items: Vec<(ObjId, Vec<u8>)>) {
        self.conn
            .send(Frame {
                stream,
                body: FrameBody::Resp {
                    last: true,
                    resp: Resp::Many { items },
                },
            })
            .await
            .unwrap();
    }
}

fn session(peers: Vec<SessionPeer>) -> (Session, watch::Sender<usize>) {
    let (growth, changes) = watch::channel(peers.len());
    (
        Session {
            peers: Arc::new(Mutex::new(peers)),
            growth: changes,
        },
        growth,
    )
}

#[tokio::test(start_paused = true)]
async fn silent_get_many_peer_does_not_hold_up_a_healthy_alternate() {
    let (first, mut quiet) = duplex_peer("quiet");
    let (second, mut holder) = duplex_peer("holder");
    let (session, growth) = session(vec![first, second]);
    drop(growth); // Both links are already available.
    let temp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(temp.path()).unwrap());
    let bytes = b"complete from alternate";
    let id = ObjId::of(bytes);
    let ids = [id];
    let (tx, mut landed) = mpsc::unbounded_channel();
    let progress = BatchProgress::new(None);

    let run = fetch_many_from_session(&session, &ids, &store, "test", &progress, 1, &tx);
    let observe = async {
        tokio::select! {
            (_, requested) = quiet.get_many() => assert_eq!(requested, ids),
            _ = holder.get_many() => panic!("the alternate got work before the first peer"),
        }
        // Keep the first stream open and silent. A 30-second request timeout
        // cannot explain a fallback observed within 15 seconds of virtual time.
        let (stream, requested) = tokio::time::timeout(Duration::from_secs(15), holder.get_many())
            .await
            .expect("the healthy alternate should be tried while the first stream is silent");
        assert_eq!(requested, ids);
        // Real file verification uses the blocking pool. Resume the clock when
        // supplying the response so local disk work cannot advance the deadline.
        tokio::time::resume();
        holder.answer(stream, vec![(id, bytes.to_vec())]).await;
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(run, observe);
    })
    .await
    .expect("the batch must finish without waiting out the silent request");
    assert!(store.is_complete(id).unwrap());
    assert_eq!(landed.try_recv().unwrap(), id);
    assert!(
        landed.try_recv().is_err(),
        "one verified object is reported once"
    );
    assert!(
        quiet.incoming.try_recv().is_err(),
        "the silent peer was tried once"
    );
    assert!(
        holder.incoming.try_recv().is_err(),
        "the holder was tried once"
    );
}

#[tokio::test]
async fn partial_get_many_miss_follows_a_late_link_only_for_the_missing_id() {
    let (primary, mut first) = duplex_peer("primary");
    let (secondary, mut late) = duplex_peer("joining");
    let (session, growth) = session(vec![primary]);
    let temp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(temp.path()).unwrap());
    let already = b"already in store";
    let from_first = b"first peer holds this";
    let from_late = b"only the late peer holds this";
    let extra = b"unsolicited";
    let ids = [
        ObjId::of(already),
        ObjId::of(from_first),
        ObjId::of(from_late),
    ];
    let unrequested = ObjId::of(extra);
    store.insert_bytes(ids[0], Ns::Plain, already, 1).unwrap();
    let (tx, mut landed) = mpsc::unbounded_channel();
    let progress = BatchProgress::new(None);

    let run = fetch_many_from_session(&session, &ids, &store, "test", &progress, 1, &tx);
    let observe = async {
        let (stream, requested) = first.get_many().await;
        assert_eq!(
            requested,
            ids[1..],
            "a locally complete object consumes no transfer"
        );
        first
            .answer(
                stream,
                vec![
                    (ids[1], from_first.to_vec()),
                    (ids[1], from_first.to_vec()),
                    (unrequested, extra.to_vec()),
                ],
            )
            .await;
        assert_eq!(landed.recv().await, Some(ids[1]));
        // The complete response omitted ids[2]. Its holder only becomes
        // available after the first object has been verified and reported.
        session.peers.lock().unwrap().push(secondary);
        growth.send_replace(2);
        drop(growth);
        let (stream, requested) = tokio::select! {
            _ = first.get_many() => panic!("the primary was re-asked after its explicit miss"),
            request = late.get_many() => request,
        };
        assert_eq!(
            requested,
            [ids[2]],
            "only the unsatisfied request follows the new link"
        );
        late.answer(stream, vec![(ids[2], from_late.to_vec())])
            .await;
    };
    tokio::time::timeout(Duration::from_secs(4), async {
        tokio::join!(run, observe);
    })
    .await
    .expect("the batch should complete after its late peer answers");
    assert_eq!(landed.try_recv().unwrap(), ids[2]);
    assert!(
        landed.try_recv().is_err(),
        "no duplicate or unsolicited callbacks"
    );
    assert!(ids.iter().all(|id| store.is_complete(*id).unwrap()));
    assert!(!store.contains(unrequested).unwrap());
    assert!(first.incoming.try_recv().is_err());
    assert!(late.incoming.try_recv().is_err());
}

#[tokio::test]
async fn range_batch_uses_late_holder_after_a_missing_or_silent_bitfield() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("range fallback", root.path());
    let fetcher = RuntimeEdxFetcher::new(state.clone(), epix_crypt::new_seed(), None);
    let holder = Arc::new(Store::open(root.path().join("holder")).unwrap());
    let payload = vec![23u8; 256 * 1024];
    let size = payload.len() as u64;
    let id = ObjId::of(&payload);
    holder.insert_bytes(id, Ns::Plain, &payload, 1).unwrap();

    for silent in [false, true] {
        let destination = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(destination.path()).unwrap());
        let (first, mut primary) = duplex_peer("first");
        let (session, growth) = session(vec![first]);
        let serving = Arc::new(Mutex::new(HashSet::new()));
        let fetch = fetcher.fetch_one_over_session(
            "range-test",
            &store,
            id,
            size,
            &session,
            Deadline::background(),
            2,
            &serving,
        );
        tokio::pin!(fetch);
        let query = tokio::select! {
            done = &mut fetch => panic!("returned before asking any peer: {done}"),
            item = primary.incoming.recv() => item.unwrap(),
        };
        assert!(matches!(query.req, Req::GetBitfield { obj } if obj == id));
        if !silent {
            primary
                .conn
                .respond(
                    query.stream,
                    Resp::Err {
                        code: err::NOT_FOUND,
                        msg: "absent".into(),
                    },
                )
                .await
                .unwrap();
            // Let the negative answer reach the consumer while dialing is still in progress.
            assert!(tokio::time::timeout(Duration::from_millis(50), &mut fetch)
                .await
                .is_err());
        }
        assert!(
            !store.contains(id).unwrap(),
            "reserve quota only after a holder answers"
        );

        let (late, wire) = duplex_peer("holder");
        let context = Arc::new(ServeCtx::new(
            holder.clone(),
            Arc::new(AppStateProvider {
                state: state.clone(),
                incoming: None,
            }),
            epix_crypt::new_seed(),
        ));
        let identity = PeerIdentity {
            node_pk: vec![1; 33],
            address: "reader".into(),
            caps: 0,
            version: String::new(),
        };
        let server = tokio::spawn(epix_edx::server::serve_authenticated(
            wire.conn,
            wire.incoming,
            context,
            identity,
            Reach::Clearnet,
        ));
        session.peers.lock().unwrap().push(late);
        growth.send(2).unwrap();
        drop(growth);
        assert!(tokio::time::timeout(Duration::from_secs(5), &mut fetch)
            .await
            .expect("the holder should not wait behind the first link's 30-second timeout"));
        assert_eq!(store.read_bytes(id, 2).unwrap(), payload);
        assert_eq!(
            *serving.lock().unwrap(),
            HashSet::from(["holder".to_owned()])
        );
        server.abort();
    }
}
