use super::{next_frame, store_in, wired, TEST_KEY};
use crate::choke::Reach;
use crate::conn::Conn;
use crate::fetch::{fetch_bitfield, fetch_has_shards};
use crate::msg::{err, FrameBody, Req, Resp};
use crate::server::{
    client_hello, serve, serve_authenticated, FrameSink, ServeCtx, SignedProvider, UpdateSource,
};
use crate::MAX_FRAME_LEN;
use epix_blob::{Ns, ObjId};
use std::io::{ErrorKind, Write};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Policy(Mutex<Option<ObjId>>);

#[async_trait::async_trait]
impl SignedProvider for Policy {
    fn object_sharing_allowed(&self, id: &ObjId) -> bool {
        self.0.lock().unwrap().as_ref() != Some(id)
    }

    async fn get_signed(&self, _: &str, _: &str) -> Option<Vec<u8>> {
        None
    }

    async fn list_signed(&self, _: &str, _: u64) -> Vec<(String, u64, u64)> {
        Vec::new()
    }

    async fn xite_summary(&self, _: &str) -> Option<(u64, u64, u64)> {
        None
    }

    async fn apply_update(
        &self,
        _: &str,
        _: &str,
        _: &[u8],
        _: &[(ObjId, Vec<u8>)],
        _: f64,
        _: &[(String, Vec<u8>)],
        _: &[String],
        _: UpdateSource,
    ) -> Result<bool, String> {
        Ok(false)
    }
}

async fn assert_withheld(conn: &Conn, hidden: ObjId, visible: ObjId) {
    let bits = fetch_bitfield(conn, hidden).await.unwrap_err();
    assert_eq!(bits.kind(), ErrorKind::NotFound);
    let ids = [hidden, visible, hidden];
    assert_eq!(
        fetch_has_shards(conn, &ids).await.unwrap(),
        vec![false, true, false]
    );
    let batch = conn
        .request(Req::GetMany { objs: ids.to_vec() })
        .await
        .unwrap();
    assert_eq!(
        batch,
        Resp::Many {
            items: vec![(visible, b"public".to_vec())]
        }
    );
    let request = Req::GetRange {
        obj: hidden,
        size: 6,
        ranges: vec![(0, 6)],
        deadline_ms: 0,
    };
    assert!(matches!(
        conn.request(request).await.unwrap(),
        Resp::Err {
            code: err::NOT_FOUND,
            ..
        }
    ));
}

#[tokio::test]
async fn sharing_policy_applies_to_existing_connections_in_both_directions() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(&dir);
    let hidden = ObjId::of(b"hidden");
    let visible = ObjId::of(b"public");
    store.insert_bytes(hidden, Ns::Shard, b"hidden", 1).unwrap();
    store
        .insert_bytes(visible, Ns::Plain, b"public", 1)
        .unwrap();
    let policy = Arc::new(Policy::default());
    let ctx = Arc::new(ServeCtx::new(
        store.clone(),
        policy.clone(),
        TEST_KEY.into(),
    ));
    let (a, b) = tokio::io::duplex(1 << 16);
    let (client, reverse) = Conn::start(a, true);
    let (server, incoming) = Conn::start(b, false);
    let accepted = tokio::spawn(serve(server.clone(), incoming, ctx.clone(), None));
    let identity = client_hello(&client, &ctx, Vec::new(), None).await.unwrap();
    let outgoing = tokio::spawn(serve_authenticated(
        client.clone(),
        reverse,
        ctx,
        identity,
        Reach::Overlay,
    ));

    assert_eq!(fetch_bitfield(&client, hidden).await.unwrap().0, 6);
    *policy.0.lock().unwrap() = Some(hidden);
    assert_withheld(&client, hidden, visible).await;
    assert_withheld(&server, hidden, visible).await;
    assert_eq!(store.read_bytes(hidden, 1).unwrap(), b"hidden");

    *policy.0.lock().unwrap() = None;
    assert_eq!(fetch_bitfield(&server, hidden).await.unwrap().0, 6);
    assert_eq!(
        client
            .request(Req::GetMany { objs: vec![hidden] })
            .await
            .unwrap(),
        Resp::Many {
            items: vec![(hidden, b"hidden".to_vec())]
        }
    );
    outgoing.abort();
    accepted.abort();
}

#[tokio::test]
async fn range_policy_change_stops_the_next_frame() {
    let (conn, _incoming, mut far) = wired();
    tokio::task::spawn_blocking(move || {
        let policy = Policy::default();
        let id = ObjId([7; 32]);
        let mut sink = FrameSink::new(conn, 1, false, &policy, id);
        sink.write_all(&vec![1; MAX_FRAME_LEN]).unwrap();
        sink.write_all(b"unsent tail").unwrap();
        *policy.0.lock().unwrap() = Some(id);
        assert_eq!(sink.finish().unwrap_err().kind(), ErrorKind::NotFound);
    })
    .await
    .unwrap();
    assert!(matches!(
        next_frame(&mut far).await.body,
        FrameBody::Data { last: false, .. }
    ));
}
