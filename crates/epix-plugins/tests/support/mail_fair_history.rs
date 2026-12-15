//! A source can retain mail larger than the hub's current record limits.
use super::{Device, Hub, CONVERSATION, OLD_TIME};
use epix_channel::ChannelDb;
use epix_plugins::channel::{ChannelState, CHANNEL_CAP};
use serde_json::json;
use std::path::Path;
use std::time::{Duration, Instant};

pub(super) async fn check(source: &Device, phone: &Device, hub: &Hub, source_home: &Path) {
    // Capture a real historical copy before the relay can acknowledge it.
    // The sync worker stages independently of the delivery lock.
    source.wait_for_delivery().await;
    let channel = source
        .state
        .capability::<ChannelState>(CHANNEL_CAP)
        .unwrap();
    let delivery = channel.delivery_lock.lock().await;
    let path = source_home
        .join("private/channels")
        .join(format!("{}.db", hub.address));
    let db = ChannelDb::open(&path).unwrap();
    let identity = db.identity_by_auth(&source.auth).unwrap().unwrap();
    let members = vec![source.xid.clone(), "bob.epix".into()];
    // The largest bucket holds 115,692 bytes of body.
    let oversized = "x".repeat(120_000);
    let deliverable = "small reply after oversized mail";
    for body in [oversized.as_str(), deliverable] {
        db.insert_sent(
            identity.identity_id,
            CONVERSATION,
            Some("bob.epix"),
            &members,
            &source.xid,
            "Wallet Testing",
            body,
            OLD_TIME + 2,
        )
        .unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(80);
    loop {
        let info = source.command("channelSessionInfo", json!([])).await;
        let outbox = &info["identity"]["outbox"];
        assert_eq!(outbox["pending_messages"], 0, "{info}");
        if outbox["device_sync"] == 1 && outbox["queued"].as_u64().unwrap() >= 1 {
            assert_eq!(info["outbox_pending"], outbox["queued"]);
            assert_eq!(info["identity"]["outbox_pending"], outbox["queued"]);
            let pending = source.command("channelOutbox", json!([])).await;
            assert_eq!(pending["messages"], json!([]));
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no linked-device copy staged: {info}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    drop(delivery);
    loop {
        source.relay(hub, &[phone]).await;
        let received = phone.messages().await;
        assert!(received.iter().all(|row| row["body"] != oversized));
        if let Some(reply) = received.iter().find(|row| row["body"] == deliverable) {
            assert_eq!(reply["dir"], "out");
            assert_eq!(reply["sent_ms"], OLD_TIME + 2);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "an oversized historical row blocked a later reply"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}
