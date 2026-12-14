//! A scan and the lock that sending waits on.
use super::{common, Device, Hub};
use epix_content::pool;
use epix_pairwise_engine::PairwiseEngine;
use epix_plugins::channel::{ChannelState, CHANNEL_CAP};
use std::time::{Duration, Instant};

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// While something holds the lock that sending waits on, a scan still rules
/// out a record that is for other people, and it stores nothing: a record
/// for this device waits until the lock is free.
pub(super) async fn check(alice: &Device, bob: &Device, hub: &Hub) {
    let ms = alice
        .state
        .capability::<ChannelState>(CHANNEL_CAP)
        .expect("the channel plugin runs");
    let identity = ms
        .db
        .identity_by_auth(&alice.auth)
        .unwrap()
        .unwrap()
        .identity_id;
    let rule = alice
        .state
        .pool_rules_for(&hub.address)
        .await
        .into_iter()
        .next()
        .expect("Mail declares its pool");

    // A record between two names this node knows nothing of.
    let engine = PairwiseEngine;
    let now = now_ms();
    let carol = common::Device::new(&engine, 0x41, "carol.epix", now);
    let dave = common::Device::new(&engine, 0x42, "dave.epix", now);
    let foreign = carol
        .prepare(
            &engine,
            &["carol.epix".to_string()],
            &[&dave.bundle],
            [7u8; 16],
            "Hi",
            "not for this node",
            now,
            &rule,
            false,
            None,
        )
        .commit;
    let id = epix_envelope::record_id(foreign.record["sign"].as_str().unwrap());
    let shard = pool::make_pool_container(&rule, vec![foreign.record.clone()]);
    let before = alice.messages().await.len();

    let held = ms.send_lock.lock().await;
    alice
        .state
        .apply_inbound_pool_update(
            &hub.address,
            &foreign.shard_path,
            &serde_json::to_vec(&shard).unwrap(),
        )
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ms.db.no_first_contact(&id, identity).unwrap() {
        assert!(
            Instant::now() < deadline,
            "the scan waited for the send lock to rule out a record for other people"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // A message for alice arrives while the lock is still held.
    assert_eq!(
        bob.send(&alice.xid, "under the lock").await["recipients"],
        1
    );
    bob.wait_for_delivery().await;
    bob.relay(hub, &[alice]).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        alice.messages().await.len(),
        before,
        "a message was stored without the send lock"
    );
    drop(held);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        bob.relay(hub, &[alice]).await;
        let rows = alice.messages().await;
        if rows.iter().any(|row| row["body"] == "under the lock") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the message did not arrive after the lock was freed"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}
