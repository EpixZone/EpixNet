//! Live two-peer fixture. Run from a disposable copy of a linked recipient
//! profile, with a serving sender and the lab chain online. See docs/evx-mobile.md.
use epix_node::{boot, mobile_sync, NodeOptions};
use std::{env, path::PathBuf, time::Duration};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires isolated signed mail lab and receiving profile"]
async fn cold_sync_receives_once() {
    let root = PathBuf::from(env::var_os("EPIX_TEST_SYNC_ROOT").expect("test recipient directory"));
    assert!(root.join("private/channels.db").is_file());
    let mut opts = NodeOptions::new(root, epix_plugins::channel::mail_xite());
    opts.ui_addr = "127.0.0.1:0".into();
    opts.tor_mode = "disable".into();
    let (_ui, running) = boot(opts).await.expect("start isolated recipient");
    let state = running.state;
    assert!(mobile_sync::notifications_enabled(&state).await);
    assert_eq!(mobile_sync::next_ms(&state).await, Some(0));
    let (_tx, cancel) = tokio::sync::watch::channel(false);
    let budget = Duration::from_secs(85);
    let expected = env::var("EPIX_TEST_NEW_MAIL").as_deref() == Ok("1");
    let outcome = mobile_sync::run(&state, cancel.clone(), budget)
        .await
        .expect("completed sync");
    println!(
        "Checked {} of {} active xites. New mail = {}",
        outcome.attempted,
        outcome.total,
        outcome.mail_through != 0
    );
    assert_eq!(outcome.attempted, outcome.total);
    assert!(outcome.total >= 2);
    assert_eq!(outcome.mail_through != 0, expected);
    if expected {
        mobile_sync::acknowledge_mobile_mail(&state, outcome.mail_through).await;
        assert!(
            !epix_plugins::channel::mobile_mail_batch(&state)
                .await
                .unwrap()
                .1
        );
    }
    // A second, earlier wake for an unrelated EVX job must skip the sweep.
    assert!(mobile_sync::next_ms(&state).await.unwrap() > 0);
    let early = mobile_sync::run(&state, cancel, budget).await.unwrap();
    assert_eq!((early.attempted, early.mail_through), (0, 0));
}
