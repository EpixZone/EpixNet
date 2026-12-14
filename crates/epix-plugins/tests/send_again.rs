//! A message that did not reach one of its names, on a running node: the page
//! sees who it waits for or was not sent to, may stop the wait, and may send
//! it again; another identity may not; and the node sends a waiting message
//! on its own once the name can be written to.
//!
//! No clock can be moved here, so the test puts a message into the waiting
//! state through the channel file, the way a send to a name whose keys have
//! expired does. The name's keys are in fact usable, which is the state a
//! waiting message is in after the name has published new ones.
//!
//! This file holds ONE test on purpose: the two lab variables are read once
//! per process.

mod common;

use epix_channel::ChannelDb;
use epix_plugin::Plugin;
use epix_plugins::channel::ChannelPlugin;
use epix_ui::state::{AppState, XiteEntry};
use epix_ui::{WsCommand, WsSession};
use epix_xite::XiteStorage;
use serde_json::json;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

async fn wait_for<F, Fut>(what: &str, seconds: u64, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    for _ in 0..seconds * 10 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

#[test]
fn a_message_that_did_not_reach_a_name_waits_and_can_be_sent_again() {
    let directory_key = epix_crypt::new_seed();
    let directory = epix_crypt::privatekey_to_address(&directory_key).unwrap();
    let mail_key = epix_crypt::new_seed();
    let mail_xite = epix_crypt::privatekey_to_address(&mail_key).unwrap();
    // Set before the runtime starts, so no other thread reads the environment.
    common::name_lab_xites(&mail_xite, &directory);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(waiting_end_to_end(
            directory_key,
            directory,
            mail_key,
            mail_xite,
        ));
}

async fn waiting_end_to_end(
    directory_key: String,
    directory: String,
    mail_key: String,
    mail_xite: String,
) {
    let home = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", home.path());
    let storage = XiteStorage::new(home.path().join("data").join(&directory));
    let root = common::write_directory(&directory_key, &directory, &storage);
    state
        .add_xite(
            &directory,
            XiteEntry {
                storage,
                content: Some(root),
            },
        )
        .await;
    let mail_storage = XiteStorage::new(home.path().join("data").join(&mail_xite));
    let mail_root = common::write_channel_xite(&mail_key, &mail_xite, &mail_storage);
    state
        .add_xite(
            &mail_xite,
            XiteEntry {
                storage: mail_storage,
                content: Some(mail_root),
            },
        )
        .await;

    let commands = ChannelPlugin.ws_commands();
    let cmd = |name: &str| -> Arc<dyn WsCommand> {
        commands
            .iter()
            .find(|c| c.name() == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name}"))
    };
    // An ordinary Mail page, not the operator socket.
    let mail = WsSession::new(state.clone(), Some(mail_xite.clone()));
    ChannelPlugin.start(&state);

    let alice = state.test_support_link_identity("alice").await;
    state.test_support_link_identity("bob").await;
    wait_for("both bundles in the directory", 60, || async {
        let rows = state.identity_config_rows().await;
        ["alice.epix", "bob.epix"].iter().all(|xid| {
            rows.iter()
                .any(|r| r["xid"] == *xid && r["status"]["Channels"]["state"] == "published")
        })
    })
    .await;
    state
        .identity_select(&mail_xite, Some(&alice))
        .await
        .unwrap();
    let info_cmd = cmd("channelSessionInfo");
    wait_for("the channel", 60, || async {
        let info = info_cmd.handle(&mail, &json!([{}])).await.unwrap();
        info["channel_state"] == "ready" && info["identity"]["xid"] == "alice.epix"
    })
    .await;

    // Two messages from alice to bob. Each is sealed for bob at once.
    let send = cmd("channelSend");
    let mut sent = Vec::new();
    for subject in ["one", "two"] {
        let answer = send
            .handle(&mail, &json!([["bob"], subject, format!("body {subject}")]))
            .await
            .unwrap();
        assert_eq!(answer["waiting"], json!([]), "{answer}");
        assert_eq!(answer["envelopes"], 1, "{answer}");
        sent.push((
            answer["msg_id"].as_i64().expect("the own copy is named"),
            answer["conv_id"].as_str().unwrap().to_string(),
        ));
    }
    let (first, first_conv) = sent[0].clone();
    let (second, second_conv) = sent[1].clone();
    let outbox = || async {
        info_cmd.handle(&mail, &json!([{}])).await.unwrap()["identity"]["outbox"].clone()
    };
    let conversation = cmd("channelConversation");
    let message = |conv: String| {
        let conversation = conversation.clone();
        let mail = &mail;
        async move {
            let rows = conversation.handle(mail, &json!([conv])).await.unwrap();
            let rows = rows["messages"].as_array().unwrap().clone();
            assert_eq!(rows.len(), 1, "one own copy: {rows:?}");
            rows[0].clone()
        }
    };
    let before = outbox().await;
    assert_eq!(before["failed"], 0, "{before}");
    assert_eq!(before["waiting_bundle"], 0, "{before}");
    assert_eq!(before["parked"], 0, "{before}");
    let queued_before = before["queued"].as_i64().unwrap();

    // Both messages wait for bob. The first is left to the node.
    let db = ChannelDb::open(
        home.path()
            .join("private/channels")
            .join(format!("{mail_xite}.db")),
    )
    .unwrap();
    let bob_name = vec!["bob.epix".to_string()];
    db.hold_for_bundle(first, &bob_name, now_ms()).unwrap();
    db.hold_for_bundle(second, &bob_name, now_ms()).unwrap();
    assert_eq!(outbox().await["waiting_bundle"], 2);
    let row = message(second_conv.clone()).await;
    assert_eq!(row["waiting"], json!(["bob.epix"]), "{row}");
    assert!(row.get("unsent").is_none(), "{row}");

    // The page stops the wait: the message is shown as not sent to bob.
    let cancel = cmd("channelWaitingCancel");
    let answer = cancel.handle(&mail, &json!([second])).await.unwrap();
    assert_eq!(answer["unsent"], json!(["bob.epix"]), "{answer}");
    let row = message(second_conv.clone()).await;
    assert_eq!(row["unsent"], json!(["bob.epix"]), "{row}");
    assert!(row.get("waiting").is_none(), "{row}");
    let now = outbox().await;
    assert_eq!(
        (now["failed"].as_i64(), now["waiting_bundle"].as_i64()),
        (Some(1), Some(1)),
        "{now}"
    );

    // Bob holds no message of alice's: he can neither send it again nor stop
    // its wait.
    let again = cmd("channelSendAgain");
    let as_bob = json!([{ "msg_id": second, "xid": "bob.epix" }]);
    assert!(again.handle(&mail, &as_bob).await.is_err());
    let answer = cancel
        .handle(&mail, &json!([{ "msg_id": first, "xid": "bob.epix" }]))
        .await
        .unwrap();
    assert_eq!(answer["unsent"], json!([]), "{answer}");
    assert_eq!(
        db.waiting_for(first).unwrap(),
        bob_name,
        "bob stopped the wait of alice's message"
    );
    let row = message(second_conv.clone()).await;
    assert_eq!(row["unsent"], json!(["bob.epix"]), "{row}");

    // Alice sends it again: bob can be written to, so it is sealed for him
    // now, and the one own copy carries no mark.
    let answer = again.handle(&mail, &json!([second])).await.unwrap();
    assert_eq!(answer["waiting"], json!([]), "{answer}");
    assert_eq!(answer["envelopes"], 1, "{answer}");
    let row = message(second_conv.clone()).await;
    assert!(
        row.get("unsent").is_none() && row.get("waiting").is_none(),
        "{row}"
    );
    assert_eq!(row["body"], "body two");
    let now = outbox().await;
    assert_eq!(now["failed"], 0, "{now}");
    // A message that reached every name has nothing to send again.
    let err = again.handle(&mail, &json!([second])).await.unwrap_err();
    assert!(err.contains("reached every recipient"), "{err}");
    assert!(again
        .handle(&mail, &json!([{}]))
        .await
        .unwrap_err()
        .contains("msg_id"));

    // The node sends the first message on its own: within its retry interval
    // of one minute.
    wait_for("the node to send the waiting message", 90, || async {
        db.waiting_for(first).unwrap().is_empty()
    })
    .await;
    let row = message(first_conv).await;
    assert!(
        row.get("unsent").is_none() && row.get("waiting").is_none(),
        "{row}"
    );
    let after = outbox().await;
    assert_eq!(after["waiting_bundle"], 0, "{after}");
    assert_eq!(after["failed"], 0, "{after}");
    // With no peer to store them, the two new records stay queued. A record
    // that was published in between would only lower the count.
    assert!(
        after["queued"].as_i64().unwrap() <= queued_before + 2,
        "{after}"
    );
}
