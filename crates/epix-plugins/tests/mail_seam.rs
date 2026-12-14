//! `EPIX_LAB_MAIL_XITE` names another xite as Epix Mail (test networks only).
//! With it set, a page of the named xite uses channels with no grant, a page
//! of the real Epix Mail address is an ordinary xite again, and the node
//! reports the named xite as its mail client.
//!
//! This file holds ONE test on purpose. The variable is read once per process
//! and must be set before anything reads it; a second test in this binary
//! would race the first for it.

mod common;

use epix_plugin::Plugin;
use epix_plugins::channel::{
    directory_xite, mail_xite, ChannelPlugin, ChannelState, DIRECTORY_XITE_ENV, EPIX_MAIL_XITE,
    MAIL_XITE_ENV,
};
use epix_ui::state::{AppState, XiteEntry};
use epix_ui::{WsCommand, WsSession};
use epix_xite::XiteStorage;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn the_mail_privilege_follows_the_named_xite() {
    // A lab's own copy of Mail: any well-formed address other than the real one.
    let mail_key = epix_crypt::new_seed();
    let lab_mail = epix_crypt::privatekey_to_address(&mail_key).unwrap();
    assert_ne!(lab_mail, EPIX_MAIL_XITE);
    // And its own directory, named the same way.
    let directory_key = epix_crypt::new_seed();
    let lab_directory = epix_crypt::privatekey_to_address(&directory_key).unwrap();
    // Set before the runtime starts, so no other thread exists that could be
    // reading the environment. Upper case and padded, to show the node
    // compares the canonical form.
    std::env::set_var(
        MAIL_XITE_ENV,
        format!("  {}\n", lab_mail.to_ascii_uppercase()),
    );
    std::env::set_var(DIRECTORY_XITE_ENV, &lab_directory);
    assert_eq!(mail_xite(), lab_mail);
    assert_eq!(directory_xite(), lab_directory);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(pages_and_operator(lab_mail, mail_key, lab_directory, directory_key));
}

async fn pages_and_operator(
    lab_mail: String,
    mail_key: String,
    lab_directory: String,
    directory_key: String,
) {
    let home = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", home.path());
    for (address, key, is_mail) in [
        (&lab_mail, &mail_key, true),
        (&lab_directory, &directory_key, false),
    ] {
        let storage = XiteStorage::new(home.path().join("data").join(address));
        let root = if is_mail {
            common::write_channel_xite(key, address, &storage)
        } else {
            common::write_directory(key, address, &storage)
        };
        state
            .add_xite(
                address,
                XiteEntry {
                    storage,
                    content: Some(root),
                },
            )
            .await;
    }
    // Any third xite: it holds no privilege.
    let hub = lab_directory.clone();

    let commands = ChannelPlugin.ws_commands();
    let cmd = |name: &str| -> Arc<dyn WsCommand> {
        commands
            .iter()
            .find(|c| c.name() == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name}"))
    };
    let info = cmd("channelSessionInfo");
    let threads = cmd("channelThreads");
    let operator = WsSession::new_trusted(state.clone(), Some(hub.clone()));
    ChannelPlugin.start(&state);
    let mut started = false;
    for _ in 0..600 {
        if threads.handle(&operator, &json!([{}])).await.is_ok() {
            started = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        started,
        "the channel plugin did not start within 30 seconds"
    );

    // Channel events go to the named xite without a subscription, and no
    // longer to the real Mail address.
    let channels = state
        .capability::<ChannelState>("channel")
        .expect("the plugin installed its state");
    let clients = channels.clients.read().await.clone();
    assert_eq!(clients.get(&lab_mail), Some(&None), "{clients:?}");
    assert!(!clients.contains_key(EPIX_MAIL_XITE), "{clients:?}");

    // A page of the named xite needs no grant.
    let lab_page = WsSession::new(state.clone(), Some(lab_mail.clone()));
    assert!(
        state.xite_permissions(&lab_mail).await.is_empty(),
        "no grant was given"
    );
    let seen = info
        .handle(&lab_page, &json!([{}]))
        .await
        .expect("the named xite is the mail client");
    assert_eq!(seen["channel"], lab_mail);
    assert_eq!(
        threads.handle(&lab_page, &json!([{}])).await.unwrap(),
        json!({ "threads": [] })
    );

    // The real Epix Mail address holds no privilege on this node any more,
    // and neither does any other xite.
    let real_mail_page = WsSession::new(state.clone(), Some(EPIX_MAIL_XITE.to_string()));
    let other_page = WsSession::new(state.clone(), Some(hub.clone()));
    for (page, who) in [
        (&real_mail_page, "the real Mail address"),
        (&other_page, "another xite"),
    ] {
        let refused = info.handle(page, &json!([{}])).await.unwrap_err();
        assert!(
            refused.contains("no channel permission"),
            "{who}: {refused}"
        );
        let refused = threads.handle(page, &json!([{}])).await.unwrap_err();
        assert!(
            refused.contains("no channel permission"),
            "{who}: {refused}"
        );
    }

    // The operator still sees everything, and is told which xite the channel
    // is.
    let seen = info.handle(&operator, &json!([{}])).await.unwrap();
    assert_eq!(seen["channel"], lab_mail);
}
