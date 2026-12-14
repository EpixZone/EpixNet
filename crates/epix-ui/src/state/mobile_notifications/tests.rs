use super::{AppState, MobileNotificationCommand::Set, WsSession, FILE};
use crate::{
    command::{CommandRegistry, WRAPPER_ID_BASE},
    local_feed::LocalFeedSource,
};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::{collections::HashSet, sync::Arc, time::Duration};

#[tokio::test]
async fn independent_consent_survives_restart_and_respects_mutes() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    assert!(state.mobile_notification_xites().await.is_empty());
    let (a, b) = tokio::join!(
        state.set_mobile_notifications("a", true),
        state.set_mobile_notifications("b", true),
    );
    a.unwrap();
    b.unwrap();
    drop(state);
    let state = AppState::with_data_dir("test", dir.path());
    assert_eq!(state.mobile_notification_xites().await, ["a", "b"]);
    state.notification_mute(true, Some("a")).await;
    assert!(!state.mobile_notifications_enabled("a").await);
    assert_eq!(state.mobile_notification_xites().await, ["b"]);
    state.notification_mute(true, None).await;
    assert!(!state.mobile_notifications_enabled("b").await);
    assert!(state.mobile_notification_xites().await.is_empty());
    state.notification_mute(false, None).await;
    state.notification_mute(false, Some("a")).await;
    assert!(state.mobile_notifications_enabled("a").await);
    state.set_mobile_notifications("b", false).await.unwrap();
    drop(state);
    let state = AppState::with_data_dir("test", dir.path());
    assert_eq!(state.mobile_notification_xites().await, ["a"]);
}

#[tokio::test]
async fn invalid_preferences_and_failed_replacements_do_not_grant_consent() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(FILE);
    tokio::fs::create_dir_all(file.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&file, br#"{"a":"true"}"#).await.unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    assert!(!state.mobile_notifications_enabled("a").await);
    tokio::fs::remove_file(&file).await.unwrap();
    tokio::fs::create_dir(&file).await.unwrap();
    assert!(state.set_mobile_notifications("a", true).await.is_err());
    assert!(!state.mobile_notifications_enabled("a").await);
}

#[tokio::test]
async fn page_may_only_request_its_own_preference_through_its_wrapper() {
    let state = AppState::new("test");
    state
        .config_set("mobile_sync_interval_minutes", json!("15"))
        .await;
    let registry = CommandRegistry::with_defaults();
    let status = "mobileNotificationStatus";
    let set = "mobileNotificationSet";
    let wrapper = WsSession::new_wrapper(state.clone(), Some("a".into()));
    let page = WsSession::new(state.clone(), Some("a".into()));
    let result = registry
        .dispatch(&wrapper, status, &json!([]), 1)
        .await
        .unwrap();
    let mobile = cfg!(any(target_os = "android", target_os = "ios"));
    assert_eq!(
        result,
        json!({"supported": mobile, "enabled": false, "interval_minutes":15})
    );
    assert!(registry
        .dispatch(&page, status, &json!([]), 1)
        .await
        .is_err());
    assert!(registry
        .dispatch(&wrapper, status, &json!(["b"]), 1)
        .await
        .is_err());
    for params in [
        json!({"enabled":true,"address":"b"}),
        json!(["b", true]),
        json!({"enabled":"true"}),
    ] {
        assert!(registry.dispatch(&wrapper, set, &params, 1).await.is_err());
    }
    for (cmd, params) in [(status, json!([])), (set, json!({"enabled":false}))] {
        assert!(registry
            .dispatch(&wrapper, "as", &json!(["b", cmd, params]), WRAPPER_ID_BASE)
            .await
            .is_err());
    }
    let on = json!({"enabled":true});
    assert_eq!(
        Set.run(&wrapper, &on, false).await.unwrap()["supported"],
        false
    );
    assert!(state.mobile_notification_xites().await.is_empty());
    state.config_set("ui_restrict", json!(true)).await;
    assert!(Set.run(&wrapper, &on, true).await.is_err());
}

#[tokio::test]
async fn opt_in_waits_for_the_asking_tab_and_declining_changes_nothing() {
    let state = AppState::new("test");
    let tab = Arc::new(WsSession::new_wrapper(state.clone(), Some("a".into())));
    state.register_bound_conn("a", tab.id);
    let mut events = state.subscribe_events();
    for answer in [false, true] {
        let session = tab.clone();
        let pending =
            tokio::spawn(async move { Set.run(&session, &json!({"enabled":true}), true).await });
        let event = tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .unwrap()
            .unwrap();
        let dialog: Value = serde_json::from_str(&event.payload).unwrap();
        assert_eq!(event.only, Some(tab.id));
        assert_eq!(dialog["cmd"], "confirm");
        assert!(state.mobile_notification_xites().await.is_empty());
        assert!(state.resolve_callback(dialog["id"].as_i64().unwrap(), json!(answer)));
        assert_eq!(pending.await.unwrap().unwrap()["enabled"], answer);
    }
    assert!(state.mobile_notifications_enabled("a").await);
    assert!(!state.mobile_notifications_enabled("b").await);
    let off = Set
        .run(&tab, &json!({"enabled":false}), true)
        .await
        .unwrap();
    assert_eq!(off["enabled"], false);
    assert!(state.mobile_notification_xites().await.is_empty());
}

struct LocalBadge(&'static str);

#[async_trait]
impl LocalFeedSource for LocalBadge {
    async fn feed_rows(&self, _limit: i64) -> Vec<Value> {
        Vec::new()
    }

    async fn notification_entry(&self) -> Option<Value> {
        Some(json!({"site": self.0, "name":"unread", "count":1}))
    }
}

#[tokio::test]
async fn local_badges_are_scoped_before_returning_a_sample() {
    let state = AppState::new("test");
    state.register_local_source(Arc::new(LocalBadge("a"))).await;
    state.register_local_source(Arc::new(LocalBadge("b"))).await;
    assert_eq!(state.notification_query().await["num"], 2);
    let eligible = HashSet::from(["b".to_owned()]);
    let scoped = state.notification_query_for(Some(&eligible)).await;
    assert_eq!(scoped["num"], 1);
    assert_eq!(scoped["results"][0]["site"], "b");
    state.notification_mute(true, Some("b")).await;
    assert_eq!(
        state.notification_query_for(Some(&eligible)).await["num"],
        0
    );
}
