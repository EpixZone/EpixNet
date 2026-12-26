use epix_ui::{state::BrowserHost, AppState, UiServer};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn receive(ws: &mut Socket) -> Value {
    let next = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap();
    serde_json::from_slice(&next.unwrap().unwrap().into_data()).unwrap()
}

async fn dashboard(router: axum::Router, host: &str, managed: bool) -> Socket {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let mut request = format!("ws://{addr}/EpixNet-Internal/Websocket")
        .into_client_request()
        .unwrap();
    request.headers_mut().insert("host", host.parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let join = json!({"cmd":"channelJoin","id":1,"params":{"channels":["serverChanged"]}});
    ws.send(Message::Text(join.to_string().into()))
        .await
        .unwrap();
    assert_eq!(receive(&mut ws).await["to"], 1);
    let info = json!({"cmd":"serverInfo","id":2,"params":{}});
    ws.send(Message::Text(info.to_string().into()))
        .await
        .unwrap();
    let reply = receive(&mut ws).await;
    assert_eq!(reply["result"]["epix_browser"], managed);
    assert_eq!(reply["result"]["browser_tor_clearnet"], managed);
    ws
}

#[tokio::test]
async fn live_routing_is_scoped_to_the_browser_even_without_peer_changes() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    state.set_browser_host(BrowserHost::Desktop { tor_on: true });
    state.set_tor_status(false, "Bootstrapping").await;
    let server = UiServer::new(state.clone());
    let mut browser = dashboard(server.browser_router(), "dashboard.epix", true).await;
    let mut direct = dashboard(server.router(), "dashboard.epix", false).await;
    let mut local = dashboard(server.browser_router(), "127.0.0.1", false).await;
    let path = dir.path().join("browser-settings.json");
    assert!(!path.exists());

    let stop = std::sync::Arc::new(tokio::sync::Notify::new());
    let task = tokio::spawn(state.clone().monitor_live_peers(stop.clone()));
    for on in [true, false, true] {
        if path.exists() || !on {
            std::fs::write(&path, json!({"tor_clearnet":on}).to_string()).unwrap();
        }
        for (ws, managed) in [
            (&mut browser, true),
            (&mut direct, false),
            (&mut local, false),
        ] {
            let event = receive(ws).await;
            assert_eq!(event["cmd"], "setServerInfo");
            assert_eq!(event["params"]["epix_browser"], managed);
            assert_eq!(event["params"]["browser_tor_clearnet"], managed && on);
        }
    }
    stop.notify_one();
    task.await.unwrap();
    state.set_tor_status(false, "Disabled").await;
    assert_eq!(
        receive(&mut browser).await["params"]["browser_tor_clearnet"],
        false
    );
}

#[tokio::test]
async fn saved_preferences_do_not_identify_a_browser_or_enable_disabled_tor() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("browser-settings.json");
    std::fs::write(&path, br#"{"tor_clearnet":true}"#).unwrap();
    let state = AppState::with_data_dir("test", dir.path());
    assert_eq!(state.browser_settings().await, (false, false));
    state.set_browser_host(BrowserHost::Desktop { tor_on: false });
    assert_eq!(state.browser_settings().await, (true, false));

    let mobile = AppState::with_data_dir("test", dir.path());
    mobile.set_browser_host(BrowserHost::Mobile);
    assert_eq!(mobile.browser_settings().await, (true, true));
    std::fs::write(&path, br#"{"tor_clearnet":false}"#).unwrap();
    assert_eq!(mobile.browser_settings().await, (true, false));
    std::fs::remove_file(&path).unwrap();
    assert_eq!(mobile.browser_settings().await, (true, false));
}
