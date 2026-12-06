//! `siteClone` sends its redirect to the tab whose page asked for the clone,
//! over real wrapper sockets.
//!
//! A page's commands ride its own tab's wrapper socket, so that connection is
//! the one to navigate. Routed to the source xite instead, the redirect
//! reached every tab open on the source and, through merger event routing,
//! every tab of every merger of it: creating a repository in one Git Epix tab
//! sent all open Git Epix tabs to the new repository.

use epix_ui::state::{AppState, XiteEntry};
use epix_ui::UiServer;
use epix_xite::XiteStorage;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_tungstenite::{tungstenite::Message, MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

const MERGED_TYPE: &str = "CloneRedirectTest";

/// A signed xite this node holds the key of, with `extra` in its root.
async fn signed_xite(
    state: &Arc<AppState>,
    root: &std::path::Path,
    title: &str,
    extra: Value,
) -> String {
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(root.join("data").join(&address));
    storage
        .write("index.html", format!("<h1>{title}</h1>").as_bytes())
        .unwrap();
    let mut content = json!({ "address": address, "title": title, "files": {} });
    for (field, value) in extra.as_object().unwrap() {
        content[field] = value.clone();
    }
    state
        .add_xite(
            &address,
            XiteEntry {
                storage,
                content: Some(content),
            },
        )
        .await;
    state.set_xite_privatekey(&address, &key).await.unwrap();
    state.sign_xite(&address, &key).await.unwrap();
    address
}

/// A tab's wrapper socket for `address` (it presents the wrapper key).
async fn open_tab(state: &Arc<AppState>, server: std::net::SocketAddr, address: &str) -> Ws {
    let (key, _) = state.wrapper_keys(address).await;
    let url = format!("ws://{server}/EpixNet-Internal/Websocket?wrapper_key={key}");
    tokio_tungstenite::connect_async(&url).await.unwrap().0
}

async fn send(ws: &mut Ws, cmd: &str, params: Value, id: i64) {
    let request = json!({ "cmd": cmd, "params": params, "id": id }).to_string();
    ws.send(Message::Text(request.into())).await.unwrap();
}

async fn next_message(ws: &mut Ws) -> Value {
    loop {
        if let Message::Text(text) = ws.next().await.expect("socket stays open").unwrap() {
            return serde_json::from_str(&text).unwrap();
        }
    }
}

/// The result of request `id` on `ws`, and every other message that arrived
/// before it or within `linger` after it (an event queued behind the reply
/// still counts).
async fn response_and_events(ws: &mut Ws, id: i64, linger: Duration) -> (Value, Vec<Value>) {
    let mut events = Vec::new();
    let result = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let message = next_message(ws).await;
            if message["cmd"] == "response" && message["to"] == id {
                return message["result"].clone();
            }
            // A page's new clone asks the user first:
            // the chrome answers yes from its own elevated id range.
            if message["cmd"] == "confirm" {
                let answer = json!({
                    "cmd": "response",
                    "to": message["id"],
                    "result": true,
                    "id": 1_000_000 + id,
                });
                ws.send(Message::Text(answer.to_string().into())).await.unwrap();
            }
            events.push(message);
        }
    })
    .await
    .expect("the request is answered");
    while let Ok(message) = tokio::time::timeout(linger, next_message(ws)).await {
        events.push(message);
    }
    (result, events)
}

fn redirects(events: &[Value]) -> Vec<&Value> {
    events
        .iter()
        .filter(|event| event["cmd"] == "redirect")
        .collect()
}

#[tokio::test]
async fn clone_redirect_reaches_only_the_requesting_tab() {
    let root = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("clone-redirect-test", root.path());
    // A merger (Git Epix) and a xite merged into it (its repository template).
    let merger = signed_xite(&state, root.path(), "Merger", json!({})).await;
    state
        .add_permission(&merger, &format!("Merger:{MERGED_TYPE}"))
        .await;
    let template = signed_xite(
        &state,
        root.path(),
        "Template",
        json!({ "merged_type": MERGED_TYPE }),
    )
    .await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let router = UiServer::new(state.clone()).router();
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    // Two tabs on the merger, one on the template itself.
    let mut asking = open_tab(&state, server_addr, &merger).await;
    let mut other_tab = open_tab(&state, server_addr, &merger).await;
    let mut template_tab = open_tab(&state, server_addr, &template).await;
    let linger = Duration::from_millis(500);

    // The page's own command: a small id, forwarded on its tab's wrapper socket.
    send(&mut asking, "siteClone", json!({ "address": template }), 1).await;
    let (result, events) = response_and_events(&mut asking, 1, linger).await;
    let cloned = result["address"]
        .as_str()
        .expect("clone address")
        .to_string();
    let asked = redirects(&events);
    assert_eq!(asked.len(), 1, "the asking tab navigates once: {events:?}");
    assert_eq!(asked[0]["params"], format!("/{cloned}/"));
    for (tab, ws) in [
        ("other merger tab", &mut other_tab),
        ("template tab", &mut template_tab),
    ] {
        send(ws, "ping", json!({}), 7).await;
        let (pong, events) = response_and_events(ws, 7, linger).await;
        assert_eq!(pong, "Pong!");
        assert!(
            redirects(&events).is_empty(),
            "{tab} was redirected: {events:?}"
        );
    }

    // `redirect: false` navigates nobody, the asking tab included.
    send(
        &mut asking,
        "siteClone",
        json!({ "address": template, "redirect": false }),
        2,
    )
    .await;
    let (result, events) = response_and_events(&mut asking, 2, linger).await;
    assert!(result["address"].is_string(), "{result}");
    assert!(
        redirects(&events).is_empty(),
        "redirect false navigated: {events:?}"
    );
    for (tab, ws) in [
        ("other merger tab", &mut other_tab),
        ("template tab", &mut template_tab),
    ] {
        send(ws, "ping", json!({}), 8).await;
        let (_, events) = response_and_events(ws, 8, linger).await;
        assert!(
            redirects(&events).is_empty(),
            "{tab} was redirected: {events:?}"
        );
    }
    server.abort();
}
