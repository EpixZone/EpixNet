//! The toasts and dialogs that answer one page request reach that page's tab
//! alone, over real wrapper sockets.
//!
//! A page's commands ride its own tab's wrapper socket, so that connection is
//! the one to answer. Sent to every connection (a toast) or to the xite (a
//! dialog), they reached every tab of the xite, every tab of a merger of it
//! through merger event routing, and, for the toasts, every tab of every
//! xite on the node; an answer in any tab resolved the dialog.

use epix_ui::{AppState, OnDemandResolver, ResolvedHost, UiServer, XiteEntry};
use epix_xite::XiteStorage;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_tungstenite::{tungstenite::Message, MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

const MERGED_TYPE: &str = "RequesterRoutingTest";
/// The wrapper chrome numbers its own commands from here.
const WRAPPER_ID: i64 = 1_000_000;

/// A signed xite this node holds the key of, with `extra` in its root.
async fn signed_xite(state: &Arc<AppState>, root: &std::path::Path, extra: Value) -> String {
    let key = epix_crypt::new_seed();
    let address = epix_crypt::privatekey_to_address(&key).unwrap();
    let storage = XiteStorage::new(root.join("data").join(&address));
    storage.write("index.html", b"<h1>xite</h1>").unwrap();
    let mut content = json!({ "address": address, "title": "Xite", "files": {} });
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

/// Clones merged xites of the test type, and refuses `refused` before
/// registering anything (a mistyped address).
struct Cloner {
    state: Weak<AppState>,
    root: std::path::PathBuf,
    refused: String,
}

#[async_trait::async_trait]
impl OnDemandResolver for Cloner {
    async fn ensure(&self, host: &str) -> Result<(), String> {
        if host == self.refused {
            return Err(format!("{host} looks like a mistyped epix1 address"));
        }
        let state = self.state.upgrade().unwrap();
        if !state.has_xite(host).await {
            let content = json!({ "address": host, "merged_type": MERGED_TYPE, "files": {} });
            let storage = XiteStorage::new(self.root.join("data").join(host));
            state
                .add_xite(
                    host,
                    XiteEntry {
                        storage,
                        content: Some(content),
                    },
                )
                .await;
        }
        Ok(())
    }

    async fn resolve(&self, _: &str) -> Option<ResolvedHost> {
        None
    }
}

/// A tab's wrapper socket for `address` (it presents the wrapper key).
async fn open_tab(state: &Arc<AppState>, server: std::net::SocketAddr, address: &str) -> Ws {
    let (key, _) = state.wrapper_keys(address).await;
    let url = format!("ws://{server}/EpixNet-Internal/Websocket?wrapper_key={key}");
    tokio_tungstenite::connect_async(&url).await.unwrap().0
}

async fn send(ws: &mut Ws, message: Value) {
    ws.send(Message::Text(message.to_string().into()))
        .await
        .unwrap();
}

async fn next_message(ws: &mut Ws) -> Value {
    loop {
        if let Message::Text(text) = ws.next().await.expect("socket stays open").unwrap() {
            return serde_json::from_str(&text).unwrap();
        }
    }
}

/// Messages on `ws` until `done` accepts one, then whatever follows within
/// `linger`.
async fn messages_until(ws: &mut Ws, mut done: impl FnMut(&Value) -> bool) -> Vec<Value> {
    let mut seen = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let message = next_message(ws).await;
            let last = done(&message);
            seen.push(message);
            if last {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the awaited message never came: {seen:?}"));
    while let Ok(message) = tokio::time::timeout(Duration::from_millis(300), next_message(ws)).await
    {
        seen.push(message);
    }
    seen
}

/// Everything `ws` received up to the answer to a ping: a tab that was sent
/// nothing receives nothing before its pong.
async fn drain(ws: &mut Ws, id: i64) -> Vec<Value> {
    send(ws, json!({ "cmd": "ping", "params": {}, "id": id })).await;
    let mut seen = messages_until(ws, |m| m["cmd"] == "response" && m["to"] == id).await;
    seen.retain(|m| !(m["cmd"] == "response" && m["to"] == id));
    seen
}

/// What a page or the wrapper is shown: toasts, dialogs, and the scripts that
/// build and close them.
fn shown(messages: &[Value]) -> Vec<&Value> {
    messages
        .iter()
        .filter(|m| {
            matches!(
                m["cmd"].as_str(),
                Some("notification" | "confirm" | "prompt" | "injectScript")
            )
        })
        .collect()
}

struct Node {
    _root: tempfile::TempDir,
    state: Arc<AppState>,
    server: tokio::task::JoinHandle<()>,
    addr: std::net::SocketAddr,
    merger: String,
    repo: String,
    other: String,
    refused: String,
}

impl Node {
    async fn start() -> Self {
        let root = tempfile::tempdir().unwrap();
        let state = AppState::with_data_dir("requester-routing-test", root.path());
        // A merger (Git Epix), a xite merged into it (a repository), and an
        // unrelated xite.
        let merger = signed_xite(&state, root.path(), json!({})).await;
        state
            .add_permission(&merger, &format!("Merger:{MERGED_TYPE}"))
            .await;
        let repo = signed_xite(&state, root.path(), json!({ "merged_type": MERGED_TYPE })).await;
        let other = signed_xite(&state, root.path(), json!({})).await;
        let refused = epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap();
        state
            .set_on_demand(Arc::new(Cloner {
                state: Arc::downgrade(&state),
                root: root.path().to_path_buf(),
                refused: refused.clone(),
            }))
            .await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = UiServer::new(state.clone()).router();
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            _root: root,
            state,
            server,
            addr,
            merger,
            repo,
            other,
            refused,
        }
    }

    async fn tab(&self, address: &str) -> Ws {
        open_tab(&self.state, self.addr, address).await
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.server.abort();
    }
}

#[tokio::test]
async fn merger_add_toasts_and_its_confirm_reach_only_the_asking_tab() {
    let node = Node::start().await;
    let mut asking = node.tab(&node.merger).await;
    let mut merger_tab = node.tab(&node.merger).await;
    let mut repo_tab = node.tab(&node.repo).await;
    let mut other_tab = node.tab(&node.other).await;

    // A page asks for an address the node refuses: "Adding X failed".
    let refused = node.refused.clone();
    send(
        &mut asking,
        json!({ "cmd": "mergerSiteAdd", "params": [refused], "id": 1 }),
    )
    .await;
    let seen = messages_until(&mut asking, |m| {
        m["cmd"] == "notification"
            && m["params"][1]
                .as_str()
                .is_some_and(|t| t.contains("failed"))
    })
    .await;
    assert!(seen
        .iter()
        .any(|m| m["cmd"] == "response" && m["to"] == 1 && m["result"] == "ok"));

    // Two addresses: the confirm is asked on the asking tab, and answered there.
    let (x, y) = (
        epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap(),
        epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap(),
    );
    send(
        &mut asking,
        json!({ "cmd": "mergerSiteAdd", "params": [[x, y]], "id": 2 }),
    )
    .await;
    let seen = messages_until(&mut asking, |m| m["cmd"] == "confirm").await;
    let confirm = seen.iter().find(|m| m["cmd"] == "confirm").unwrap();
    assert_eq!(confirm["params"][0], "Add <b>2</b> new xite?");
    for (tab, ws) in [
        ("merger tab", &mut merger_tab),
        ("repo tab", &mut repo_tab),
        ("other xite", &mut other_tab),
    ] {
        assert!(
            shown(&drain(ws, 7).await).is_empty(),
            "{tab} was shown the failure toast or the confirm"
        );
    }
    let answer =
        json!({ "cmd": "response", "to": confirm["id"], "result": true, "id": WRAPPER_ID });
    send(&mut asking, answer).await;
    messages_until(&mut asking, |m| {
        m["cmd"] == "notification" && m["params"][1] == "Added <b>2</b> new xite"
    })
    .await;
    assert!(node.state.has_xite(&x).await && node.state.has_xite(&y).await);
    for (tab, ws) in [
        ("merger tab", &mut merger_tab),
        ("repo tab", &mut repo_tab),
        ("other xite", &mut other_tab),
    ] {
        assert!(
            shown(&drain(ws, 8).await).is_empty(),
            "{tab} was shown the Added toast"
        );
    }
}

/// `asker` opens the xID picker (`certXid`, request `id`): it alone is shown
/// the picker and its scripts, and once it answers, the toast is closed.
async fn pick_on(asker: &mut Ws, id: i64, others: &mut [(&str, &mut Ws)]) {
    send(asker, json!({ "cmd": "certXid", "params": {}, "id": id })).await;
    let seen = messages_until(asker, |m| {
        m["cmd"] == "injectScript"
            && m["params"]
                .as_str()
                .is_some_and(|s| s.contains("epixframe.response"))
    })
    .await;
    let picker = seen
        .iter()
        .find(|m| m["cmd"] == "notification" && m["params"][0] == "ask")
        .expect("the picker is shown on the asking tab");
    assert!(picker["params"][1]
        .as_str()
        .unwrap()
        .contains("Select the xID account"));
    let picker_id = picker["id"].as_i64().unwrap();
    for (tab, ws) in others.iter_mut() {
        let leaked = drain(ws, 9).await;
        assert!(
            shown(&leaked).is_empty(),
            "{tab} was shown the picker of request {id}: {leaked:?}"
        );
    }
    // Chosen there ("None": browse this xite anonymously).
    send(
        asker,
        json!({ "cmd": "response", "to": picker_id, "result": "", "id": WRAPPER_ID + id }),
    )
    .await;
    let seen = messages_until(asker, |m| m["cmd"] == "response" && m["to"] == id).await;
    assert!(
        seen.iter()
            .any(|m| m["cmd"] == "response" && m["to"] == id && m["result"] == "ok"),
        "{seen:?}"
    );
    let seen = [seen, drain(asker, 10).await].concat();
    let close = format!("$('.notification-notification-ws-{picker_id} .close').trigger('click')");
    assert!(
        seen.iter()
            .any(|m| m["cmd"] == "injectScript" && m["params"] == close),
        "not closed: {seen:?}"
    );
}

#[tokio::test]
async fn the_xid_picker_is_shown_on_the_asking_tab_and_closes_once_answered() {
    // Identity discovery stays offline: chain requests are refused, so the
    // picker opens with the local choices only.
    epix_chain::set_chain_require_tor(true);
    let node = Node::start().await;
    let mut asking = node.tab(&node.merger).await;
    let mut merger_tab = node.tab(&node.merger).await;
    let mut repo_tab = node.tab(&node.repo).await;
    let mut other_tab = node.tab(&node.other).await;

    pick_on(
        &mut asking,
        3,
        &mut [
            ("merger tab", &mut merger_tab),
            ("repo tab", &mut repo_tab),
            ("other xite", &mut other_tab),
        ],
    )
    .await;
    // Asked on the repository's own tab, the picker reached its merger's tabs
    // too, through merger routing.
    pick_on(
        &mut repo_tab,
        4,
        &mut [
            ("merger tab", &mut merger_tab),
            ("asking tab", &mut asking),
            ("other xite", &mut other_tab),
        ],
    )
    .await;
}

/// A tab's wrapper socket for `address` on the page load `page` (the wrapper
/// names its page on its socket URL, and keeps it across reconnects).
async fn open_page(
    state: &Arc<AppState>,
    server: std::net::SocketAddr,
    address: &str,
    page: &str,
) -> Ws {
    let (key, _) = state.wrapper_keys(address).await;
    let url = format!("ws://{server}/EpixNet-Internal/Websocket?wrapper_key={key}&page={page}");
    tokio_tungstenite::connect_async(&url).await.unwrap().0
}

/// Wait until `page` is (or is no longer) connected.
async fn page_becomes(state: &Arc<AppState>, page: &str, connected: bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while state.page_connected(page) != connected {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("page {page} never became connected={connected}"));
}

#[tokio::test]
async fn a_confirm_survives_its_wrappers_reconnect_and_a_reload_starts_a_new_page() {
    let node = Node::start().await;
    let page = "9f3c2a71b0d84e6f9a1c3b5d7e9f0a2b";
    let mut asking = open_page(&node.state, node.addr, &node.merger, page).await;
    drain(&mut asking, 3).await;
    assert!(
        node.state.page_connected(page),
        "the wrapper named its page"
    );

    let (x, y) = (
        epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap(),
        epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap(),
    );
    send(
        &mut asking,
        json!({ "cmd": "mergerSiteAdd", "params": [[x, y]], "id": 4 }),
    )
    .await;
    let seen = messages_until(&mut asking, |m| m["cmd"] == "confirm").await;
    let to = seen.iter().find(|m| m["cmd"] == "confirm").unwrap()["id"].clone();

    // The socket drops; the wrapper reconnects with the same page, the
    // dialog still on its screen, and the user clicks Add there.
    asking.close(None).await.unwrap();
    page_becomes(&node.state, page, false).await;
    let mut reconnected = open_page(&node.state, node.addr, &node.merger, page).await;
    drain(&mut reconnected, 5).await;
    assert!(node.state.page_connected(page));
    send(
        &mut reconnected,
        json!({ "cmd": "response", "to": to, "result": 1, "id": WRAPPER_ID }),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !(node.state.has_xite(&x).await && node.state.has_xite(&y).await) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the Add answered after the reconnect added both");

    // A reload is a new page load: the old page is gone for good.
    reconnected.close(None).await.unwrap();
    page_becomes(&node.state, page, false).await;
    let reloaded_page = "0b2a4c6e8f1d3b5a7c9e0f2d4b6a8c1e";
    let mut reloaded = open_page(&node.state, node.addr, &node.merger, reloaded_page).await;
    drain(&mut reloaded, 6).await;
    assert!(node.state.page_connected(reloaded_page));
    assert!(!node.state.page_connected(page));

    // Only a wrapper names a page, and only a well-formed id counts.
    let mut short = open_page(&node.state, node.addr, &node.merger, "abc").await;
    drain(&mut short, 7).await;
    assert!(!node.state.page_connected("abc"));
    // A socket that names a xite without its key is refused outright; one
    // with no key at all opens, bound to nothing, and its page id is ignored.
    let url = format!(
        "ws://{}/EpixNet-Internal/Websocket?xite={}&page=pagelevelsocket1",
        node.addr, node.merger
    );
    assert!(tokio_tungstenite::connect_async(&url).await.is_err());
    let url = format!(
        "ws://{}/EpixNet-Internal/Websocket?wrapper_key=&page=pagelevelsocket1",
        node.addr
    );
    let mut page_level = tokio_tungstenite::connect_async(&url).await.unwrap().0;
    drain(&mut page_level, 8).await;
    assert!(!node.state.page_connected("pagelevelsocket1"));
}

#[tokio::test]
async fn a_reply_reaches_its_tab_after_the_wrapper_reconnected() {
    // The user clicked Add on "Add 2 new xite?" after the wrapper's socket
    // had reconnected. Both were added, but "Added 2 new xite" went to the
    // connection that had asked, which was closed: the tab never said so.
    let node = Node::start().await;
    let page = "5d1e8a3c7b9f2e4a6c8e0b1d3f5a7c9e";
    let mut asking = open_page(&node.state, node.addr, &node.merger, page).await;
    drain(&mut asking, 3).await;
    let (x, y) = (
        epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap(),
        epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap(),
    );
    send(
        &mut asking,
        json!({ "cmd": "mergerSiteAdd", "params": [[x, y]], "id": 4 }),
    )
    .await;
    let seen = messages_until(&mut asking, |m| m["cmd"] == "confirm").await;
    let to = seen.iter().find(|m| m["cmd"] == "confirm").unwrap()["id"].clone();
    asking.close(None).await.unwrap();
    page_becomes(&node.state, page, false).await;
    let mut reconnected = open_page(&node.state, node.addr, &node.merger, page).await;
    drain(&mut reconnected, 5).await;
    send(
        &mut reconnected,
        json!({ "cmd": "response", "to": to, "result": 1, "id": WRAPPER_ID }),
    )
    .await;
    messages_until(&mut reconnected, |m| {
        m["cmd"] == "notification" && m["params"][1] == "Added <b>2</b> new xite"
    })
    .await;
    assert!(node.state.has_xite(&x).await && node.state.has_xite(&y).await);

    // A socket that names no page cannot be told from another tab: its
    // replies stay with the connection that asked.
    let mut plain = node.tab(&node.merger).await;
    drain(&mut plain, 6).await;
    let (z, w) = (
        epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap(),
        epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap(),
    );
    send(
        &mut plain,
        json!({ "cmd": "mergerSiteAdd", "params": [[z, w]], "id": 7 }),
    )
    .await;
    let seen = messages_until(&mut plain, |m| m["cmd"] == "confirm").await;
    let to = seen.iter().find(|m| m["cmd"] == "confirm").unwrap()["id"].clone();
    plain.close(None).await.unwrap();
    let mut other = node.tab(&node.merger).await;
    drain(&mut other, 8).await;
    send(
        &mut other,
        json!({ "cmd": "response", "to": to, "result": 1, "id": WRAPPER_ID + 8 }),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !(node.state.has_xite(&z).await && node.state.has_xite(&w).await) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the Add answered on another socket added both");
    assert!(
        shown(&drain(&mut other, 9).await).is_empty(),
        "a socket that named no page is not the asker"
    );
}
