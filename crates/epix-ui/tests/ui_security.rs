//! Tier 1 UI security, ported from EpixNet's `UiRequest.route` entry checks:
//! the Host allowlist (DNS-rebinding protection), the OPTIONS preflight
//! answer, and the cross-origin request gate with its `Cors:<target>`
//! permission escape hatch.

use epix_ui::state::{AppState, XiteEntry};
use epix_ui::UiServer;
use epix_xite::XiteStorage;
use serde_json::json;
use std::sync::Arc;
use tower::ServiceExt;

async fn test_server() -> (Arc<AppState>, axum::Router) {
    let state = AppState::new("sec-test");
    let dir = tempfile::tempdir().unwrap();
    for addr in ["1Source", "1Target"] {
        let storage = XiteStorage::new(dir.path().join(addr));
        storage.write("data.json", b"{}").unwrap();
        state
            .add_xite(addr, XiteEntry { storage, content: Some(json!({ "address": addr })) })
            .await;
    }
    std::mem::forget(dir); // keep files for the router's lifetime
    let router = UiServer::new(state.clone()).router();
    (state, router)
}

fn get(uri: &str, headers: &[(&str, &str)]) -> axum::extract::Request {
    let mut req = axum::extract::Request::builder().uri(uri).method("GET");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    req.body(axum::body::Body::empty()).unwrap()
}

#[tokio::test]
async fn host_allowlist_blocks_dns_rebinding() {
    let (_state, router) = test_server().await;

    // A rebinding attacker's DNS name is refused outright.
    let resp = router
        .clone()
        .oneshot(get("/", &[("host", "evil.example.com")]))
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    // IPs, localhost, and `.epix` proxy hosts pass.
    for host in ["127.0.0.1:42222", "localhost", "[::1]:8080", "talk.epix"] {
        let resp = router.clone().oneshot(get("/", &[("host", host)])).await.unwrap();
        assert_ne!(resp.status(), 403, "host {host} must be allowed");
    }
}

#[tokio::test]
async fn cross_origin_gate_canonicalizes_name_origins() {
    // A page on its clean name origin (https://dashboard.epix/) identifies
    // itself by NAME in the referer, while xites and their permissions are
    // keyed by ADDRESS. The gate must canonicalize both sides, or the
    // name-origin dashboard's ADMIN never resolves and every cross-xite
    // favicon load 403s (the address origin worked, the name origin didn't).
    let dash = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
    let talk = "epix1talk58lw26c0cyrtuu8axptne2p6zf33s7xxwu";
    let state = AppState::new("sec-test");
    let dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(dir.path());
    storage.write("data.json", b"{}").unwrap();
    for addr in [dash, talk] {
        let storage = storage.clone();
        state
            .add_xite(addr, XiteEntry { storage, content: Some(json!({ "address": addr })) })
            .await;
    }
    std::mem::forget(dir);
    state.set_display(dash, "dashboard.epix").await;
    state.set_display(talk, "talk.epix").await;
    state.config_set("ui_check_cors", json!(true)).await;
    let router = UiServer::new(state.clone()).router();

    // Without a permission the name-origin cross-xite read is still blocked.
    let name_referer = ("referer", "https://dashboard.epix/index.html");
    let cross = |uri: &str| get(uri, &[("host", "dashboard.epix"), name_referer]);
    let resp = router.clone().oneshot(cross(&format!("/{talk}/data.json"))).await.unwrap();
    assert_eq!(resp.status(), 403, "no permission, still blocked");

    // ADMIN on the dashboard (looked up via the NAME) unlocks any target...
    state.add_permission(dash, "ADMIN").await;
    let resp = router.clone().oneshot(cross(&format!("/{talk}/data.json"))).await.unwrap();
    assert_ne!(resp.status(), 403, "ADMIN resolves through the display name");

    // ...including a target referenced by NAME (canonicalized before the
    // Cors grant comparison too).
    let resp = router.clone().oneshot(cross("/talk.epix/data.json")).await.unwrap();
    assert_ne!(resp.status(), 403, "name-form target canonicalizes");
}

#[tokio::test]
async fn options_preflight_is_answered_directly() {
    let (_state, router) = test_server().await;
    let req = axum::extract::Request::builder()
        .uri("/1Target/data.json")
        .method("OPTIONS")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let h = resp.headers();
    assert_eq!(h.get("access-control-allow-origin").unwrap(), "null");
    assert!(h
        .get("access-control-allow-headers")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("X-Requested-With"));
    assert_eq!(h.get("access-control-allow-credentials").unwrap(), "true");
}

#[tokio::test]
async fn cross_origin_gate_and_cors_permission() {
    let (state, router) = test_server().await;
    // The gate defaults on for loopback binds; force it on for the test.
    state.config_set("ui_check_cors", json!(true)).await;
    let host = ("host", "127.0.0.1:42222");

    // Navigation is always allowed.
    let resp = router
        .clone()
        .oneshot(get("/1Target/data.json", &[host, ("sec-fetch-mode", "navigate")]))
        .await
        .unwrap();
    assert_ne!(resp.status(), 403, "navigation passes");

    // An untraceable request (no origin, no referer) for a xite is blocked.
    let resp = router.clone().oneshot(get("/1Target/data.json", &[host])).await.unwrap();
    assert_eq!(resp.status(), 403);

    // A foreign origin is blocked.
    let resp = router
        .clone()
        .oneshot(get("/1Target/data.json", &[host, ("origin", "https://evil.example")]))
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    // Same-xite subresource fetches pass.
    let resp = router
        .clone()
        .oneshot(get(
            "/1Target/data.json",
            &[host, ("referer", "http://127.0.0.1:42222/1Target/")],
        ))
        .await
        .unwrap();
    assert_ne!(resp.status(), 403, "same-xite read passes");

    // A cross-xite read is blocked without the Cors permission...
    let cross = || {
        get("/1Target/data.json", &[host, ("referer", "http://127.0.0.1:42222/1Source/")])
    };
    let resp = router.clone().oneshot(cross()).await.unwrap();
    assert_eq!(resp.status(), 403, "cross-xite read blocked");

    // ...and allowed once the source xite holds Cors:<target>.
    state.add_permission("1Source", "Cors:1Target").await;
    let resp = router.clone().oneshot(cross()).await.unwrap();
    assert_ne!(resp.status(), 403, "Cors permission unlocks the read");

    // Global routes carry nothing to probe and stay reachable.
    let resp = router
        .clone()
        .oneshot(get("/EpixNet-Internal/Status", &[host]))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // /StatsJson is fetched cross-origin by the marketing xite (through a
    // reverse proxy that adds the CORS headers), so a foreign Origin passes
    // the gate for this one path...
    let resp = router
        .clone()
        .oneshot(get("/StatsJson", &[host, ("origin", "https://epixnet.io")]))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "/StatsJson is exempt from the gate");

    // ...while the same foreign Origin stays blocked for xite content.
    let resp = router
        .clone()
        .oneshot(get("/1Target/data.json", &[host, ("origin", "https://epixnet.io")]))
        .await
        .unwrap();
    assert_eq!(resp.status(), 403, "xite content still gated");
}

#[tokio::test]
async fn backup_page_is_gated() {
    // /Backup serves the node's keys, so like /Config it must NOT be exempt
    // from the cross-origin gate, and it must not exist at all on a
    // restricted / NoNewSites (public gateway) node.
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("sec-test", dir.path());
    let xite_dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(xite_dir.path());
    storage.write("data.json", b"{}").unwrap();
    state
        .add_xite("1Source", XiteEntry { storage, content: Some(json!({ "address": "1Source" })) })
        .await;
    std::mem::forget(xite_dir);
    state.config_set("ui_check_cors", json!(true)).await;
    let router = UiServer::new(state.clone()).router();
    let host = ("host", "127.0.0.1:42222");

    // User navigation reaches the page.
    let resp = router
        .clone()
        .oneshot(get("/Backup", &[host, ("sec-fetch-mode", "navigate")]))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "navigation reaches /Backup");

    // A xite's same-origin fetch() is blocked - it must never read backups.
    let xite_fetch = |uri: &str| {
        get(uri, &[host, ("referer", "http://127.0.0.1:42222/1Source/")])
    };
    let resp = router.clone().oneshot(xite_fetch("/Backup")).await.unwrap();
    assert_eq!(resp.status(), 403, "xite fetch to /Backup blocked");

    // An untraceable request is blocked too.
    let resp = router.clone().oneshot(get("/Backup", &[host])).await.unwrap();
    assert_eq!(resp.status(), 403, "untraceable /Backup request blocked");

    // A POST without the page's CSRF token is refused.
    let post = axum::extract::Request::builder()
        .uri("/Backup")
        .method("POST")
        .header("host", "127.0.0.1:42222")
        .header("sec-fetch-mode", "navigate")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from("action=create&comp_keys=on"))
        .unwrap();
    let resp = router.clone().oneshot(post).await.unwrap();
    assert_eq!(resp.status(), 403, "POST without CSRF token refused");

    // A restricted (public gateway) node refuses the page outright...
    state.config_set("ui_restrict", json!(true)).await;
    let resp = router
        .clone()
        .oneshot(get("/Backup", &[host, ("sec-fetch-mode", "navigate")]))
        .await
        .unwrap();
    assert_eq!(resp.status(), 403, "restricted node has no /Backup");
    state.config_set("ui_restrict", json!(false)).await;

    // ...as does one with NoNewSites (the gateway's locked-xite-set mode)...
    state.set_plugin_enabled("NoNewSites", true).await;
    let resp = router
        .clone()
        .oneshot(get("/Backup", &[host, ("sec-fetch-mode", "navigate")]))
        .await
        .unwrap();
    assert_eq!(resp.status(), 403, "NoNewSites node has no /Backup");
    state.set_plugin_enabled("NoNewSites", false).await;

    // ...and one where the UiBackup plugin is turned off.
    state.set_plugin_enabled("UiBackup", false).await;
    let resp = router
        .clone()
        .oneshot(get("/Backup", &[host, ("sec-fetch-mode", "navigate")]))
        .await
        .unwrap();
    assert_eq!(resp.status(), 403, "disabled UiBackup removes the page");
}

#[tokio::test]
async fn proxy_mode_subresource_with_epix_in_query_referer_passes() {
    // Regression: in transparent-proxy (host) mode a client-routed xite's own
    // referer carries its route in the query, and that route can hold both a
    // `.epix` and a `/` (e.g. `?Topic:1780270617_user.epix/Epix+Topic+…`). The
    // request path there is just `index.html?<query>`, so the cross-origin
    // gate used to split the query into the referer's "first path segment",
    // read `index.html?Topic:…_user.epix` as a foreign `.epix` source xite, and
    // 403 the xite's own stylesheet - loading it unstyled. It must pass as a
    // same-xite read. `rewrite_proxy_host` runs before routing in production.
    let talk = "epix1talk58lw26c0cyrtuu8axptne2p6zf33s7xxwu";
    let state = AppState::new("sec-test");
    let dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(dir.path());
    storage.write("data.json", b"{}").unwrap();
    storage.write("css/all.css", b"body{}").unwrap();
    state
        .add_xite(talk, XiteEntry { storage, content: Some(json!({ "address": talk })) })
        .await;
    std::mem::forget(dir);
    state.config_set("ui_check_cors", json!(true)).await;
    let router = UiServer::new(state.clone()).router();

    let referer = format!(
        "http://{talk}/index.html?Topic:1780270617_user.epix/Epix+Topic"
    );
    let req = epix_ui::rewrite_proxy_host(get(
        "/css/all.css",
        &[("host", talk), ("referer", &referer), ("sec-fetch-mode", "no-cors")],
    ));
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_ne!(resp.status(), 403, "xite's own stylesheet must not be 403'd in proxy mode");

    // A genuinely foreign proxy-mode referer is still blocked.
    let cross = epix_ui::rewrite_proxy_host(get(
        "/css/all.css",
        &[
            ("host", talk),
            ("referer", "http://epix1p0stmcza0xjkvv0vnjlk0ypr7xsunt4lxkhgcm/index.html"),
            ("sec-fetch-mode", "no-cors"),
        ],
    ));
    let resp = router.clone().oneshot(cross).await.unwrap();
    assert_eq!(resp.status(), 403, "cross-xite proxy-mode read still blocked");
}

#[tokio::test]
async fn xite_origin_cannot_read_or_submit_node_configuration() {
    let (state, router) = test_server().await;
    // This must hold even when an operator disables the general xite CORS gate.
    state.config_set("ui_check_cors", json!(false)).await;
    let response = router.clone().oneshot(get("/Config", &[
        ("host", "untrusted.epix"),
        ("referer", "https://untrusted.epix/index.html"),
        ("sec-fetch-mode", "cors"),
    ])).await.unwrap();
    assert_ne!(response.status(), 200, "An untrusted xite must not receive the node CSRF token");

    let request = axum::extract::Request::builder()
        .uri("/Config").method("POST")
        .header("host", "untrusted.epix")
        .header("origin", "https://untrusted.epix")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(format!("csrf={}&language=fr", state.ui_csrf_token())))
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), 403, "Even a leaked token must not authorize a xite-origin write");
    assert_ne!(state.config_get("language").await, Some(json!("fr")));
}

#[tokio::test]
async fn configuration_navigation_uses_node_origin_and_preserves_valid_posts() {
    let (state, router) = test_server().await;
    state.set_ui_port(45678).await;
    let from_xite = [("host", "dashboard.epix"), ("sec-fetch-mode", "navigate")];
    // The browser profile's proxy listener.
    let proxy = UiServer::new(state.clone()).browser_router();
    let response = proxy.clone().oneshot(get("/Config", &from_xite)).await.unwrap();
    assert_eq!(response.status(), 307);
    // A node that others may reach shows no mark: they could read it.
    assert_eq!(response.headers()["location"], "http://127.0.0.1:45678/Config");
    state.set_ui_loopback(true).await;
    // The node's own port answers a xite Host from any browser: no mark.
    let response = router.clone().oneshot(get("/Config", &from_xite)).await.unwrap();
    assert_eq!(response.status(), 307);
    assert_eq!(response.headers()["location"], "http://127.0.0.1:45678/Config");
    // The browser that routes xite hosts gets the mark that sends the
    // page's corner button back to this host.
    let response = proxy.oneshot(get("/Config/", &from_xite)).await.unwrap();
    assert_eq!(response.status(), 307);
    return_mark(&response, "/Config");
    state.set_ui_loopback(false).await;

    let response = router.clone().oneshot(get("/Config", &[
        ("host", "127.0.0.1:45678"), ("sec-fetch-mode", "navigate"),
    ])).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-frame-options"], "DENY");
    assert_eq!(response.headers()["content-security-policy"], "frame-ancestors 'none'");
    assert_eq!(response.headers()["cache-control"], "no-store");

    let request = axum::extract::Request::builder()
        .uri("/Config").method("POST")
        .header("host", "127.0.0.1:45678")
        .header("origin", "http://127.0.0.1:45678")
        .header("referer", "http://127.0.0.1:45678/Config")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(format!("csrf={}&language=fr", state.ui_csrf_token())))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), 303);
    assert_eq!(state.config_get("language").await, Some(json!("fr")));

    state.config_set("ui_check_cors", json!(false)).await;
    let response = router.clone().oneshot(get("/Config", &[
        ("host", "127.0.0.1:45678"), ("referer", "http://127.0.0.1:45678/1Source/"),
    ])).await.unwrap();
    assert_eq!(response.status(), 403, "Path-form xites cannot read the token either");

    state.config_set("ui_restrict", json!(true)).await;
    let response = router.oneshot(get("/Config", &[
        ("host", "127.0.0.1:45678"), ("sec-fetch-mode", "navigate"),
    ])).await.unwrap();
    assert_eq!(response.status(), 403, "Public gateways cannot expose node configuration");
}

async fn body(response: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20).await.unwrap();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The mark a xite host adds when it hands a navigation over to `page` on
/// the node origin. Random, so that only the node's own redirect can set it.
fn return_mark(response: &axum::response::Response, page: &str) -> String {
    let location = response.headers()["location"].to_str().unwrap();
    let mark = location
        .strip_prefix(&format!("http://127.0.0.1:45678{page}?home="))
        .unwrap_or_else(|| panic!("{location}"));
    assert!(mark.len() == 32 && mark.bytes().all(|b| b.is_ascii_hexdigit()), "{location}");
    mark.to_string()
}

/// In host mode a xite page runs on its own content host (`name.content.epix`)
/// with a real origin, so whatever the node serves on that host is same-origin
/// to xite script: readable by fetch, and by DOM access to a frame or popup.
/// Node control pages and their CSRF tokens belong to the node origin only.
#[tokio::test]
async fn content_host_cannot_reach_node_control_pages() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_data_dir("sec-test", dir.path());
    let xite_dir = tempfile::tempdir().unwrap();
    let storage = XiteStorage::new(xite_dir.path());
    storage.write("data.json", b"{}").unwrap();
    state
        .add_xite("1Source", XiteEntry { storage, content: Some(json!({ "address": "1Source" })) })
        .await;
    state.set_ui_port(45678).await;
    // The loopback default. The page's own requests are same-origin anyway.
    state.config_set("ui_check_cors", json!(true)).await;
    let router = UiServer::new(state.clone()).router();
    let send = |request: axum::extract::Request| {
        let router = router.clone();
        async move { router.oneshot(epix_ui::rewrite_proxy_host(request)).await.unwrap() }
    };
    let post = |uri: &str, headers: &[(&str, &str)], body: String| {
        let mut request = axum::extract::Request::builder().uri(uri).method("POST");
        for (key, value) in headers {
            request = request.header(*key, *value);
        }
        request
            .header("content-type", "application/x-www-form-urlencoded")
            .body(axum::body::Body::from(body))
            .unwrap()
    };

    // The operator's own page on the node origin, for the real backup token.
    let node = ("host", "127.0.0.1:45678");
    let navigate = ("sec-fetch-mode", "navigate");
    let page = send(get("/Backup", &[node, navigate, ("sec-fetch-dest", "document")])).await;
    assert_eq!(page.status(), 200);
    let page = body(page).await;
    let backup_token = page
        .split("name='csrf' value='")
        .nth(1)
        .and_then(|rest| rest.split('\'').next())
        .expect("backup form token")
        .to_string();
    assert_eq!(backup_token.len(), 64);

    let host = ("host", "untrusted.content.epix");
    let origin = ("origin", "https://untrusted.content.epix");
    let same_origin = ("sec-fetch-site", "same-origin");
    // fetch() from the xite page.
    let fetch = [
        host,
        ("referer", "https://untrusted.content.epix/index.html"),
        same_origin,
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
    ];
    // A frame the xite page creates and reads through contentDocument.
    let frame = [host, same_origin, navigate, ("sec-fetch-dest", "iframe")];

    let response = send(get("/Plugins", &fetch)).await;
    assert_ne!(response.status(), 200, "A xite page must not read the plugin manager");
    assert!(
        !body(response).await.contains(state.ui_csrf_token()),
        "A xite page must not receive the node CSRF token"
    );

    assert!(state.plugin_enabled("ContentFilter").await);
    let response = send(post(
        "/Plugins",
        &[host, origin, same_origin, ("sec-fetch-mode", "cors")],
        format!("csrf={}&toggle=ContentFilter", state.ui_csrf_token()),
    ))
    .await;
    assert_eq!(response.status(), 403, "Even a leaked token must not let a xite page toggle plugins");
    assert!(state.plugin_enabled("ContentFilter").await, "ContentFilter was switched off by a xite page");

    for headers in [&frame[..], &fetch[..]] {
        let response = send(get("/Backup", headers)).await;
        assert_ne!(response.status(), 200, "A xite page must not load the backup wizard");
        assert!(
            !body(response).await.contains(&backup_token),
            "A xite page must not receive the backup form token"
        );
    }

    let backup_form = [host, origin, same_origin, navigate, ("sec-fetch-dest", "iframe")];
    let response = send(post(
        "/Backup",
        &backup_form,
        format!("csrf={backup_token}&action=create&comp_keys=on"),
    ))
    .await;
    assert_eq!(response.status(), 403, "A xite page must not drive the backup wizard");
    let archives = std::fs::read_dir(dir.path().join("backups"))
        .map(Iterator::count)
        .unwrap_or(0);
    assert_eq!(archives, 0, "A xite page created a backup archive");
    for uri in [format!("/Backup/Upload?csrf={backup_token}"), "/Backup/Download".to_string()] {
        let response = send(post(&uri, &backup_form, format!("csrf={backup_token}"))).await;
        assert_eq!(response.status(), 403, "{uri}");
    }

    for uri in ["/Stats", "/StatsJson", "/list/1Source/", "/EpixNet-Internal/Status"] {
        let response = send(get(uri, &fetch)).await;
        assert_ne!(response.status(), 200, "A xite page must not read {uri}");
        let response = send(get(uri, &frame)).await;
        assert_ne!(response.status(), 200, "A xite page must not frame {uri}");
    }

    // The logout form carries the node CSRF token too, and its route is
    // mounted outside the security gate.
    #[cfg(feature = "ui-password")]
    {
        let response = send(get("/Logout", &fetch)).await;
        assert_eq!(response.status(), 403, "A xite page must not read the logout form");
        assert!(!body(response).await.contains(state.ui_csrf_token()));
    }

    // The dashboard page links to these as top-level navigations: they move
    // to the node origin, where the xite page cannot read them.
    // The slash forms go to the bare page: the node origin's own redirect
    // of a slash form would drop the mark.
    state.set_homepage("dashboard.epix");
    state.set_ui_loopback(true).await;
    let document = ("sec-fetch-dest", "document");
    // The browser profile's proxy listener. Only a request that came in
    // there is from a browser that routes xite hosts, and gets the mark.
    let proxy = UiServer::new(state.clone()).browser_router();
    let proxied = |request: axum::extract::Request| {
        let proxy = proxy.clone();
        async move { proxy.oneshot(epix_ui::rewrite_proxy_host(request)).await.unwrap() }
    };
    for uri in ["/Plugins", "/Stats", "/Backup", "/Plugins/", "/Stats/", "/Backup/"] {
        let page = uri.trim_end_matches('/');
        let response = send(get(uri, &[host, navigate, document])).await;
        assert_eq!(response.status(), 307, "{uri}");
        assert_eq!(response.headers()["location"], format!("http://127.0.0.1:45678{page}").as_str());
        let response = proxied(get(uri, &[host, navigate, document])).await;
        assert_eq!(response.status(), 307, "{uri}");
        let mark = return_mark(&response, page);
        // The page there holds the same mark, and the host to go back to.
        let response = send(get(&format!("{page}?home={mark}"), &[node, navigate, document])).await;
        assert_eq!(response.status(), 200, "{page}");
        let held = format!("data-proxy-home='//dashboard.epix/' data-proxy-mark='{mark}'");
        assert!(body(response).await.contains(&held), "{page}");
    }
    // On a node that others reach, anyone could read the mark off a page or
    // off the redirect and put it in a link. Such a node shows none.
    state.set_ui_loopback(false).await;
    let response = proxied(get("/Stats/", &[host, navigate, document])).await;
    assert_eq!(response.headers()["location"], "http://127.0.0.1:45678/Stats");
    let response = send(get("/Stats", &[node, navigate, document])).await;
    assert_eq!(response.status(), 200);
    let page = body(response).await;
    assert!(page.contains("class='fixbutton'") && !page.contains("data-proxy-mark='"), "{page}");
    state.set_ui_loopback(true).await;
    // The xite export stays with its own check of the page against the xite
    // it names (the dashboard's "Save as .zip"): the gate lets it through.
    let response = send(get("/EpixNet-Internal/Zip?address=1Source", &fetch)).await;
    assert_eq!(response.status(), 404, "an unknown address, answered by the export handler");
    // Static UI media carries no node state and stays loadable.
    let response = send(get("/uimedia/all.js", &[host, same_origin, ("sec-fetch-mode", "no-cors"), ("sec-fetch-dest", "script")])).await;
    assert_eq!(response.status(), 200);

    // The node origin itself is unchanged.
    let response = send(get("/Plugins", &[node, navigate, ("sec-fetch-dest", "document")])).await;
    assert_eq!(response.status(), 200);
    assert!(body(response).await.contains(state.ui_csrf_token()));
    let response = send(post(
        "/Plugins",
        &[node, ("origin", "http://127.0.0.1:45678"), ("referer", "http://127.0.0.1:45678/Plugins"), same_origin],
        format!("csrf={}&toggle=ContentFilter", state.ui_csrf_token()),
    ))
    .await;
    assert_eq!(response.status(), 303);
    assert!(!state.plugin_enabled("ContentFilter").await);
}

#[tokio::test]
async fn gecko_null_origin_subresources_load_without_a_cors_read_grant() {
    let (state, router) = test_server().await;
    state.config_set("ui_check_cors", json!(true)).await;
    // Newer Gecko (observed in 153 and 155) sends Origin: null on classic
    // scripts and styles inside the opaque iframe too. These are no-cors
    // loads, not readable fetches.
    let resource = |uri: &str, dest: &str, origin: &str| get(uri, &[
        ("host", "127.0.0.1:42222"), ("origin", origin),
        ("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "no-cors"),
        ("sec-fetch-dest", dest),
    ]);
    for dest in ["script", "style", "image", "font", "audio", "video", "track"] {
        let resp = router.clone().oneshot(resource("/1Target/data.json", dest, "null")).await.unwrap();
        assert_eq!(resp.status(), 200, "Gecko no-cors {dest} must load");
        assert!(resp.headers().get("access-control-allow-origin").is_none(), "{dest} must not gain a CORS read grant");
    }
    for dest in ["empty", "document", "iframe", "object", "embed", ""] {
        let resp = router.clone().oneshot(resource("/1Target/data.json", dest, "null")).await.unwrap();
        assert_eq!(resp.status(), 403, "unsupported no-cors destination {dest}");
        assert!(resp.headers().get("access-control-allow-origin").is_none());
    }
    for path in ["/1Target", "/1Target/", "/1Target/sub/", "/Backup", "/Config", "/EpixNet-Internal/Status"] {
        for dest in ["script", "style", "image"] {
            let resp = router.clone().oneshot(resource(path, dest, "null")).await.unwrap();
            assert_eq!(resp.status(), 403, "{path} must not become a {dest} resource");
            assert!(resp.headers().get("access-control-allow-origin").is_none());
        }
    }
    let resp = router.clone().oneshot(resource("/1Target/data.json", "script", "https://foreign.example")).await.unwrap();
    assert_eq!(resp.status(), 403, "a real foreign origin remains blocked");

    state.config_set("ui_check_cors", json!(false)).await;
    let resp = router.oneshot(resource("/1Target/data.json", "script", "null")).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("access-control-allow-origin").is_none(), "disabling the gate must not grant readable CORS");
}

/// The wrapper's iframe sandbox has no `allow-same-origin`, so the xite page
/// is an opaque origin. Its requests therefore carry no Referer at all and
/// `Origin: null` on CORS-mode ones; the gate must let the page load and read
/// its own files while a foreign opaque page still gets nothing.
#[tokio::test]
async fn the_sandboxed_xite_frame_reads_its_own_files_and_nothing_else() {
    let (state, router) = test_server().await;
    state.config_set("ui_check_cors", json!(true)).await;
    let host = ("host", "127.0.0.1:42222");
    let (_, target_key) = state.wrapper_keys("1Target").await;
    let (_, source_key) = state.wrapper_keys("1Source").await;
    let cross_site = ("sec-fetch-site", "cross-site");

    // Its scripts, styles and images: no Origin, no Referer, browser-set
    // no-cors mode. They load, and get no CORS grant (nothing to read).
    for dest in ["script", "style", "image", "empty"] {
        let resp = router
            .clone()
            .oneshot(get(
                "/1Target/data.json",
                &[host, cross_site, ("sec-fetch-mode", "no-cors"), ("sec-fetch-dest", dest)],
            ))
            .await
            .unwrap();
        assert_ne!(resp.status(), 403, "no-cors {dest} load passes");
        assert!(resp.headers().get("access-control-allow-origin").is_none());
    }
    // A client sending neither the headers nor a Sec-Fetch mode is still the
    // untraceable request the gate always blocked.
    let resp = router.clone().oneshot(get("/1Target/data.json", &[host])).await.unwrap();
    assert_eq!(resp.status(), 403);
    // Node pages that hold secrets never load this way.
    for path in ["/Backup", "/Config"] {
        let resp = router
            .clone()
            .oneshot(get(path, &[host, cross_site, ("sec-fetch-mode", "no-cors"), ("sec-fetch-dest", "image")]))
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "{path} stays blocked for an opaque frame");
    }

    // Its XHR/fetch calls carry the ajax_key the wrapper handed it: the read
    // passes and is marked readable for a null origin.
    let keyed = |path: &str, key: &str| format!("{path}?ajax_key={key}");
    let fetch = |uri: &str, dest: &str| {
        get(uri, &[host, cross_site, ("origin", "null"), ("sec-fetch-mode", "cors"), ("sec-fetch-dest", dest)])
    };
    let resp = router.clone().oneshot(fetch(&keyed("/1Target/data.json", &target_key), "empty")).await.unwrap();
    assert_ne!(resp.status(), 403, "keyed read of its own file");
    assert_eq!(resp.headers()["access-control-allow-origin"], "null");
    assert_eq!(resp.headers()["vary"], "Origin");
    // Without the key, or with a wrong one, a null-origin fetch is refused.
    let resp = router.clone().oneshot(fetch("/1Target/data.json", "empty")).await.unwrap();
    assert_eq!(resp.status(), 403, "keyless null-origin fetch");
    let resp = router.clone().oneshot(fetch(&keyed("/1Target/data.json", "0000"), "empty")).await.unwrap();
    assert_eq!(resp.status(), 403, "wrong key");
    // Its fonts and ES modules carry no key but a browser-set destination
    // that executes or renders the file without exposing its bytes.
    for dest in ["font", "script"] {
        let resp = router.clone().oneshot(fetch("/1Target/data.json", dest)).await.unwrap();
        assert_ne!(resp.status(), 403, "{dest} passes");
        assert_eq!(resp.headers()["access-control-allow-origin"], "null");
    }
    // A keyless CORS read of any other kind, and any node page, is refused.
    for (uri, dest) in [("/1Target/data.json", "iframe"), ("/Backup", "empty"), ("/Config", "script")] {
        let resp = router.clone().oneshot(fetch(uri, dest)).await.unwrap();
        assert_eq!(resp.status(), 403, "{uri} {dest}");
    }

    // The key reads files, never the wrapper document (which carries the
    // xite's secret keys): directory routes stay refused and ungranted.
    for uri in [keyed("/1Target/", &target_key), keyed("/1Target", &target_key), keyed("/1Target/sub/", &target_key)] {
        let resp = router.clone().oneshot(fetch(&uri, "empty")).await.unwrap();
        assert_eq!(resp.status(), 403, "{uri}");
        assert!(resp.headers().get("access-control-allow-origin").is_none(), "{uri}");
    }

    // Another xite's key identifies ITS page: a cross-xite read needs the
    // Cors permission, exactly as a referer-identified one does.
    let resp = router.clone().oneshot(fetch(&keyed("/1Target/data.json", &source_key), "empty")).await.unwrap();
    assert_eq!(resp.status(), 403, "cross-xite keyed read blocked");
    state.add_permission("1Source", "Cors:1Target").await;
    let resp = router.clone().oneshot(fetch(&keyed("/1Target/data.json", &source_key), "empty")).await.unwrap();
    assert_ne!(resp.status(), 403, "Cors permission unlocks the keyed read");
    assert_eq!(resp.headers()["access-control-allow-origin"], "null");

    // With the gate switched off (a LAN bind) the files are served to anyone,
    // but only an authorised null-origin read is marked readable: the page
    // still works, a foreign opaque page still cannot read the bytes.
    state.config_set("ui_check_cors", json!(false)).await;
    let resp = router.clone().oneshot(fetch(&keyed("/1Target/data.json", &target_key), "empty")).await.unwrap();
    assert_eq!(resp.headers()["access-control-allow-origin"], "null");
    let resp = router.clone().oneshot(fetch("/1Target/data.json", "empty")).await.unwrap();
    assert_ne!(resp.status(), 403);
    assert!(resp.headers().get("access-control-allow-origin").is_none());
}
