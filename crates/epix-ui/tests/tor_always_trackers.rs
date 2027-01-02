//! In Tor-always mode a plain BitTorrent tracker must stay
//! gated for the whole run, not only while the live Tor status reads "Always".
//!
//! The node sets `epix_core::set_route_all_via_overlay(true)` once at boot when
//! the configured Tor mode is `always`. When Tor degrades, the runtime moves the
//! live status to "Recovering", "Bootstrapping" or "Failed" and wakes the
//! announce loop. BitTorrent announces do their own UDP/HTTP networking from
//! the real IP, so they must not become usable in those states.
//!
//! This file flips a process-wide flag, so it is its own test target and every
//! test in it runs with the flag set.

use epix_ui::AppState;
use epix_xite::Tracker;

#[tokio::test]
async fn private_trackers_follow_their_own_route_during_startup_and_recovery() {
    use epix_core::PeerAddr;
    use std::sync::Arc;

    epix_core::set_route_all_via_overlay(true);
    let state = AppState::new("private");
    // Track eligibility without actually dialing any address.
    state.set_transport(Arc::new(epix_transport::TcpTransport)).await;
    state.set_i2p_transport(Arc::new(epix_transport::TcpTransport)).await;
    let ip = Tracker::Epix(PeerAddr::parse("203.0.113.20:26552").unwrap());
    let i2p = Tracker::Epix(PeerAddr::parse(
        "shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p:26552",
    ).unwrap());
    let trackers = [ip.clone(), i2p.clone()];
    state.set_i2p_status(serde_json::json!({"mode":"embedded","phase":"Ready"})).await;
    for phase in ["Bootstrapping", "Recovering", "Failed"] {
        state.set_tor_status(false, phase).await;
        assert_eq!(state.all_trackers(&trackers).await, vec![i2p.clone()]);
        assert!(state.self_advert().await.want_i2p);
        assert!(!state.self_advert().await.want_clearnet);
        let status = state.network_status().await;
        assert_eq!(status["private_mode"], true);
        assert_eq!(status["clearnet"]["enabled"], false);
        assert!(state.stats_html().await.contains("IP via Tor"));
    }
    state.set_tor_status(true, "Always").await;
    assert_eq!(state.all_trackers(&trackers).await, trackers);
    let stats = state.stats_html().await;
    assert!(stats.contains("Tor: Ready"));
    assert!(stats.contains("status: <b>Ready</b>"));
    state.set_i2p_status(serde_json::json!({"mode":"embedded","phase":"Failed"})).await;
    assert_eq!(state.all_trackers(&trackers).await, vec![ip]);
    state.set_tor_status(false, "Failed").await;
    assert!(state.all_trackers(&trackers).await.is_empty());
}

#[tokio::test]
async fn bt_trackers_stay_gated_while_tor_always_is_degraded() {
    epix_core::set_route_all_via_overlay(true);
    let state = AppState::new("hardening");
    state.set_fileserver_port(26552).await;
    state.set_clearnet_listener(Some("127.0.0.1:26552".parse().unwrap())).await;
    state.config_set("ip_external", serde_json::json!("192.0.2.33")).await;
    let bootstrap = vec![
        Tracker::parse("udp://127.0.0.1:9/announce").unwrap(),
        Tracker::parse("http://127.0.0.1:9/announce").unwrap(),
    ];
    for status in ["Recovering", "Bootstrapping", "Failed", "Disabled"] {
        state.set_tor_status(false, status).await;
        assert!(!state.dialable_networks().await.clearnet);
        assert!(!state.self_advert().await.want_clearnet);
        assert!(!state.self_advert().await.advertise_ipv4);
        let info = state.server_info().await;
        assert_eq!(info["fileserver_ip"], "127.0.0.1");
        assert_eq!(info["ip_external"], false);
        let network = &info["network_status"];
        assert_eq!(network["tor"]["always"], true);
        assert_eq!(network["clearnet"]["enabled"], false);
        assert!(network["clearnet"]["ip"].is_null());
        let usable = state.all_trackers(&bootstrap).await;
        let leaking: Vec<String> = usable
            .iter()
            .filter(|t| matches!(t, Tracker::Bt(_)))
            .map(|t| t.to_string())
            .collect();
        assert!(
            leaking.is_empty(),
            "Tor-always node, live Tor status {status:?}: plain BitTorrent trackers \
             handed to the announce pass (they dial from the real IP): {leaking:?}"
        );
    }
    state.set_tor_status(true, "Always").await;
    assert!(state.dialable_networks().await.clearnet, "Tor can now route IP peers");
    assert_eq!(state.network_status().await["clearnet"]["enabled"], false);
}
