//! A plain BitTorrent announce must obey the node's
//! configured route policy. In Tor-always mode (`route_all_via_overlay`) it
//! must not resolve or dial a tracker directly, whatever the live Tor status
//! says: the `bt_trackers` loop calls `announce_bittorrent` with no other gate.
//!
//! This file flips a process-wide flag, so it is its own test target.
#![cfg(feature = "bittorrent")]

use std::time::Duration;
use tokio::io::AsyncReadExt;

const XITE: &str = "epix1th0pdva7du8y3uw0l8zxe42dctc4v36j9sfqv6";

#[tokio::test]
async fn bt_announce_sends_nothing_when_overlay_only() {
    epix_core::set_route_all_via_overlay(true);

    // Local stand-ins for a public UDP (BEP 15) and HTTP tracker.
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_url = format!("udp://{}/announce", udp.local_addr().unwrap());
    let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_url = format!("http://{}/announce", http.local_addr().unwrap());

    let udp_task = tokio::spawn({
        let url = udp_url.clone();
        async move { epix_discovery::announce_bittorrent(&url, XITE, 26552).await }
    });
    let http_task = tokio::spawn({
        let url = http_url.clone();
        async move { epix_discovery::announce_bittorrent(&url, XITE, 26552).await }
    });

    let mut buf = [0u8; 128];
    let datagram = tokio::time::timeout(Duration::from_secs(3), udp.recv_from(&mut buf)).await;
    let mut leaked = Vec::new();
    if let Ok(Ok((n, from))) = datagram {
        leaked.push(format!(
            "UDP tracker got {n} bytes from {from}: {}",
            buf[..n].iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
    }
    let conn = tokio::time::timeout(Duration::from_secs(3), http.accept()).await;
    if let Ok(Ok((mut sock, from))) = conn {
        let mut req = vec![0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(3), sock.read(&mut req))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(0);
        let line = String::from_utf8_lossy(&req[..n]);
        leaked.push(format!(
            "HTTP tracker got a connection from {from}: {}",
            line.lines().next().unwrap_or("")
        ));
    }
    for l in &leaked {
        eprintln!("leak: {l}");
    }
    udp_task.abort();
    http_task.abort();
    assert!(
        leaked.is_empty(),
        "route_all_via_overlay is set, yet a plain BitTorrent announce reached the tracker directly"
    );
}
