use super::*;
use std::net::IpAddr;
use std::sync::{Mutex, Weak};
use StartupNetworkPolicy::*;

#[derive(Default)]
struct Exit {
    lookups: Mutex<Vec<String>>,
    dials: Mutex<Vec<PeerAddr>>,
    replace_during_lookup: Weak<AppState>,
}

#[async_trait::async_trait]
impl Transport for Exit {
    fn scheme(&self) -> &'static str {
        "tor"
    }

    async fn resolve_host(&self, host: &str) -> epix_core::Result<Vec<IpAddr>> {
        self.lookups.lock().unwrap().push(host.to_owned());
        if let Some(state) = self.replace_during_lookup.upgrade() {
            state
                .set_tor_exit_transport(Some(Arc::new(Self::default())))
                .await;
        }
        Ok(vec![
            "127.0.0.1".parse().unwrap(),
            "1.1.1.1".parse().unwrap(),
        ])
    }

    async fn dial(&self, peer: &PeerAddr) -> epix_core::Result<PeerStream> {
        self.dials.lock().unwrap().push(peer.clone());
        Ok(Box::pin(tokio::io::duplex(64).0))
    }
}

#[tokio::test]
async fn both_tor_modes_pin_public_answers_and_use_the_exit_for_dns() {
    for (policy, phase) in [(TorEnabled, "OK"), (TorAlways, "Always")] {
        let state = AppState::new("proxy-test");
        let exit = Arc::new(Exit::default());
        state.set_tor_exit_transport(Some(exit.clone())).await;
        state.set_tor_status(true, phase).await;
        let host = Target::Host("www.example.org".into());
        assert!(connect(&state, policy, host, 443).await.is_ok());
        let v6 = "2606:4700:4700::1111".parse().unwrap();
        assert!(connect(&state, policy, Target::Addresses(vec![v6]), 80)
            .await
            .is_ok());
        assert_eq!(*exit.lookups.lock().unwrap(), ["www.example.org"]);
        assert_eq!(
            *exit.dials.lock().unwrap(),
            [
                PeerAddr::Ip("1.1.1.1:443".parse().unwrap()),
                PeerAddr::Ip(SocketAddr::new(v6, 80)),
            ]
        );
    }
}

#[tokio::test]
async fn offline_and_unready_routes_never_fall_back_to_direct() {
    let state = AppState::new("proxy-test");
    state.set_tor_status(true, "Always").await;
    assert!(!available(&state, TorAlways).await);
    state
        .set_tor_exit_transport(Some(Arc::new(Exit::default())))
        .await;
    assert!(!available(&state, Offline).await);
    assert!(!available(&state, TorDisabled).await);
    state.set_offline_by_policy(true);
    assert!(!available(&state, TorAlways).await);
    state.set_offline_by_policy(false);
    for phase in ["Bootstrapping", "Failed", "Recovering", "Disabled"] {
        state.set_tor_status(false, phase).await;
        assert!(!available(&state, TorEnabled).await);
        assert!(!available(&state, TorAlways).await);
    }
    state.config_set("offline", serde_json::json!("true")).await;
    assert!(!available(&state, TorDisabled).await);
}

#[tokio::test]
async fn an_exit_replaced_during_dns_cannot_dial_its_answer() {
    let state = AppState::new("proxy-test");
    let exit = Arc::new(Exit {
        replace_during_lookup: Arc::downgrade(&state),
        ..Exit::default()
    });
    state.set_tor_exit_transport(Some(exit.clone())).await;
    state.set_tor_status(true, "Always").await;
    let result = connect(
        &state,
        TorAlways,
        Target::Host("www.example.org".into()),
        443,
    )
    .await;
    assert_eq!(result.err(), Some(UNAVAILABLE));
    assert!(exit.dials.lock().unwrap().is_empty());
}

#[tokio::test]
async fn special_use_records_and_non_web_ports_never_reach_the_transport() {
    let state = AppState::new("proxy-test");
    let exit = Arc::new(Exit::default());
    state.set_tor_exit_transport(Some(exit.clone())).await;
    state.set_tor_status(true, "OK").await;
    let addresses = [
        "0.0.0.0",
        "127.0.0.1",
        "10.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "192.0.2.1",
        "224.0.0.1",
        "::1",
        "fc00::1",
        "::ffff:10.0.0.1",
        "2002:7f00:1::",
        "2001:db8::1",
    ];
    let target = Target::Addresses(addresses.map(|address| address.parse().unwrap()).to_vec());
    assert!(connect(&state, TorEnabled, target, 80).await.is_err());
    let public = Target::Addresses(vec!["1.1.1.1".parse().unwrap()]);
    assert!(connect(&state, TorEnabled, public, 22).await.is_err());
    assert!(exit.dials.lock().unwrap().is_empty());
}
