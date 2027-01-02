//! Resolve and dial a public web destination on the same live route.

use super::records::Target;
use crate::StartupNetworkPolicy;
use epix_core::{peer::is_public_ip, PeerAddr};
use epix_transport::{PeerStream, TcpTransport, Transport};
use epix_ui::AppState;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::time::{timeout, Duration};

const UNAVAILABLE: &str = "Web route unavailable";

enum Route {
    Direct,
    Tor(Arc<dyn Transport>),
}

impl Route {
    fn transport(&self) -> &dyn Transport {
        match self {
            Self::Direct => &TcpTransport,
            Self::Tor(exit) => exit.as_ref(),
        }
    }

    // A fresh Tor generation must do its own DNS lookup.
    async fn check(
        &self,
        state: &AppState,
        policy: StartupNetworkPolicy,
    ) -> Result<(), &'static str> {
        match (self, route(state, policy).await?) {
            (Self::Direct, Self::Direct) => Ok(()),
            (Self::Tor(old), Self::Tor(new)) if Arc::ptr_eq(old, &new) => Ok(()),
            _ => Err(UNAVAILABLE),
        }
    }
}

async fn route(state: &AppState, policy: StartupNetworkPolicy) -> Result<Route, &'static str> {
    use StartupNetworkPolicy::*;
    if policy == Offline || state.offline_by_policy() || state.config_bool("offline", false).await {
        return Err(UNAVAILABLE);
    }
    // Only an explicit opt-out at launch allows direct DNS or TCP. The SOCKS
    // port stays reserved through bootstrap, outages and disabled mode.
    let (up, phase) = state.tor_status().await;
    match (policy, up, phase.as_str()) {
        (TorDisabled, false, "Disabled")
            if !epix_core::route_all_via_overlay()
                && matches!(epix_chain::node_https_proxy(), Ok(None)) =>
        {
            Ok(Route::Direct)
        }
        (TorAlways, true, "Always") | (TorEnabled, true, "OK") => state
            .tor_exit_transport()
            .await
            .map(Route::Tor)
            .ok_or(UNAVAILABLE),
        _ => Err(UNAVAILABLE),
    }
}

pub(super) async fn available(state: &AppState, policy: StartupNetworkPolicy) -> bool {
    route(state, policy).await.is_ok()
}

pub(super) async fn connect(
    state: &AppState,
    policy: StartupNetworkPolicy,
    target: Target,
    port: u16,
) -> Result<PeerStream, &'static str> {
    if !matches!(port, 80 | 443) {
        return Err("Expected a web port");
    }
    let route = route(state, policy).await?;
    let addresses = match target {
        Target::Xite => return Err("Expected a web target"),
        Target::Addresses(addresses) => addresses,
        Target::Host(host) => route
            .transport()
            .resolve_host(&host)
            .await
            .map_err(|_| "DNS lookup failed")?,
    };
    // Never hand the name to a second resolver. Pin the actual checked IP
    // while preserving the original .epix host for HTTP and TLS.
    let mut error = "No public IP address";
    for ip in addresses.into_iter().filter(|ip| is_public_ip(*ip)).take(8) {
        route.check(state, policy).await?;
        let peer = PeerAddr::Ip(SocketAddr::new(ip, port));
        // Leave time for another address family if the first route stalls.
        if let Ok(Ok(stream)) =
            timeout(Duration::from_secs(20), route.transport().dial(&peer)).await
        {
            route.check(state, policy).await?;
            return Ok(stream);
        }
        error = "Could not connect to the web server";
    }
    Err(error)
}

#[cfg(test)]
mod tests;
