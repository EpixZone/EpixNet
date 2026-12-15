//! One echo to a public unicast destination, or one authenticated EDX
//! challenge. The guest cannot supply packet bytes, ports or socket options.
use super::Session;
use evx_api::Capability;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

impl Session {
    pub(super) async fn ping(&self, host: &str) -> Result<Duration, String> {
        let host = host.to_ascii_lowercase();
        self.network.require(Capability::NetworkPing, &host)?;
        // Burst of eight, then refill one request per second.
        {
            let now = Instant::now();
            let mut rate = self.rate.lock().unwrap();
            let start = rate.unwrap_or(now).max(now);
            if start.duration_since(now) > Duration::from_secs(7) {
                return Err("ping rate limit, try again shortly".into());
            }
            *rate = Some(start + Duration::from_secs(1));
        }
        let app = self.app.upgrade().ok_or("node unavailable")?;
        if app.offline_by_policy() {
            return Err("node is offline".into());
        }
        if host.starts_with("epix1") && !host.contains('.') {
            return app.ping_evx_host(&host).await;
        }
        let ip = self.resolve_public(Capability::NetworkPing, &host).await?;
        echo(ip).await
    }
}

async fn echo(ip: IpAddr) -> Result<Duration, String> {
    let (domain, protocol, request, reply) = if ip.is_ipv4() {
        (Domain::IPV4, Protocol::ICMPV4, 8, 0)
    } else {
        (Domain::IPV6, Protocol::ICMPV6, 128, 129)
    };
    // A kernel ping datagram socket, never SOCK_RAW. The kernel assigns
    // the echo identifier and computes the checksum (including IPv6).
    let socket = Socket::new(domain, Type::DGRAM, Some(protocol))
        .map_err(|_| "ICMP ping sockets unavailable on this host")?;
    socket
        .set_nonblocking(true)
        .map_err(|_| "ICMP unavailable")?;
    let socket = tokio::net::UdpSocket::from_std(socket.into()).map_err(|_| "ICMP unavailable")?;
    socket
        .connect(SocketAddr::new(ip, 0))
        .await
        .map_err(|_| "no route to host")?;
    let mut packet = [0u8; 24];
    packet[0] = request;
    getrandom::fill(&mut packet[6..]).map_err(|_| "ping nonce unavailable")?;
    let started = Instant::now();
    socket.send(&packet).await.map_err(|_| "ICMP send failed")?;
    let mut buf = [0; 128];
    let n = socket
        .recv(&mut buf)
        .await
        .map_err(|_| "host unreachable")?;
    if n != packet.len() || buf[0] != reply || buf[1] != 0 || buf[6..n] != packet[6..] {
        return Err("unexpected echo response".into());
    }
    Ok(started.elapsed())
}
