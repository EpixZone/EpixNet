//! One echo to a public unicast destination, or one authenticated EDX
//! challenge. The guest cannot supply packet bytes, ports or socket options.
use super::Session;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

impl Session {
    pub(super) async fn ping(&self, host: &str) -> Result<Duration, String> {
        if !self.network_enabled() {
            return Err("ping not approved".into());
        }
        // Burst of eight, then refill one request per second.
        {
            let now = Instant::now();
            let mut rate = self.rate.lock().unwrap();
            let start = rate.unwrap_or(now).max(now);
            if start.duration_since(now) >= Duration::from_secs(8) {
                return Err("ping rate limit, try again shortly".into());
            }
            *rate = Some(start + Duration::from_secs(1));
        }
        let app = self.app.upgrade().ok_or("node unavailable")?;
        if app.offline_by_policy() {
            return Err("node is offline".into());
        }
        let host = host.to_ascii_lowercase();
        if host.starts_with("epix1") && !host.contains('.') {
            return app.ping_evx_host(&host).await;
        }
        if !app.dialable_networks().await.clearnet
            || !matches!(epix_chain::node_https_proxy(), Ok(None))
        {
            return Err("direct ping disabled by node routing policy".into());
        }
        let ip = if let Ok(ip) = host.parse::<IpAddr>() {
            // Exact loopback literals let a user check ICMP without DNS.
            if !public(ip)
                && ip != std::net::Ipv4Addr::LOCALHOST
                && ip != std::net::Ipv6Addr::LOCALHOST
            {
                return Err("expected a public host".into());
            }
            ip
        } else {
            if !dns_name(&host) {
                return Err("use a public DNS name, IP or epix1 address".into());
            }
            tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|_| "DNS lookup failed")?
                .map(|a| a.ip())
                .filter(|ip| public(*ip))
                .min_by_key(|ip| ip.is_ipv6())
                .ok_or("no public address")?
        };
        if !self.network_enabled() || !matches!(epix_chain::node_https_proxy(), Ok(None)) {
            return Err("ping cancelled".into());
        }
        echo(ip).await
    }
}

fn dns_name(host: &str) -> bool {
    host.contains('.')
        && ![
            ".epix",
            ".onion",
            ".i2p",
            ".local",
            ".localhost",
            ".internal",
        ]
        .iter()
        .any(|suffix| host.ends_with(suffix))
        && host.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            a > 0
                && a < 224
                && !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_documentation()
                && !matches!(
                    (a, b, c),
                    (100, 64..=127, _) | (192, 0, 0) | (192, 88, 99) | (198, 18..=19, _)
                )
        }
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            (0x2000..=0x3fff).contains(&a)
                && a != 0x2002
                && !matches!((a, b), (0x2001, 0..=0x1ff | 0xdb8) | (0x3fff, 0..=0xfff))
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_excludes_special_addresses_and_overlay_names() {
        for ip in [
            "127.0.0.1",
            "::1",
            "100.64.0.1",
            "10.0.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "fc00::1",
            "::ffff:10.0.0.1",
            "2002:7f00:1::",
        ] {
            assert!(!public(ip.parse().unwrap()), "{ip}");
        }
        for host in [
            "localhost",
            "x.onion",
            "x.i2p",
            "x.epix",
            "x.local",
            "x.onion.",
            "host:80",
            "bad..host",
        ] {
            assert!(!dns_name(host), "{host}");
        }
        assert!(dns_name("example.org"));
        assert!(public("1.1.1.1".parse().unwrap()));
        assert!(public("2606:4700:4700::1111".parse().unwrap()));
    }
}
