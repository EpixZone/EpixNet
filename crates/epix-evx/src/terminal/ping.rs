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
    // A kernel ping datagram socket, never SOCK_RAW. Darwin requires
    // the caller to checksum ICMPv4 and includes the IPv4 header on receive.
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
    #[cfg(target_vendor = "apple")]
    if ip.is_ipv4() {
        let checksum = echo_checksum(&packet);
        packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    }
    let started = Instant::now();
    socket.send(&packet).await.map_err(|_| "ICMP send failed")?;
    let mut buf = [0; 128];
    let n = socket
        .recv(&mut buf)
        .await
        .map_err(|_| "host unreachable")?;
    let response = &buf[..n];
    #[cfg(target_vendor = "apple")]
    let response = if ip.is_ipv4() {
        darwin_echo(response).ok_or("invalid ICMPv4 response")?
    } else {
        response
    };
    if response.len() != packet.len()
        || response[0] != reply
        || response[1] != 0
        || response[6..] != packet[6..]
    {
        return Err("unexpected echo response".into());
    }
    Ok(started.elapsed())
}

// EVX always sends an even-length echo with an 18-byte random challenge.
#[cfg(any(target_vendor = "apple", test))]
fn echo_checksum(packet: &[u8; 24]) -> u16 {
    let mut sum = packet
        .chunks_exact(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum::<u32>();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(any(target_vendor = "apple", test))]
fn darwin_echo(datagram: &[u8]) -> Option<&[u8]> {
    let first = *datagram.first()?;
    let offset = usize::from(first & 0x0f) * 4;
    if first >> 4 != 4 || offset < 20 || *datagram.get(9)? != 1 {
        return None;
    }
    let packet: &[u8; 24] = datagram.get(offset..)?.try_into().ok()?;
    (echo_checksum(packet) == 0).then_some(packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn darwin_checks_ipv4_header_length_and_echo_checksum() {
        let mut datagram = [0u8; 48];
        datagram[0] = 0x46; // IPv4 with four bytes of options.
        datagram[9] = 1;
        datagram[26..30].copy_from_slice(&[0xed, 0xcb, 0x12, 0x34]);
        assert_eq!(darwin_echo(&datagram), Some(&datagram[24..]));
        assert!(darwin_echo(&datagram[..47]).is_none());
        datagram[0] = 0x44;
        assert!(darwin_echo(&datagram).is_none());
        datagram[0] = 0x46;
        datagram[47] ^= 1;
        assert!(darwin_echo(&datagram).is_none());
    }
}
