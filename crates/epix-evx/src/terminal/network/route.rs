use super::Session;
use evx_api::{network::dns_name, Capability};
use std::net::IpAddr;

impl Session {
    pub(super) async fn direct(&self, cap: Capability) -> Result<(), String> {
        let app = self.app.upgrade().ok_or("node unavailable")?;
        if !app.dialable_networks().await.clearnet
            || app.offline_by_policy()
            || !matches!(epix_chain::node_https_proxy(), Ok(None))
            || !self.authorized(cap)
        {
            return Err("direct networking disabled by node policy".into());
        }
        Ok(())
    }

    // Resolve once, then connect only to this exact numeric address. The
    // trailing dot prevents the system DNS search list expanding a name.
    pub(in crate::terminal) async fn resolve_public(
        &self,
        cap: Capability,
        host: &str,
    ) -> Result<IpAddr, String> {
        self.direct(cap).await?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            let ping_loopback =
                cap == Capability::NetworkPing && matches!(host, "127.0.0.1" | "::1");
            return (public(ip) || ping_loopback)
                .then_some(ip)
                .ok_or_else(|| "expected a public host".into());
        }
        if !dns_name(host) {
            return Err("use a public DNS name or IP".into());
        }
        let ip = tokio::net::lookup_host((format!("{host}.").as_str(), 0))
            .await
            .map_err(|_| "DNS lookup failed")?
            .map(|a| a.ip())
            .filter(|ip| public(*ip))
            .min_by_key(|ip| ip.is_ipv6())
            .ok_or("no public address")?;
        self.direct(cap).await?;
        Ok(ip)
    }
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
