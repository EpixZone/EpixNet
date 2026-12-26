package zone.epix.app

/** Both Gecko startup and live changes must apply the same policy to pages and extensions. */
internal object BrowserRouting {
    fun preferences(socksPort: Int, routeTor: Boolean): Map<String, Any> {
        require(socksPort in 1..65535)
        return linkedMapOf(
            // Keep the local node and Xite frames usable during Tor bootstrap.
            "network.proxy.allow_hijacking_localhost" to false,
            "network.proxy.no_proxies_on" to "localhost, 127.0.0.1",
            "network.proxy.failover_direct" to false,
            // Gecko service requests may otherwise retry directly after a proxy failure.
            "network.proxy.allow_bypass" to false,
            // A persisted HTTP or HTTPS proxy would take precedence over SOCKS.
            "network.proxy.http" to "",
            "network.proxy.http_port" to 0,
            "network.proxy.ssl" to "",
            "network.proxy.ssl_port" to 0,
            "network.proxy.socks" to "127.0.0.1",
            "network.proxy.socks_port" to socksPort,
            "network.proxy.socks_version" to 5,
            "network.proxy.socks_remote_dns" to true,
            "network.proxy.socks5_remote_dns" to true,
            "network.dns.blockDotOnion" to true,
            // Avoid speculative connections and independent DNS or reachability probes.
            "network.trr.mode" to 5,
            "network.dns.disablePrefetch" to true,
            "network.dns.disablePrefetchFromHTTPS" to true,
            "network.prefetch-next" to false,
            "network.http.speculative-parallel-limit" to 0,
            "network.captive-portal-service.enabled" to false,
            "network.connectivity-service.enabled" to false,
            // Tor carries TCP. Avoid UDP transports and ICE address disclosure across
            // route changes. Wallet camera capture uses getUserMedia independently.
            "network.http.http3.enable" to false,
            "network.webtransport.enabled" to false,
            "media.peerconnection.enabled" to false,
            "media.peerconnection.ice.proxy_only" to true,
            "media.peerconnection.ice.no_host" to true,
            "network.proxy.type" to if (routeTor) 1 else 0,
        )
    }

    fun startupPrefs(socksPort: Int, routeTor: Boolean): String = buildString {
        for ((name, value) in preferences(socksPort, routeTor)) {
            append("  ").append(name).append(": ")
            if (value is String) append("'").append(value).append("'") else append(value)
            append('\n')
        }
    }
}
