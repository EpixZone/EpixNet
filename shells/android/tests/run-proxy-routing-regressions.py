#!/usr/bin/env python3
"""Execute the production Gecko proxy preferences with a recording controller.

Set KOTLINC and JAVA_HOME. The host-filter double follows Gecko 155's
LoadHostFilters/CanUseProxy domain rules, including leading-dot suffixes:
https://github.com/mozilla-firefox/firefox/blob/FIREFOX_155_0_RELEASE/netwerk/base/nsProtocolProxyService.cpp
Actual Gecko routing is also checked in the Android emulator.
"""
import argparse
import os
import pathlib
import re
import subprocess
import tempfile


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--android-root", type=pathlib.Path,
                    default=pathlib.Path(__file__).resolve().parents[1])
root = parser.parse_args().android_root
source = (root / "app/src/main/java/zone/epix/app/MainActivity.kt").read_text()
methods = re.findall(r"^    private suspend fun verifyBrowserRouting\(on: Boolean\): Boolean \{.*?^    }",
                     source, re.MULTILINE | re.DOTALL)
assert len(methods) == 1, "Expected one production proxy configuration method"


kotlin = r'''
package zone.epix.app

object GeckoPreferenceController {
    const val PREF_BRANCH_USER = 1
    val values = mutableMapOf<String, Any>()
    class SetGeckoPreference<T>(val name: String, val value: T, val branch: Int) {
        companion object {
            fun setBoolPref(name: String, value: Boolean, branch: Int) = SetGeckoPreference(name, value, branch)
            fun setIntPref(name: String, value: Int, branch: Int) = SetGeckoPreference(name, value, branch)
            fun setStringPref(name: String, value: String, branch: Int) = SetGeckoPreference(name, value, branch)
        }
    }
    class Result<T>(private val value: T) { suspend fun await(): T = value }
    class ReadPreference(val pref: String, val value: Any?)
    var failedWrite: String? = null
    var staleProxy = false
    fun getGeckoPrefs(names: List<String>) = Result(names.map { name ->
        ReadPreference(name, if (staleProxy && name == "network.proxy.type") 0 else values[name])
    })
    fun setGeckoPrefs(prefs: List<SetGeckoPreference<*>>): Result<Map<String, Boolean>> {
        check(prefs.last().name == "network.proxy.type")
        for (pref in prefs) {
            check(pref.branch == PREF_BRANCH_USER)
            if (pref.name != failedWrite) values[pref.name] = checkNotNull(pref.value)
        }
        return Result(prefs.associate { it.name to (it.name != failedWrite) })
    }
}
class Shell {
    var nativeSocksPort: Int? = 55333
    PRODUCTION_METHOD
}

// Independent model of Gecko 155's domain filters. A leading dot must not
// match the apex or a lookalike suffix. The existing IP entry is exact.
fun bypasses(host: String): Boolean {
    val filters = GeckoPreferenceController.values["network.proxy.no_proxies_on"] as String
    return filters.split(',').any {
        val filter = it.trim().removePrefix("*")
        when {
            filter == "127.0.0.1" -> host == filter
            filter.startsWith('.') -> host.endsWith(filter, ignoreCase = true)
            else -> host.equals(filter, ignoreCase = true) ||
                host.endsWith(".$filter", ignoreCase = true)
        }
    }
}

suspend fun main() {
    var checks = 0
    var failures = 0
    fun verify(value: Boolean, description: String) {
        checks++
        if (!value) { failures++; println("FAIL: $description") }
    }
    val shell = Shell()
    // Exercise first startup and a later switch back from direct browsing.
    repeat(2) {
        // Old installations and a conflicting extension can leave stale values.
        GeckoPreferenceController.values.apply {
            put("network.proxy.http", "stale.invalid")
            put("network.proxy.ssl", "stale.invalid")
            put("network.proxy.no_proxies_on", ".epix.zone, example.org")
            put("network.proxy.socks5_remote_dns", false)
        }
        verify(shell.verifyBrowserRouting(true), "Effective Tor route is confirmed")
        val prefs = GeckoPreferenceController.values
        verify(prefs["network.proxy.type"] == 1, "Tor browsing uses manual proxy")
        verify(prefs["network.proxy.socks"] == "127.0.0.1", "SOCKS stays on loopback")
        verify(prefs["network.proxy.socks_port"] == shell.nativeSocksPort, "Uses the actual native-owned SOCKS port")
        verify(prefs["network.proxy.socks_version"] == 5, "SOCKS5 stays enabled")
        for (key in listOf("network.proxy.socks_remote_dns", "network.proxy.socks5_remote_dns",
                           "network.dns.disablePrefetch", "network.dns.disablePrefetchFromHTTPS",
                           "network.dns.blockDotOnion", "media.peerconnection.ice.proxy_only",
                           "media.peerconnection.ice.no_host")) {
            verify(prefs[key] == true, "$key is enabled")
        }
        for (key in listOf("network.http.http3.enable", "network.webtransport.enabled",
                           "media.peerconnection.enabled", "network.prefetch-next",
                           "network.captive-portal-service.enabled", "network.connectivity-service.enabled")) {
            verify(prefs[key] == false, "$key is disabled")
        }
        for (key in listOf("network.proxy.http", "network.proxy.ssl")) {
            verify(prefs[key] == "" && prefs["${key}_port"] == 0, "Clear stale $key overrides")
        }
        verify(prefs["network.dns.blockDotOnion"] == true, "Never resolve onion names locally")
        verify(prefs["network.trr.mode"] == 5, "Avoid independent DNS over HTTPS")
        verify(prefs["network.http.speculative-parallel-limit"] == 0, "Avoid speculative sockets")
        verify(prefs["network.proxy.no_proxies_on"] == "localhost, 127.0.0.1", "Only loopback may bypass Tor")
        verify(prefs["network.proxy.failover_direct"] == false, "Unavailable Tor must not fall back to direct networking")
        verify(prefs["network.proxy.allow_bypass"] == false, "Gecko services must not retry without the proxy")
        verify(prefs["network.proxy.allow_hijacking_localhost"] == false, "Loopback cannot be hijacked")
        for (host in listOf("localhost", "127.0.0.1")) {
            verify(bypasses(host), "$host keeps its dedicated direct route")
        }
        for (host in listOf("api.epix.zone", "rpc.epix.zone", "evmrpc.epix.zone",
                            "explorer.epix.zone", "nested.rpc.epix.zone", "API.EPIX.ZONE",
                            "example.org", "example.com", "epix.zone", "notepix.zone", "epix.zone.evil.test",
                            "api.epix.zone.evil.test", "evil-epix.zone", "evmrpc.epixzone",
                            "api.epix-zone", "onion.onion", "example.i2p", "192.0.2.1")) {
            verify(!bypasses(host), "$host does not bypass Tor")
        }
        verify(shell.verifyBrowserRouting(false), "Effective direct route is confirmed")
        verify(prefs["network.proxy.type"] == 0, "User can still select direct browsing")
        verify(prefs["network.dns.blockDotOnion"] == true, "Direct mode still blocks local onion DNS")
    }
    shell.nativeSocksPort = null
    GeckoPreferenceController.failedWrite = "network.proxy.socks5_remote_dns"
    verify(!shell.verifyBrowserRouting(true), "Gecko rejecting a pref cannot report Tor as active")
    GeckoPreferenceController.failedWrite = null
    GeckoPreferenceController.staleProxy = true
    verify(!shell.verifyBrowserRouting(true), "A stale effective direct route fails verification")
    GeckoPreferenceController.staleProxy = false
    verify(shell.verifyBrowserRouting(true), "Preboot route verified")
    val fallback = GeckoPreferenceController.values["network.proxy.socks_port"] as Int
    verify(fallback == UnavailableTorProxy.port && fallback in 1..65535, "Missing native endpoint keeps the owned refusal listener")
    java.net.Socket("127.0.0.1", fallback).use {
        it.soTimeout = 2000
        verify(it.getInputStream().read() == -1, "Preboot proxy rejects connections")
    }
    verify(runCatching { java.net.ServerSocket(fallback, 1, java.net.InetAddress.getByName("127.0.0.1")).close() }.isFailure,
        "Fallback listener remains owned after selecting it")
    shell.nativeSocksPort = 55334
    verify(shell.verifyBrowserRouting(true), "Boot route verified")
    verify(GeckoPreferenceController.values["network.proxy.socks_port"] == 55334, "Boot installs the new native endpoint")
    println("$failures Android proxy regression failure(s), $checks checks")
    check(failures == 0)
}
'''.replace(
    "PRODUCTION_METHOD", methods[0].replace("private suspend fun", "suspend fun", 1))

with tempfile.TemporaryDirectory(prefix="epix-android-proxy-tests-") as directory:
    temporary = pathlib.Path(directory)
    production = temporary / "ProxyRegressions.kt"
    production.write_text(kotlin)
    jar = temporary / "tests.jar"
    subprocess.run([os.environ["KOTLINC"], str(production),
                    str(root / "app/src/main/java/zone/epix/app/BrowserRouting.kt"),
                    str(root / "app/src/main/java/zone/epix/app/UnavailableTorProxy.kt"), "-no-reflect",
                    "-include-runtime", "-d", str(jar)], check=True, timeout=90)
    subprocess.run([str(pathlib.Path(os.environ["JAVA_HOME"]) / "bin/java"),
                    "-jar", str(jar)], check=True, timeout=20)
