// The launch PAC is always private. Only this browser-wide filter can
// opt a public request out of SOCKS. It runs for extension channels too.
export function routeKind(host) {
  const name = host.toLowerCase().replace(/\.$/, "");
  if (name === "localhost" || name.endsWith(".localhost") ||
      name === "::1" || name === "[::1]" ||
      (/^127(?:\.\d{1,3}){3}$/.test(name) && name.split(".").every(n => Number(n) <= 255))) {
    return "loopback";
  }
  if (name.endsWith(".epix") || /^epix1[^.]*$/.test(name) || name.endsWith(".i2p")) {
    return "overlay";
  }
  return name.endsWith(".onion") ? "onion" : "public";
}

async function directRequested() {
  try {
    const root = Services.dirsvc.get("ProfD", Ci.nsIFile).parent;
    root.append("browser-settings.json");
    const settings = await IOUtils.readJSON(root.path);
    return settings?.tor_clearnet === false;
  } catch {
    // The native host creates this file only when a preference is saved.
    return false;
  }
}

export function configureBrowserRouting() {
  const service = Cc["@mozilla.org/network/protocol-proxy-service;1"]
    .getService(Ci.nsIProtocolProxyService);
  const filter = {
    QueryInterface: ChromeUtils.generateQI(["nsIProtocolProxyChannelFilter"]),
    async applyFilter(channel, initial, callback) {
      let result = initial;
      try {
        const uri = channel.URI;
        if (!uri || !["http", "https", "ws", "wss"].includes(uri.scheme)) return;
        const kind = routeKind(uri.asciiHost);
        if (kind === "loopback") {
          result = null;
        } else if (kind === "overlay") {
          // The PAC chooses the local Xite or I2P proxy. Never resolve these
          // names externally if the PAC hasn't loaded or a proxy has failed.
          if (initial?.type !== "http" || initial.host !== "127.0.0.1" || initial.failoverProxy) {
            throw new Error("Local overlay proxy unavailable");
          }
        } else if (kind === "public" && await directRequested()) {
          result = null;
        } else {
          const port = Services.prefs.getIntPref("epix.routing.socks_port");
          if (!Number.isInteger(port) || port <= 0 || port > 65535) {
            throw new Error("Missing node SOCKS port");
          }
          result = service.newProxyInfo(
            "socks", "127.0.0.1", port, "", "",
            Ci.nsIProxyInfo.TRANSPARENT_PROXY_RESOLVES_HOST, 10, null
          );
          if (!result) throw new Error("Could not select Tor proxy");
        }
      } catch {
        channel.cancel(Cr.NS_ERROR_ABORT);
      } finally {
        callback.onProxyFilterResult(result);
      }
    },
  };
  service.registerChannelFilter(filter, 0x7fffffff);
}
