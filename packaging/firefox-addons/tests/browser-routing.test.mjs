import assert from "node:assert/strict";
import test from "node:test";
import { configureBrowserRouting } from "../browser-routing.sys.mjs";

function browser(t) {
  let filter;
  const state = { port: 44123, settings: {} };
  const service = {
    registerChannelFilter(value, position) {
      assert.equal(position, 0x7fffffff);
      filter = value;
    },
    newProxyInfo(type, host, port, username, password, flags, timeout, failoverProxy) {
      return { type, host, port, flags, failoverProxy };
    },
  };
  const globals = {
    ChromeUtils: { generateQI() {} },
    Ci: { nsIProxyInfo: { TRANSPARENT_PROXY_RESOLVES_HOST: 1 } },
    Cr: { NS_ERROR_ABORT: "abort" },
    Cc: { "@mozilla.org/network/protocol-proxy-service;1": { getService: () => service } },
    Services: {
      dirsvc: { get(key) {
        assert.equal(key, "ProfD");
        return { parent: { path: "/node", append(name) { this.path += "/" + name; } } };
      } },
      prefs: { getIntPref(key) {
        assert.equal(key, "epix.routing.socks_port");
        return state.port;
      } },
    },
    IOUtils: { async readJSON(path) {
      assert.equal(path, "/node/browser-settings.json");
      if (state.settings instanceof Error) throw state.settings;
      return state.settings;
    } },
  };
  Object.assign(globalThis, globals);
  t.after(() => { for (const key of Object.keys(globals)) delete globalThis[key]; });
  configureBrowserRouting();
  async function route(host, scheme = "https", initial = null, origin = "https://page.invalid") {
    let aborted = false;
    const results = [];
    await filter.applyFilter({
      URI: { scheme, asciiHost: host },
      loadInfo: { triggeringPrincipal: { origin } },
      cancel(code) { assert.equal(code, "abort"); aborted = true; },
    }, initial, { onProxyFilterResult(proxy) { results.push(proxy); } });
    assert.equal(results.length, 1);
    return aborted ? "cancelled" : results[0];
  }
  const tor = { type: "socks", host: "127.0.0.1", port: state.port, flags: 1, failoverProxy: null };
  return { state, route, tor, service };
}

test("public page, script, wallet and extension requests use SOCKS with remote DNS and no fallback", async t => {
  const { route, tor } = browser(t);
  for (const scheme of ["http", "https", "ws", "wss"]) {
    for (const host of ["api.epix.zone", "RPC.EPIX.ZONE.", "epix.zone", "library.invalid",
      "epix1foo.example", "localhost.invalid", "127.0.0.1.invalid", "127.999.0.1", "192.0.2.4", "::2"]) {
      assert.deepEqual(await route(host, scheme), tor);
      assert.deepEqual(await route(host, scheme, { type: "direct" }, "moz-extension://wallet"), tor);
    }
  }
});

test("only an explicit browser opt-out takes effect, and it cannot opt out onions", async t => {
  const { route, tor, state } = browser(t);
  state.settings = { tor_clearnet: false };
  assert.equal(await route("api.epix.zone", "https", tor), null);
  assert.deepEqual(await route("example.onion."), tor);
  for (const value of [true, "false", 0, undefined]) {
    state.settings = { tor_clearnet: value, tor_status: "Disabled" };
    assert.deepEqual(await route("example.org"), tor);
  }
  state.settings = new SyntaxError("malformed settings");
  assert.deepEqual(await route("example.org"), tor);
});

test("only loopback is direct and overlays require a local proxy without failover", async t => {
  const { route, tor } = browser(t);
  for (const host of ["localhost", "app.localhost.", "127.0.0.8", "[::1]", "::1"]) {
    assert.equal(await route(host, "http", tor), null);
  }
  const proxy = { host: "127.0.0.1", type: "http", port: 12345 };
  for (const host of ["dashboard.epix", "epix1abc", "example.i2p"]) {
    assert.equal(await route(host, "https", proxy), proxy);
    for (const initial of [null, tor, { ...proxy, host: "remote.invalid" },
      { ...proxy, failoverProxy: { type: "direct" } }]) {
      assert.equal(await route(host, "https", initial), "cancelled");
    }
  }
});

test("an unusable SOCKS route cancels the request and completes the filter", async t => {
  const { route, state, service } = browser(t);
  for (const port of [0, 65536, undefined]) {
    state.port = port;
    assert.equal(await route("example.org"), "cancelled");
  }
  state.port = 44123;
  service.newProxyInfo = () => null;
  assert.equal(await route("example.org"), "cancelled");
});
