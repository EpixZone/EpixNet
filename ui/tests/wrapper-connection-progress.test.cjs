const {test} = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const path = require("node:path");
const fs = require("node:fs");

const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");
const methods = [
  "renderSyncStatus", "handleMessageWebsocket", "setServerInfo", "pollConnectionStatus", "onCloseWebsocket",
].map(name => {
  const start = source.indexOf("Wrapper.prototype." + name + " = function");
  const end = source.indexOf("\n    };", start);
  assert.ok(start > 0 && end > start);
  return source.slice(start, end + 7);
}).join("\n");

function fixture() {
  const bars = Array.from({length: 3}, () => ({}));
  const fields = {strong: {}, ".sync-count": {}, ".sync-detail": {}};
  const badge = {
    hidden: true, dataset: {}, parentElement: {},
    setAttribute(key, value) { this[key] = value; },
  };
  const panel = {
    hidden: true, dataset: {},
    querySelector: key => fields[key],
    querySelectorAll: () => bars,
  };
  const meterFields = {span: {}, progress: {removeAttribute() { delete this.value; }}};
  const meter = {querySelector: key => meterFields[key]};
  const timers = [];
  const context = vm.createContext({
    window: {address: "test.epix"},
    document: {querySelector: () => meter},
    setTimeout: callback => timers.push(callback),
  });
  vm.runInContext("var Wrapper = function () {};\n" + methods, context);
  const info = {address: "test.epix", settings: {serving: true}, initial_sync: true, sync_status: "waiting"};
  const wrapper = Object.assign(new context.Wrapper(), {
    sync_panel: panel, sync_badge: badge, loading: {}, xite_info: info, updateTheme() {},
    ws: {connected: true, ws: {readyState: 1}}, clearIframeReload() {},
    sendInner() { assert.fail("wrapper progress was forwarded to the iframe"); },
  });
  const poll = () => {
    let reply;
    wrapper.ws.cmd = (cmd, params, callback) => {
      assert.equal(cmd, "connectionStatus");
      assert.equal(params.length, 0);
      reply = callback;
    };
    wrapper.pollConnectionStatus();
    return reply;
  };
  const emit = (cmd, params) => wrapper.handleMessageWebsocket({cmd, params});
  const step = (name, address = info.address) => emit("setSyncStep", {address, step: name});
  const server = (tor_status, extra) => wrapper.setServerInfo({tor_status, ...extra});
  return {wrapper, fields, panel, badge, info, server, timers, bars, emit, step, poll, meter, meterFields};
}

function assertSignal(badge, state) {
  assert.equal(badge.dataset.state, state);
  assert.equal(badge.hidden, state === "connected");
  if (state === "connected") {
    assert.equal(badge.parentElement.title, "");
  } else {
    const label = state === "connecting" ? "Connecting to the network" : "No peers connected";
    assert.equal(badge["aria-label"], label);
    assert.equal(badge.parentElement.title, label);
  }
}

test("Tor readiness starts the peer steps and only this Xite's verified peer finishes them", () => {
  const {panel, fields, server, emit, bars, step, poll, timers, badge} = fixture();
  server("Bootstrapping", {tor_bootstrap_percent: 15});
  assertSignal(badge, "connecting");
  assert.equal(fields[".sync-count"].textContent, "Tor 15%");
  emit("setTorProgress", 99);
  assert.equal(fields[".sync-count"].textContent, "Tor 99%");
  assert.equal(panel.dataset.step, "tor");
  server("Always");
  emit("setTorProgress", 43);
  assert.equal(panel.dataset.step, "connecting");
  assert.equal(fields[".sync-count"].textContent, "Step 2 of 3");
  step("checking", "other.epix");
  assert.equal(panel.dataset.step, "connecting");
  assertSignal(badge, "connecting");
  for (const name of ["verifying", "connecting", "verifying"]) {
    step(name);
    assert.equal(panel.dataset.step, name);
    assertSignal(badge, "connecting");
  }
  assert.equal(fields[".sync-count"].textContent, "Step 3 of 3");
  assert.equal(bars[2].className, "active");
  assert.equal(timers.length, 0);
  const stale = poll();
  step("checking");
  assertSignal(badge, "connected");
  stale({connected: false});
  assert.equal(panel.hidden, false);
  assert.equal(panel.dataset.step, "complete");
  assert.equal(fields.strong.textContent, "Connected");
  assert.equal(fields[".sync-count"].textContent, "100%");
  assert.ok(bars.every(bar => bar.className === "done"));
  assert.equal(timers.length, 1);
  timers.shift()();
  assert.ok(panel.hidden);
  assertSignal(badge, "connected");
});

test("Private mode uses ready I2P peers while Tor starts or recovers", () => {
  const {panel, fields, server, badge, timers} = fixture();
  const status = (tor, phase, count = 0) => server(tor, {
    connected_peers: count,
    network_status: {private_mode: true, i2p: {enabled: true, reachable: false, phase}},
  });
  status("Failed", "Starting…");
  assertSignal(badge, "connecting");
  assert.equal(fields.strong.textContent, "Connecting privately");
  for (const tor of ["Bootstrapping", "Failed", "Recovering"]) {
    status(tor, "Ready");
    assertSignal(badge, "connecting");
    assert.equal(panel.dataset.step, "connecting");
    assert.match(fields[".sync-detail"].textContent, /I2P is ready/);
  }
  status("Failed", "Ready", 1);
  assertSignal(badge, "connected");
  assert.equal(panel.dataset.step, "complete");
  timers.shift()();
  status("Always", "Ready", 1);
  assert.ok(panel.hidden);
  status("Failed", "Failed: reseed", 0);
  assertSignal(badge, "offline");
});

test("an offline, retrying or waiting page never signals a verified peer", () => {
  const {panel, info, server, timers, badge} = fixture();
  info.peers = 12;
  server("Always", {offline: true});
  assert.equal(panel.dataset.step, "offline");
  assertSignal(badge, "offline");
  server("Failed");
  assert.equal(panel.dataset.step, "retry");
  assertSignal(badge, "offline");
  info.sync_status = "failed";
  server("Always");
  assert.equal(panel.dataset.step, "retry");
  assertSignal(badge, "offline");
  assert.equal(timers.length, 0);
});

test("late pages use live status even when the previous update succeeded", () => {
  const {panel, info, poll, server, timers, badge} = fixture();
  info.initial_sync = false;
  info.sync_status = "checked";
  info.peers = 12;
  server("Always");
  assert.ok(panel.hidden);
  assertSignal(badge, "offline");
  poll()({connected: true});
  assertSignal(badge, "connected");
  assert.ok(panel.hidden);
  for (const status of ["offline", "Failed", "Recovering"]) {
    const previousRoute = poll();
    if (status === "offline") server("Always", {offline: true});
    else server(status);
    assertSignal(badge, status === "Recovering" ? "connecting" : "offline");
    server("Always");
    previousRoute({connected: true});
    assertSignal(badge, "offline");
    poll()({connected: true});
    assertSignal(badge, "connected");
  }
  assert.ok(panel.hidden);
  assert.equal(timers.length, 0);
});

test("a departing page or brief websocket interruption never flashes a crossed signal", () => {
  const {wrapper, panel, badge, server, timers} = fixture();
  server("Always", {connected_peers: 3});
  wrapper.ws.connected = false;
  wrapper.onCloseWebsocket({});
  wrapper.renderSyncStatus();
  assert.ok(badge.hidden);
  assert.ok(panel.hidden);
  wrapper.ws.connected = true;
  wrapper.renderSyncStatus();
  assert.ok(badge.hidden);
  wrapper.ws.connected = false;
  wrapper.onCloseWebsocket({});
  timers.shift()();
  assert.ok(badge.hidden);
  wrapper.ws.connected = true;
  server("Always", {connected_peers: 3});
  timers.shift()();
  assert.ok(badge.hidden);
  assert.ok(panel.hidden);
  server("Always", {connected_peers: 0});
  assertSignal(badge, "offline");
});

test("stale probes cannot hide the signal after a disconnect or newer probe", () => {
  const {wrapper, panel, badge, server, poll, timers, step} = fixture();
  server("Always");
  step("checking");
  timers.shift()();
  const previousSocket = poll();
  wrapper.ws.ws.readyState = 2;
  assert.equal(poll(), undefined);
  wrapper.ws.connected = false;
  let closed = false;
  wrapper.sendInner = message => { closed = message.cmd === "wrapperClosedWebsocket"; };
  wrapper.onCloseWebsocket({code: 1001, wasClean: true});
  assert.ok(badge.hidden);
  assert.equal(poll(), undefined);
  timers.shift()();
  assert.ok(closed);
  assertSignal(badge, "offline");
  wrapper.ws.ws = {readyState: 1};
  wrapper.ws.connected = true;
  previousSocket({connected: true});
  wrapper.renderSyncStatus();
  assertSignal(badge, "offline");
  const stale = poll();
  poll()({connected: false});
  stale({connected: true});
  assertSignal(badge, "offline");
  assert.ok(panel.hidden);
  poll()({connected: true});
  assertSignal(badge, "connected");
  assert.ok(panel.hidden);
});

test("a paused page stays quiet and dismissing a direct connection keeps its badge live", () => {
  const {info, panel, bars, server, wrapper, step, badge} = fixture();
  info.settings.serving = false;
  server("Bootstrapping");
  assert.ok(panel.hidden);
  info.settings.serving = true;
  server("Disabled");
  step("connecting");
  assert.ok(bars[0].hidden);
  assert.equal(panel.querySelector(".sync-count").textContent, "Step 1 of 2");
  wrapper.sync_dismissed = true;
  panel.hidden = true;
  step("verifying");
  assertSignal(badge, "connecting");
  step("checking");
  assert.ok(panel.hidden);
  assertSignal(badge, "connected");
});

test("first visit uses the clone meter only while it is waiting for Tor", () => {
  const {wrapper, panel, badge, meter, meterFields, server, emit} = fixture();
  wrapper.loading = {screen_visible: true, tor_waiting: true};
  server("Bootstrapping");
  assert.ok(panel.hidden);
  assert.equal(meter.hidden, false);
  assert.equal(meterFields.progress.value, undefined);
  emit("setTorProgress", 55);
  assert.equal(meterFields.progress.value, 55);
  server("Always");
  assert.ok(meter.hidden);
  assert.ok(panel.hidden);
  assert.ok(badge.hidden);
});

test("file events preserve the current step and never extend the completion timer", () => {
  const {wrapper, info, panel, fields, server, step, timers, badge} = fixture();
  server("Always");
  step("verifying");
  wrapper.xite_info = {address: info.address, event: ["file_done", "content.json"]};
  wrapper.renderSyncStatus();
  assert.equal(panel.hidden, false);
  assert.equal(panel.dataset.step, "verifying");
  step("receiving");
  assertSignal(badge, "connected");
  assert.equal(panel.dataset.step, "complete");
  assert.equal(fields[".sync-count"].textContent, "100%");
  wrapper.xite_info = {...info, sync_status: "updating", progress: {done: 1, total: 50}, tasks: 49};
  wrapper.renderSyncStatus();
  assert.equal(fields[".sync-count"].textContent, "100%");
  assert.equal(timers.length, 1);
  timers.shift()();
  assert.ok(panel.hidden);
  assertSignal(badge, "connected");
  wrapper.xite_info = {...info, initial_sync: false, sync_status: "checked"};
  wrapper.renderSyncStatus();
  assert.ok(panel.hidden);
  assertSignal(badge, "connected");
  assert.equal(timers.length, 0);
});

test("a node with peers stays online on a dashboard with no confirmed hosts", () => {
  const {panel, info, server, badge, poll} = fixture();
  info.initial_sync = false;
  info.connected_peers = 0;
  info.peers = 101;
  const stale = poll();
  server("Always", {connected_peers: 2, network_status: {reachable: false}});
  assertSignal(badge, "connected");
  stale({connected: false});
  assertSignal(badge, "connected");
  assert.ok(panel.hidden);
  server("Recovering", {connected_peers: 1});
  assertSignal(badge, "connected");
  server("Always", {connected_peers: 0, connections: 4});
  assertSignal(badge, "offline");
  assert.ok(panel.hidden);
  server("Always", {connected_peers: 2});
  assertSignal(badge, "connected");
  server("Always", {offline: true, connected_peers: 2});
  assertSignal(badge, "offline");
});

test("opening a new page on an authenticated node never flashes Connected", () => {
  for (const siteFirst of [true, false]) {
    const {wrapper, info, panel, server, badge, step, timers} = fixture();
    wrapper.xite_info = siteFirst ? info : null;
    wrapper.renderSyncStatus();
    server("Always", {connected_peers: 2});
    assert.ok(panel.hidden);
    // A late initial_sync flag describes the Xite, not a new connection.
    wrapper.xite_info = {...info, initial_sync: true, sync_step: "connecting", connected_peers: 0};
    wrapper.renderSyncStatus();
    assertSignal(badge, "connected");
    step("checking");
    assert.ok(panel.hidden);
    assert.equal(panel.dataset.step, undefined);
    assert.equal(timers.length, 0);
  }
});

test("a warm node stays quiet across a disconnect before the first Xite snapshot", () => {
  const {wrapper, info, panel, server, badge, timers} = fixture();
  wrapper.xite_info = null;
  server("Always", {connected_peers: 3});
  server("Always", {connected_peers: 0});
  wrapper.xite_info = {...info, sync_step: "checking"};
  wrapper.renderSyncStatus();
  assertSignal(badge, "offline");
  assert.ok(panel.hidden);
  server("Always", {connected_peers: 1});
  assertSignal(badge, "connected");
  assert.ok(panel.hidden);
  assert.equal(timers.length, 0);
});

test("the first authenticated network peer finishes the dialog without a reply for this Xite", () => {
  const {panel, fields, server, badge, timers, info} = fixture();
  info.connected_peers = 0;
  server("Always", {connected_peers: 0});
  assertSignal(badge, "connecting");
  assert.equal(panel.hidden, false);
  server("Always", {connected_peers: 1});
  assertSignal(badge, "connected");
  assert.equal(panel.hidden, false);
  assert.equal(fields[".sync-count"].textContent, "100%");
  assert.equal(timers.length, 1);
  timers.shift()();
  server("Always", {connected_peers: 0});
  assertSignal(badge, "offline");
  assert.ok(panel.hidden);
});
