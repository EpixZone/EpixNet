const {test} = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const path = require("node:path");
const fs = require("node:fs");

const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");
const methods = ["renderSyncStatus", "handleMessageWebsocket", "setServerInfo"].map(name => {
  const start = source.indexOf("Wrapper.prototype." + name + " = function");
  const end = source.indexOf("\n    };", start);
  assert.ok(start > 0 && end > start);
  return source.slice(start, end + 7);
}).join("\n");

function fixture() {
  const bars = Array.from({length: 5}, () => ({}));
  const fields = {strong: {}, ".sync-count": {}, ".sync-detail": {}};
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
    sync_panel: panel, loading: {}, xite_info: info, updateTheme() {},
    sendInner() { assert.fail("wrapper progress was forwarded to the iframe"); },
  });
  const emit = (cmd, params) => wrapper.handleMessageWebsocket({cmd, params});
  const step = (name, address = info.address) => emit("setSyncStep", {address, step: name});
  const server = (tor_status, extra) => wrapper.setServerInfo({tor_status, ...extra});
  return {wrapper, fields, panel, info, server, timers, bars, emit, step, meter, meterFields};
}

test("Tor's estimate ends at route readiness, then only this Xite advances the steps", () => {
  const {panel, fields, server, emit, bars, step} = fixture();
  server("Bootstrapping", {tor_bootstrap_percent: 15});
  assert.equal(fields[".sync-count"].textContent, "Tor 15%");
  emit("setTorProgress", 99);
  assert.equal(fields[".sync-count"].textContent, "Tor 99%");
  assert.equal(panel.dataset.step, "tor");
  server("Always");
  emit("setTorProgress", 43);
  assert.equal(panel.dataset.step, "connecting");
  assert.equal(fields[".sync-count"].textContent, "Step 2 of 5");
  step("receiving", "other.epix");
  assert.equal(panel.dataset.step, "connecting");
  for (const name of ["verifying", "connecting", "verifying", "checking", "receiving"]) {
    step(name);
    assert.equal(panel.dataset.step, name);
  }
  assert.equal(bars[4].className, "active");
  assert.equal(panel.hidden, false);
});

test("an offline, retrying or waiting page never signals a successful check", () => {
  const {panel, info, wrapper, server, timers, bars} = fixture();
  server("Always", {offline: true});
  assert.equal(panel.dataset.step, "offline");
  server("Failed");
  assert.equal(panel.dataset.step, "retry");
  info.sync_status = "failed";
  server("Always");
  assert.equal(panel.dataset.step, "retry");
  assert.equal(timers.length, 0);
  info.initial_sync = false;
  info.sync_status = "checked";
  wrapper.renderSyncStatus();
  assert.equal(panel.dataset.step, "complete");
  assert.ok(bars.every(bar => bar.className === "done"));
  timers.shift()();
  assert.ok(panel.hidden);
  info.sync_status = "updating";
  wrapper.renderSyncStatus();
  assert.ok(panel.hidden);
});

test("late and paused pages stay quiet, direct routes have no Tor step", () => {
  const {info, panel, bars, server, wrapper, step} = fixture();
  info.initial_sync = false;
  server("Always");
  assert.ok(panel.hidden);
  info.initial_sync = true;
  info.settings.serving = false;
  server("Bootstrapping");
  assert.ok(panel.hidden);
  info.settings.serving = true;
  server("Disabled");
  step("connecting");
  assert.ok(bars[0].hidden);
  assert.equal(panel.querySelector(".sync-count").textContent, "Step 1 of 4");
  wrapper.sync_dismissed = true;
  panel.hidden = true;
  step("checking");
  assert.ok(panel.hidden);
});

test("first visit uses the clone meter only while it is waiting for Tor", () => {
  const {wrapper, panel, meter, meterFields, server, emit} = fixture();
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
});

test("per-file events keep the current step and cannot hide a saved Xite's progress", () => {
  const {wrapper, info, panel, server, step} = fixture();
  server("Always");
  step("checking");
  wrapper.xite_info = {address: info.address, event: ["file_done", "content.json"]};
  wrapper.renderSyncStatus();
  assert.equal(panel.hidden, false);
  assert.equal(panel.dataset.step, "checking");
  step("receiving");
  assert.equal(panel.dataset.step, "receiving");
  wrapper.xite_info = {...info, initial_sync: false, sync_status: "checked"};
  wrapper.renderSyncStatus();
  assert.equal(panel.dataset.step, "complete");
});
