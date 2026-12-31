// Run with node --test ui/tests/wrapper-modified-files.test.cjs
const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");
const methods = ["pollModifiedFiles", "updateModifiedPanel", "renderModifiedFiles",
  "siteSign", "sitePublish", "setXiteInfo", "setPublishPending", "refreshPublishStatus"].map(name => {
  const start = source.indexOf(`Wrapper.prototype.${name} = function`);
  const end = source.indexOf("\n    };", start);
  assert.ok(start > 0 && end > start, name);
  return source.slice(start, end + 7);
}).join("\n");

function fixture() {
  let time = 1;
  const requests = [];
  const document = {hidden: false};
  const window = {address: "owner"};
  const context = vm.createContext({window, document, $: {extend: Object.assign}, Date: {now() { return time; }}});
  vm.runInContext("var Wrapper = function () {};\n" + methods, context);
  const button = {addClass() {}, removeClass() {}};
  const panel = {
    elem: {find() { return button; }},
    setTitle(title, detail) {Object.assign(this, {title, detail});},
    setClosedNum(count) {this.count = count;},
    show(closed) {this.visible = !closed;},
    hide() {this.visible = false;},
    setAction(label, submit) {Object.assign(this, {label, submit});},
  };
  const wrapper = Object.assign(new context.Wrapper(), {
    xite_info: {address: window.address, settings: {own: true}, privatekey: true},
    loading: {screen_visible: false}, event_xite_info: {resolve() {}},
    hybridSigning: {refresh() {}}, notifications: {add() {}}, infopanel: panel,
    ws: {connected: true, cmd(cmd, params, reply) {requests.push({cmd, params, reply});}},
  });
  const info = (pending, own = true) => ({
    address: window.address, settings: {own, permissions: []}, privatekey: true,
    publish_pending: pending,
  });
  return {wrapper, panel, requests, document, window, info, advance: ms => {time += ms;}};
}

test("Explorer changes are listed without signing until the owner chooses Sign & Publish", () => {
  const {wrapper, requests, panel, advance} = fixture();
  wrapper.pollModifiedFiles();
  assert.equal(requests[0].cmd, "siteListModifiedFiles");
  assert.equal(requests[0].params.include_new, true);
  requests[0].reply({
    modified_files: ["index.html", "notes.txt", "images/<new>.png"],
    new_files: ["images/<new>.png"], deleted_files: ["notes.txt"],
  });
  assert.equal(panel.visible, true);
  assert.equal(panel.count, 3);
  assert.equal(panel.title, "1 new · 1 changed · 1 removed");
  assert.equal(panel.detail, "Changed · index.html\nRemoved · notes.txt\nNew · images/<new>.png");
  assert.equal(panel.label, "Sign & Publish");
  assert.equal(requests.length, 1);
  panel.submit();
  assert.equal(requests[1].cmd, "siteSign");
  assert.equal(requests[1].params.inner_path, "content.json");
  assert.equal(requests[1].params.keep_missing, true);
  assert.equal(requests.length, 2);
  requests[1].reply("ok");
  assert.equal(requests[2].cmd, "sitePublish");
  assert.equal(requests[2].params.sign, false);
  assert.equal(panel.label, "Publishing…");
  requests[2].reply("ok");
  advance(5000);
  wrapper.pollModifiedFiles();
  requests[3].reply({modified_files: []});
  assert.equal(panel.visible, false);
});

test("inactive wrappers skip scans and a slow scan delays the next check", () => {
  const {wrapper, requests, window, document, advance, panel} = fixture();
  for (const [item, key, disabled] of [
    [window, "ui_restrict", true], [document, "hidden", true],
    [wrapper.xite_info.settings, "own", false], [wrapper.ws, "connected", false]
  ]) {
    item[key] = disabled;
    wrapper.pollModifiedFiles();
    item[key] = !disabled;
  }
  assert.equal(requests.length, 0);
  wrapper.pollModifiedFiles();
  advance(5000);
  wrapper.pollModifiedFiles();
  assert.equal(requests.length, 1);
  requests[0].reply({modified_files: []});
  advance(5000);
  wrapper.pollModifiedFiles();
  assert.equal(requests.length, 1);
  advance(20000);
  wrapper.pollModifiedFiles();
  assert.equal(requests.length, 2);
  wrapper.xite_info.settings.own = false;
  requests[1].reply({modified_files: ["local.txt"], new_files: ["local.txt"]});
  assert.equal(panel.visible, false);
  assert.equal(panel.title, undefined);
});

test("closed notices stay collapsed and stale actions cannot sign after ownership changes", () => {
  const {wrapper, requests, panel} = fixture();
  wrapper.xite_info.settings.modified_files_notification = false;
  wrapper.pollModifiedFiles();
  requests[0].reply({modified_files: ["local.txt"], new_files: ["local.txt"]});
  assert.equal(panel.visible, false);
  assert.equal(panel.title, "1 new file");
  wrapper.xite_info.settings.own = false;
  panel.submit();
  assert.equal(requests.length, 1);
});

test("a local signature stays retryable until a peer confirms it", () => {
  const {wrapper, requests, panel} = fixture();
  wrapper.sitePublish("content.json");
  panel.submit();
  assert.equal(requests.length, 1);
  wrapper.renderModifiedFiles({modified_files: []});
  assert.equal(panel.title, "Waiting for a peer");
  requests[0].reply({error: "No peer confirmed"});
  wrapper.renderModifiedFiles({modified_files: []});
  assert.equal(panel.label, "Retry publish");
  panel.submit();
  assert.equal(requests[1].cmd, "sitePublish");
  assert.equal(requests[1].params.sign, false);
  requests[1].reply("ok");
  assert.equal(panel.visible, false);
});

test("a reopened owner page shows a queued root and clears it on confirmation", () => {
  const {wrapper, panel, requests, info} = fixture();
  wrapper.xite_info.settings.own = false;
  wrapper.setXiteInfo(info(true));
  assert.equal(panel.visible, true);
  assert.equal(panel.title, "Signed and saved locally");
  assert.match(panel.detail, /retries automatically/);
  assert.equal(panel.label, null, "no second sign, manual retry or disabled button");
  assert.equal(panel.submit, undefined);
  assert.equal(wrapper.queued_notice, true);
  assert.equal(requests[0].cmd, "siteListModifiedFiles");
  requests[0].reply({modified_files: []});
  wrapper.setXiteInfo({address: "owner", settings: {size: 1024}});
  assert.equal(panel.visible, true, "a progress-only event cannot clear the queue");
  wrapper.setXiteInfo(info(false));
  assert.equal(panel.visible, false);
  assert.equal(wrapper.queued_notice, false);
  assert.equal(requests.length, 1);
});

test("a failed command checks node status and does not retry or sign a queued update", () => {
  const {wrapper, panel, requests, info} = fixture();
  wrapper.setXiteInfo(info(false));
  const failures = [];
  wrapper.sitePublish("content.json", error => failures.push(error));
  requests[0].reply({error: "No peer confirmed"});
  assert.equal(panel.label, "Publishing…", "never offer a manual retry during the status check");
  const staleRetry = panel.submit;
  assert.equal(requests[1].cmd, "siteInfo");
  requests[1].reply(info(true));
  assert.equal(panel.label, null);
  assert.deepEqual(failures, []);
  staleRetry();
  assert.equal(requests.length, 2);
  wrapper.pollModifiedFiles();
  wrapper.pollModifiedFiles();
  assert.deepEqual(requests.slice(2).map(row => row.cmd), ["siteInfo", "siteListModifiedFiles"]);
  requests[3].reply({modified_files: []});
  assert.equal(panel.visible, true);
  requests[2].reply(info(false));
  assert.equal(panel.visible, false, "polling catches a missed confirmation");
  wrapper.pollModifiedFiles();
  assert.equal(requests.length, 4, "status polling stops after confirmation");
});

test("manual retry survives a queue failure and targets only the signed root", () => {
  const {wrapper, panel, requests, info} = fixture();
  wrapper.setXiteInfo(info(false));
  const failures = [];
  wrapper.sitePublish("content.json", error => failures.push(error));
  const failure = {error: "Queue unavailable"};
  requests[0].reply(failure);
  requests[1].reply(info(false));
  wrapper.setXiteInfo(info(false));
  assert.deepEqual(failures, [failure]);
  assert.equal(panel.label, "Retry publish");
  panel.submit();
  assert.equal(requests[2].cmd, "sitePublish");
  assert.equal(requests[2].params.inner_path, "content.json");
  assert.equal(requests[2].params.sign, false);
  requests[2].reply("ok");
  assert.equal(panel.visible, false);
});

test("new Explorer edits win over late publication notices and stale status replies", () => {
  const {wrapper, panel, requests, info} = fixture();
  wrapper.sitePublish("content.json");
  wrapper.pollModifiedFiles();
  requests[1].reply({modified_files: ["next.txt"], new_files: ["next.txt"]});
  wrapper.setXiteInfo(info(true));
  requests[0].reply({error: "Waiting for a peer"});
  assert.equal(panel.label, "Sign & Publish");
  assert.equal(panel.detail, "New · next.txt");
  wrapper.pollModifiedFiles();
  const probe = requests.find(r => r.cmd === "siteInfo");
  wrapper.setXiteInfo(info(false));
  probe.reply(info(true));
  assert.equal(wrapper.xite_info.publish_pending, false);
  assert.equal(panel.label, "Sign & Publish");
  assert.equal(panel.detail, "New · next.txt");
  assert.ok(!requests.some(r => r.cmd === "siteSign"));
  wrapper.renderModifiedFiles({modified_files: []});
  assert.equal(panel.visible, false);
});

test("a fast background confirmation cannot be undone by a late publish response", () => {
  const {wrapper, panel, requests, info} = fixture();
  wrapper.sitePublish("content.json");
  wrapper.setXiteInfo(info(true));
  wrapper.setXiteInfo(info(false));
  requests[0].reply({error: "No peer confirmed the first attempt"});
  assert.equal(panel.visible, false);
  assert.equal(requests.length, 1);
});

test("pending status checks respect visibility, ownership and the current Xite", () => {
  const {wrapper, panel, requests, info, window, document} = fixture();
  wrapper.setXiteInfo(info(true));
  for (const [item, key, disabled] of [
    [window, "ui_restrict", true], [document, "hidden", true],
    [wrapper.xite_info.settings, "own", false], [wrapper.ws, "connected", false],
  ]) {
    item[key] = disabled;
    wrapper.pollModifiedFiles();
    item[key] = !disabled;
  }
  assert.equal(requests.length, 0);
  wrapper.refreshPublishStatus();
  requests[0].reply({...info(false), address: "other"});
  assert.equal(panel.visible, true);
  wrapper.refreshPublishStatus();
  wrapper.setXiteInfo(info(false, false));
  requests[1].reply(info(true));
  assert.equal(panel.visible, false);
  assert.equal(wrapper.xite_info.settings.own, false);
});
