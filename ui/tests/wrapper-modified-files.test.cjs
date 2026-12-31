// Run with node --test ui/tests/wrapper-modified-files.test.cjs
const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");
const methods = ["pollModifiedFiles", "updateModifiedPanel", "renderModifiedFiles",
  "siteSign", "sitePublish"].map(name => {
  const start = source.indexOf(`Wrapper.prototype.${name} = function`);
  const end = source.indexOf("\n    };", start);
  assert.ok(start > 0 && end > start, name);
  return source.slice(start, end + 7);
}).join("\n");

function fixture() {
  let time = 1;
  const requests = [];
  const document = {hidden: false};
  const window = {};
  const context = vm.createContext({window, document, Date: {now() { return time; }}});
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
    xite_info: {settings: {own: true}, privatekey: true},
    hybridSigning: {}, notifications: {add() {}}, infopanel: panel,
    ws: {connected: true, cmd(cmd, params, reply) {requests.push({cmd, params, reply});}},
  });
  return {wrapper, panel, requests, document, window, advance: ms => {time += ms;}};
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
