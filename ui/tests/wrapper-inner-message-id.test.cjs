// Run: node --test ui/tests/wrapper-inner-message-id.test.cjs
// The wrapper's socket carries the chrome's own commands (ids from 1000000
// up, which the node trusts as the chrome) and the page's forwarded ones
// (small ids). The chrome is the only thing that keeps a page out of the
// elevated range, so these drive the production onMessageInner,
// handleMessage and EpixWebsocket.send together and look at the frames that
// would leave on the socket.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");

const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");
function slice(startMarker, endMarker) {
  const start = source.indexOf(startMarker);
  const end = source.indexOf(endMarker, start);
  assert.ok(start >= 0 && end > start, `missing production code between ${startMarker} and ${endMarker}`);
  return source.slice(start, end);
}
const socketClass = slice("  EpixWebsocket = (function () {", "\n  window.EpixWebsocket = ");
const wrapperClass = slice("  Wrapper = (function () {", "\n  origin = ");
const NODE = "http://127.0.0.1:42222";
const ADDR = "epix1jjv45mj3nlegpxwmfa26wcypyvld2054h2s8pc";
const CHROME_ID_BASE = 1000000;

function fixture() {
  const wire = [], logs = [], loadStates = [];
  const inner = { postMessage() {} };
  const sandbox = "allow-scripts allow-forms";
  const frame = {
    contentWindow: inner,
    getAttribute: name => name === "sandbox" ? sandbox : null,
  };
  const window = { wrapper_nonce: "fixtureNonce", postmessage_nonce_security: true, location: new URL(`${NODE}/${ADDR}/`) };
  const document = { getElementById: id => id === "inner-iframe" ? frame : null, addEventListener() {} };
  const context = vm.createContext({ window, document, URL, console: { log() {} }, setTimeout() { return 1; } });
  vm.runInContext(`var EpixWebsocket, Wrapper, indexOf = [].indexOf, slice = [].slice;
    var bind = function(fn, self) { return function() { return fn.apply(self, arguments); }; };
    ${socketClass}
    ${wrapperClass}`, context);
  // The chrome's socket exactly as the Wrapper constructor sets it up: the
  // production send(), connected, with the chrome's id counter.
  const ws = Object.assign(Object.create(context.EpixWebsocket.prototype), {
    next_message_id: CHROME_ID_BASE, waiting_cb: {}, message_queue: [], connected: true,
    ws: { readyState: 1, send(text) { wire.push(JSON.parse(text)); } },
    log() {},
  });
  const wrapper = Object.assign(Object.create(context.Wrapper.prototype), {
    inner, ws, opener_tested: true, next_cmd_message_id: -1,
    log(...args) { logs.push(args.join(" ")); },
    setInnerLoadState(state) { loadStates.push(state); },
  });
  // A message exactly as the inner frame's postMessage delivers it.
  function post(message) {
    const data = Object.assign({ wrapper_nonce: "fixtureNonce" }, message);
    return wrapper.onMessageInner({ source: inner, origin: "null", data });
  }
  return { wrapper, ws, wire, logs, loadStates, post, context };
}

test("a xite cannot access the wrapper’s developer or wallet signing commands", () => {
  const f = fixture(), replies = [];
  f.wrapper.sendInner = message => replies.push(message);
  for (const cmd of ["siteSignHybrid", "siteSignerList", "siteSignerChange", "siteSignerSign",
    "siteSignerReview", "siteSignerAddress", "siteSignerPrepare", "siteSignerComplete", "creatorSign", "creatorPrepare",
    "purchasePrepare", "purchaseRegister", "purchaseSync"]) {
    const id = replies.length + 1;
    f.post({cmd, id, params: {action: "add", signer: ADDR}});
    assert.equal(replies.at(-1).to, id);
    assert.match(replies.at(-1).result.error, /not available to a page/);
  }
  assert.deepEqual(f.wire, []);
});

test("a page cannot nest an elevated purchase command in a batch request", () => {
  const f = fixture();
  f.wrapper.sendInner = () => {};
  for (const cmd of ["multi", "multiCmd", "multiCall", "batch"]) {
    f.post({cmd, id: 2, params: [{cmd: "purchaseRegister", id: CHROME_ID_BASE}]});
  }
  assert.deepEqual(f.wire, []);
});

test("a page message with id null never leaves with one of the chrome's elevated ids", () => {
  const f = fixture();
  // The case this guards against: `null < 1000000` is true, and the socket stamps a
  // missing id with its own next (elevated) one.
  f.post({ cmd: "as", params: [ADDR, "permissionAdd", "ADMIN"], id: null });
  f.post({ cmd: "configList", params: [], id: null });
  f.post({ cmd: "siteList", params: [], id: null });
  assert.deepEqual(f.wire.filter(frame => !(frame.id < CHROME_ID_BASE)), [], "a page command carried the chrome's authority");
  assert.deepEqual(f.wire, [], "a page message without a real id is not forwarded at all");
  assert.equal(f.ws.next_message_id, CHROME_ID_BASE, "the page consumed none of the chrome's ids");
});

test("a String object cannot slip a command past the chrome's name checks", () => {
  const f = fixture();
  // Structured clone keeps String objects, and `new String("x") === "x"` is
  // false: the commands the chrome answers itself would fall through to the
  // node as if they were ordinary ones.
  f.post({ cmd: new String("permissionAdd"), params: ["ADMIN"], id: null });
  f.post({ cmd: new String("permissionAdd"), params: ["ADMIN"], id: 5 });
  f.post({ cmd: new String("response"), to: 1, result: true, id: null });
  f.post({ cmd: new String("response"), to: 1, result: true, id: 6 });
  f.post({ cmd: new String("evxGrant"), params: { mode: "enable" }, id: 7 });
  f.post({ cmd: ["siteList"], params: [], id: 8 });
  f.post({ cmd: { toString() { return "siteList"; } }, params: [], id: 9 });
  assert.deepEqual(f.wire, []);
});

test("only a plain integer id from 0 to 999999 is accepted from the page", () => {
  for (const id of [null, "5", "", 1.5, true, false, [1], [], {}, -1, -1000001, NaN, Infinity, -Infinity,
    CHROME_ID_BASE, CHROME_ID_BASE + 1, 2 ** 53, new Number(5), "1000000"]) {
    const f = fixture();
    f.post({ cmd: "siteList", params: [], id });
    assert.deepEqual(f.wire, [], `id ${JSON.stringify(id)} (${typeof id}) was forwarded`);
  }
  // No id at all: fine for what the chrome handles itself, never forwarded.
  const f = fixture();
  f.post({ cmd: "siteList", params: [] });
  assert.deepEqual(f.wire, []);
  f.post({ cmd: "innerLoadState", params: "waiting" });
  assert.deepEqual(f.loadStates, ["waiting"], "the node's own waiting page sends no id");
});

test("a page cannot take one of the chrome's negative callback ids", () => {
  const f = fixture();
  const answers = [];
  // The chrome's own page-level command (Wrapper.cmd) waits on id -1.
  f.wrapper.cmd("siteInfo", {}, result => answers.push(result));
  assert.deepEqual(f.wire, [{ cmd: "siteInfo", params: {}, id: -1, page: true }], "the chrome's own page-level command is still forwarded");
  // A page command with the same id would have its result delivered to that
  // callback (handleMessageWebsocket routes by `to`).
  f.post({ cmd: "fileGet", params: ["attacker.json"], id: -1 });
  assert.equal(f.wire.length, 1, "the page's -1 is refused");
});

test("an ordinary page command is forwarded with its own id, marked as the page's, and nothing else", () => {
  const f = fixture();
  f.post({ cmd: "siteInfo", params: [], id: 6 });
  f.post({ cmd: "fileGet", params: { inner_path: "a.json" }, id: 0, to: 3, result: "x", extra: { nested: true } });
  f.post({ cmd: "dbQuery", params: ["SELECT 1"], id: CHROME_ID_BASE - 1 });
  f.post({ cmd: "siteList", params: [], id: 9, page: false });
  assert.deepEqual(f.wire, [
    { cmd: "siteInfo", params: [], id: 6, page: true },
    { cmd: "fileGet", params: { inner_path: "a.json" }, id: 0, page: true },
    { cmd: "dbQuery", params: ["SELECT 1"], id: CHROME_ID_BASE - 1, page: true },
    { cmd: "siteList", params: [], id: 9, page: true },
  ], "the name, the params, the id and the chrome's page mark reach the node: not the nonce, not a page-supplied field");
  // The chrome's own commands keep the elevated range and carry no page mark.
  f.ws.cmd("permissionAdd", "ADMIN");
  assert.deepEqual(f.wire[4], { cmd: "permissionAdd", params: "ADMIN", id: CHROME_ID_BASE });
});
