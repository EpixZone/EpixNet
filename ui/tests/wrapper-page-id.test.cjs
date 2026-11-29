// Run: node --test ui/tests/wrapper-page-id.test.cjs
// The wrapper names its page load on its socket URL (`page`). The node keeps
// a dialog asked on one tab waiting while that page is connected: every
// reconnect of the wrapper's socket must carry the same id, and a reload
// (a new run of all.js) a new one.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");

const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");

// The production statements that name the page and build the socket URL.
function urlStatements() {
  const start = source.indexOf("  page_id = (function () {");
  assert.ok(start >= 0, "missing the page id");
  const end = source.indexOf("\n", source.indexOf("  ws_url = ", start));
  assert.ok(end > start, "missing the socket URL");
  return source.slice(start, end);
}

function method(owner, name) {
  const start = source.indexOf(`${owner}.prototype.${name} = function`);
  assert.ok(start >= 0, `missing production method ${owner}.${name}`);
  const end = source.indexOf("\n    };", start);
  assert.ok(end > start, `missing method end for ${owner}.${name}`);
  return source.slice(start, end + "\n    };".length);
}

// One load of the wrapper page: the URL its socket opens.
function load(crypto) {
  const context = vm.createContext({
    window: { wrapper_key: "the-wrapper-key", crypto },
    Uint8Array,
    Date,
    Math,
    origin: "http://127.0.0.1:43111",
    proto: { ws: "ws", http: "http" },
  });
  vm.runInContext(`var page_id, ws_url;\n${urlStatements()}`, context);
  return context.ws_url;
}

const pageOf = url => new URL(url).searchParams.get("page");
// What the node accepts as a page id (`valid_page_id` in lib.rs).
const accepted = id => /^[A-Za-z0-9_-]{8,64}$/.test(id);

test("the socket URL names the page load, a new one on every load", () => {
  const first = load(globalThis.crypto);
  const url = new URL(first);
  assert.equal(url.pathname, "/EpixNet-Internal/Websocket");
  assert.equal(url.searchParams.get("wrapper_key"), "the-wrapper-key");
  assert.match(pageOf(first), /^[0-9a-f]{32}$/);
  const reload = load(globalThis.crypto);
  assert.notEqual(pageOf(reload), pageOf(first), "a reload is a new page");
});

test("without a usable crypto the page id is still one the node accepts", () => {
  const broken = { getRandomValues() { throw new Error("no entropy here"); } };
  const id = pageOf(load(broken));
  assert.ok(accepted(id), id);
  assert.ok(accepted(pageOf(load(undefined))));
});

test("every reconnect of the wrapper's socket sends the same page", () => {
  const opened = [];
  const context = vm.createContext({
    WebSocket: function (url) { opened.push(url); },
    setTimeout() {},
    clearTimeout() {},
  });
  vm.runInContext(`var EpixWebsocket = function (url) { this.url = url; };
    ${method("EpixWebsocket", "connect")}
    EpixWebsocket.prototype.startKeepalive = function () {};
    EpixWebsocket.prototype.watchVisibility = function () {};
  `, context);
  const url = load(globalThis.crypto);
  const socket = new context.EpixWebsocket(url);
  socket.connect();
  socket.connect();
  assert.deepEqual(opened, [url, url]);
});
