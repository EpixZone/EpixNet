// Run with node --test ui/tests/wrapper-liveness.test.cjs
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");

const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");
const start = source.indexOf("/* ---- lib/EpixWebsocket.coffee ---- */");
const end = source.indexOf("/* ---- lib/jquery.cssanim.js ---- */", start);
assert.ok(start >= 0 && end > start);

function fixture() {
  let now = 1000, visibility;
  const timers = [];
  const document = {
    hidden: true,
    addEventListener(event, fn) { if (event === "visibilitychange") visibility = fn; },
  };
  class WebSocket {
    last = null;
    closes = 0;
    readyState = 1;
    send(message) { this.last = JSON.parse(message); }
    close() { this.closes++; }
    receive(message) { this.onmessage({data: JSON.stringify(message)}); }
  }
  const window = {};
  vm.runInNewContext(source.slice(start, end), {
    window, document, WebSocket, Date: {now: () => now},
    setTimeout(fn, delay) { timers.push({fn, at: now + delay}); },
    clearTimeout() {},
    // The normal keepalive interval is 20s, beyond this 10s check.
    setInterval(fn, delay) { assert.ok(delay > 10000); },
    clearInterval() {},
  });
  const transport = new window.EpixWebsocket("ws://fixture");
  transport.log = () => {};
  transport.connect();
  transport.ws.onopen({});
  function advance(ms) {
    now += ms;
    while (timers.length && timers[0].at <= now) timers.shift().fn();
  }
  function show(visible) {
    document.hidden = !visible;
    visibility();
  }
  show(true);
  assert.equal(transport.ws.last.cmd, "ping");
  return {transport, ws: transport.ws, advance, show};
}

for (const delay of [0, 10]) {
  test(`a quiet wrapper stays connected after a ${delay}ms foreground pong`, () => {
    const {ws, advance} = fixture();
    advance(delay);
    ws.receive({cmd: "response", to: ws.last.id, result: "pong"});
    advance(10000 - delay);
    assert.equal(ws.closes, 0);
  });
}

test("other traffic proves liveness even when the wrapper overrides message dispatch", () => {
  const {transport, ws, advance} = fixture();
  transport.onMessage = () => {};
  ws.receive({cmd: "setSiteInfo", params: {}});
  advance(10000);
  assert.equal(ws.closes, 0);
});

test("a silent foreground socket is closed after its full grace period", () => {
  const {ws, advance} = fixture();
  advance(9999);
  assert.equal(ws.closes, 0);
  advance(1);
  assert.equal(ws.closes, 1);
});

test("a hidden or replaced socket is no longer under the previous foreground check", () => {
  const hidden = fixture();
  hidden.show(false);
  hidden.advance(10000);
  assert.equal(hidden.ws.closes, 0);
  const {transport, advance} = fixture();
  transport.connect();
  transport.ws.onopen({});
  advance(10000);
  assert.equal(transport.ws.closes, 0);
});

test("another return to the foreground restarts the grace period", () => {
  const {show, advance, ws} = fixture();
  advance(200);
  show(false);
  show(true);
  advance(9800);
  assert.equal(ws.closes, 0);
  advance(200);
  assert.equal(ws.closes, 1);
});

test("a late frame from a retired socket cannot clear its replacement's probe", () => {
  const {transport, ws, advance, show} = fixture();
  show(false);
  transport.connect();
  transport.ws.onopen({});
  show(true);
  ws.receive({cmd: "response", to: ws.last.id, result: "pong"});
  advance(10000);
  assert.equal(transport.ws.closes, 1);
});
