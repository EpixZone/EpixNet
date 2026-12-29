// Run the real wrapper's two message paths and its prerequisite card.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");

const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");
const start = source.indexOf("  class PrerequisiteDownloads {");
const end = source.indexOf("\n  origin = ", start);
assert.ok(start >= 0 && end > start);
const dependency = {
  address: "epix18ketw9pqv0lyu9qfclfqf3qmsvge8d9655a8lkhzqxckc0hjvd2qfnkx2a",
  title: "Epix Lockr", required: false, status: "downloading",
};

function fixture() {
  const cards = new Set(), timers = new Map(), sent = [];
  let now = 0;
  function advance(milliseconds) {
    now += milliseconds;
    for (const [tick, deadline] of timers) {
      if (deadline > now) continue;
      timers.delete(tick);
      tick();
    }
  }
  function createElement() {
    const parts = new Map();
    return {
      classList: { toggle() {} },
      querySelector(key) {
        if (!parts.has(key)) parts.set(key, { children: [{}, {}, {}], setAttribute() {} });
        return parts.get(key);
      },
      remove() { cards.delete(this); },
    };
  }
  const document = {
    createElement, querySelector() { return { appendChild(card) { cards.add(card); } }; },
  };
  const context = vm.createContext({
    document,
    setTimeout(fn, delay) { timers.set(fn, now + delay); return fn; },
    clearTimeout(fn) { timers.delete(fn); },
  });
  vm.runInContext("var Wrapper;\n" + source.slice(start, end), context);
  const wrapper = Object.assign(Object.create(context.Wrapper.prototype), {
    ws: { send(frame) { sent.push(frame); }, waiting_cb: {} },
    sendInner() {},
  });
  const publish = (fields = {}) => wrapper.handleMessageWebsocket({
    cmd: "setPrerequisite", params: { ...dependency, ...fields },
  });
  return { publish, wrapper, cards, sent, advance };
}

test("only a node download event starts a card, never a page message or ordinary response", () => {
  const f = fixture();
  f.wrapper.handleMessage({ id: 1, cmd: "xitePrerequisite", params: { address: dependency.address, download: true } });
  assert.equal(f.sent[0].page, true);
  f.wrapper.handleMessage({ id: 2, cmd: "setPrerequisite", params: dependency });
  f.wrapper.handleMessageWebsocket({ cmd: "response", to: 1, result: dependency });
  for (const status of ["missing", "ready", "declined"]) f.publish({ status });
  assert.equal(f.cards.size, 0);
  f.publish({ title: "\u202e<img src=x>", clone_status: null });
  const [card] = f.cards;
  assert.equal(card.querySelector("bdi").textContent, "<img src=x>");
  assert.doesNotMatch(card.innerHTML, /<img/);
  assert.equal(card.querySelector("strong").textContent, "Optional Xite");
  assert.equal(card.querySelector("progress").hidden, true);
});

test("polls show actual discovery, retry, serving peers and outstanding files before ready", () => {
  const f = fixture();
  const poll = (state, fields) => f.publish({ required: true, clone_status: { state, ...fields } });
  poll("discovering", { peers: 0 });
  const [card] = f.cards;
  const status = card.querySelector('[role="status"]');
  const progress = card.querySelector("progress");
  const counts = card.querySelector(".counts");
  assert.equal(card.querySelector("strong").textContent, "Required Xite");
  assert.equal(status.textContent, "Finding peers");
  poll("discovering", { peers: 25 });
  assert.equal(status.textContent, "Requesting Xite information");
  poll("waiting", { next_retry_at: Math.floor(Date.now() / 1000) + 20 });
  assert.match(counts.textContent, /Retry in \d+s/);
  poll("downloading", { started_task_num: 19, tasks: null });
  assert.equal(progress.hidden, true);
  poll("downloading", { started_task_num: 19, tasks: 1, bad_files: 5, peers: 50, peers_serving: 1 });
  assert.equal(progress.hidden, false);
  assert.equal(progress.value, 14);
  assert.equal(progress.max, 19);
  assert.equal(counts.textContent, " · 14 of 19 files · 1 peer");
  poll("complete");
  assert.equal(status.textContent, "Finishing download");
  f.publish({ status: "ready" });
  assert.equal(f.cards.size, 1);
  assert.equal(status.textContent, "Ready");
  f.advance(2500);
  assert.equal(f.cards.size, 0);
});

test("hiding a card survives polling without cancelling or touching another download", () => {
  const f = fixture();
  f.publish();
  const [card] = f.cards;
  card.querySelector("button").onclick();
  f.publish();
  assert.equal(f.cards.size, 0);
  assert.equal(f.sent.length, 0);
  f.publish({ address: "epix1jjv45mj3nlegpxwmfa26wcypyvld2054h2s8pc" });
  f.publish({ status: "ready" });
  assert.equal(f.cards.size, 1);
  f.advance(15000);
  assert.equal(f.cards.size, 0);
  f.publish();
  f.publish({ status: "error" });
  assert.equal(f.cards.size, 0);
});

test("a slow two-minute transfer keeps the same card until updates stop", () => {
  const f = fixture();
  f.publish({ title: "Large media library" });
  const [card] = f.cards;
  for (let i = 1; i <= 80; i++) {
    f.advance(1500);
    f.publish({ clone_status: { state: "downloading", started_task_num: 3000, tasks: 3000 - i } });
    assert.ok(f.cards.has(card));
    assert.equal(card.querySelector("progress").value, i);
  }
  f.advance(15000);
  assert.equal(f.cards.size, 0);
});
