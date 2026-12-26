// Run the loading screen's production snapshot, clone and transfer handlers.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");
function method(name) {
  const start = source.indexOf(name + " = function");
  const end = source.indexOf("\n    };", start);
  assert.ok(start >= 0 && end > start, name);
  return source.slice(start, end + 7);
}

function fixture() {
  const lines = [], stages = [], text = {};
  function $(selector) {
    return {
      attr() { return this; }, prop() { return this; }, css() { return this; },
      text(value) {
        if (value === undefined) return text[selector];
        text[selector] = value;
        return this;
      },
    };
  }
  $.extend = Object.assign;
  const ctx = vm.createContext({ $, window: {} });
  vm.runInContext("var Wrapper = function() {}, Loading = function() {};\n" +
    ["Wrapper.prototype.setXiteInfo", "Loading.prototype.showCloneStatus",
      "Loading.prototype.setTransfer"].map(method).join("\n"), ctx);
  const wrapper = new ctx.Wrapper();
  wrapper.event_xite_info = { resolve() {} };
  wrapper.loading = Object.assign(new ctx.Loading(), {
    screen_visible: true,
    printLine(line) { lines.push(line); },
    setStage(index, detail) { stages.push([index, detail]); },
    noteProgress() {}, startWatchdog() {}, stopRetryCountdown() {},
  });
  const publish = fields => wrapper.setXiteInfo({
    settings: { size: 0, permissions: [] }, content: {}, size_limit: 10, ...fields,
  });
  return { publish, lines, stages, text };
}

test("saved peers and discovery events advance the search without a numeric total", () => {
  const f = fixture();
  f.publish({ peers: 1 });
  f.publish({ peers: 42, event: ["peers_added", 42] });
  assert.deepEqual(f.lines, ["Searching for peers...", "Peers found"]);
  assert.deepEqual(f.stages, [[1, "Requesting xite information from peers."]]);
  const saved = fixture();
  saved.publish({ peers: 42 });
  assert.deepEqual(saved.lines, ["Peers found"]);
});

test("a first clone event uses the current search state and logs it only once", () => {
  for (const peers of [0, 1, 42]) {
    const f = fixture();
    f.publish({ peers: 99, event: ["peers_added", peers],
      clone_status: { state: "discovering", attempt: 1, peers } });
    assert.deepEqual(f.lines, [peers ? "Peers found" : "Searching for peers..."]);
    assert.deepEqual(f.stages.at(-1), peers
      ? [1, "Requesting xite information from peers."]
      : [0, "Looking for people sharing this xite. Rare xites may take longer."]);
  }
});

test("only peers actively sending files get a numeric transfer count", () => {
  const f = fixture();
  const batch = { peers: 99, started_task_num: 6, tasks: 4, peers_serving: 1 };
  f.publish(batch);
  assert.equal(f.text[".transfer-peers"], "1 peer sending files");
  f.publish({ ...batch, tasks: 3, peers_serving: 2, event: ["file_done", "style.css"] });
  assert.equal(f.text[".transfer-peers"], "2 peers sending files");
  assert.equal(f.text[".transfer-count"], "3 of 6 files");
});
