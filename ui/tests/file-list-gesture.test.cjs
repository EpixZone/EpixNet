// Exercise the sidebar's production pointer handlers without a server or Xite.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {test} = require("node:test");
const vm = require("node:vm");
const source = fs.readFileSync(path.join(__dirname, "../../crates/epix-plugins/media/sidebar/all.js"), "utf8");
const methods = ["initFixbutton", "openProperties", "bindFileManagerDrag", "pointer", "animDrag"];
const code = methods.map(name => {
  const start = source.indexOf("Sidebar.prototype." + name + " = function(");
  const end = source.indexOf("\n    };", start);
  assert.ok(start >= 0 && end > start, "found " + name);
  return source.slice(start, end + 7);
}).join("\n");

function handle() {
  const link = new EventTarget();
  const window = {Fixbutton: {outsideCircle: (_, event) => event.outside}};
  const context = vm.createContext({window, $: () => ({on() {}})});
  vm.runInContext("function Sidebar() {}\n" + code, context);
  const keys = {
    0: link,
    attr(_name, value) { link.keys = value; return this; },
    on(type, handler) { link.addEventListener(type, handler); }
  };
  link.setPointerCapture = id => { link.captured = id; };
  const actions = [];
  const sidebar = Object.assign(Object.create(context.Sidebar.prototype), {
    fileManager: true, width: 420, page_height: 800, fixbutton_initx: 925, fixbutton_inity: 15,
    fixbutton_bottom: 50, fixbutton: {0: {style: {}}, find() { return keys; }},
    console: {open() { actions.push("console"); }},
    wrapper: {chrome: {point: (left, top) => ({left, top}), position: () => ({left: 925, top: 15})}},
    resized() {},
    startDrag() { this.fixbutton_targetx = 925; this.fixbutton_targety = 15; },
    moved(axis) { this.move_lock = axis; },
    stopDrag() {
      if (this.move_lock === "x" && this.fixbutton_targetx < 925) actions.push("properties");
      if (this.fixbutton_targety > 15) actions.push("console");
      this.move_lock = null;
    },
  });
  sidebar.initFixbutton();
  const send = (type, dx = 0, dy = 0, extra = {}) => {
    const event = Object.assign(new Event(type, {cancelable: true}), {
      pointerId: 1, pointerType: "mouse", button: 0, isPrimary: true,
      pageX: 945 + dx, pageY: 35 + dy, detail: 1, ...extra,
    });
    return link.dispatchEvent(event);
  };
  return {link, actions, send};
}

test("a short right pull or ordinary left pull opens properties without following the link", () => {
  for (const dx of [18, -210]) {
    const {link, actions, send} = handle();
    send("pointerdown");
    assert.equal(link.captured, 1);
    // A fast flick can arrive at pointerup with no intervening move.
    send("pointerup", dx);
    assert.equal(send("click"), false);
    assert.deepEqual(actions, ["properties"]);
    send("pointerdown");
    send("pointerup", 2, 2);
    assert.equal(send("click"), true, "an ordinary tap still follows the Xite link");
  }
});

test("a touch drag locks to one axis and one pointer, including the console gesture", () => {
  const {send, actions} = handle();
  send("pointerdown", 0, 0, {pointerType: "touch"});
  send("pointermove", 30, 0, {pointerId: 2});
  send("pointermove", 1, 100);
  send("pointerup", 22, 150);
  assert.deepEqual(actions, ["console"]);
  assert.equal(send("click"), false);
});

test("cancellation, lost capture and touches outside the logo cannot open properties", () => {
  for (const cancel of ["pointercancel", "lostpointercapture"]) {
    const {link, actions, send} = handle();
    send("pointerdown", 0, 0, {pointerType: "touch", outside: true});
    assert.equal(link.captured, undefined);
    send("pointerdown");
    send("pointermove", 25);
    send(cancel);
    send("pointerup", 25);
    assert.deepEqual(actions, []);
  }
});

test("the focused file list button accepts arrow keys without intercepting browser shortcuts", () => {
  const {link, send, actions} = handle();
  assert.match(link.keys, /ArrowRight/);
  for (const key of ["ArrowRight", "ArrowLeft", "ArrowDown"]) {
    assert.equal(send("keydown", 0, 0, {key, altKey: true}), true);
    assert.equal(send("keydown", 0, 0, {key}), false);
  }
  assert.deepEqual(actions, ["properties", "properties", "console"]);
  assert.equal(send("click", 0, 0, {detail: 0}), true, "keyboard activation still follows the link");
});
