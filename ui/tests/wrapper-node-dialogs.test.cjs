// Run: node --test ui/tests/wrapper-node-dialogs.test.cjs
// Dialogs the node pushes (`confirm`/`prompt`), on the production wrapper
// methods and the production socket's `response`/`send`, over a minimal
// stand-in for jQuery. The node keeps waiting for each answer while the page
// is open, so every way the user ends such a dialog must answer it, exactly
// once, from the chrome's own elevated ids.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");

const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");
function method(owner, name) {
  const start = source.indexOf(`${owner}.prototype.${name} = function`);
  assert.ok(start >= 0, `missing production method ${owner}.${name}`);
  const end = source.indexOf("\n    };", start);
  assert.ok(end > start, `missing method end for ${owner}.${name}`);
  return source.slice(start, end + "\n    };".length);
}

// Stands in for the browser's MouseEvent/KeyboardEvent: the one constructor
// the harness allows, so verifyEvent runs its real checks.
class TrustedEvent {}

// Elements keep their attributes, children and handlers; `trigger` runs the
// handlers in binding order with an event shaped like jQuery's (the DOM event
// under `originalEvent`). A handler's exception propagates, as it does from
// a jQuery handler, and stops the ones after it.
function fakeDom() {
  class Elem {
    constructor(selector, attrs) {
      this.selector = selector;
      this.attrs = attrs || {};
      this.dataset = {};
      if (this.attrs["data-value"] != null) this.dataset.value = String(this.attrs["data-value"]);
      this.handlers = {};
      this.children = [];
      this.parts = {};
      this.value = "";
      this.length = 1;
      this[0] = this;
    }
    append(child) { this.children.push(child); return this; }
    text(value) { this.content = value; return this; }
    html(value) { this.markup = value; return this; }
    val() { return this.value; }
    on(event, handler) { (this.handlers[event] = this.handlers[event] || []).push(handler); return this; }
    first() { return this.children[0]; }
    focus() { return this; }
    scrollLeft() { return this; }
    trigger(event, fields) {
      const original = Object.assign(new TrustedEvent(), { isTrusted: true, currentTarget: this }, fields || {});
      const e = { originalEvent: original, currentTarget: this, keyCode: original.keyCode };
      for (const handler of this.handlers[event] || []) handler.call(this, e);
    }
  }
  const $ = function (selector, within) {
    if (within instanceof Elem) return within.parts[selector] || new Elem(selector);
    return new Elem(selector, within);
  };
  return { $, Elem };
}

function wrapper() {
  const dom = fakeDom();
  const context = vm.createContext({ window: {}, $: dom.$ });
  vm.runInContext(`var Wrapper = function() {}; var EpixWebsocket = function() {}; var indexOf = [].indexOf;
    ${method("Wrapper", "handleMessageWebsocket")}
    ${method("Wrapper", "nodeDialogAnswer")}
    ${method("Wrapper", "displayConfirm")}
    ${method("Wrapper", "displayPrompt")}
    ${method("Wrapper", "verifyEvent")}
    ${method("EpixWebsocket", "response")}
    ${method("EpixWebsocket", "send")}
  `, context);
  const frames = [];
  const shown = [];
  // The chrome's socket, numbered from 1000000 as the Wrapper constructor
  // sets it: the node accepts a dialog's answer only from these ids.
  const socket = Object.assign(Object.create(context.EpixWebsocket.prototype), {
    next_message_id: 1000000,
    connected: true,
    waiting_cb: {},
    message_queue: [],
    ws: { send(frame) { frames.push(JSON.parse(frame)); } },
    log() {},
  });
  const instance = Object.assign(Object.create(context.Wrapper.prototype), {
    ws: socket,
    allowed_event_constructors: [TrustedEvent],
    notifications: {
      // Like Notifications.add, the close cross closes the notification
      // with a handler bound before the dialog's own close-cross handler.
      add(id, type, body) {
        const elem = new dom.Elem("notification");
        const entry = { id, type, body, elem, closed: false };
        elem.parts[".close"] = new dom.Elem(".close").on("click", () => { entry.closed = true; return false; });
        shown.push(entry);
        return elem;
      },
    },
    sendInner() { throw new Error("a node dialog is never handed to the page"); },
    log() {},
  });
  return { instance, frames, shown, Elem: dom.Elem };
}

const confirmButton = entry => entry.body.children[0].children[0];
const closeCross = entry => entry.elem.parts[".close"];

test("the node's confirm answers its button once, from the chrome's own ids", () => {
  const { instance, frames, shown } = wrapper();
  instance.handleMessageWebsocket({ cmd: "confirm", params: ["Add <b>2</b> new xite?", "Add"], id: 41 });
  assert.equal(shown.length, 1);
  assert.equal(shown[0].type, "ask");
  const add = confirmButton(shown[0]);
  assert.equal(add.content, "Add");
  add.trigger("click");
  add.trigger("click");
  closeCross(shown[0]).trigger("click");
  assert.deepEqual(frames, [{ cmd: "response", to: 41, result: 1, id: 1000000 }],
    "one answer: a double click or a later close sends nothing more");
});

test("closing the node's confirm with its close cross answers it declined", () => {
  const { instance, frames, shown } = wrapper();
  instance.handleMessageWebsocket({ cmd: "confirm", params: ["Add <b>2</b> new xite?", "Add"], id: 42 });
  closeCross(shown[0]).trigger("click");
  assert.equal(shown[0].closed, true, "the notification's own close still runs");
  assert.deepEqual(frames, [{ cmd: "response", to: 42, result: false, id: 1000000 }],
    "the node stops waiting at once instead of holding the request open");
  confirmButton(shown[0]).trigger("click");
  assert.equal(frames.length, 1, "the button of a dismissed dialog answers nothing");
});

test("a click that fails verifyEvent answers nothing; a real one still does", () => {
  const { instance, frames, shown, Elem } = wrapper();
  instance.handleMessageWebsocket({ cmd: "confirm", params: ["Add <b>2</b> new xite?", "Add"], id: 43 });
  const add = confirmButton(shown[0]);
  assert.throws(() => add.trigger("click", { isTrusted: false }), error => /not trusted/.test(error));
  assert.throws(() => add.trigger("click", { currentTarget: new Elem("decoy") }), error => /Invalid event target/.test(error));
  assert.deepEqual(frames, [], "no answer from an untrusted or misdirected event");
  add.trigger("click");
  assert.deepEqual(frames, [{ cmd: "response", to: 43, result: 1, id: 1000000 }]);
});

test("the node's prompt answers the typed text once, or null when closed", () => {
  const { instance, frames, shown } = wrapper();
  instance.handleMessageWebsocket({ cmd: "prompt", params: ["Your name?", "text", "OK"], id: 51 });
  const [input, ok] = shown[0].body.children;
  assert.equal(ok.content, "OK");
  input.value = "alice";
  input.trigger("keyup", { keyCode: 65 });
  assert.deepEqual(frames, [], "only Enter submits");
  input.trigger("keyup", { keyCode: 13 });
  input.trigger("keyup", { keyCode: 13 });
  ok.trigger("click");
  assert.deepEqual(frames, [{ cmd: "response", to: 51, result: "alice", id: 1000000 }]);

  instance.handleMessageWebsocket({ cmd: "prompt", params: ["Your name?", "text", "OK"], id: 52 });
  closeCross(shown[1]).trigger("click");
  shown[1].body.children[1].trigger("click");
  assert.deepEqual(frames.slice(1), [{ cmd: "response", to: 52, result: null, id: 1000001 }],
    "closing answers null, once, from the next chrome id");
});
