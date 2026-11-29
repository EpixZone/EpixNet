// Run: node --test ui/tests/wrapper-displaced-dialogs.test.cjs
// A dialog the node pushes (`confirm`/`prompt`) shares its toast with any
// newer dialog of the same caption: the production Notifications.add closes
// the older toast to show the newer one in its place. The node waits for an
// answer to every dialog while the page is open, so a dialog that leaves the
// screen this way must answer too (as declined), or its caller waits for an
// answer nobody can give. Production Notifications, Wrapper and socket
// methods run over a small stand-in for jQuery's DOM.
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

// Stands in for the browser's MouseEvent/KeyboardEvent (see verifyEvent).
class TrustedEvent {}

// Elements with a tag, classes, attributes, children and handlers, found by
// the simple selectors the wrapper uses (`.a.b`, `tag`, `a, b`). A closing
// toast stays in the document until `flush()` ends its animation.
function fakeDom() {
  const pending = [];
  class El {
    constructor(tag, classes, attrs) {
      this.tag = tag;
      this.classes = new Set(classes || []);
      this.attrs = Object.assign({}, attrs || {});
      this.dataset = {};
      if (this.attrs["data-value"] != null) this.dataset.value = String(this.attrs["data-value"]);
      this.children = [];
      this.parent = null;
      this.handlers = {};
      this.store = {};
      this.markup = "";
      this.content = "";
      this.value = "";
    }
    matches(selector) {
      const m = /^([a-z]*)((?:\.[A-Za-z0-9_-]+)*)$/.exec(selector.trim());
      assert.ok(m, `unsupported selector ${selector}`);
      const classes = m[2].split(".").filter(Boolean);
      return (!m[1] || m[1] === this.tag) && classes.every(c => this.classes.has(c));
    }
    descendants() {
      return this.children.flatMap(child => [child, ...child.descendants()]);
    }
    copy() {
      const el = new El(this.tag, [...this.classes], this.attrs);
      for (const child of this.children) {
        const c = child.copy();
        c.parent = el;
        el.children.push(c);
      }
      return el;
    }
    detach() {
      if (this.parent) this.parent.children = this.parent.children.filter(c => c !== this);
      this.parent = null;
    }
  }
  const documentEl = new El("html");
  class Q {
    constructor(els) {
      this.els = els;
      this.length = els.length;
      els.forEach((el, i) => { this[i] = el; });
    }
    each(fn) { this.els.forEach(fn); return this; }
    addClass(c) { return this.each(el => c.split(/\s+/).filter(Boolean).forEach(x => el.classes.add(x))); }
    removeClass(c) { return this.each(el => el.classes.delete(c)); }
    html(markup) { return this.each(el => { el.markup = markup; el.children = []; }); }
    text(value) { return this.each(el => { el.content = value; }); }
    val() { return this.els[0] ? this.els[0].value : undefined; }
    append(other) {
      const target = this.els[0];
      for (const el of other.els) { el.detach(); el.parent = target; target.children.push(el); }
      return this;
    }
    appendTo(other) { other.append(this); return this; }
    remove() { return this.each(el => el.detach()); }
    clone() { return new Q(this.els.map(el => el.copy())); }
    on(event, handler) {
      return this.each(el => { (el.handlers[event] = el.handlers[event] || []).push(handler); });
    }
    triggerHandler(event) {
      const el = this.els[0];
      let result;
      for (const handler of (el && el.handlers[event]) || []) result = handler.call(el, { type: event });
      return result;
    }
    trigger(event, fields) {
      return this.each(el => {
        const original = Object.assign(new TrustedEvent(), { isTrusted: true, currentTarget: el }, fields || {});
        const e = { type: event, originalEvent: original, currentTarget: el, keyCode: original.keyCode };
        for (const handler of [...(el.handlers[event] || [])]) handler.call(el, e);
      });
    }
    data(key, value) {
      if (arguments.length < 2) return this.els[0] ? this.els[0].store[key] : undefined;
      return this.each(el => { el.store[key] = value; });
    }
    first() { return new Q(this.els.slice(0, 1)); }
    focus() { return this; }
    scrollLeft() { return this; }
    css() { return this; }
    cssLater() { return this; }
    animate() { return this; }
    stop() { return this; }
    outerWidth() { return 300; }
    outerHeight() { return 40; }
    slideUp(ms, done) {
      this.each(el => { el.sliding = true; });
      pending.push(() => done.call(this));
      return this;
    }
  }
  function select(selector, roots) {
    const parts = selector.split(",").map(s => s.trim());
    const found = [];
    for (const root of roots) {
      for (const el of root.descendants()) {
        if (parts.some(p => el.matches(p)) && !found.includes(el)) found.push(el);
      }
    }
    return new Q(found);
  }
  const $ = function (what, context) {
    if (what instanceof Q) return what;
    if (what instanceof El) return new Q([what]);
    if (typeof what === "string" && what.trim().startsWith("<")) {
      const m = /^<([a-z]+)([^>]*)>/i.exec(what.trim());
      const cls = /class=['"]([^'"]*)['"]/.exec(m[2]);
      const attrs = context || {};
      const classes = (cls ? cls[1] : (attrs["class"] || "")).split(/\s+/).filter(Boolean);
      const el = new El(m[1].toLowerCase(), classes, attrs);
      el.markup = what;
      return new Q([el]);
    }
    if (context) return select(what, context instanceof Q ? context.els : [context]);
    return select(what, [documentEl]);
  };
  // The wrapper page's notification area with its toast template.
  const area = new El("div", ["notifications"]);
  area.parent = documentEl;
  documentEl.children.push(area);
  const template = new El("div", ["notification", "template"]);
  for (const cls of ["notification-icon", "body", "close"]) {
    const part = new El("div", [cls]);
    part.parent = template;
    template.children.push(part);
  }
  template.parent = area;
  area.children.push(template);
  const flush = () => { while (pending.length) pending.shift()(); };
  return { $, Q, El, area, flush };
}

function wrapper(options) {
  const dom = fakeDom();
  const inner = [];
  const context = vm.createContext({ window: {}, $: dom.$, setTimeout });
  vm.runInContext(`var Wrapper = function() {}; var EpixWebsocket = function() {};
    var Notifications = function(elem) { this.elem = elem; };
    var indexOf = [].indexOf;
    ${method("Notifications", "add")}
    ${method("Notifications", "close")}
    ${method("Wrapper", "handleMessageWebsocket")}
    ${method("Wrapper", "nodeDialogAnswer")}
    ${method("Wrapper", "displayConfirm")}
    ${method("Wrapper", "displayPrompt")}
    ${method("Wrapper", "actionConfirm")}
    ${method("Wrapper", "actionPrompt")}
    ${method("Wrapper", "pageNotificationId")}
    ${method("Wrapper", "toHtmlSafe")}
    ${method("Wrapper", "verifyEvent")}
    ${method("EpixWebsocket", "response")}
    ${method("EpixWebsocket", "send")}
  `, context);
  const frames = [];
  // The chrome's socket, numbered from 1000000 as the Wrapper constructor
  // sets it: the node takes a dialog's answer only from these ids.
  const socket = Object.assign(Object.create(context.EpixWebsocket.prototype), {
    next_message_id: 1000000,
    connected: true,
    waiting_cb: {},
    message_queue: [],
    ws: { send(frame) { frames.push(JSON.parse(frame)); } },
    log() {},
  });
  const notifications = new context.Notifications(new dom.Q([dom.area]));
  const instance = Object.assign(Object.create(context.Wrapper.prototype), {
    ws: socket,
    allowed_event_constructors: [TrustedEvent],
    notifications,
    sendInner(message) {
      if (!(options && options.page)) throw new Error("a node dialog is never handed to the page");
      inner.push(message);
    },
    log() {},
  });
  // The dialogs in the notification area that are not on their way out.
  const open = () => dom.area.children.filter(el => el.classes.has("notification-ask") && !el.sliding);
  const shown = () => dom.area.children.filter(el => el.classes.has("notification-ask"));
  // A part of a toast (its button, its close cross), to click.
  const button = (toast, cls) => dom.$(toast.descendants().find(el => el.classes.has(cls)));
  // A message as the page's frame sends it: built in the wrapper's realm, so
  // the wrapper's `instanceof Array` checks see its params as an array.
  const page = (message) => vm.runInContext("(" + JSON.stringify(message) + ")", context);
  // What the page was answered, as plain JSON.
  const answered = () => JSON.parse(JSON.stringify(inner));
  return { instance, frames, inner, answered, page, open, shown, button, flush: dom.flush, dom };
}

test("a node confirm replaced by a newer one of the same caption answers declined at once", () => {
  const { instance, frames, shown, button, flush } = wrapper();
  instance.handleMessageWebsocket({ cmd: "confirm", params: ["Add <b>2</b> new xite?", "Add"], id: 41 });
  assert.equal(shown().length, 1);
  instance.handleMessageWebsocket({ cmd: "confirm", params: ["Add <b>1</b> new xite?", "Add"], id: 42 });
  assert.deepEqual(frames, [{ cmd: "response", to: 41, result: false, id: 1000000 }],
    "the replaced dialog frees its caller instead of leaving it waiting");
  flush();
  assert.equal(shown().length, 1, "one toast per caption, as before");
  button(shown()[0], "button-Add").trigger("click");
  assert.deepEqual(frames.slice(1), [{ cmd: "response", to: 42, result: 1, id: 1000001 }],
    "the newer dialog answers its own button");
});

test("a node prompt replaced by a newer prompt answers null at once", () => {
  const { instance, frames, shown, flush } = wrapper();
  instance.handleMessageWebsocket({ cmd: "prompt", params: ["Your name?", "text", "OK"], id: 51 });
  instance.handleMessageWebsocket({ cmd: "prompt", params: ["Your city?", "text", "OK"], id: 52 });
  assert.deepEqual(frames, [{ cmd: "response", to: 51, result: null, id: 1000000 }]);
  flush();
  assert.equal(shown().length, 1);
});

test("a dialog that was already answered sends nothing more when replaced while it closes", () => {
  const { instance, frames, shown, button } = wrapper();
  instance.handleMessageWebsocket({ cmd: "confirm", params: ["Add <b>2</b> new xite?", "Add"], id: 61 });
  button(shown()[0], "button-Add").trigger("click");
  // Its toast is still on its way out when the next one comes.
  assert.equal(shown().length, 1);
  instance.handleMessageWebsocket({ cmd: "confirm", params: ["Add <b>2</b> new xite?", "Add"], id: 62 });
  assert.deepEqual(frames, [{ cmd: "response", to: 61, result: 1, id: 1000000 }],
    "one answer: the click, not a decline after it");
});

test("a dialog closed with its cross answers once, also when replaced afterwards", () => {
  const { instance, frames, shown, open, button } = wrapper();
  instance.handleMessageWebsocket({ cmd: "confirm", params: ["Grant?", "Grant"], id: 71 });
  button(shown()[0], "close").trigger("click");
  assert.equal(open().length, 0, "the cross closes the toast");
  instance.handleMessageWebsocket({ cmd: "confirm", params: ["Grant?", "Grant"], id: 72 });
  assert.deepEqual(frames, [{ cmd: "response", to: 71, result: false, id: 1000000 }]);
});

test("a chrome dialog chosen and on its way out is not dismissed by its replacement", () => {
  const { instance, frames, shown, button } = wrapper();
  const answers = [];
  // Grant was tapped: the grant's own answer comes when the node confirms it.
  instance.displayConfirm("This xite requests permission: <b>Merger:GitEpix</b>", "Grant",
    () => answers.push("granted"), void 0, () => answers.push("dismissed"));
  button(shown()[0], "button-Grant").trigger("click");
  instance.handleMessageWebsocket({ cmd: "confirm", params: ["This xite requests permission to read files from xite epix1y", "Grant"], id: 91 });
  assert.deepEqual(answers, ["granted"], "a chosen dialog keeps its choice");
  assert.deepEqual(frames, []);
});

test("the chrome's own dialog replaced by a node dialog of its caption ends as dismissed", () => {
  const { instance, frames } = wrapper();
  const answers = [];
  // The permission request a page made, shown by the chrome itself.
  instance.displayConfirm("This xite requests permission: <b>Cors:epix1x</b>", "Grant",
    () => answers.push("granted"), void 0, () => answers.push("dismissed"));
  instance.handleMessageWebsocket({ cmd: "confirm", params: ["This xite requests permission to read files from xite epix1y", "Grant"], id: 81 });
  assert.deepEqual(answers, ["dismissed"], "the page is told, instead of waiting on a dialog that is gone");
  assert.deepEqual(frames, [], "the node's own dialog is still open");
});

// A page's own wrapperConfirm and wrapperPrompt: answered only by the user.
// They shared a toast with every dialog of their caption (every prompt with
// every other prompt, the node's included), so a newer one closed an older
// one that then never answered its page. An answer made up for the user is
// no fix: many pages run the action in a callback that ignores the result
// (`["Are you sure?", "Shut down EpixNet"], () => {...}`). Each page dialog
// now has its own toast, so none closes another.

test("two page confirms of the same caption both stay and each answers its own request", () => {
  const { instance, answered, page, frames, open, button, flush } = wrapper({ page: true });
  instance.actionConfirm(page({ cmd: "wrapperConfirm", params: ["Delete <b>first</b>?", "Delete"], id: 7 }));
  instance.actionConfirm(page({ cmd: "wrapperConfirm", params: ["Delete <b>second</b>?", "Delete"], id: 8 }));
  flush();
  assert.equal(open().length, 2, "the newer confirm does not close the older one");
  assert.deepEqual(answered(), [], "nothing is answered for the user");
  const [first, second] = open();
  button(first, "button-Delete").trigger("click");
  button(second, "button-Delete").trigger("click");
  assert.deepEqual(answered(), [
    { cmd: "response", to: 7, result: 1 },
    { cmd: "response", to: 8, result: 1 },
  ]);
  assert.deepEqual(frames, [], "page dialogs never answer the node");
});

test("two page prompts both stay and each answers its own request", () => {
  const { instance, answered, page, open, button, flush } = wrapper({ page: true });
  instance.actionPrompt(page({ cmd: "wrapperPrompt", params: ["Name?", "text"], id: 21 }));
  instance.actionPrompt(page({ cmd: "wrapperPrompt", params: ["City?", "text"], id: 22 }));
  flush();
  assert.equal(open().length, 2, "the newer prompt does not close the older one");
  const answer = (toast, value) => {
    toast.descendants().find(el => el.tag === "input").value = value;
    button(toast, "button-OK").trigger("click");
  };
  const [first, second] = open();
  answer(first, "Ada");
  answer(second, "Turin");
  assert.deepEqual(answered(), [
    { cmd: "response", to: 21, result: "Ada" },
    { cmd: "response", to: 22, result: "Turin" },
  ]);
});

test("a node prompt and a page prompt do not close each other", () => {
  const { instance, answered, page, frames, open, flush } = wrapper({ page: true });
  instance.actionPrompt(page({ cmd: "wrapperPrompt", params: ["Name?", "text"], id: 31 }));
  instance.handleMessageWebsocket({ cmd: "prompt", params: ["Node question?", "text", "OK"], id: 32 });
  flush();
  assert.equal(open().length, 2);
  assert.deepEqual(frames, [], "the node prompt was not displaced either");
  assert.deepEqual(answered(), []);
});

test("a page confirm closed with its cross still answers nothing for the user", () => {
  const { instance, answered, page, open, button } = wrapper({ page: true });
  instance.actionConfirm(page({ cmd: "wrapperConfirm", params: ["Shut down?", "Shut down EpixNet"], id: 41 }));
  button(open()[0], "close").trigger("click");
  instance.actionConfirm(page({ cmd: "wrapperConfirm", params: ["Shut down?", "Shut down EpixNet"], id: 42 }));
  assert.deepEqual(answered(), [], "no answer the user did not give");
});
