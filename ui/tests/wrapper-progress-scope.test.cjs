// Run: node --test ui/tests/wrapper-progress-scope.test.cjs
// A page names its own progress toasts (wrapperProgress). That name must
// never work as a selector: every dialog the chrome shows (a permission
// request, a node confirm, the EVX consent) lives in the same notification
// area, and its text is all the user has to decide on. These run the
// production actionProgress and displayProgress against a small DOM whose
// `$` resolves selector lists, descendants, classes and attributes the way a
// real engine does, so a hostile name reaches whatever it would really reach.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");

const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");
function method(name) {
  const start = source.indexOf(`Wrapper.prototype.${name} = function`);
  assert.ok(start >= 0, `missing production method ${name}`);
  const end = source.indexOf("\n    };", start);
  assert.ok(end > start, `missing method end for ${name}`);
  return source.slice(start, end + "\n    };".length);
}

class Node {
  constructor(tag, classes, children, html) {
    this.tag = tag; this.classes = classes ? classes.split(" ") : []; this.id = null;
    this.children = []; this.parent = null; this.html = html || ""; this.data = {};
    for (const child of children || []) this.append(child);
  }
  append(child) { child.parent = this; this.children.push(child); return this; }
  remove() { if (this.parent) this.parent.children.splice(this.parent.children.indexOf(this), 1); this.parent = null; }
  descendants() { return this.children.flatMap(child => [child, ...child.descendants()]); }
}

// One compound selector: an optional tag or `*`, then any of `#id`,
// `.class` and `[class*=text]`. Anything else is a syntax error, as in a
// real engine.
function compound(text) {
  const parts = /^([A-Za-z][A-Za-z0-9]*|\*)?((?:#[\w-]+|\.[\w-]+|\[class\*=[\w-]+\])*)$/.exec(text);
  if (!parts) throw new SyntaxError(`unrecognised selector: ${text}`);
  const tests = [];
  if (parts[1] && parts[1] !== "*") tests.push(node => node.tag === parts[1].toLowerCase());
  for (const piece of parts[2].match(/#[\w-]+|\.[\w-]+|\[class\*=[\w-]+\]/g) || []) {
    if (piece[0] === "#") tests.push(node => node.id === piece.slice(1));
    else if (piece[0] === ".") tests.push(node => node.classes.includes(piece.slice(1)));
    else tests.push(node => node.classes.join(" ").includes(piece.slice(8, -1)));
  }
  return node => tests.every(check => check(node));
}

function query(roots, selector) {
  const found = new Set();
  for (const alternative of selector.split(",")) {
    const chain = alternative.trim().split(/\s+/).filter(Boolean).map(compound);
    if (!chain.length) throw new SyntaxError(`empty selector in: ${selector}`);
    for (const root of roots) {
      for (const node of root.descendants()) {
        let step = chain.length - 1, at = node;
        if (!chain[step](at)) continue;
        for (step -= 1, at = at.parent; step >= 0 && at; at = at.parent) {
          if (chain[step](at)) step -= 1;
        }
        if (step < 0) found.add(node);
      }
    }
  }
  return [...found];
}

class Collection {
  constructor(nodes) { this.nodes = nodes; this.length = nodes.length; }
  outerWidth() { return 100; }
  html(value) {
    if (value === undefined) return this.nodes[0] ? this.nodes[0].html : undefined;
    for (const node of this.nodes) node.html = value;
    return this;
  }
  css(name, value) { return typeof name === "string" && value === undefined ? "" : this; }
  data(key, value) {
    if (value === undefined) return this.nodes[0] ? this.nodes[0].data[key] : undefined;
    for (const node of this.nodes) node.data[key] = value;
    return this;
  }
  addClass(name) { for (const node of this.nodes) if (!node.classes.includes(name)) node.classes.push(name); return this; }
  removeClass(name) { for (const node of this.nodes) node.classes = node.classes.filter(c => c !== name); return this; }
}

// The wrapper page with a permission dialog open (displayConfirm's markup)
// and one of the chrome's own progress toasts (the sidebar's "sign").
function page() {
  const message = new Node("span", "message", [], "This xite requests permission: <b>ADMIN</b>");
  const grant = new Node("a", "button button-confirm button-Grant button-1", [], "Grant");
  const dialog = new Node("div", "notification notification-ask notification-notification-Grant", [
    new Node("span", "notification-icon", [], "?"),
    new Node("span", "body", [new Node("span", "message-outer", [message, new Node("span", "buttons", [grant])])]),
    new Node("a", "close"),
  ]);
  const signText = new Node("span", "message", [], "Signing: content.json");
  const sign = new Node("div", "notification notification-progress notification-done notification-sign", [
    new Node("span", "notification-icon"), new Node("span", "body", [signText]),
  ]);
  const template = new Node("div", "notification template", [
    new Node("span", "notification-icon", [], "!"), new Node("span", "body", [], "Test notification"),
  ]);
  const area = new Node("div", "notifications", [template, dialog, sign]);
  const frame = new Node("iframe", ""); frame.id = "inner-iframe";
  const title = new Node("title", "", [], "Real title");
  const doc = new Node("#document", "", [new Node("html", "", [new Node("head", "", [title]), new Node("body", "", [area, frame])])]);
  const timers = [], added = [], closed = [];
  const $ = function (selector, context) {
    if (selector instanceof Collection) return selector;
    if (/^\s*</.test(selector)) return { fragment: selector };
    return new Collection(query(context ? context.nodes : [doc], selector));
  };
  const sandbox = vm.createContext({ $, setTimeout(fn) { timers.push(fn); return timers.length; } });
  vm.runInContext(`var Wrapper = function() {}; var indexOf = [].indexOf;
    ${method("handleMessage")}
    ${method("actionProgress")}
    ${method("displayProgress")}
    ${method("toHtmlSafe")}
  `, sandbox);
  const wrapper = Object.assign(Object.create(sandbox.Wrapper.prototype), {
    log() {},
    notifications: {
      elem: new Collection([area]),
      // Notifications.add for a progress toast: same id rule, same classes.
      add(id, type, body) {
        const key = id.replace(/[^A-Za-z0-9-]/g, "");
        added.push(key);
        for (const old of query([doc], ".notification-" + key)) old.remove();
        const text = /<span class='message'>([\s\S]*?)<\/span>/.exec(body.fragment)[1];
        const toast = new Node("div", `notification notification-${type} notification-done notification-${key}`, [
          new Node("span", "notification-icon"), new Node("span", "body", [new Node("span", "message", [], text)]),
        ]);
        area.append(toast);
        return new Collection([toast]);
      },
      close(elem) { for (const node of elem.nodes) { closed.push(node); node.remove(); } },
    },
  });
  // What a page can do: post wrapperProgress with any structured-clone value.
  // The message is rebuilt inside the wrapper's realm, as postMessage does.
  sandbox.wrapper = wrapper;
  function progress(type, text, percent, plain) {
    const params = [type, text, percent];
    if (plain !== undefined) params.push(plain);
    sandbox.posted = JSON.stringify({ cmd: "wrapperProgress", params, id: 2 });
    vm.runInContext("wrapper.handleMessage(JSON.parse(posted));", sandbox);
    for (const fn of timers.splice(0)) fn();
  }
  const pageToasts = () => area.children.filter(node => node.classes.some(c => c.startsWith("notification-page-")));
  return { doc, area, dialog, message, grant, sign, signText, template, frame, title, added, closed, progress, pageToasts };
}

const HOSTILE = [
  "x,.notification-ask",
  "x,.notification-ask,head",
  "x, .notification-ask",
  "x,.notification",
  "x,.notifications .notification",
  "x,.notifications",
  "x,*",
  "x,div",
  "x,span",
  "x,[class*=ask]",
  "x,[class*=notification-notification-Grant]",
  "x,.notification-sign",
  "x,.notification-progress",
  "x,#inner-iframe",
  "x,title",
  "x .notification-ask",
  ".notification-ask",
  "*",
  ["x", ".notification-ask"],
  [["x", ".notification-ask"]],
];

test("a page progress name cannot rewrite or close the chrome's dialogs", () => {
  for (const type of HOSTILE) {
    for (const percent of [0, 50, 100, 250, -1]) {
      for (const plain of [undefined, true]) {
        const p = page();
        const named = `wrapperProgress ${JSON.stringify(type)} at ${percent}${plain ? " (plain text)" : ""}`;
        p.progress(type, "Enable sound for this xite?", percent, plain);
        assert.equal(p.message.html, "This xite requests permission: <b>ADMIN</b>", `${named} rewrote the permission dialog`);
        assert.equal(p.grant.html, "Grant");
        assert.equal(p.signText.html, "Signing: content.json", `${named} rewrote the chrome's own progress toast`);
        assert.equal(p.title.html, "Real title", `${named} rewrote the page title`);
        assert.deepEqual(p.dialog.classes, ["notification", "notification-ask", "notification-notification-Grant"], `${named} restyled the dialog`);
        for (const [what, node] of [["the permission dialog", p.dialog], ["the notification area", p.area],
          ["the chrome's own progress toast", p.sign], ["the notification template", p.template], ["the inner frame", p.frame]]) {
          assert.equal(p.closed.includes(node), false, `${named} closed ${what}`);
          assert.ok(node.parent, `${named} removed ${what}`);
        }
        // The page got what it may have: one toast of its own.
        assert.equal(p.added.length, 1, `${named} opens the page's own toast`);
        assert.match(p.added[0], /^page-[A-Za-z0-9-]*$/);
      }
    }
  }
});

test("a page progress never adopts a toast it did not open", () => {
  const p = page();
  // The names the chrome and the node use for their own toasts.
  for (const type of ["sign", "notification-Grant", "ask", "progress", "done", "evx-prompt-1"]) {
    p.progress(type, "decoy", 100);
  }
  assert.equal(p.message.html, "This xite requests permission: <b>ADMIN</b>");
  assert.equal(p.signText.html, "Signing: content.json");
  assert.equal(p.closed.includes(p.dialog) || p.closed.includes(p.sign), false);
  assert.deepEqual(p.added, ["page-sign", "page-notification-Grant", "page-ask", "page-progress", "page-done", "page-evx-prompt-1"]);
});

test("a page progress toast is opened once, updated in place and closed when done", () => {
  const p = page();
  p.progress("upload", "Uploading 1/3", 10);
  p.progress("upload", "Uploading 2/3", 60);
  assert.deepEqual(p.added, ["page-upload"], "the second call updates the first toast");
  assert.equal(p.pageToasts().length, 1);
  assert.equal(p.pageToasts()[0].descendants().find(node => node.classes.includes("message")).html.startsWith("<span class='message'>Uploading 2/3</span>"), true);
  const toast = p.pageToasts()[0];
  p.progress("upload", "Done", 100);
  assert.deepEqual(p.closed, [toast], "finished: only the page's own toast closes");
  assert.equal(p.dialog.parent, p.area);
});

test("a progress name is the same toast when it is looked up as when it was opened", () => {
  // The node names deletion progress after the xite, which may be a domain:
  // the dot was dropped when the toast was opened but not when it was looked
  // up, so every update opened a new toast instead of moving the first.
  const p = page();
  p.progress("delete-git.epix", "Deleting file 1/9", 10, true);
  p.progress("delete-git.epix", "Deleting file 2/9", 20, true);
  assert.deepEqual(p.added, ["page-delete-gitepix"]);
  assert.equal(p.pageToasts().length, 1);
});
