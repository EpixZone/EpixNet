// Run: node --test ui/tests/wrapper-origin-security.test.cjs
// Navigation keeps an iframe's WindowProxy. Its new document must not inherit
// the previous xite's wrapper authority, even if its URL contains the nonce.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");

const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");
const start = source.indexOf("  Wrapper = (function () {");
const end = source.indexOf("\n  origin = ", start);
assert.ok(start >= 0 && end > start, "production Wrapper class must be available");
const wrapperClass = source.slice(start, end);
const A = "http://epix-epix1talk58lw26c0cyrtuu8axptne2p6zf33s7xxwu.localhost:42222";
const B = "http://epix-epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c.localhost:42222";
const NODE = "http://127.0.0.1:42222";

function fixture({ opaque = false, nonceSecurity = true, src = `${A}/index.html?wrapper_nonce=fixtureNonce` } = {}) {
  const accepted = [], directCommands = [], outgoing = [];
  const inner = { postMessage(message, targetOrigin) { outgoing.push({ message, targetOrigin }); } };
  const sandbox = opaque ? "allow-scripts allow-forms" : "allow-scripts allow-forms allow-same-origin";
  const frame = {
    contentWindow: inner,
    src,
    sandbox: { contains: token => sandbox.split(" ").includes(token) },
    getAttribute: name => name === "src" ? src : name === "sandbox" ? sandbox : null,
  };
  const window = {
    wrapper_nonce: "fixtureNonce", postmessage_nonce_security: nonceSecurity,
    iframe_src: src, location: new URL(`${NODE}/alpha.epix/`),
  };
  const document = {
    baseURI: `${NODE}/alpha.epix/`,
    getElementById: id => id === "inner-iframe" ? frame : null,
  };
  const context = vm.createContext({ window, document, URL, console, TextEncoder });
  vm.runInContext(`var Wrapper, indexOf = [].indexOf, slice = [].slice;
    var bind = function(fn, self) { return function() { return fn.apply(self, arguments); }; };
    ${wrapperClass}`, context);
  const wrapper = Object.assign(Object.create(context.Wrapper.prototype), {
    inner, opener_tested: true,
    log() {},
    handleMessage(message) { accepted.push(message); },
    ws: { cmd(command, params) { directCommands.push({ command, params }); } },
  });
  function send(origin, overrides = {}) {
    const message = { cmd: "fileWrite", params: ["data/fixture.txt", "fixture"], wrapper_nonce: "fixtureNonce" };
    wrapper.onMessageInner(Object.assign({ source: inner, origin, data: message }, overrides));
    return message;
  }
  return { wrapper, window, document, frame, inner, accepted, directCommands, outgoing, send, context };
}

test("another xite in the same WindowProxy cannot reuse the wrapper nonce", () => {
  for (const nonceSecurity of [true, false]) {
    const f = fixture({ nonceSecurity });
    f.send(B);
    assert.equal(f.accepted.length, 0, `foreign origin accepted with nonce security ${nonceSecurity}`);
  }
});

test("the configured content origin can still send page commands", () => {
  const f = fixture();
  const message = f.send(A);
  assert.equal(f.accepted.length, 1);
  assert.equal(f.accepted[0], message);
});

test("origin binding rejects missing, malformed, opaque and different-port senders", () => {
  for (const origin of [undefined, null, "", "null", `${A}/`, `${A}/page.html`, A.replace(":42222", ":31234"), NODE]) {
    const f = fixture();
    f.send(origin);
    assert.equal(f.accepted.length, 0, `accepted ${String(origin)}`);
  }
});

test("opaque frames accept only the browser's literal null origin", () => {
  const valid = fixture({ opaque: true });
  valid.send("null");
  assert.equal(valid.accepted.length, 1);
  for (const origin of [A, B, NODE, undefined, null, ""]) {
    const f = fixture({ opaque: true });
    f.send(origin);
    assert.equal(f.accepted.length, 0, `opaque frame accepted ${String(origin)}`);
  }
});

test("an allowed origin does not replace the source-window or nonce checks", () => {
  const foreignWindow = fixture();
  foreignWindow.send(A, { source: {} });
  assert.equal(foreignWindow.accepted.length, 0);
  const wrongNonce = fixture();
  wrongNonce.send(A, { data: { cmd: "fileWrite", wrapper_nonce: "wrongNonce" } });
  assert.equal(wrongNonce.accepted.length, 0);
});

test("a foreign document cannot bypass origin binding with the xID message shortcut", () => {
  const f = fixture();
  f.send(B, { data: { type: "xid-identity-linked", address: "fixture-address", wrapper_nonce: "fixtureNonce" } });
  assert.equal(f.directCommands.length, 0);
  f.send(A, { data: { type: "xid-identity-linked", address: "fixture-address" } });
  assert.equal(f.directCommands.length, 0, "an ordinary xite cannot elevate an identity change");
  const xid = fixture({src: B + "/index.html"});
  xid.window.is_xid_xite = true;
  xid.send(A, { data: { type: "xid-identity-linked", address: "fixture-address" } });
  assert.equal(xid.directCommands.length, 0);
  xid.send(B, { data: { type: "xid-identity-linked", address: "fixture-address" } });
  assert.equal(xid.directCommands.length, 1);
  assert.equal(xid.directCommands[0].command, "identityLinkComplete");
  xid.window.ui_restrict = true;
  xid.send(B, { data: { type: "xid-identity-linked", address: "fixture-address" } });
  assert.equal(xid.directCommands.length, 1, "gateway visitors cannot select identities");
});

test("origin comparison uses the trusted initial URL after cross-origin navigation", () => {
  const f = fixture();
  // A document navigation keeps the frame element and WindowProxy. The
  // server-provided iframe_src remains A even if the current frame navigates B.
  f.frame.src = `${B}/index.html?wrapper_nonce=fixtureNonce`;
  f.send(B);
  assert.equal(f.accepted.length, 0);
  f.send(A);
  assert.equal(f.accepted.length, 1);
});

test("existing proxy content hosts and explicit same-origin grants retain their exact origin", () => {
  for (const [src, origin] of [
    ["//talk.content.epix/index.html?wrapper_nonce=fixtureNonce", "http://talk.content.epix"],
    ["/alpha.epix/index.html?wrapper_nonce=fixtureNonce", NODE],
  ]) {
    const f = fixture({ src });
    f.send(origin);
    assert.equal(f.accepted.length, 1, origin);
    f.send(B);
    assert.equal(f.accepted.length, 1, "a foreign document was accepted");
  }
});

test("pending responses target the original content origin after frame navigation", () => {
  for (const [src, expected] of [
    [`${A}/index.html`, A],
    ["//talk.content.epix/index.html", "http://talk.content.epix"],
    ["/alpha.epix/index.html", NODE],
  ]) {
    const f = fixture({ src });
    f.frame.src = `${B}/index.html`;
    const message = { cmd: "response", to: 7, result: "private fixture" };
    f.wrapper.sendInner(message);
    assert.equal(f.outgoing.length, 1);
    assert.equal(f.outgoing[0].message, message);
    assert.equal(f.outgoing[0].targetOrigin, expected);
  }
});

test("only opaque frames retain a wildcard response target", () => {
  const f = fixture({ opaque: true });
  f.wrapper.sendInner({ cmd: "response", to: 7, result: "fixture" });
  assert.equal(f.outgoing.length, 1);
  assert.equal(f.outgoing[0].targetOrigin, "*");
});

test("missing and non-HTTP configured origins cannot receive responses", () => {
  for (const src of [undefined, "", "about:blank", "data:text/html,fixture", "http://["]) {
    const f = fixture();
    f.window.iframe_src = src;
    f.wrapper.sendInner({ cmd: "response", to: 7, result: "private fixture" });
    assert.equal(f.outgoing.length, 0, String(src));
  }
});

function pickerFixture(options) {
  const f = fixture(options);
  const inputs = [], replies = [];
  class Input {
    showPicker() { this.shown = true; }
    remove() { this.removed = true; }
  }
  Input.prototype.oncancel = null;
  Object.assign(f.window, {
    isSecureContext: true, ui_restrict: false, HTMLInputElement: Input,
    navigator: { userActivation: { isActive: true } },
  });
  f.document.activeElement = f.frame;
  f.document.createElement = tag => {
    assert.equal(tag, "input");
    return new Input();
  };
  f.document.body = { append(input) { inputs.push(input); } };
  const port = {
    postMessage(reply) { replies.push({ ...reply }); },
    close() { this.closed = true; },
  };
  function pick(origin = A, overrides = {}) {
    const data = { cmd: "wrapperPickFile", wrapper_nonce: "fixtureNonce" };
    f.send(origin, { data, ports: [port], ...overrides });
    assert.deepEqual(f.accepted, [], "picker commands must stay out of the node command path");
    assert.deepEqual(f.directCommands, []);
  }
  function expectUnavailable(origin) {
    pick(origin);
    assert.deepEqual(inputs, []);
    assert.deepEqual(replies, [{ error: "unavailable" }]);
    assert.equal(port.closed, true);
  }
  return { ...f, inputs, port, replies, pick, expectUnavailable };
}

test("the file picker replies only on the requesting port, even after navigation", () => {
  const f = pickerFixture();
  assert.equal(f.wrapper.canPickFile(), true);
  f.pick();
  assert.equal(f.inputs.length, 1);
  const [input] = f.inputs;
  assert.equal(input.type, "file");
  assert.equal(input.hidden, true);
  assert.equal(input.shown, true);
  assert.deepEqual(f.replies, []);
  f.frame.src = B;
  const file = { name: "sample.txt" };
  input.files = [file];
  input.onchange();
  assert.deepEqual(f.replies, [{ file }]);
  assert.deepEqual(f.outgoing, []);
  assert.equal(input.removed, true);
  assert.equal(f.port.closed, true);
});

test("multi-file selection stays on the original port and requires a literal opt-in", () => {
  const request = multiple => {
    const f = pickerFixture();
    f.pick(A, {data: {cmd: "wrapperPickFile", wrapper_nonce: "fixtureNonce", multiple}});
    return f;
  };
  const files = [{name:"first.txt"}, {name:"second.txt"}];
  for (const flag of [true, false, "true", 1]) {
    const f = request(flag);
    const [input] = f.inputs;
    assert.equal(input.multiple, flag === true);
    f.frame.src = B;
    input.files = files;
    input.onchange();
    const reply = f.replies[0];
    if (flag === true) assert.deepEqual([...reply.files], files);
    else assert.deepEqual(reply, {file: files[0]});
    assert.equal(f.replies.length, 1);
    assert.equal(f.port.closed, true);
    assert.equal(input.removed, true);
    assert.deepEqual(f.outgoing, []);
  }
  const f = request(true);
  f.inputs[0].oncancel();
  assert.equal(f.replies[0].files.length, 0);
  assert.equal(f.port.closed, true);
});

test("cancel and browser refusal release the picker and close the port", () => {
  const cancel = pickerFixture();
  cancel.pick();
  cancel.inputs[0].oncancel();
  assert.deepEqual(cancel.replies, [{ file: null }]);
  const refused = pickerFixture();
  refused.window.HTMLInputElement.prototype.showPicker = () => { throw new Error("refused"); };
  refused.pick();
  assert.deepEqual(refused.replies, [{ error: "unavailable" }]);
  for (const f of [cancel, refused]) {
    assert.equal(f.inputs[0].removed, true);
    assert.equal(f.port.closed, true);
  }
});

test("file selection requires an authenticated sender and exactly one reply port", () => {
  const f = pickerFixture();
  f.pick(B);
  f.pick(A, { source: {} });
  f.pick(A, { data: { cmd: "wrapperPickFile", wrapper_nonce: "wrong" } });
  // A page-supplied ID must not turn a malformed picker request into a node command.
  const data = { cmd: "wrapperPickFile", wrapper_nonce: "fixtureNonce", id: 7 };
  for (const ports of [undefined, [], [f.port, pickerFixture().port]]) f.pick(A, { data, ports });
  assert.deepEqual(f.inputs, []);
  assert.deepEqual(f.replies, []);
});

test("file selection requires a secure, isolated frame and browser picker support", () => {
  for (const [options, origin] of [[{ opaque: true }, "null"], [{ src: "/index.html" }, NODE]]) {
    const f = pickerFixture(options);
    assert.equal(f.wrapper.canPickFile(), false, origin);
    f.expectUnavailable(origin);
  }
  for (const disable of [
    w => { w.ui_restrict = true; },
    w => { w.isSecureContext = false; },
    w => { delete w.HTMLInputElement.prototype.showPicker; },
    w => { delete w.HTMLInputElement.prototype.oncancel; },
    w => { delete w.navigator.userActivation; },
  ]) {
    const f = pickerFixture();
    disable(f.window);
    assert.equal(f.wrapper.canPickFile(), false, disable.toString());
    f.expectUnavailable();
  }
});

test("the requesting frame must have focus and a current user gesture", () => {
  for (const invalidate of [
    f => { f.document.activeElement = f.document.body; },
    f => { f.window.navigator.userActivation.isActive = false; },
  ]) {
    const f = pickerFixture();
    invalidate(f);
    f.expectUnavailable();
  }
});

const caller = "epix1talk58lw26c0cyrtuu8axptne2p6zf33s7xxwu";
const provider = "epix1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sam286y";
const providerUrl = NODE + "/" + provider + "/?pick=1";

function xitePicker(options) {
  const f = pickerFixture(options);
  const sent = [], listeners = new Map();
  const popup = {
    opener: f.window,
    location: { replace(url) { popup.url = url; } },
    postMessage(message, origin) { sent.push({ ...message, origin }); },
    close() { this.closed = true; },
    focus() { this.focused = true; },
  };
  f.document.hasFocus = () => true;
  Object.assign(f.window, {
    address: caller, top: f.window, MessageChannel: class {},
    open() { popup.opened = true; return popup; },
    addEventListener(name, handler) { listeners.set(name, handler); },
    removeEventListener(name) { listeners.delete(name); },
    setInterval(fn) { popup.check = fn; },
    setTimeout(fn) { popup.timeout = fn; },
    clearInterval() {}, clearTimeout() {},
  });
  const data = { cmd: "wrapperOpenPicker", wrapper_nonce: "fixtureNonce", address: provider };
  const open = (overrides = {}, origin = A) => f.pick(origin, { data, ...overrides });
  return { ...f, popup, sent, listeners, open, data };
}

test("cross-Xite picker refuses aliases, invalid checksums and forged frame requests", () => {
  const f = xitePicker();
  f.open({}, B);
  f.open({ source: {} });
  f.open({ data: { ...f.data, wrapper_nonce: "stale" } });
  for (const ports of [undefined, [], [f.port, {}]]) f.open({ ports });
  assert.equal(f.popup.opened, undefined);
  assert.deepEqual(f.replies, []);
  for (const address of [123, "talk.epix", provider + "/../", provider.toUpperCase(),
    provider.slice(0, -1) + "t", "https://foreign.invalid/"]) {
    const attempt = xitePicker();
    attempt.open({ data: { ...attempt.data, address } });
    assert.equal(attempt.popup.opened, undefined);
    assert.deepEqual(attempt.replies, [{ type: "unavailable" }]);
    assert.equal(attempt.port.closed, true);
  }
});

test("cross-Xite picker requires a focused secure isolated local frame and a gesture", () => {
  for (const block of [
    f => { f.document.hasFocus = () => false; },
    f => { f.document.activeElement = null; },
    f => { f.frame.contentWindow = {}; },
    f => { f.window.navigator.userActivation.isActive = false; },
    f => { f.window.isSecureContext = false; },
    f => { f.window.ui_restrict = true; },
    f => { f.window.top = {}; },
    f => { f.window.location = new URL("https://gateway.invalid/"); },
    f => { f.window.address = provider; },
    f => { f.window.open = () => null; },
  ]) {
    const f = xitePicker();
    block(f);
    f.open();
    assert.equal(f.popup.opened, undefined, block.toString());
    assert.deepEqual(f.replies, [{ type: "unavailable" }]);
    assert.equal(f.port.closed, true);
  }
  for (const [options, origin] of [[{ opaque: true }, "null"], [{ src: "/index.html" }, NODE]]) {
    const f = xitePicker(options);
    f.open({}, origin);
    assert.equal(f.popup.opened, undefined);
  }
});

test("cross-Xite picker rejects a stale nonce even without site-wide nonce enforcement", () => {
  const f = xitePicker({ nonceSecurity: false });
  f.open({ data: { ...f.data, wrapper_nonce: "stale" } });
  assert.equal(f.popup.opened, undefined);
  assert.deepEqual(f.replies, [{ type: "unavailable" }]);
});

test("only the opened wrapper, expected origin, target address and one port can connect", () => {
  const f = xitePicker();
  f.open();
  assert.equal(f.popup.url, providerUrl);
  assert.equal(f.popup.opener, null);
  f.popup.check();
  assert.deepEqual(f.sent, [{ cmd: "wrapperPickerOffer", address: provider, caller, origin: NODE }]);
  const remote = { close() { this.closed = true; } };
  const data = { cmd: "wrapperPickerConnected", address: provider };
  const receive = f.listeners.get("message");
  const connect = overrides => receive({ source: f.popup, origin: NODE, data, ports: [remote], ...overrides });
  for (const invalid of [{ source: {} }, { origin: A }, { origin: NODE + "1" },
    { data: { ...data, address: caller } }, { ports: [] }, { ports: [remote, remote] }]) {
    connect(invalid);
    assert.equal(remote.onmessage, undefined);
  }
  connect({});
  assert.equal(typeof remote.onmessage, "function");
  f.window.navigator.userActivation.isActive = false;
  const focus = () => f.port.onmessage({ data: { type: "focus" }, ports: [] });
  focus();
  assert.equal(f.popup.focused, undefined);
  f.window.navigator.userActivation.isActive = true;
  focus();
  assert.equal(f.popup.focused, true);
  f.wrapper.newInnerDocument();
  assert.deepEqual(f.replies, [{ type: "cancel" }]);
  assert.equal(f.port.closed && remote.closed, true);
  assert.equal(f.listeners.size, 0);
});

test("timeouts, closed windows and replaced caller frames cancel without forwarding requests", () => {
  for (const [change, type] of [
    [f => f.popup.timeout(), "unavailable"],
    [f => { f.popup.closed = true; f.popup.check(); }, "cancel"],
    [f => { f.frame.contentWindow = {}; f.popup.check(); }, "cancel"],
    [f => { f.window.wrapper_nonce = "replacement"; f.popup.check(); }, "cancel"],
  ]) {
    const f = xitePicker();
    f.open();
    change(f);
    assert.deepEqual(f.replies, [{ type }]);
    assert.equal(f.listeners.size, 0);
    assert.equal(f.port.closed, true);
  }
});

test("a provider binds only an exact local wrapper and the authenticated ready document", () => {
  const f = xitePicker();
  f.window.location = new URL(NODE + "/" + caller + "/?pick=1");
  f.window.MessageChannel = class { port1 = {}; port2 = {}; };
  const ready = { cmd: "wrapperPickerReady", wrapper_nonce: "fixtureNonce" };
  const data = { cmd: "wrapperPickerOffer", address: caller, caller: provider };
  const source = { postMessage() {} };
  source.top = source;
  const offer = overrides => f.wrapper.onMessageInner({ source, origin: NODE, ports: [], data, ...overrides });
  f.send(B, {data:ready, ports:[]});
  offer({origin: A});
  assert.equal(f.outgoing.length, 0);
  f.send(A, {data: ready, ports:[]});
  for (const invalid of [{ source: {top: source} }, {origin: "null"}, {origin: B},
    {origin: NODE + "1"}, {data: {...data, address:provider}}, {data: {...data, caller:"foo.epix"}}]) {
    offer(invalid);
    assert.equal(f.outgoing.length, 0);
  }
  offer({});
  assert.equal(f.outgoing.length, 1);
  assert.equal(f.outgoing[0].targetOrigin, A);
  assert.deepEqual({...f.outgoing[0].message}, {cmd:"wrapperPicker", address:provider});
  offer({});
  assert.equal(f.outgoing.length, 1);
});

const subject = {source: provider, scope: "example.item", id: "item-1", revision: "ba".repeat(32)};
const walletRequest = {kind: "wallet", subject};
const xidRequest = {kind: "xid", xid: "alice.epix", author: caller, subject};
const account = "0x" + "ab".repeat(20);
const signature = "0x" + "cd".repeat(65);
const payload = [
  "EpixNet creator proof v2", "Source: " + provider, "Scope: example.item", "Item: item-1",
  "Revision SHA-256: " + subject.revision, "Wallet: " + account
].join("\n");

function creatorFixture(options) {
  const f = fixture(options);
  delete f.wrapper.handleMessage; // Exercise the real dispatcher.
  f.window.top = f.window;
  f.wrapper.xite_info = {address: caller};
  f.prompts = [];
  f.wrapper.displayChoice = (id, body, choices, answer) => {
    const prompt = {body, choices, answer, remove() { this.removed = true; }};
    f.prompts.push(prompt);
    return prompt;
  };
  f.now = 1000;
  f.context.Date = {now: () => f.now};
  f.listeners = new Map();
  f.window.addEventListener = (name, fn) => f.listeners.set(name, fn);
  f.window.removeEventListener = (name, fn) => {
    if (f.listeners.get(name) === fn) f.listeners.delete(name);
  };
  f.window.setTimeout = (fn, ms) => {
    f.expire = () => { f.now += ms; fn(); };
    return fn;
  };
  f.window.clearTimeout = () => { f.expire = null; };
  f.walletCalls = [];
  f.window.ethereum = {request: async call => {
    f.walletCalls.push(call);
    if (call.method !== "personal_sign") return [account.toUpperCase()];
    return signature;
  }};
  f.prepared = {account, identity: caller, payload};
  f.verified = true;
  f.xidProof = {v: 2, kind: "xid", author: caller, xid: "alice.epix", signature: "signed"};
  f.wrapper.ws = {
    connected: true, ws: Object.assign(new EventTarget(), {readyState: 1}),
    cmd(command, params, done) {
      f.directCommands.push({command, params: structuredClone(params)});
      done({creatorPrepare: f.prepared, creatorVerify: f.verified, creatorSign: f.xidProof}[command]);
    }
  };
  f.start = (params = walletRequest, event = {}) => f.wrapper.onMessageInner({
    origin: A, source: f.inner,
    data: {cmd: "wrapperCreatorSign", id: 21, wrapper_nonce: "fixtureNonce", params}, ...event
  });
  f.result = () => structuredClone(f.outgoing.at(-1)?.message.result);
  return f;
}

test("creator signing requires a trusted origin, active frame and well-formed revision", async () => {
  const f = creatorFixture();
  await f.start(walletRequest, {origin: B});
  await f.start(walletRequest, {source: {}});
  for (const field of [{scope: "<b>test"}, {id: ["text"]}, {source: "x.epix"}, {revision: "a"}]) {
    await f.start({kind: "wallet", subject: {...subject, ...field}});
  }
  f.window.ui_restrict = true;
  await f.start();
  assert.equal(f.prompts.length, 0);
  const opaque = creatorFixture({opaque: true});
  await opaque.start(walletRequest, {origin: "null"});
  assert.equal(opaque.prompts.length, 0);
  assert.equal(opaque.walletCalls.length, 0);
});

test("the wrapper asks before wallet access, cancels safely and allows only one request", async () => {
  for (const answer of [null, "cancel"]) {
    const f = creatorFixture();
    const pending = f.start();
    await f.start();
    assert.equal(f.prompts.length, 1);
    assert.equal(f.prompts[0].choices[0].safe, true);
    f.prompts[0].answer(answer);
    await pending;
    assert.equal(f.result().error, "cancelled");
    assert.equal(f.walletCalls.length, 0);
    assert.equal(f.directCommands.length, 0);
  }
});

test("a selected xID signs only after approval, bound to the source even across Xites", async () => {
  const f = creatorFixture();
  Object.assign(f.wrapper.xite_info, {auth_address: caller, xid_directory: "alice.epix"});
  const pending = f.start(xidRequest);
  const [summary, details] = f.prompts[0].body.split("<details>");
  for (const field of [caller, provider, "alice.epix", "Signing sends no transaction."]) {
    assert.ok(summary.includes(field));
  }
  assert.match(details, /^<summary>Details<\/summary>/);
  assert.doesNotMatch(summary, /Scope: |Item: |Revision SHA-256: |Linked key: /);
  const fields = details.replaceAll(/<[^>]+>/g, "");
  for (const field of ["Scope: " + subject.scope, "Item: " + subject.id,
    "Revision SHA-256: " + subject.revision, "Linked key: " + xidRequest.author]) {
    assert.ok(fields.includes(field));
  }
  assert.equal(f.directCommands.length, 0);
  f.prompts[0].answer("sign");
  await pending;
  assert.deepEqual(f.directCommands, [{command: "creatorSign", params: xidRequest}]);
  assert.deepEqual(f.result(), f.xidProof);
  assert.equal(f.walletCalls.length, 0);
  const changed = f.start(xidRequest);
  f.wrapper.xite_info.xid_directory = "bob.epix";
  f.prompts[1].answer("sign");
  await changed;
  assert.ok(f.result().error);
  assert.equal(f.directCommands.length, 1);
});

test("without an xID, personal_sign signs only the exact prepared revision and returns a verified proof", async () => {
  const f = creatorFixture({nonceSecurity: false});
  const pending = f.start({...walletRequest, account: "other", payload: "ignored", name: "private.jpg"});
  const {body} = f.prompts[0];
  assert.match(body.split("<details>")[0], /your wallet address/);
  assert.doesNotMatch(body, /Linked key|private.jpg|ignored|other/);
  f.prompts[0].answer("sign");
  await pending;
  const proof = {v: 2, kind: "wallet", account, signature};
  assert.deepEqual(f.result(), proof);
  assert.equal(f.outgoing[0].targetOrigin, A);
  assert.equal(f.outgoing[0].message.to, 21);
  assert.deepEqual(f.walletCalls.map(call => call.method), [
    "eth_requestAccounts", "eth_accounts", "personal_sign", "eth_accounts"
  ]);
  assert.deepEqual(Array.from(f.walletCalls[2].params), ["0x" + Buffer.from(payload).toString("hex"), account]);
  assert.deepEqual(f.directCommands, [
    {command: "creatorPrepare", params: {kind: "wallet", account, subject}},
    {command: "creatorVerify", params: {subject, proof}}
  ]);
});

test("Epix Wallet signs the same bytes with its matching account", async () => {
  const f = creatorFixture();
  delete f.window.ethereum;
  f.window.keplr = {
    enable(chain) { assert.equal(chain, "epix_1916-1"); },
    getKey() { return {address: Buffer.from(account.slice(2), "hex"), bech32Address: caller}; },
    signEthereum(chain, identity, bytes, type) {
      assert.deepEqual([chain, identity, Buffer.from(bytes).toString(), type], ["epix_1916-1", caller, payload, "message"]);
      return Buffer.from(signature.slice(2), "hex");
    }
  };
  const pending = f.start();
  f.prompts[0].answer("sign");
  await pending;
  assert.deepEqual(f.result(), {v: 2, kind: "wallet", account, signature});
  assert.equal(f.walletCalls.length, 0);
});

test("wallet denial, a changed account, altered payload or failed verification never returns a proof", async () => {
  for (const failure of ["deny", "before", "after", "payload", "verify"]) {
    const f = creatorFixture();
    const request = f.window.ethereum.request;
    f.window.ethereum.request = call => {
      if (failure === "deny") throw {code: 4001, message: "private"};
      if (call.method === "eth_accounts" && (failure === "before" || (failure === "after" && f.walletCalls.length === 3))) {
        return ["0x" + "12".repeat(20)];
      }
      return request(call);
    };
    if (failure === "payload") f.prepared.payload += " altered";
    if (failure === "verify") f.verified = false;
    const pending = f.start();
    f.prompts[0].answer("sign");
    await pending;
    assert.ok(f.result().error, failure);
    if (failure === "deny") assert.equal(f.result().error, "cancelled");
    assert.equal(f.walletCalls.some(call => call.method === "personal_sign"), ["after", "verify"].includes(failure));
    assert.equal(f.directCommands.some(call => call.command === "creatorVerify"), failure === "verify");
  }
});

test("navigation or reconnect during approval invalidates a pending signature", async () => {
  for (const change of [
    f => f.wrapper.newInnerDocument(),
    f => { f.wrapper.ws.ws = {readyState: 1}; },
    f => { f.frame.contentWindow = {}; }
  ]) {
    const f = creatorFixture();
    const pending = f.start();
    change(f);
    f.prompts[0].answer("sign");
    await pending;
    assert.equal(f.result()?.signature, undefined);
    assert.equal(f.walletCalls.length, 0);
  }
});

const nextTurn = () => new Promise(resolve => setImmediate(resolve));

test("multiple wallets require a choice before access and rejection never tries the other wallet", async () => {
  for (const selection of ["cancel", "wallet-0", "wallet-1"]) {
    const f = creatorFixture();
    let nativeAccess = 0, discovery = 0;
    f.window.keplr = {
      isEpixWallet: true,
      enable() { nativeAccess++; throw {code: 4001}; },
      getKey() {}, signEthereum() {}
    };
    f.context.sidebarEpixKit = () => ({
      EPIX_WALLET_RDNS: "zone.epix.wallet",
      async getWallets() {
        discovery++;
        return [{provider: f.window.ethereum, rdns: "zone.epix.wallet"}, {provider: f.window.ethereum}];
      }
    });
    const pending = f.start();
    assert.equal(discovery, 0);
    f.prompts[0].answer("sign");
    await nextTurn();
    assert.equal(discovery, 1);
    assert.deepEqual(Array.from(f.prompts[1].choices, c => c.caption), ["Cancel", "Epix Wallet / Keplr", "Epix Wallet"]);
    assert.equal(f.walletCalls.length + nativeAccess, 0);
    f.prompts[1].answer(selection);
    await pending;
    assert.equal(nativeAccess, Number(selection === "wallet-0"));
    if (selection === "wallet-1") assert.equal(f.result().signature, signature);
    else {
      assert.equal(f.result().error, "cancelled");
      assert.equal(f.walletCalls.length, 0);
    }
  }
});

test("a native wallet exposed twice stays available when optional wallet discovery fails", async () => {
  const f = creatorFixture();
  f.window.keplr = {
    ethereum: f.window.ethereum, enable() { throw {code: 4001}; }, getKey() {}, signEthereum() {}
  };
  f.context.sidebarEpixKit = () => ({async getWallets() { throw new Error("unavailable"); }});
  const pending = f.start();
  f.prompts[0].answer("sign");
  await pending;
  assert.equal(f.prompts.length, 1);
  assert.equal(f.result().error, "cancelled");
  assert.equal(f.walletCalls.length, 0);
});

test("a stale approval is dismissed without blocking a new request or signing after it expires", async () => {
  for (const change of ["pagehide", "document", "disconnect", "timeout", "throttled"]) {
    const f = creatorFixture();
    Object.assign(f.wrapper.xite_info, {auth_address: caller, xid_directory: "alice.epix"});
    const pending = f.start(xidRequest);
    if (change === "pagehide") f.listeners.get("pagehide")();
    if (change === "document") f.wrapper.newInnerDocument();
    if (change === "disconnect") f.wrapper.ws.ws.dispatchEvent(new Event("close"));
    if (change === "timeout") f.expire();
    if (change === "throttled") {
      f.now += 119000; // Background tab. The timer has not fired yet.
      f.prompts[0].answer("sign");
    }
    await pending;
    if (["pagehide", "document"].includes(change)) assert.equal(f.outgoing.length, 0);
    else assert.ok(f.result().error);
    if (change !== "throttled") assert.equal(f.prompts[0].removed, true);
    assert.equal(f.wrapper.creatorSigning, null);
    assert.equal(f.expire, null);
    assert.equal(f.listeners.size, 0);
    const retry = f.start();
    f.prompts[0].answer("sign");
    await nextTurn();
    assert.equal(f.directCommands.length, 0);
    f.prompts[1].answer("cancel");
    await retry;
  }
});

test("a single deadline covers wallet selection, connection, account checks and signing", async () => {
  for (const step of ["choice", "eth_requestAccounts", "eth_accounts", "personal_sign"]) {
    const f = creatorFixture();
    const request = f.window.ethereum.request;
    let resume;
    if (step === "choice") f.window.keplr = {enable() {}, getKey() {}, signEthereum() {}};
    f.window.ethereum.request = call => {
      const answer = request(call);
      if (call.method !== step) return answer;
      return new Promise(resolve => { resume = () => resolve(answer); });
    };
    const pending = f.start();
    f.now += 60000;
    f.prompts[0].answer("sign");
    await nextTurn();
    f.expire();
    await pending;
    assert.match(f.result().error, /timed out/);
    assert.equal(f.wrapper.creatorSigning, null);
    assert.equal(f.listeners.size, 0);
    const calls = f.walletCalls.length;
    const commands = f.directCommands.length;
    if (step === "choice") {
      assert.equal(f.prompts[1].removed, true);
      f.prompts[1].answer("wallet-1");
    } else resume();
    await nextTurn();
    assert.equal(f.walletCalls.length, calls);
    assert.equal(f.directCommands.length, commands);
    assert.equal(f.outgoing.length, 1);
  }
});

test("timeout releases the trusted callback and ignores a late creator proof", async () => {
  const f = creatorFixture();
  Object.assign(f.wrapper.xite_info, {auth_address: caller, xid_directory: "alice.epix"});
  const ws = f.wrapper.ws;
  ws.waiting_cb = {};
  ws.next_message_id = 1000000;
  ws.cmd = (command, params, done) => { ws.waiting_cb[ws.next_message_id++] = done; };
  const pending = f.start(xidRequest);
  f.prompts[0].answer("sign");
  await nextTurn();
  const late = ws.waiting_cb[1000000];
  f.expire();
  await pending;
  assert.deepEqual(ws.waiting_cb, {});
  late(f.xidProof);
  await nextTurn();
  assert.equal(f.outgoing.length, 1);
  assert.match(f.result().error, /timed out/);
});

function purchaseFixture(action = "create") {
  const f = creatorFixture({nonceSecurity: false});
  Object.assign(f.wrapper.xite_info, {auth_address: caller, xid_directory: "alice.epix"});
  const hash = "0x" + "92".repeat(32);
  const id = "0x" + "55".repeat(32);
  const chain = "0x1670c";
  const data = {
    buy: "0x9b6ec0db" + id.slice(2) + "0".repeat(2560),
    create: "0xa0104e7f" + "0".repeat(256),
    close: "0x39c79e0c" + id.slice(2)
  };
  const fields = {
    price: "1000000000000000001", single: true, payout: account, digest: "8".repeat(64),
    proof: {v: 2, kind: "wallet", account, signature}, subject: {...subject, source: caller}
  };
  const sale = {id, seller: account, contract: "0x" + "ac".repeat(20), chain, ...fields};
  const value = action === "buy" ? "0x" + BigInt(sale.price).toString(16) : "0x0";
  f.prepared = {sale, data: data[action], value};
  f.params = action === "create" ? {action, ...fields, secret: Buffer.alloc(32, 2).toString("base64")}
    : {action, id, item: subject.id};
  if (action === "buy") f.params.recipient = Buffer.alloc(1216, 3).toString("base64");
  f.wrapper.ws.cmd = (command, params, done) => {
    f.directCommands.push({command, params: structuredClone(params)});
    const responses = {
      purchasePrepare: f.prepared, purchaseRegister: f.registered || f.prepared,
      creatorVerify: f.verified, purchaseSync: true
    };
    done(structuredClone(responses[command]));
  };
  f.walletResult = {
    eth_requestAccounts: [account], eth_accounts: [account], eth_chainId: chain,
    eth_sendTransaction: hash, eth_getTransactionReceipt: {transactionHash: hash, status: "0x1"}
  };
  f.window.ethereum.request = async call => {
    f.walletCalls.push(structuredClone(call));
    return f.walletResult[call.method];
  };
  f.begin = (params = f.params, event = {}) => f.start(null, {
    data: {cmd: "wrapperPurchase", id: 40, wrapper_nonce: "fixtureNonce", params}, ...event
  });
  f.sent = () => f.walletCalls.filter(c => c.method === "eth_sendTransaction");
  return f;
}

async function reviewPurchase(f) {
  f.pending = f.begin();
  assert.equal(f.walletCalls.length, 0);
  assert.equal(f.directCommands.length, 0);
  f.prompts[0].answer("connect");
  await nextTurn();
  assert.equal(f.sent().length, 0);
}

test("purchase review separates wallet access, sale authorization and transaction submission", async () => {
  for (const action of ["create", "buy", "close"]) {
    const f = purchaseFixture(action);
    const {sale, data, value} = f.prepared;
    const original = structuredClone(f.params);
    Object.assign(f.params, {to: "page", account: "page", data: "page", value: "page", chainId: "page"});
    await reviewPurchase(f);
    assert.deepEqual(f.directCommands[0], {command: "purchasePrepare", params: {...original, account}});
    assert.ok(!f.directCommands.some(c => c.command === "purchaseRegister"));
    const body = f.prompts[1].body;
    for (const label of [sale.contract, sale.seller, sale.payout, sale.chain, sale.subject.id, "One buyer", "1.000000000000000001 EPIX"]) {
      assert.ok(body.includes(label));
    }
    if (action === "buy") {
      assert.match(body, /alice\.epix/);
      assert.match(body, /No automatic refunds/);
    }
    if (action === "create") assert.ok(!body.includes(original.secret));
    f.prompts[1].answer("submit");
    await f.pending;
    assert.deepEqual(f.sent(), [{method: "eth_sendTransaction",
      params: [{from: account, to: sale.contract, chainId: sale.chain, data, value}]}]);
    assert.deepEqual(f.result(), {hash: f.walletResult.eth_sendTransaction});
    if (action === "create") {
      assert.deepEqual(f.directCommands.slice(1), [
        {command: "purchaseRegister", params: {...original, account, id: sale.id}},
        {command: "purchaseSync", params: {id: sale.id}}
      ]);
    }
  }
});

test("purchase prompts bind their page, signer, source and separate approvals", async () => {
  const f = purchaseFixture();
  await f.begin(f.params, {origin: B});
  await f.begin(f.params, {data: {id: 40, cmd: "wrapperPurchase", wrapper_nonce: "old", params: f.params}});
  for (const change of [{subject}, {price: "0"}, {single: 1}, {price: "1e18"}, {digest: "bad"},
    {payout: "<img>"}, {secret: []}, {action: "other"}]) {
    await f.begin({...f.params, ...change});
  }
  assert.equal(f.prompts.length, 0);
  const first = f.begin();
  await f.begin();
  assert.equal(f.prompts.length, 1);
  f.prompts[0].answer("cancel");
  await first;
  assert.deepEqual(f.walletCalls, []);
  assert.deepEqual(f.directCommands, []);
  const second = purchaseFixture();
  await reviewPurchase(second);
  second.prompts[1].answer("cancel");
  await second.pending;
  assert.equal(second.sent().length, 0);
  assert.equal(second.directCommands.length, 1);
});

test("purchase submission refuses a stale account, chain, approval, document or changed registration", async () => {
  for (const changed of ["eth_accounts", "eth_chainId", "signer", "navigation", "deadline", "registration"]) {
    const f = purchaseFixture();
    await reviewPurchase(f);
    if (changed.startsWith("eth_")) f.walletResult[changed] = null;
    if (changed === "signer") f.wrapper.xite_info.auth_address = provider;
    if (changed === "navigation") f.wrapper.newInnerDocument();
    if (changed === "deadline") f.expire();
    if (changed === "registration") f.registered = {...f.prepared, data: "0x7777"};
    f.prompts[1].answer("submit");
    await f.pending;
    assert.deepEqual(f.sent(), []);
    if (changed === "navigation") assert.equal(f.outgoing.length, 0);
    else assert.ok(f.result().error);
  }
});

test("a purchase receipt must match the transaction and failed payments are never retried", async () => {
  for (const change of [{status: "0x0"}, {transactionHash: "other"}]) {
    const f = purchaseFixture("buy");
    Object.assign(f.walletResult.eth_getTransactionReceipt, change);
    await reviewPurchase(f);
    f.prompts[1].answer("submit");
    await f.pending;
    assert.equal(f.sent().length, 1);
    assert.ok(f.result().error);
    assert.equal(f.result().hash, undefined);
  }
});

test("a purchase cannot advertise unverified creators, unrelated items or unexpected calldata", async () => {
  for (const change of ["proof", "item", "data", "value", "contract", "price"]) {
    const f = purchaseFixture("buy");
    if (change === "proof") f.verified = false;
    if (change === "item") f.prepared.sale.subject.id = "different";
    if (change === "data") f.prepared.data = "0xdeadbeef";
    if (change === "value") f.prepared.value = "0x1";
    if (change === "contract") f.prepared.sale.contract = "<b>forged</b>";
    if (change === "price") f.prepared.sale.price = "900";
    await reviewPurchase(f);
    assert.equal(f.prompts.length, 1);
    await f.pending;
    assert.ok(f.result().error);
  }
});
