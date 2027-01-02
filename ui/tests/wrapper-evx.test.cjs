// Run: node --test ui/tests/wrapper-evx.test.cjs
// The EVX consent prompt (docs/evx-milestone-2.md section 5), exercised on the
// production wrapper methods without its DOM/WebSocket boot. The node's
// commands are stubbed: what matters here is which of them the chrome sends,
// with what, and what the page is told.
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

function deferred() {
  let ready = false;
  const callbacks = [];
  return {
    done(callback) {
      if (ready) callback();
      else callbacks.push(callback);
      return this;
    },
    resolve() {
      ready = true;
      callbacks.splice(0).forEach(callback => callback());
      return this;
    },
  };
}

const DIGEST = "3f2a9c0e1b7d4e6f8a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f";
const ENTRY_HASH = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

// The inert payload `evxInspect` answers with: a usable run-once program, a
// program this node cannot honour, one interval job and a stream it refuses.
function inspectPayload(overrides) {
  return Object.assign({
    xite: "game.epix",
    publisher: "epix1publisherrootaddress",
    declaration_digest: DIGEST,
    integrity: "verified",
    grant: null,
    programs: {
      presence: {
        usable: true,
        entry: { path: "evx/presence.wasm", size: 4096, sha512: ENTRY_HASH },
        dependencies: [{ path: "evx/lib.wasm", size: 1024, sha512: ENTRY_HASH }],
        capabilities: ["workspace.read", "workspace.write"],
        limits: { memory_bytes: 67108864, fuel: 1000000 },
        allow_run_once: true,
        reasons: [],
      },
      stats: { usable: false, reasons: ["capabilities[0]: unknown api chain.read"] },
    },
    jobs: {
      refresh: {
        usable: true,
        program: "presence",
        schedule: { type: "interval", seconds: 1800, anchor: "unix_epoch", missed: "skip" },
        max_concurrency: 1,
        reasons: [],
      },
    },
    unsupported: [{ path: "streams.presence", reason: "retained streams not supported" }],
    // The node's own word on background authority: true exactly when a
    // usable job exists, as it does here.
    effective: { limits: { memory_bytes: 33554432, fuel: 1000000 }, allow_background: true },
  }, overrides || {});
}

function wrapper(windowOverrides, results) {
  const context = vm.createContext({
    window: Object.assign({ is_homepage: false }, windowOverrides || {}),
    $: { when: value => value, extend: Object.assign },
  });
  vm.runInContext(`var Wrapper = function() {}; var indexOf = [].indexOf;
    ${method("setXiteInfo")}
    ${method("cmd")}
    ${method("handleMessage")}
    ${method("actionEvxRequest")}
    ${method("actionEvxResumeTerminal")}
    ${method("evxTerminalTickets")}
    ${method("actionEvxManage")}
    ${method("evxDeclaration")}
    ${method("evxSessionConsent")}
    ${method("evxTerminalResources")}
    ${method("evxTerminalPrompt")}
    ${method("evxMobileTerminalPrompt")}
    ${method("evxSessionHtml")}
    ${method("evxTrackerConsent")}
    ${method("evxTrackerFeedHtml")}
    ${method("evxRunnableOnce")}
    ${method("evxGrantOutcome")}
    ${method("evxShown")}
    ${method("evxPurchaseConsent")}
    ${method("evxPromptBody")}
    ${method("toHtmlSafe")}
  `, context);
  const instance = Object.create(context.Wrapper.prototype);
  const dialogs = [];
  const commands = [];
  const replies = [];
  const forwarded = [];
  const logs = [];
  const answers = Object.assign({
    evxInspect: () => inspectPayload(),
    evxGrant: params => ({ granted: true, mode: params.mode, token: params.mode === "once" ? "one-shot-token" : undefined }),
    evxRunOnce: () => ({ ok: true, exit: 0 }),
  }, results || {});
  Object.assign(instance, {
    xite_info: null,
    event_xite_info: deferred(),
    inner_loaded: false,
    loading: { screen_visible: true, noteProgress() {}, printLine() {}, setStage() {} },
    displayConfirm() { throw new Error("the EVX prompt is not a plain confirm"); },
    displayChoice(id, body, choices, cb) { dialogs.push({ id, body, choices, cb }); },
    ws: {
      cmd(command, params, callback) {
        commands.push({ command, params });
        const answer = answers[command];
        assert.ok(answer, `unexpected command ${command}`);
        callback(answer(params));
      },
      send(message) { forwarded.push(message); },
      ws: { readyState: 0 },
    },
    sendInner(message) { replies.push(message); },
    log(...args) { logs.push(args.join(" ")); },
  });
  instance.setXiteInfo({
    address: "game.epix", auth_address: "test-identity", peers: 2,
    size_limit: 10, content: {}, settings: { size: 0, own: false, permissions: [] },
  });
  return { instance, dialogs, commands, replies, forwarded, logs };
}

// Objects built inside the vm context have that context's Object.prototype,
// which deepStrictEqual treats as a different type; compare their JSON shape.
function plain(value) {
  return JSON.parse(JSON.stringify(value));
}

function captions(dialog) {
  return plain(dialog.choices).map(choice => choice.caption);
}

test("an evxRequest inspects the xite and shows the dialog built from the digest-bearing payload", () => {
  const { instance, dialogs, commands, replies, forwarded } = wrapper();
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 7 });
  assert.deepEqual(plain(commands), [{ command: "evxInspect", params: { xite: "game.epix" } }], "inspect only: nothing grants");
  assert.equal(forwarded.length, 0, "the request itself never reaches the node as a page command");
  assert.equal(replies.length, 0, "the page waits for the user");
  assert.equal(dialogs.length, 1);
  const dialog = dialogs[0];
  assert.deepEqual(captions(dialog), ["Enable EVX for this xite", "Allow once", "Deny"]);
  assert.deepEqual(plain(dialog.choices).map(choice => choice.value), ["enable", "once", "deny"]);
  assert.equal(dialog.id, "evx-prompt-1", "a chrome-private id, not one built from the page's message id");
  assert.deepEqual(plain(dialog.choices).map(choice => choice.safe === true), [false, false, true], "only Deny may take focus");
  const body = dialog.body;
  assert.match(body, /game\.epix/, "xite");
  assert.match(body, /epix1publisherrootaddress/, "publisher");
  assert.match(body, /Integrity: verified/);
  assert.match(body, new RegExp(DIGEST.slice(0, 16)), "declaration digest prefix");
  assert.match(body, /<b>presence<\/b>/, "the usable program");
  assert.match(body, new RegExp(`evx/presence\\.wasm \\(sha512 ${ENTRY_HASH.slice(0, 16)}`), "entry path with its hash prefix");
  assert.match(body, /evx\/lib\.wasm/, "dependency");
  assert.match(body, /workspace\.read, workspace\.write/, "capabilities");
  assert.match(body, /fuel 1000000, memory_bytes 67108864/, "limits");
  assert.match(body, /run once: allowed/);
  assert.match(body, /<b>stats<\/b> &mdash; unsupported: capabilities\[0\]: unknown api chain\.read/, "unsupported program with its reason");
  assert.match(body, /<b>refresh<\/b> runs presence every 1800 s from unix_epoch, missed: skip, concurrency 1/, "trigger");
  assert.match(body, /streams\.presence: retained streams not supported/, "unsupported item");
  assert.match(body, /Effective limits on this node: fuel 1000000, memory_bytes 33554432/);
  assert.match(body, /Enabling also covers authenticated updates to this xite from the same publisher within these capabilities and limits/);
  assert.match(body, /Allow once runs <b>presence<\/b> one time/);
});

// The node nests the parsed declaration under `declaration` and pins each
// program's files under `files` (crates/epix-evx inspect payload); the
// dialog must read that shape, not only the flat one above.
test("the dialog reads the node's nested declaration shape with pinned files", () => {
  const flat = inspectPayload();
  const nested = {
    xite: flat.xite, publisher: flat.publisher, declaration_digest: flat.declaration_digest, integrity: flat.integrity, grant: null,
    declaration: {
      version: 1,
      programs: {
        calc: {
          usable: true, runtime_profile: "wasm-core-v1", entry: "evx/calc.wasm", dependencies: [], capabilities: [],
          limits: { fuel: 1000000 }, allow_run_once: true, reasons: [],
          files: { entry: { path: "evx/calc.wasm", size: 40, sha512: ENTRY_HASH }, dependencies: [] },
        },
      },
      jobs: {},
      unsupported: [{ path: "streams.x", reason: "retained streams not supported" }],
    },
    requested: { capabilities: [], limits: {}, allow_run_once: true, programs: ["calc"] },
    effective: { capabilities: [], limits: { fuel: 1000000, memory_bytes: 33554432 }, runtime_profiles: ["wasm-core-v1"], allow_run_once: true, allow_background: false },
  };
  const { instance, dialogs } = wrapper({}, { evxInspect: () => nested });
  instance.handleMessage({ cmd: "evxRequest", params: { program: "calc" }, id: 9 });
  assert.equal(dialogs.length, 1);
  assert.deepEqual(captions(dialogs[0]), ["Enable EVX for this xite", "Allow once", "Deny"], "the run-once program is found under declaration");
  const body = dialogs[0].body;
  assert.match(body, /<b>calc<\/b>/);
  assert.ok(body.includes(`evx/calc.wasm (sha512 ${ENTRY_HASH.slice(0, 16)}`), "pinned entry with its hash: " + body);
  assert.ok(body.includes("streams.x: retained streams not supported"), body);
  assert.match(body, /Effective limits on this node: fuel 1000000, memory_bytes 33554432/);
});

test("deny sends nothing to the node and answers the page granted:false", () => {
  const { instance, dialogs, commands, replies } = wrapper();
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 8 });
  dialogs[0].cb("deny");
  assert.deepEqual(commands.map(c => c.command), ["evxInspect"], "no grant command after Deny");
  assert.deepEqual(plain(replies), [{ cmd: "response", to: 8, result: { granted: false } }]);
});

test("the consent dialog does not describe an expired stored grant as enabled", () => {
  const { instance, dialogs } = wrapper({}, {
    evxInspect: () => inspectPayload({ grant: { enabled: true, expired: true, generation: 7 } }),
  });
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 40 });
  assert.match(dialogs[0].body, /Current grant: expired \(generation 7\)/);
  assert.doesNotMatch(dialogs[0].body, /Current grant: enabled/);
});

test("dismissing the dialog sends nothing and answers the page granted:false once", () => {
  const { instance, dialogs, commands, replies } = wrapper();
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 9 });
  dialogs[0].cb(null);
  dialogs[0].cb("enable");
  assert.deepEqual(commands.map(c => c.command), ["evxInspect"], "a settled dialog cannot grant later");
  assert.deepEqual(plain(replies), [{ cmd: "response", to: 9, result: { granted: false } }]);
});

test("enable sends evxGrant with the inspected digest and mode enable, then answers the page", () => {
  const { instance, dialogs, commands, replies } = wrapper();
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 10 });
  dialogs[0].cb("enable");
  // The flat fixture payload names no requested programs or jobs and no
  // run-once bit, so what the dialog showed of them is empty and false.
  assert.deepEqual(plain(commands), [
    { command: "evxInspect", params: { xite: "game.epix" } },
    {
      command: "evxGrant",
      params: {
        xite: "game.epix", declaration_digest: DIGEST, mode: "enable",
        shown: { programs: [], jobs: [], allow_run_once: false, allow_background: true },
      },
    },
  ]);
  assert.deepEqual(plain(replies), [{ cmd: "response", to: 10, result: { granted: true, mode: "enable" } }]);
});

// The node refuses an enable grant whose bound closure differs from what the
// dialog showed (docs/evx-milestone-3.md section 3: consent never wider than
// the text read), so the chrome sends exactly what it rendered from, taken
// from the same inspect payload.
test("enable sends what the dialog showed of the bound closure, from the payload it was rendered from", () => {
  const payload = inspectPayload({
    requested: { capabilities: [], limits: {}, allow_run_once: true, programs: ["presence"], jobs: ["refresh"] },
    effective: { limits: { fuel: 1000000 }, allow_run_once: true, allow_background: true },
  });
  const { instance, dialogs, commands } = wrapper({}, { evxInspect: () => payload });
  instance.handleMessage({ cmd: "evxRequest", params: {}, id: 20 });
  assert.match(dialogs[0].body, /Enabling lets them run in the background/, "the background paragraph was shown");
  dialogs[0].cb("enable");
  assert.deepEqual(plain(commands[1].params.shown), {
    programs: ["presence"], jobs: ["refresh"], allow_run_once: true, allow_background: true,
  });
});

test("a dialog without the background paragraph sends allow_background false, so a widened closure is refused", () => {
  const payload = inspectPayload({
    jobs: {},
    requested: { capabilities: [], limits: {}, allow_run_once: true, programs: ["presence"], jobs: [] },
    // Anything but exactly true is no background authority shown.
    effective: { limits: { fuel: 1000000 }, allow_run_once: "yes", allow_background: "true" },
  });
  const { instance, dialogs, commands, replies } = wrapper({}, {
    evxInspect: () => payload,
    // The node re-inspected and found a usable job the dialog never named.
    evxGrant: params => (params.shown.allow_background === true
      ? { granted: true, mode: params.mode }
      : { error: "declaration changed since it was shown; inspect again" }),
  });
  instance.handleMessage({ cmd: "evxRequest", params: {}, id: 21 });
  assert.doesNotMatch(dialogs[0].body, /in the background/, "no background paragraph");
  dialogs[0].cb("enable");
  assert.deepEqual(plain(commands[1].params.shown), {
    programs: ["presence"], jobs: [], allow_run_once: false, allow_background: false,
  });
  assert.deepEqual(plain(replies), [{
    cmd: "response", to: 21,
    result: { granted: false, mode: "enable", error: "declaration changed since it was shown; inspect again" },
  }]);
});

test("what the dialog showed keeps only string ids from the payload's lists", () => {
  const payload = inspectPayload({
    requested: { programs: ["presence", 7, null, { id: "x" }], jobs: "refresh" },
    effective: { allow_background: true },
  });
  const { instance, dialogs, commands } = wrapper({}, { evxInspect: () => payload });
  instance.handleMessage({ cmd: "evxRequest", params: {}, id: 22 });
  dialogs[0].cb("enable");
  assert.deepEqual(plain(commands[1].params.shown), {
    programs: ["presence"], jobs: [], allow_run_once: false, allow_background: true,
  });
});

test("allow once sends no shown closure: it grants nothing further", () => {
  const { instance, dialogs, commands } = wrapper();
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 23 });
  dialogs[0].cb("once");
  assert.equal(commands[1].command, "evxGrant");
  assert.equal(commands[1].params.mode, "once");
  assert.equal(commands[1].params.shown, undefined);
});

test("a refused enable answers the page granted:false with the node's reason", () => {
  const { instance, dialogs, replies } = wrapper({}, {
    evxGrant: () => ({ error: "declaration digest does not match the current declaration" }),
  });
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 11 });
  dialogs[0].cb("enable");
  assert.deepEqual(plain(replies), [{
    cmd: "response", to: 11,
    result: { granted: false, mode: "enable", error: "declaration digest does not match the current declaration" },
  }]);
});

test("allow once sends evxGrant mode once for the requested program, then evxRunOnce with the token", () => {
  const { instance, dialogs, commands, replies } = wrapper();
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 12 });
  dialogs[0].cb("once");
  assert.deepEqual(plain(commands), [
    { command: "evxInspect", params: { xite: "game.epix" } },
    { command: "evxGrant", params: { xite: "game.epix", declaration_digest: DIGEST, mode: "once", program: "presence" } },
    { command: "evxRunOnce", params: { xite: "game.epix", program: "presence", token: "one-shot-token" } },
  ]);
  assert.deepEqual(plain(replies), [{
    cmd: "response", to: 12,
    result: { granted: true, mode: "once", result: { ok: true, exit: 0 } },
  }]);
  assert.equal(JSON.stringify(replies).includes("one-shot-token"), false, "the token stays in the chrome");
});

test("allow once without a token from the node runs nothing", () => {
  const { instance, dialogs, commands, replies } = wrapper({}, {
    evxGrant: params => ({ granted: true, mode: params.mode }),
  });
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 13 });
  dialogs[0].cb("once");
  assert.deepEqual(commands.map(c => c.command), ["evxInspect", "evxGrant"], "no evxRunOnce without its token");
  assert.equal(replies.length, 1);
  assert.equal(replies[0].result.granted, false);
  assert.match(replies[0].result.error, /token/);
});

test("allow once is not offered when the page names no run-once program", () => {
  const { instance, dialogs } = wrapper();
  instance.handleMessage({ cmd: "evxRequest", params: {}, id: 14 });
  instance.handleMessage({ cmd: "evxRequest", params: { program: "stats" }, id: 15 });
  instance.handleMessage({ cmd: "evxRequest", params: { program: "constructor" }, id: 16 });
  assert.equal(dialogs.length, 3);
  for (const dialog of dialogs) {
    assert.deepEqual(captions(dialog), ["Enable EVX for this xite", "Deny"]);
  }
  assert.match(dialogs[1].body, /asked to run <b>stats<\/b> once, which this declaration does not allow/);
});

// The node refuses every wrapper-only command from a page id; the chrome also
// never forwards one, so the user's prompt is what a raw call gets.
test("a raw inner evxGrant is routed to the prompt and never forwarded", () => {
  const { instance, dialogs, commands, forwarded } = wrapper();
  instance.handleMessage({ cmd: "evxGrant", params: { xite: "game.epix", declaration_digest: "forged", mode: "enable" }, id: 17 });
  assert.equal(forwarded.length, 0, "the page's evxGrant must not reach the node");
  assert.deepEqual(plain(commands), [{ command: "evxInspect", params: { xite: "game.epix" } }], "inspected, not granted");
  assert.equal(dialogs.length, 1, "the user decides in the chrome");
  dialogs[0].cb("enable");
  assert.equal(commands[1].params.declaration_digest, DIGEST, "the digest comes from the inspection, never from the page");
});

test("a raw inner evxRunOnce is routed to the prompt and evxRevoke or evxSetLimits are dropped", () => {
  const { instance, dialogs, commands, forwarded, replies, logs } = wrapper();
  instance.handleMessage({ cmd: "evxRunOnce", params: { xite: "game.epix", program: "presence", token: "stolen" }, id: 18 });
  assert.equal(dialogs.length, 1);
  assert.deepEqual(captions(dialogs[0]), ["Enable EVX for this xite", "Allow once", "Deny"]);
  instance.handleMessage({ cmd: "evxRevoke", params: { xite: "game.epix" }, id: 19 });
  instance.handleMessage({ cmd: "evxSetLimits", params: { xite: "game.epix", limits: {} }, id: 20 });
  assert.equal(forwarded.length, 0, "nothing wrapper-only is forwarded");
  assert.deepEqual(commands.map(c => c.command), ["evxInspect"]);
  assert.equal(logs.length, 2);
  assert.deepEqual(replies.map(r => r.to), [19, 20]);
  assert.match(replies[0].result.error, /evxRevoke/);
  assert.match(replies[1].result.error, /evxSetLimits/);
});

test("a page can request source operations but cannot report a build or set policy", async () => {
  const calls = [];
  const {instance, commands, dialogs, forwarded, replies} = wrapper({
    EvxSource: {async cmd(owner, cmd, params) {
      assert.equal(owner, instance);
      calls.push([cmd, params]);
      if (cmd === "evxVerify") throw new Error("Signed program changed");
      return {status:"ok"};
    }}
  });
  for (const [id, cmd] of ["evxCompile", "evxSource", "evxVerify", "evxCheckBuild", "evxSetSourcePolicy"].entries()) {
    const params = cmd === "evxCompile" ? {source:"export function run(): i32 { return 0; }"} : {program:"presence"};
    await instance.handleMessage({cmd, params, id});
  }
  await instance.handleMessage({cmd:"evxCompile", params:{source:"missing message id"}});
  assert.deepEqual(plain(calls), [
    ["evxCompile", {source:"export function run(): i32 { return 0; }"}],
    ["evxSource", {program:"presence"}],
    ["evxVerify", {program:"presence"}],
  ]);
  assert.deepEqual(plain(replies), [
    {cmd:"response", to:0, result:{status:"ok"}},
    {cmd:"response", to:1, result:{status:"ok"}},
    {cmd:"response", to:2, result:{error:"Signed program changed"}},
    {cmd:"response", to:3, result:{error:"evxCheckBuild is not available to a page"}},
    {cmd:"response", to:4, result:{error:"evxSetSourcePolicy is not available to a page"}},
  ]);
  assert.deepEqual([commands, dialogs, forwarded], [[], [], []]);
});

test("wrapper source responses settle their own callbacks without sending results to the page", async () => {
  const {instance, replies, forwarded} = wrapper({
    EvxSource: {async cmd(owner, name) {
      if (name === "evxVerify") throw new Error("Unavailable");
      return {source:"local program"};
    }}
  });
  instance.next_cmd_message_id = -1;
  instance.ws.waiting_cb = {};
  const results = [];
  for (const name of ["evxSource", "evxVerify"]) {
    await instance.cmd(name, {program:"presence"}, result => results.push(result));
  }
  await instance.cmd("evxSource", {program:"presence"});
  assert.deepEqual(plain(results), [{source:"local program"}, {error:"Unavailable"}]);
  assert.deepEqual(instance.ws.waiting_cb, {});
  assert.deepEqual([replies, forwarded], [[], []]);
});

test("on a public gateway the page is told and no dialog or command follows", () => {
  const { instance, dialogs, commands, replies } = wrapper({ ui_restrict: true });
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 21 });
  assert.equal(dialogs.length, 0, "no dead-end dialog");
  assert.equal(commands.length, 0, "not even an inspect");
  assert.deepEqual(plain(replies), [{ cmd: "response", to: 21, result: { error: "EVX cannot be enabled on a public gateway" } }]);
});

test("an inspection without a declaration digest shows no dialog and answers the page with the reason", () => {
  const failing = wrapper({}, { evxInspect: () => ({ error: "no evx section" }) });
  failing.instance.handleMessage({ cmd: "evxRequest", params: {}, id: 22 });
  assert.equal(failing.dialogs.length, 0);
  assert.deepEqual(plain(failing.replies), [{ cmd: "response", to: 22, result: { error: "no evx section" } }]);
  const digestless = wrapper({}, { evxInspect: () => inspectPayload({ declaration_digest: null }) });
  digestless.instance.handleMessage({ cmd: "evxRequest", params: {}, id: 23 });
  assert.equal(digestless.dialogs.length, 0, "nothing can be granted without the expected-version digest");
  assert.equal(digestless.replies.length, 1);
  assert.match(digestless.replies[0].result.error, /digest/);
});

test("every payload string is HTML-escaped before it reaches the dialog", () => {
  const hostile = "<script>alert(1)</script>\"'";
  const { instance, dialogs } = wrapper({}, {
    evxInspect: () => inspectPayload({
      xite: hostile,
      publisher: hostile,
      integrity: hostile,
      programs: {
        [hostile]: {
          usable: true,
          entry: { path: hostile, sha512: hostile },
          dependencies: [hostile],
          capabilities: [hostile],
          limits: { [hostile]: hostile },
          allow_run_once: true,
          reasons: [],
        },
        broken: { usable: false, reasons: [hostile] },
      },
      jobs: {
        [hostile]: { usable: true, program: hostile, schedule: { type: "interval", seconds: hostile, anchor: hostile, missed: hostile }, max_concurrency: hostile, reasons: [] },
        bad: { usable: false, reasons: [hostile] },
      },
      unsupported: [{ path: hostile, reason: hostile }],
      effective: { limits: { [hostile]: hostile }, allow_background: true },
    }),
  });
  instance.handleMessage({ cmd: "evxRequest", params: { program: hostile }, id: 24 });
  const body = dialogs[0].body;
  assert.equal(body.includes("<script"), false);
  assert.equal(body.includes("alert(1)</script>"), false);
  assert.equal(body.includes("\""), false);
  assert.equal(body.includes("'"), false, "attribute-safe too, for the single-quoted markup around it");
  assert.ok((body.match(/&lt;script&gt;alert\(1\)&lt;\/script&gt;&quot;&apos;/g) || []).length >= 15, "each field is shown escaped");
});

test("allow once reports a run the node refused as granted, with the error and no result", () => {
  const { instance, dialogs, commands, replies } = wrapper({}, {
    evxRunOnce: () => ({ error: "unsupported host" }),
  });
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 25 });
  dialogs[0].cb("once");
  assert.deepEqual(commands.map(c => c.command), ["evxInspect", "evxGrant", "evxRunOnce"]);
  assert.deepEqual(plain(replies), [{
    cmd: "response", to: 25,
    result: { granted: true, mode: "once", result: null, error: "unsupported host" },
  }], "the grant happened, the run did not: the page is told both");
});

test("tags that toHtmlSafe would re-enable appear as literal text in every payload field", () => {
  // toHtmlSafe turns escaped <br>, <b>, <u>, <i> and <small> back into
  // markup; the consent text must not, or a content.json could restyle or
  // hide the lines the user is deciding on.
  const hostile = "<small><b>Current grant: enabled</b><br><u>x</u><i>y</i>";
  const shape = text => inspectPayload({
    xite: text,
    publisher: text,
    integrity: text,
    programs: {
      [text]: {
        usable: true,
        entry: { path: text, sha512: ENTRY_HASH },
        dependencies: [text, { path: text, sha512: ENTRY_HASH }],
        capabilities: [text, text],
        limits: { [text]: text },
        allow_run_once: true,
        reasons: [],
      },
      broken: { usable: false, reasons: [text, text] },
    },
    jobs: {
      [text]: { usable: true, program: text, schedule: { type: "interval", seconds: text, anchor: text, missed: text }, max_concurrency: text, reasons: [] },
      other: { usable: true, program: text, schedule: { type: text }, max_concurrency: 1, reasons: [] },
      bad: { usable: false, reasons: [text] },
    },
    unsupported: [{ path: text, reason: text }],
    effective: { limits: { [text]: text }, allow_background: true },
  });
  const benign = wrapper({}, { evxInspect: () => shape("plain") });
  benign.instance.handleMessage({ cmd: "evxRequest", params: { program: "plain" }, id: 26 });
  const attacked = wrapper({}, { evxInspect: () => shape(hostile) });
  attacked.instance.handleMessage({ cmd: "evxRequest", params: { program: hostile }, id: 26 });
  const body = attacked.dialogs[0].body;
  assert.equal(body.includes("<small><b>"), false);
  assert.equal(body.includes("<b>Current grant: enabled</b>"), false, "no chrome-looking status line from the payload");
  assert.equal(body.includes("<u>"), false);
  assert.equal(body.includes("<i>"), false);
  const literal = "&lt;small&gt;&lt;b&gt;Current grant: enabled&lt;/b&gt;&lt;br&gt;&lt;u&gt;x&lt;/u&gt;&lt;i&gt;y&lt;/i&gt;";
  assert.ok((body.match(new RegExp(literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "g")) || []).length >= 24, "each field is shown as literal text");
  for (const tag of ["<small>", "<b>", "<br>"]) {
    const count = text => (text.match(new RegExp(tag, "g")) || []).length;
    assert.equal(count(body), count(benign.dialogs[0].body), `the payload adds no ${tag} beyond the chrome's own`);
  }
});

test("every rendered payload string is capped at 200 characters, each list item on its own", () => {
  const long = "a".repeat(1000);
  const { instance, dialogs } = wrapper({}, {
    evxInspect: () => inspectPayload({
      xite: long,
      programs: {
        [long]: { usable: false, reasons: ["x".repeat(300), "y".repeat(300)] },
        presence: inspectPayload().programs.presence,
      },
    }),
  });
  instance.handleMessage({ cmd: "evxRequest", params: { program: long }, id: 27 });
  const body = dialogs[0].body;
  assert.equal(body.includes("a".repeat(201)), false, "the id and the xite are cut");
  assert.ok(body.includes("a".repeat(200) + "…"), "a cut string says so");
  assert.ok(body.includes("x".repeat(200) + "…; " + "y".repeat(200) + "…"), "reasons are capped one by one, not as a joined whole");
  assert.equal(body.includes("x".repeat(201)), false);
});

// The background paragraph (docs/evx-milestone-3.md section 3): enabling a
// declaration with a usable job also lets it run with no page open, so the
// dialog says so in its own paragraph, listing each usable job, and says
// nothing of the kind when no usable job exists. Whether the paragraph
// appears is the node's `effective.allow_background`, the same bit an
// enable grant records, so consent and authority cannot disagree; the job
// listing inside it comes from the declaration summary.
const BACKGROUND_TAIL = ". Enabling lets them run in the background on this node, even when no page of this xite is open.";
function backgroundParagraph(body) {
  const match = body.match(/<br><br>This xite also declares (\d+) scheduled job\(s\): (.*?)\. Enabling lets them run in the background on this node, even when no page of this xite is open\./);
  return match ? { count: Number(match[1]), jobs: match[2].split(", ") } : null;
}

test("the dialog says in its own paragraph that enabling lets the one usable job run in the background", () => {
  const { instance, dialogs } = wrapper();
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 30 });
  const body = dialogs[0].body;
  const expected = "<br><br>This xite also declares 1 scheduled job(s): refresh runs presence every 1800 s" + BACKGROUND_TAIL;
  assert.ok(body.includes(expected), "the spec's wording, verbatim: " + body);
  assert.equal(expected.slice("<br><br>".length).includes("<br>"), false, "one paragraph, no line break inside it");
  assert.ok(body.slice(body.indexOf(expected) + expected.length).startsWith("<br><br>"), "and nothing shares the paragraph after it");
  assert.match(body, /<b>refresh<\/b> runs presence every 1800 s from unix_epoch, missed: skip, concurrency 1/, "the trigger line is unchanged");
});

test("the background paragraph lists both usable jobs with their own programs and periods", () => {
  const { instance, dialogs } = wrapper({}, {
    evxInspect: () => inspectPayload({
      jobs: {
        refresh: inspectPayload().jobs.refresh,
        nightly: { usable: true, program: "stats", schedule: { type: "interval", seconds: 86400, anchor: "unix_epoch", missed: "coalesce" }, max_concurrency: 1, reasons: [] },
      },
    }),
  });
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 31 });
  const paragraph = backgroundParagraph(dialogs[0].body);
  assert.ok(paragraph, dialogs[0].body);
  assert.equal(paragraph.count, 2);
  assert.deepEqual(paragraph.jobs, ["nightly runs stats every 86400 s", "refresh runs presence every 1800 s"], "every usable job, in id order");
  assert.equal((dialogs[0].body.match(/This xite also declares/g) || []).length, 1, "one paragraph for all jobs, not one per job");
});

test("a declaration with no jobs gets no background paragraph", () => {
  const { instance, dialogs } = wrapper({}, { evxInspect: () => inspectPayload({ jobs: {}, effective: { limits: { fuel: 1000000 }, allow_background: false } }) });
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 32 });
  const body = dialogs[0].body;
  assert.equal(backgroundParagraph(body), null, body);
  assert.equal(body.includes("in the background"), false, "not even an empty paragraph");
  assert.match(body, /<b>Triggers<\/b><br>&bull; none declared/, "the trigger section still says none");
  assert.match(body, /Enabling also covers authenticated updates/, "the rest of the dialog is unchanged");
});

test("a declaration whose only job is unsupported gets no background paragraph", () => {
  const { instance, dialogs } = wrapper({}, {
    evxInspect: () => inspectPayload({
      jobs: { refresh: { usable: false, reasons: ["program: unknown program presence2"] } },
      effective: { limits: { fuel: 1000000 }, allow_background: false },
    }),
  });
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 33 });
  const body = dialogs[0].body;
  assert.equal(backgroundParagraph(body), null, body);
  assert.equal(body.includes("in the background"), false);
  assert.match(body, /<b>refresh<\/b> &mdash; unsupported: program: unknown program presence2/, "the unsupported job is still listed as such");
});

test("the paragraph follows the node's allow_background bit, not the job listing", () => {
  // A listed job the node did not count (it will not record background
  // authority): no paragraph, so the user is not warned about authority
  // that enabling will not grant.
  const withheld = wrapper({}, { evxInspect: () => inspectPayload({ effective: { limits: { fuel: 1 }, allow_background: false } }) });
  withheld.instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 40 });
  assert.equal(backgroundParagraph(withheld.dialogs[0].body), null, withheld.dialogs[0].body);
  assert.equal(withheld.dialogs[0].body.includes("in the background"), false);
  assert.match(withheld.dialogs[0].body, /<b>refresh<\/b> runs presence every 1800 s/, "the trigger line still lists the job");
  // Only the exact boolean counts: a truthy string or a missing field is
  // no consent to warn about.
  for (const value of ["true", 1, undefined]) {
    const loose = wrapper({}, { evxInspect: () => inspectPayload({ effective: { limits: { fuel: 1 }, allow_background: value } }) });
    loose.instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 41 });
    assert.equal(loose.dialogs[0].body.includes("in the background"), false, String(value));
  }
  const noEffective = wrapper({}, { evxInspect: () => inspectPayload({ effective: undefined }) });
  noEffective.instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 42 });
  assert.equal(noEffective.dialogs[0].body.includes("in the background"), false);
  // The node says background authority is recorded although its summary
  // lists no usable job: the warning is still given, without a listing,
  // since the grant will carry the authority either way.
  const unlisted = wrapper({}, { evxInspect: () => inspectPayload({ jobs: {}, effective: { limits: { fuel: 1 }, allow_background: true } }) });
  unlisted.instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 43 });
  assert.ok(unlisted.dialogs[0].body.includes("<br><br>This xite also declares scheduled jobs. Enabling lets them run in the background on this node, even when no page of this xite is open."), unlisted.dialogs[0].body);
  assert.equal(backgroundParagraph(unlisted.dialogs[0].body), null, "no count, no listing");
});

test("job ids, programs and periods in the background paragraph are escaped like every other payload string", () => {
  const hostile = "<script>alert(1)</script>\"'";
  const { instance, dialogs } = wrapper({}, {
    evxInspect: () => inspectPayload({
      jobs: {
        [hostile]: { usable: true, program: hostile, schedule: { type: "interval", seconds: hostile, anchor: "unix_epoch", missed: "skip" }, max_concurrency: 1, reasons: [] },
      },
    }),
  });
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 34 });
  const body = dialogs[0].body;
  const paragraph = backgroundParagraph(body);
  assert.ok(paragraph, body);
  const literal = "&lt;script&gt;alert(1)&lt;/script&gt;&quot;&apos;";
  assert.deepEqual(paragraph.jobs, [`${literal} runs ${literal} every ${literal} s`], "id, program and period each shown as literal text");
  assert.equal(body.includes("<script"), false);
  assert.equal(body.includes("\""), false);
  assert.equal(body.includes("'"), false);
});

// The real dialog, on a minimal stand-in for jQuery: elements record what
// is appended to them, the handlers bound on them and whether they were
// focused, and `trigger` runs the handlers in binding order, honouring
// stopImmediatePropagation the way jQuery does.
function fakeDom() {
  const focused = [];
  class Elem {
    constructor(selector) {
      this.selector = selector;
      this.handlers = {};
      this.children = [];
      this.parts = {};
      this.length = 1;
      this[0] = this;
    }
    append(child) { this.children.push(child); return this; }
    text(value) { this.content = value; return this; }
    html() { return this; }
    querySelector(selector) { return this.parts[selector] || null; }
    on(event, handler) { (this.handlers[event] = this.handlers[event] || []).push(handler); return this; }
    first() { return this.children[0] || new Elem("empty"); }
    focus() { focused.push(this); return this; }
    scrollLeft() { return this; }
    trigger(event, fields) {
      let stopped = false;
      const e = Object.assign({ currentTarget: this, stopImmediatePropagation() { stopped = true; } }, fields || {});
      for (const handler of this.handlers[event] || []) {
        if (stopped) break;
        handler.call(this, e);
      }
      return !stopped;
    }
  }
  const $ = function (selector, within) {
    if (within instanceof Elem && within.parts[selector]) return within.parts[selector];
    return new Elem(selector);
  };
  $.when = value => value;
  $.extend = Object.assign;
  return { $, Elem, focused };
}

const GUARD_MS = Number((source.match(/Wrapper\.prototype\.CHOICE_GUARD_MS = (\d+);/) || [])[1]);
const sanitised = id => "notification-" + id.replace(/[^A-Za-z0-9-]/g, "");

// A wrapper whose dialogs are the production displayChoice and displayConfirm
// over fakeDom, with a Notifications stand-in that keys the shown
// notifications by their sanitised id exactly as Notifications.add does and
// binds its close-on-click to every button after the dialog's own handlers.
function dialogWrapper(results) {
  const dom = fakeDom();
  const clock = { now: 100000 };
  const reviews = [];
  const context = vm.createContext({
    window: { is_homepage: false, EvxSourcePrompt: (_, review) => reviews.push(review) },
    $: dom.$,
    Date: { now: () => clock.now },
  });
  vm.runInContext(`var Wrapper = function() {}; var indexOf = [].indexOf;
    Wrapper.prototype.CHOICE_GUARD_MS = ${GUARD_MS};
    ${method("setXiteInfo")}
    ${method("handleMessage")}
    ${method("actionEvxRequest")}
    ${method("actionEvxResumeTerminal")}
    ${method("evxTerminalTickets")}
    ${method("evxDeclaration")}
    ${method("evxSessionConsent")}
    ${method("evxTerminalResources")}
    ${method("evxTerminalPrompt")}
    ${method("evxMobileTerminalPrompt")}
    ${method("evxSessionHtml")}
    ${method("evxTrackerConsent")}
    ${method("evxTrackerFeedHtml")}
    ${method("evxRunnableOnce")}
    ${method("evxGrantOutcome")}
    ${method("evxShown")}
    ${method("evxPurchaseConsent")}
    ${method("evxPromptBody")}
    ${method("toHtmlSafe")}
    ${method("displayChoice")}
    ${method("displayConfirm")}
    ${method("actionNotification")}
    ${method("actionConfirm")}
    ${method("actionProgress")}
    ${method("pageNotificationId")}
  `, context);
  const instance = Object.create(context.Wrapper.prototype);
  const shown = [];
  const closed = [];
  const commands = [];
  const replies = [];
  const progress = [];
  const answers = Object.assign({
    evxInspect: () => inspectPayload(),
    evxGrant: params => ({ granted: true, mode: params.mode, token: params.mode === "once" ? "one-shot-token" : undefined }),
    evxRunOnce: () => ({ ok: true, exit: 0 }),
  }, results || {});
  Object.assign(instance, {
    xite_info: null,
    event_xite_info: deferred(),
    inner_loaded: false,
    loading: { screen_visible: true, noteProgress() {}, printLine() {}, setStage() {} },
    verifyEvent() {},
    displayProgress(type) { progress.push(type); },
    notifications: {
      add(id, type, body) {
        const key = sanitised(id);
        for (const open of shown) {
          if (open.key === key && !open.closed) { open.closed = true; closed.push(key); }
        }
        const elem = new dom.Elem("notification");
        elem.parts[".close"] = new dom.Elem(".close");
        const entry = { id, key, type, body, elem, closed: false };
        const buttons = body instanceof dom.Elem ? body.children.find(child => child.selector.includes("buttons")) : null;
        for (const button of buttons ? buttons.children : []) {
          button.on("click", () => { entry.closed = true; closed.push(key); return false; });
        }
        shown.push(entry);
        return elem;
      },
    },
    ws: {
      cmd(command, params, callback) {
        commands.push({ command, params });
        const answer = answers[command];
        assert.ok(answer, `unexpected command ${command}`);
        callback(answer(params));
      },
      send() {},
      ws: { readyState: 0 },
    },
    sendInner(message) { replies.push(message); },
    log() {},
  });
  instance.setXiteInfo({
    address: "game.epix", auth_address: "test-identity", peers: 2,
    size_limit: 10, content: {}, settings: { size: 0, own: false, permissions: [] },
  });
  const buttons = entry => entry.body.children.find(child => child.selector.includes("buttons")).children;
  return { instance, shown, closed, commands, replies, reviews, progress, focused: dom.focused, clock, buttons };
}

test("the consent dialog gives focus to Deny and never to a granting button", () => {
  const { instance, shown, focused, buttons, reviews } = dialogWrapper();
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 30 });
  assert.equal(shown.length, 1);
  assert.equal(reviews[0].payload.declaration_digest, DIGEST);
  const [enable, once, deny] = buttons(shown[0]);
  assert.deepEqual([enable.content, once.content, deny.content], ["Enable EVX for this xite", "Allow once", "Deny"]);
  assert.deepEqual(focused, [deny], "Deny alone is focused");
});

test("a button activation within the guard window after the dialog appears is not honoured and the dialog stays open", () => {
  assert.ok(GUARD_MS >= 500, "the guard window is at least half a second");
  const { instance, shown, closed, commands, replies, clock, buttons } = dialogWrapper();
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 31 });
  const [enable, once] = buttons(shown[0]);
  clock.now += GUARD_MS - 1;
  assert.equal(enable.trigger("click"), false, "the notification's own close-on-click is stopped too");
  assert.equal(once.trigger("click"), false);
  assert.deepEqual(commands.map(c => c.command), ["evxInspect"], "nothing granted");
  assert.equal(replies.length, 0, "the page is still waiting");
  assert.deepEqual(closed, [], "the dialog is still open");
  clock.now += 1;
  assert.equal(enable.trigger("click"), true);
  assert.deepEqual(commands.map(c => c.command), ["evxInspect", "evxGrant"], "a deliberate activation after the window grants");
  assert.deepEqual(plain(replies), [{ cmd: "response", to: 31, result: { granted: true, mode: "enable" } }]);
  assert.deepEqual(closed, [shown[0].key], "and closes the dialog");
});

test("no page notification, confirm or progress can close or replace the open EVX prompt", () => {
  const { instance, shown, closed, progress, replies } = dialogWrapper();
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 7 });
  const prompt = shown[0];
  assert.equal(prompt.id, "notification-evx-prompt-1");
  assert.equal(prompt.id.includes("7"), false, "the page's message id is not part of the notification id");
  for (const id of ["evx-7", "evx-prompt-1", "notification-evx-prompt-1", "", "page-evx-prompt-1"]) {
    instance.handleMessage({ cmd: "wrapperNotification", params: ["info", "decoy"], id });
    instance.handleMessage({ cmd: "wrapperConfirm", params: ["decoy", id], id: 99 });
    instance.handleMessage({ cmd: "wrapperProgress", params: [id, "decoy", 50], id: 99 });
  }
  const pageKeys = shown.slice(1).map(entry => entry.key).concat(progress.map(type => sanitised(type)));
  assert.ok(pageKeys.length >= 10);
  for (const key of pageKeys) {
    assert.ok(/^notification-(notification-)?page-/.test(key), `page-chosen ids are namespaced: ${key}`);
    assert.notEqual(key, prompt.key);
  }
  assert.equal(closed.includes(prompt.key), false, "the prompt was neither closed nor replaced (a page may replace its own)");
  assert.equal(prompt.closed, false);
  assert.equal(replies.length, 0, "and it is still unsettled");
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 7 });
  assert.equal(shown[shown.length - 1].id, "notification-evx-prompt-2", "the counter is the chrome's, whatever the page's ids");
});

test("workspace recovery waits for a wrapper-owned choice and ignores a page's target", () => {
  const { instance, dialogs, commands, replies, forwarded } = wrapper({}, {
    evxRecoverWorkspace: () => ({ xite: "game.epix", reconciled_paths: 1 }),
  });
  instance.handleMessage({ cmd: "evxRecoverWorkspace", params: { xite: "other.epix" }, id: 7 });
  assert.equal(commands.length, 0);
  assert.equal(forwarded.length, 0);
  assert.equal(dialogs.length, 1, "the page cannot run recovery without a visible user choice");
  assert.match(dialogs[0].body, /game\.epix/);
  assert.doesNotMatch(dialogs[0].body, /other\.epix/);
  assert.deepEqual(plain(dialogs[0].choices).map(choice => choice.safe === true), [false, true]);
  dialogs[0].cb("recover");
  dialogs[0].cb("recover");
  assert.deepEqual(plain(commands), [{ command: "evxRecoverWorkspace", params: { xite: "game.epix" } }]);
  assert.equal(replies.length, 1);
});

test("workspace recovery refusal or cancellation sends no management command", () => {
  for (const restricted of [true]) {
    const { instance, dialogs, commands, replies, forwarded } = wrapper({ ui_restrict: restricted });
    instance.handleMessage({ cmd: "evxRecoverWorkspace", params: {}, id: 3 });
    assert.equal(dialogs.length, 0);
    assert.equal(commands.length, 0);
    assert.equal(forwarded.length, 0);
    assert.match(replies[0].result.error, /gateway/);
  }
  for (const choice of ["cancel", null]) {
    const { instance, dialogs, commands, replies } = wrapper();
      instance.handleMessage({ cmd: "evxRecoverWorkspace", params: {}, id: 3 });
    dialogs[0].cb(choice);
    assert.equal(commands.length, 0);
    assert.deepEqual(plain(replies[0].result), { recovered: false });
  }
});

test("workspace recovery escapes the bound address and returns a node refusal", () => {
  const { instance, dialogs, replies } = wrapper({}, {
    evxRecoverWorkspace: () => ({ error: "workspace recovery: unrecognized contents" }),
  });
  instance.xite_info.address = "<b>game</b><img src=x>";
  instance.handleMessage({ cmd: "evxRecoverWorkspace", params: {}, id: 8 });
  assert.match(dialogs[0].body, /&lt;b&gt;game&lt;\/b&gt;/);
  assert.doesNotMatch(dialogs[0].body, /<img/);
  dialogs[0].cb("recover");
  assert.match(replies[0].result.error, /unrecognized contents/);
});

test("a page can request revocation only for the bound xite after wrapper confirmation", () => {
  const { instance, dialogs, commands, replies, forwarded } = wrapper({}, {
    evxRevoke: () => ({ revoked: true }),
  });
  instance.handleMessage({ cmd: "evxRequestRevoke", params: { xite: "other.epix", confirmed: true }, id: 3 });
  assert.equal(forwarded.length, 0);
  assert.equal(commands.length, 0);
  assert.match(dialogs[0].body, /game\.epix/);
  assert.doesNotMatch(dialogs[0].body, /other\.epix/);
  assert.deepEqual(captions(dialogs[0]), ["Turn off EVX", "Cancel"]);
  dialogs[0].cb(null);
  dialogs[0].cb("revoke");
  assert.equal(commands.length, 0);
  assert.deepEqual(plain(replies[0].result), { revoked: false });
  instance.handleMessage({ cmd: "evxRequestRevoke", params: {}, id: 4 });
  dialogs[1].cb("revoke");
  dialogs[1].cb("revoke");
  assert.deepEqual(plain(commands), [{ command: "evxRevoke", params: { xite: "game.epix" } }]);
  assert.deepEqual(plain(replies[1].result), { revoked: true });
});

test("tracker publication sends precisely the signing identity shown for enable and allow once", () => {
  for (const choice of ["enable", "once"]) {
    const payload = inspectPayload({ tracker_signer: "epix1localidentity", tracker_feeds: [{url:"https://newtrackon.com/api/stable",mirrors:[]}] });
    payload.programs.presence.capabilities = ["trackers.refresh"];
    const { instance, commands, dialogs } = wrapper({}, { evxInspect: () => payload });
    instance.handleMessage({ cmd: "evxRequest", params: { program: "presence", tracker_signer: "other" }, id: 8 });
    assert.match(dialogs[0].body, /epix1localidentity/);
    dialogs[0].cb(choice);
    assert.equal(commands[1].params.shown.tracker_signer, payload.tracker_signer);
  }
});

test("Console consent and revoke callbacks stay in trusted chrome", () => {
  const { instance, dialogs, commands, replies } = wrapper({}, { evxRevoke: () => ({ revoked:true }) });
  const results = [];
  instance.actionEvxRequest({cmd:"evxRequest",params:{program:"presence"}}, result => results.push(result));
  assert.deepEqual(commands.map(c => c.command), ["evxInspect"]);
  dialogs[0].cb("once");
  assert.deepEqual(commands.map(c => c.command), ["evxInspect","evxGrant","evxRunOnce"]);
  assert.equal(results[0].granted,true);
  assert.equal(results[0].token,undefined);
  instance.actionEvxManage({cmd:"evxRequestRevoke",params:{}}, result => results.push(result));
  dialogs[1].cb("revoke");
  assert.deepEqual(plain(results[1]), {revoked:true});
  assert.deepEqual(replies, []);
});

const trackerFeeds = [
  {url:"https://newtrackon.com/api/stable", mirrors:[]},
  {url:"https://raw.githubusercontent.com/owner/" + "long-path-".repeat(35) + "/best.txt", mirrors:[
    "https://ngosang.github.io/trackerslist/fallback-A&B.txt", "https://cdn.jsdelivr.net/gh/example/list.txt"
  ]}
];
function trackerPayload(extra) {
  const payload = inspectPayload({tracker_signer:"epix1tracker",tracker_feeds:structuredClone(trackerFeeds),...extra});
  payload.programs.presence.capabilities = ["trackers.refresh"];
  return payload;
}

test("trusted URL consent shows complete grouped destinations and echoes the exact snapshot for either approval", () => {
  for (const mode of ["enable","once"]) {
    const payload = trackerPayload({grant:{enabled:true,tracker_urls:[trackerFeeds[0].url,trackerFeeds[1].url]}});
    const {instance,dialogs,commands} = wrapper({}, {evxInspect:()=>payload});
    instance.handleMessage({cmd:"evxRequest",params:{program:"presence",tracker_feeds:[{url:"https://other.example/",mirrors:[]}]},id:42});
    const body=dialogs[0].body;
    assert.ok(body.includes(trackerFeeds[1].url), "the long path appears in full");
    assert.ok(body.includes("fallback-A&amp;B.txt"));
    assert.ok(body.indexOf("Primary feed 2")<body.indexOf("Fallback 1") && body.indexOf("Fallback 1")<body.indexOf("Fallback 2"));
    assert.equal((body.match(/>New URL</g)||[]).length,2, "only newly requested fallback URLs are marked");
    assert.ok(!body.includes("other.example"));
    assert.doesNotMatch(body,/<(?:a|img|iframe|script)\b/i);
    assert.deepEqual(commands.map(c=>c.command),["evxInspect"]);
    payload.tracker_feeds[1].mirrors.reverse();
    dialogs[0].cb(mode);
    assert.deepEqual(plain(commands[1].params.shown.tracker_feeds),trackerFeeds, "the receipt preserves the order presented at consent");
  }
});

test("a stale feed receipt is refused in both modes without spending an allow-once token", () => {
  for (const mode of ["enable","once"]) {
    let current=structuredClone(trackerFeeds);
    const {instance,dialogs,commands,replies}=wrapper({}, {
      evxInspect:()=>trackerPayload(),
      evxGrant:params=>JSON.stringify(params.shown.tracker_feeds)===JSON.stringify(current)?{granted:true}:{error:"signed tracker feeds changed; inspect again"}
    });
    instance.handleMessage({cmd:"evxRequest",params:{program:"presence"},id:43});
    current=[{url:"https://newtrackon.com/api/changed",mirrors:[]}];
    dialogs[0].cb(mode);
    assert.match(replies[0].result.error,/signed tracker feeds changed/);
    assert.deepEqual(commands.map(c=>c.command),["evxInspect","evxGrant"]);
  }
});

test("legacy grants disclose the missing URL approval; URL text and verification errors cannot install markup", () => {
  const raw="https://newtrackon.com/<iframe>";
  const {instance,dialogs}=wrapper({}, {evxInspect:()=>trackerPayload({tracker_feeds:[{url:raw,mirrors:[]}],grant:{enabled:true,tracker_urls:null,capabilities:["trackers.refresh"]}})});
  instance.handleMessage({cmd:"evxRequest",params:{},id:44});
  assert.match(dialogs[0].body,/previous grant did not record feed URLs/);
  assert.match(dialogs[0].body,/&lt;iframe&gt;/);assert.doesNotMatch(dialogs[0].body,/<iframe>/);
  for (const details of [{tracker_feeds:null,tracker_feeds_error:"bad <script> metadata"},{tracker_feeds:[{url:"https://newtrackon.com/api",mirrors:[null]}]},{tracker_signer:null}]) {
    const {instance,dialogs,commands}=wrapper({}, {evxInspect:()=>trackerPayload(details)});
    instance.handleMessage({cmd:"evxRequest",params:{program:"presence"},id:45});
    assert.deepEqual(captions(dialogs[0]),["Deny"]);
    assert.doesNotMatch(dialogs[0].body,/<script>/);
    if (details.tracker_signer===null) assert.ok(dialogs[0].body.includes(trackerFeeds[1].url),"the verified endpoints are visible before selecting the signer");
    dialogs[0].cb("enable"); assert.deepEqual(commands.map(c=>c.command),["evxInspect"]);
  }
});

test("an unrelated run-once program remains usable when a tracker configuration needs repair", () => {
  const payload=trackerPayload({tracker_feeds:null,tracker_feeds_error:"signed feed configuration unavailable"});
  payload.programs.calculate={usable:true,allow_run_once:true,capabilities:[]};
  const {instance,dialogs,commands}=wrapper({}, {evxInspect:()=>payload});
  instance.handleMessage({cmd:"evxRequest",params:{program:"calculate"},id:46});
  assert.deepEqual(captions(dialogs[0]),["Allow once","Deny"]);
  dialogs[0].cb("once");assert.equal(commands[1].params.shown,undefined);
  assert.deepEqual(commands.map(c=>c.command),["evxInspect","evxGrant","evxRunOnce"]);
});

test("a mixed declaration can persist its usable non-tracker programs while signed feeds are unavailable", () => {
  const payload=trackerPayload({tracker_signer:null,tracker_feeds:null,tracker_feeds_error:"signed feed unavailable"});
  payload.programs.presence.usable=false;
  payload.programs.calculate={usable:true,allow_run_once:true,capabilities:["workspace.read"]};
  payload.requested={capabilities:["workspace.read"],programs:["calculate"],jobs:[]};
  const {instance,dialogs,commands}=wrapper({}, {evxInspect:()=>payload});
  instance.handleMessage({cmd:"evxRequest",params:{program:"calculate"},id:47});
  assert.deepEqual(captions(dialogs[0]),["Enable EVX for this xite","Allow once","Deny"]);
  dialogs[0].cb("enable");
  assert.deepEqual(plain(commands[1].params.shown.programs),["calculate"]);
  assert.equal(commands[1].params.shown.tracker_feeds,undefined);
});

test("tracker URL reapproval displays saved quotas and leaves the persistent limit update to the operator", () => {
  const saved = {memory_bytes:6291456,storage_bytes:3145728,process_rss_bytes:33554432,wall_seconds:5.5,
    process_cpu_seconds:0.25,host_call_seconds:0.125,fuel:72385,host_calls:19};
  for (const previous of [null, [trackerFeeds[0].url]]) {
    const payload=trackerPayload({grant:{enabled:true,capabilities:["trackers.refresh"],tracker_urls:previous,limits:saved}});
    payload.effective.retains_tracker_limits=true;
    const {instance,dialogs,commands}=wrapper({}, {evxInspect:()=>payload});
    instance.handleMessage({cmd:"evxRequest",params:{program:"presence",limits:{storage_bytes:0}},id:48});
    const body=dialogs[0].body;
    assert.match(body,/Choosing Enable EVX keeps the limits saved on this node/);
    for (const amount of ["Wasm memory: 6 MiB","Workspace storage: 3 MiB","Process memory: 32 MiB","Run time: 5.5 s",
      "CPU time: 0.25 s","Host call time: 0.125 s","Instruction fuel: 72385","Host calls: 19"]) assert.ok(body.includes(amount),amount);
    assert.match(body,/Allow once uses the selected program's signed limits within the host ceiling/);
    assert.doesNotMatch(body,/Effective limits on this node:/);
    payload.grant.limits={...saved,storage_bytes:4096}; // Another console edited the quota while the prompt was open.
    dialogs[0].cb("enable");
    assert.equal(commands[1].params.mode,"enable");
    assert.equal(commands[1].params.limits,undefined);
    assert.equal(commands[1].params.shown.limits,undefined);
  }
  const fresh=trackerPayload();
  fresh.effective.retains_tracker_limits=false;
  const {instance,dialogs}=wrapper({}, {evxInspect:()=>fresh});
  instance.handleMessage({cmd:"evxRequest",params:{program:"presence"},id:49});
  assert.doesNotMatch(dialogs[0].body,/Current resource limits|keeps the limits saved on this node/);
  assert.match(dialogs[0].body,/Effective limits on this node:/);
});

test("only the mobile host discloses shared process risks before a grant", () => {
  for (const mobile of [true, false]) {
    const prompt = wrapper({}, { evxInspect: () => inspectPayload({ host: { mobile_interpreter: mobile } }) });
    prompt.instance.handleMessage({ cmd: "evxRequest", params: { program: "presence" }, id: 40 });
    assert.equal(prompt.dialogs[0].body.includes("node or wallet"), mobile);
    assert.equal(prompt.dialogs[0].body.includes("live EpixNet peer"), mobile);
  }
});

function terminalPayload() {
  const capabilities = ["terminal.io", "program.read", "network.ping"];
  return inspectPayload({
    programs: { lookup: {
      usable: true, allow_run_once: true, runtime_profile: "wasm-core-v1",
      capabilities, entry: {path: "evx/lookup.wasm", sha512: ENTRY_HASH},
      dependencies: [{path: "evx/table.bin", sha512: ENTRY_HASH}],
    } },
    requested: { capabilities, programs: ["lookup"], jobs: [] },
    effective: { allow_background: false, allow_run_once: true, limits: {
      wall_seconds: 300, process_cpu_seconds: 60, memory_bytes: 67108864,
      process_rss_bytes: 536870912, fuel: 300000000000, host_calls: 16000, host_call_seconds: 5
    } },
    jobs: {}, unsupported: []
  });
}

test("legacy mobile hosts grant only one temporary offline session for the selected program", () => {
  const payload = terminalPayload();
  payload.host = {mobile_interpreter:true, terminal_options:false, terminal_resources:false};
  payload.programs.lookup.effective_limits = {...payload.effective.limits, wall_seconds:240};
  payload.effective.limits = null;
  payload.programs.lookup.dependencies[0].path = "evx/<table>.bin";
  payload.requested.programs = [];
  payload.programs.persist = {usable:false, capabilities:["terminal.io", "terminal.storage"]};
  payload.unsupported = ["programs.persist"];
  payload.grant = {enabled:true, expired:false, allow_run_once:true, covers_declaration:true,
    limits:{...payload.effective.limits, storage_bytes:0}};
  for (const choice of ["once", "deny", "enable"]) {
    const {instance, dialogs, commands, replies} = wrapper({}, {
      evxInspect: () => payload,
      evxRunOnce: () => ({terminal:"mobile", wall_seconds:240}),
    });
    instance.handleMessage({cmd:"evxRequest", params:{program:"lookup", boot_intent:true}, id:41});
    const dialog = dialogs[0];
    assert.deepEqual(captions(dialog), ["Allow once", "Deny"]);
    assert.match(dialog.body, /240 seconds/);
    assert.match(dialog.body, /Leaving EpixNet stops/);
    assert.match(dialog.body, /Guest network access is blocked/);
    assert.match(dialog.body, /read and send terminal text/);
    assert.match(dialog.body, /evx\/&lt;table&gt;.bin/);
    assert.doesNotMatch(dialog.body, /<table>|Wildcard network access|process memory|Enable/);
    assert.ok(dialog.body.includes(DIGEST));
    dialog.cb(choice);
    if (choice === "once") {
      assert.equal(commands[1].params.mode, "once");
      assert.equal(commands[2].params.terminal_digest, DIGEST);
      assert.equal(commands[2].params.token, "one-shot-token");
      assert.equal(replies[0].result.terminal, "mobile");
    } else {
      assert.equal(commands.length, 1);
    }
  }
});

test("legacy mobile hosts reject persistent, unlimited or unnamed sessions before consent", () => {
  const payload = terminalPayload();
  payload.host = {mobile_interpreter:true, terminal_options:false};
  payload.requested.programs = [];
  payload.programs.persist = {usable:false, capabilities:["terminal.io", "terminal.storage"]};
  for (const params of [{}, {program:"persist"}, {program:"lookup", terminal_options:{unlimited_runtime:true}},
    {program:"lookup", terminal_options:{persistent_storage:true}}]) {
    const {instance, dialogs, commands, replies} = wrapper({}, {evxInspect: () => payload});
    instance.handleMessage({cmd:"evxRequest", params, id:42});
    assert.equal(commands.length, 1);
    assert.equal(dialogs.length, 0);
    assert.ok(replies[0].result.error);
  }
});

function mobileNotebook() {
  const payload = savedTerminalPayload();
  payload.host = {mobile_interpreter:true, mobile_interactive:true, terminal_options:true, terminal_resources:false};
  payload.requested = {programs:[], capabilities:[], jobs:[]};
  payload.source_digest = "reviewed-source";
  payload.programs.notebook = {
    usable:true, allow_run_once:true, runtime_profile:"wasm-core-v1",
    entry:{path:"evx/notebook.wasm",sha512:ENTRY_HASH},
    capabilities:["terminal.io","terminal.storage","network.http","epix.connect"],
    destinations:{"network.http":["notes.example.org:443"],"epix.connect":["*"]},
    limits:{...payload.effective.limits,storage_bytes:0},
    effective_limits:{...payload.effective.limits,storage_bytes:2 * 1048576},
  };
  payload.effective.limits = null; // Mobile terminals do not share a saved grant's budget.
  return payload;
}

test("mobile approval binds the selected program's network and snapshot on each launch", () => {
  const payload = mobileNotebook();
  const {instance, dialogs, commands, replies} = wrapper({navigator:{userActivation:{isActive:true}}}, {
    evxInspect: () => payload,
    evxRunOnce: params => ({terminal:"page", persistent_storage:params.terminal_options.persistent_storage}),
  });
  for (const persistent of [true,false,true]) {
    const before = commands.length;
    const options = {persistent_storage:persistent};
    const params = {program:"notebook",boot_intent:true,terminal_options:options,
      allow_network:false, destinations:{"network.http":["forged.example.org:443"]}};
    instance.handleMessage({cmd:"evxRequest",params,id:50});
    assert.equal(commands.length,before + 1);
    const dialog = dialogs.at(-1);
    assert.deepEqual(captions(dialog),["Allow once","Deny"]);
    assert.match(dialog.body,/notes\.example\.org:443/);
    assert.match(dialog.body,/Wildcard network access \(\*\) for EpixNet peer messages/);
    assert.match(dialog.body,/reveal your IP address/);
    assert.match(dialog.body,/Local addresses are blocked/);
    assert.match(dialog.body,/4 open sockets, 32 connections and 1 MiB/);
    assert.match(dialog.body,/node or wallet/);
    assert.doesNotMatch(dialog.body,/forged|lookup|network\.ping|Guest network access is blocked|read its signed files/);
    if (persistent) {
      assert.match(dialog.body,/read and replace its saved snapshot/);
      assert.match(dialog.body,/2 MiB/);
      assert.match(dialog.body,/send saved data to approved destinations/);
    } else {
      assert.match(dialog.body,/cannot access saved snapshots/);
    }
    options.persistent_storage = !persistent;
    dialog.cb("once");
    assert.deepEqual(commands.slice(before).map(c=>c.command),["evxInspect","evxGrant","evxRunOnce"]);
    assert.deepEqual(plain(commands[before+1].params), {
      xite:"game.epix",program:"notebook",declaration_digest:DIGEST,source_digest:payload.source_digest,
      mode:"once",allow_network:true,persistent_storage:persistent,
    });
    const start = commands.at(-1).params;
    assert.equal(start.terminal_digest,DIGEST);
    assert.equal(start.token,"one-shot-token");
    assert.deepEqual(plain(start.terminal_options),{unlimited_runtime:false,persistent_storage:persistent});
    assert.equal(replies.at(-1).result.persistent_storage === true,persistent);
    assert.doesNotMatch(JSON.stringify(replies),/one-shot-token/);
  }
});

test("mobile consent distinguishes storage-only and network-only signed programs", () => {
  const payload = mobileNotebook();
  payload.programs.notebook.capabilities = ["terminal.io","terminal.storage"];
  payload.programs.notebook.effective_limits.storage_bytes = 4 * 1048576;
  const {instance, dialogs, commands} = wrapper({}, {evxInspect: () => payload});
  instance.handleMessage({cmd:"evxRequest",params:{program:"notebook",allow_network:true,
    terminal_options:{persistent_storage:true}},id:51});
  assert.match(dialogs[0].body,/4 MiB/);
  assert.doesNotMatch(dialogs[0].body,/network access|notes\.example|approved destinations/);
  dialogs[0].cb("once");
  assert.equal(commands[1].params.allow_network,false);
  assert.equal(commands[1].params.persistent_storage,true);
  payload.programs.lookup.capabilities.push("network.tcp","network.udp");
  payload.programs.lookup.destinations = {"network.tcp":["example.org:123"],"network.udp":["*"]};
  payload.programs.lookup.effective_limits = payload.programs.notebook.effective_limits;
  instance.handleMessage({cmd:"evxRequest",params:{program:"lookup",persistent_storage:true},id:52});
  assert.match(dialogs[1].body,/Wildcard network access \(\*\) for ping/);
  assert.match(dialogs[1].body,/Wildcard network access \(\*\) for UDP/);
  assert.match(dialogs[1].body,/Destinations for TCP/);
  assert.match(dialogs[1].body,/example\.org:123/);
  assert.match(dialogs[1].body,/cannot access saved snapshots/);
  dialogs[1].cb("once");
  assert.equal(commands[4].params.allow_network,true);
  assert.equal(commands[4].params.persistent_storage,false);
});

test("the phone refuses unsupported budgets or unverified scopes before prompting", () => {
  for (const [options, alter] of [
    [{unlimited_runtime:true}],
    [{resource_limits:{storage_bytes:1}}],
    [{guest_ram_bytes:33554432}],
    [{persistent_storage:true}, p => p.programs.notebook.capabilities.splice(1,1)],
    [{persistent_storage:true}, p => p.programs.notebook.effective_limits.storage_bytes = 0],
    [{persistent_storage:true}, p => p.host.mobile_interactive = false],
    [{}, p => delete p.programs.notebook.destinations["network.http"]],
    [{}, p => p.programs.notebook.destinations["epix.connect"] = ["*","other"]],
  ]) {
    const payload = mobileNotebook();
    if (alter) alter(payload);
    const {instance, dialogs, commands, replies} = wrapper({}, {evxInspect: () => payload});
    instance.handleMessage({cmd:"evxRequest",params:{program:"notebook",terminal_options:options},id:53});
    assert.equal(dialogs.length,0);
    assert.equal(commands.length,1);
    assert.ok(replies[0].result.error);
  }
});

test("a mobile terminal stays outside a sibling program's durable grant", () => {
  const payload = inspectPayload();
  payload.host = {mobile_interpreter:true, mobile_interactive:true};
  payload.requested = {programs:["presence"], jobs:["refresh"]};
  payload.programs.lookup = terminalPayload().programs.lookup;
  const {instance, dialogs, commands} = wrapper({}, {evxInspect: () => payload});
  instance.handleMessage({cmd:"evxRequest", params:{}, id:43});
  assert.deepEqual(captions(dialogs[0]), ["Enable EVX for this xite", "Deny"]);
  assert.match(dialogs[0].body, /excluded from Enable/);
  assert.doesNotMatch(dialogs[0].body, /Wildcard network access/);
  dialogs[0].cb("enable");
  assert.deepEqual(plain(commands[1].params.shown.programs), payload.requested.programs);
  assert.ok(!commands[1].params.shown.programs.includes("lookup"));
});

test("the inspected terminal needs a choice, keeps tokens in chrome and shows wildcard ping", () => {
  const payload = terminalPayload();
  for (const mode of ["deny", "enable", "once"]) {
    const { instance, dialogs, commands, replies } = wrapper({}, {
      evxInspect: () => payload,
      evxRunOnce: () => ({ terminal: "session-id", wall_seconds: 300 }),
    });
    instance.handleMessage({cmd:"evxRequest", params:{program:"lookup", terminal_digest:"fake"}, id:37});
    assert.deepEqual(commands.map(c => c.command), ["evxInspect"]);
    const dialog = dialogs[0];
    assert.deepEqual(captions(dialog), ["Enable and start", "Allow once", "Deny"]);
    assert.match(dialog.body, /Wildcard network access/);
    assert.match(dialog.body, /64 MiB Wasm memory/);
    assert.match(dialog.body, /300 s of run time/);
    assert.ok(dialog.body.includes(DIGEST.slice(0, 16)));
    assert.ok(dialog.body.includes("evx/table.bin"));
    assert.match(dialog.body, /read and send terminal text/);
    dialog.cb(mode);
    if (mode === "deny") {
      assert.equal(commands.length, 1);
      assert.equal(replies[0].result.granted, false);
      continue;
    }
    assert.deepEqual(commands.map(c => c.command), ["evxInspect", "evxGrant", "evxRunOnce"]);
    assert.equal(commands[2].params.terminal_digest, DIGEST);
    assert.equal(commands[2].params.token, mode === "once" ? "one-shot-token" : undefined);
    assert.deepEqual(plain(replies[0].result), {granted:true, mode, terminal:"session-id", wall_seconds:300});
    assert.ok(!JSON.stringify(replies).includes("one-shot-token"));
  }
});

function savedTerminalPayload() {
  const payload = terminalPayload();
  payload.grant = {
    enabled: true, expired: false, allow_run_once: true, covers_declaration: true,
    capabilities: payload.requested.capabilities, runtime_profiles: ["wasm-core-v1"],
    limits: { ...payload.effective.limits, wall_seconds: 125, storage_bytes: 0 },
  };
  return payload;
}

test("a saved terminal starts only from a trusted click and keeps the operator's limits", () => {
  const payload = savedTerminalPayload();
  for (const mode of ["start", "deny"]) {
    const {instance, dialogs, commands, replies} = wrapper({}, {
      evxInspect: () => payload,
      evxRunOnce: () => ({terminal: "returned-session", wall_seconds: 125}),
    });
    instance.handleMessage({cmd:"evxRequest", params:{program:"lookup",choice:"start"}, id:38});
    assert.deepEqual(commands.map(c => c.command), ["evxInspect"]);
    const dialog = dialogs[0];
    assert.deepEqual(captions(dialog), ["Start session", "Cancel"]);
    assert.match(dialog.body, /125 s of run time/);
    assert.match(dialog.body, /Wildcard network access/);
    assert.doesNotMatch(dialog.body, /Enable saves|300 s of run time/);
    dialog.cb(mode);
    dialog.cb("start");
    assert.equal(replies.length, 1);
    if (mode === "start") {
      assert.deepEqual(commands.map(c => c.command), ["evxInspect","evxRunOnce"]);
      assert.equal(commands[1].params.terminal_digest, DIGEST);
      assert.ok(!("token" in commands[1].params));
      assert.equal(replies[0].result.wall_seconds, 125);
    } else {
      assert.equal(commands.length, 1);
      assert.equal(replies[0].result.granted, false);
    }
  }
  for (const change of [{enabled:false}, {expired:true}, {covers_declaration:false}, {allow_run_once:false}]) {
    const {instance, dialogs} = wrapper({}, {
      evxInspect: () => ({...payload, grant:{...payload.grant,...change}}),
    });
    instance.handleMessage({cmd:"evxRequest", params:{program:"lookup"}, id:39});
    assert.deepEqual(captions(dialogs[0]), ["Enable and start", "Allow once", "Deny"]);
  }
});

test("a browser-verified boot reuses a covering grant and keeps the reconnect ticket in chrome", () => {
  const payload = savedTerminalPayload();
  const tab = new Map();
  const browser = new Map();
  const storage = data => ({
    getItem: key => data.get(key),
    setItem: (key, value) => data.set(key, value),
    removeItem: key => data.delete(key)
  });
  const {instance, dialogs, commands, replies} = wrapper({
    navigator: {userActivation: {isActive: true}},
    sessionStorage: storage(tab),
    localStorage: storage(browser),
  }, {
    evxInspect: () => payload,
    evxRunOnce: () => ({terminal: "running", resume_key: "private-ticket", wall_seconds: 125}),
    evxResumeTerminal: params => {
      assert.equal(params.resume_key, "private-ticket");
      return {terminal: "running", wall_seconds: 120, output: "previous command output"};
    },
  });
  instance.handleMessage({cmd:"evxRequest", params:{program:"lookup", boot_intent:true}, id:38});
  assert.equal(dialogs.length, 0);
  assert.deepEqual(commands.map(c => c.command), ["evxInspect","evxRunOnce"]);
  assert.ok(!JSON.stringify(replies).includes("private-ticket"));
  tab.clear();
  instance.handleMessage({cmd:"evxResumeTerminal", params:{resume_key:"forged"}, id:39});
  assert.equal(replies[1].result.output, "previous command output");
  assert.ok(!JSON.stringify(replies).includes("private-ticket"));
});

test("a missing terminal ticket requires a wrapper confirmation before taking over", () => {
  const {instance, dialogs, commands, replies} = wrapper({}, {
    evxResumeTerminal: params => params.recover === true
      ? {terminal: "existing", resume_key: "new-private-ticket", output: "still running"}
      : {running: true},
  });
  instance.handleMessage({cmd:"evxResumeTerminal", params:{resume_key:"forged"}, id:40});
  assert.equal(dialogs.length, 0);
  assert.deepEqual(plain(commands[0].params), {});
  assert.deepEqual(plain(replies[0].result), {running:true});
  instance.handleMessage({cmd:"evxResumeTerminal", params:{recover:true}, id:41});
  assert.equal(commands.length, 2);
  assert.deepEqual(captions(dialogs[0]), ["Reconnect", "Cancel"]);
  dialogs[0].cb("reconnect");
  dialogs[0].cb("reconnect");
  assert.equal(commands.length, 3);
  assert.deepEqual(plain(commands[2].params), {recover:true});
  assert.equal(replies[1].result.output, "still running");
  assert.ok(!JSON.stringify(replies).includes("new-private-ticket"));
});

test("a reconnect choice never opens source review and dismissal leaves the terminal untouched", () => {
  for (const choice of ["close", "deny", "reconnect"]) {
    const { instance, shown, commands, replies, reviews, buttons, clock } = dialogWrapper({
      evxResumeTerminal: params => params.recover ? {terminal: "existing"} : {running: true},
    });
    instance.handleMessage({cmd: "evxResumeTerminal", params: {recover: true}, id: 41});
    assert.deepEqual(reviews, [], "a running session has no new declaration to review");
    const [reconnect, deny] = buttons(shown[0]);
    clock.now += GUARD_MS;
    if (choice === "close") shown[0].elem.parts[".close"].trigger("click");
    else (choice === "deny" ? deny : reconnect).trigger("click");
    reconnect.trigger("click");
    assert.equal(replies.length, 1);
    if (choice === "reconnect") {
      assert.deepEqual(plain(commands[1].params), {recover: true});
      assert.equal(replies[0].result.terminal, "existing");
    } else {
      assert.equal(commands.length, 1);
      assert.deepEqual(plain(replies[0].result), {running: true});
    }
  }
});

test("saved terminal permissions do not cover a newly requested runtime setting", () => {
  const payload = savedTerminalPayload();
  payload.host = {terminal_options: true};
  const {instance, dialogs, commands} = wrapper({navigator: {userActivation: {isActive: true}}}, {
    evxInspect: () => payload,
  });
  instance.handleMessage({cmd:"evxRequest", params:{
    program:"lookup", boot_intent:true, terminal_options:{unlimited_runtime:true},
  }, id:38});
  assert.deepEqual(commands.map(c => c.command), ["evxInspect"]);
  assert.deepEqual(captions(dialogs[0]), ["Allow and start", "Cancel"]);
  assert.match(dialogs[0].body, /No wall-clock limit/);
});

test("a saved grant for two interactive programs starts and discloses only the selected program", () => {
  const payload = savedTerminalPayload();
  payload.requested.programs.push("writer");
  payload.declaration = {
    jobs: {}, unsupported: [],
    programs: {
      lookup: payload.programs.lookup,
      writer: {
        usable: true, allow_run_once: true, runtime_profile: "wasm-core-v1",
        capabilities: ["terminal.io", "program.read"],
        files: {
          entry: {path: "evx/writer.wasm", sha512: ENTRY_HASH},
          dependencies: [{path: "evx/words.bin", sha512: ENTRY_HASH}]
        }
      }
    }
  };
  delete payload.programs;
  const {instance, dialogs, commands, replies} = wrapper({}, {
    evxInspect: () => payload,
    evxRunOnce: () => ({terminal: "writer-session", wall_seconds: 125}),
  });
  instance.handleMessage({cmd:"evxRequest", params:{program:"writer", choice:"start"}, id:40});
  assert.deepEqual(commands.map(c => c.command), ["evxInspect"]);
  const [dialog] = dialogs;
  assert.deepEqual(captions(dialog), ["Start session", "Cancel"]);
  assert.match(dialog.body, /read and send terminal text/);
  assert.match(dialog.body, /125 s of run time/);
  assert.match(dialog.body, /<b>writer<\/b>/);
  assert.ok(dialog.body.includes("evx/writer.wasm"));
  assert.ok(dialog.body.includes("evx/words.bin (sha512 " + ENTRY_HASH.slice(0, 16)));
  assert.doesNotMatch(dialog.body, /lookup|table\.bin|network\.ping|Wildcard network access/);
  dialog.cb("start");
  assert.deepEqual(plain(commands[1]), {
    command: "evxRunOnce", params: {xite: payload.xite, program:"writer", terminal_digest:DIGEST}
  });
  assert.equal(replies[0].result.terminal, "writer-session");

  payload.grant.covers_declaration = false;
  instance.handleMessage({cmd:"evxRequest", params:{program:"writer"}, id:41});
  assert.deepEqual(captions(dialogs[1]), ["Enable and start", "Allow once", "Deny"]);
  assert.match(dialogs[1].body, /Wildcard network access/);
  assert.match(dialogs[1].body, /evx\/lookup\.wasm/);
  assert.match(dialogs[1].body, /evx\/writer\.wasm/);
});

function configurableTerminal(saved, approved = {}) {
  const payload = terminalPayload();
  const MiB = 1048576;
  const defaults = {...payload.effective.limits,storage_bytes:0};
  const ceiling = {memory_bytes:192*MiB, storage_bytes:4*MiB, process_cpu_seconds:180,
    wall_seconds:600, process_rss_bytes:1024*MiB, host_call_seconds:30, host_calls:16384, fuel:1e12};
  const program = payload.programs.lookup;
  program.effective_limits = defaults;
  program.host_ceiling = {...ceiling, storage_bytes:0};
  payload.programs.writer = {...program, capabilities:[...program.capabilities,"terminal.storage"],host_ceiling:ceiling};
  payload.requested.programs.push("writer");
  payload.requested.capabilities = payload.programs.writer.capabilities;
  payload.host = {terminal_resources:true,terminal_options:true};
  const previous = {...savedTerminalPayload().grant,generation:1,capabilities:payload.requested.capabilities};
  if (saved) payload.grant = {...previous,limits:{...defaults,...saved}};
  const key = "evx-session-options:game.epix";
  const local = new Map([[key,JSON.stringify({digest:DIGEST,generation:1,...approved})]]);
  const ui = wrapper({
    navigator:{userActivation:{isActive:true}},
    localStorage:{getItem:k=>local.get(k),setItem:(k,v)=>local.set(k,v),removeItem:k=>local.delete(k)},
  }, {
    evxInspect:()=>payload,
    evxGrant: params=>{
      if (params.mode === "once") return {granted:true,mode:"once",token:"private-token"};
      payload.grant = {...previous,generation:(payload.grant?.generation || 0)+1,limits:plain(params.limits)};
      return {granted:true,mode:"enable",grant:payload.grant};
    },
    evxRunOnce: params=>({terminal:"opened",...params.terminal_options}),
    evxResumeTerminal: ()=>({terminal:"opened",resume_key:"private-ticket",resource_limits:defaults,guest_ram_bytes:32*MiB}),
  });
  function boot(options) {
    const params = {program:options?.persistent_storage ? "writer" : "lookup",boot_intent:true,terminal_options:options};
    ui.instance.handleMessage({cmd:"evxRequest",params,id:ui.replies.length});
  }
  return {...ui,payload,defaults,MiB,boot};
}

test("a saved boot offers required source review before reusing terminal limits", () => {
  const {boot,defaults,MiB,dialogs,commands,payload} = configurableTerminal({});
  const options = {guest_ram_bytes:32*MiB,resource_limits:defaults};
  payload.require_verified_source = true;
  payload.source_digest = "b".repeat(64);
  for (const source of [undefined, {fingerprint:"f".repeat(64),status:"unverified"}]) {
    payload.programs.lookup.source = source;
    boot(options);
    assert.equal(commands.at(-1).command,"evxInspect");
    assert.deepEqual(captions(dialogs.at(-1)),["Start session","Cancel"]);
    dialogs.at(-1).cb("deny");
  }
  payload.programs.lookup.source.status = "verified";
  boot(options);
  assert.equal(dialogs.length,2);
  assert.equal(commands.at(-1).command,"evxRunOnce");
  assert.equal(commands.at(-1).params.source_digest,payload.source_digest);
  assert.deepEqual(plain(commands.at(-1).params.terminal_options.resource_limits),defaults);
});

test("remembering an approval reuses its high limits while each boot receives only the chosen resources", () => {
  const {boot, defaults, MiB, dialogs, commands, replies, payload} = configurableTerminal();
  const high = {guest_ram_bytes:64*MiB,persistent_storage:true,unlimited_runtime:true,
    resource_limits:{...defaults,memory_bytes:96*MiB,process_cpu_seconds:120,storage_bytes:4*MiB}};
  boot(high);
  assert.deepEqual(captions(dialogs[0]),["Allow and remember","Allow once","Deny"]);
  assert.match(dialogs[0].body,/64 MiB/);
  assert.match(dialogs[0].body,/4 MiB of persistent terminal storage/);
  assert.match(dialogs[0].body,/No wall-clock limit/);
  assert.match(dialogs[0].body,/Wildcard network access/);
  assert.equal(dialogs[0].body.match(/Wildcard network access/g).length,1,"shared destinations appear once");
  dialogs[0].cb("enable");
  assert.deepEqual(payload.grant.limits,high.resource_limits);
  const low = {guest_ram_bytes:32*MiB,persistent_storage:false,unlimited_runtime:false,resource_limits:defaults};
  for (const next of [high,low,high]) {
    boot(next);
    assert.deepEqual(commands.slice(-2).map(c=>c.command),["evxInspect","evxRunOnce"]);
    assert.deepEqual(plain(commands.at(-1).params.terminal_options),next);
    assert.deepEqual(plain(replies.at(-1).result.resource_limits),next.resource_limits);
    assert.equal(replies.at(-1).result.guest_ram_bytes,next.guest_ram_bytes);
  }
  assert.equal(dialogs.length,1);
  const mixed = {...low,resource_limits:{...defaults,process_cpu_seconds:160}};
  boot(mixed);
  assert.match(dialogs[1].body,/Allow higher limits/);
  assert.match(dialogs[1].body,/120 s → <\/span>160 s/);
  assert.equal(dialogs[1].body.match(/class='evx-raised'/g).length,1);
  dialogs[1].cb("enable");
  assert.deepEqual(payload.grant.limits,{...high.resource_limits,process_cpu_seconds:160});
  assert.deepEqual(plain(commands.at(-1).params.terminal_options),mixed);
  boot(high);
  assert.equal(dialogs.length,2,"the prior RAM, runtime and storage approvals survive the CPU change");
});

test("allow once binds exactly the shown increase and keeps the old approval and credential private", () => {
  const {boot,defaults,MiB,dialogs,commands,replies,payload} = configurableTerminal({wall_seconds:100});
  const config = {guest_ram_bytes:48*MiB,resource_limits:{...defaults,wall_seconds:100}};
  boot(config);
  assert.match(dialogs[0].body,/32 MiB → <\/span>48 MiB/);
  const displayed = {...config.resource_limits};
  config.resource_limits.fuel = 1e12;
  dialogs[0].cb("once");
  assert.deepEqual(plain(commands[1].params.limits),displayed);
  assert.deepEqual(plain(commands[2].params.terminal_options.resource_limits),displayed);
  assert.equal(commands[2].params.token,"private-token");
  assert.equal(payload.grant.generation,1);
  assert.ok(!JSON.stringify(replies).includes("private-token"));
  boot({...config,resource_limits:displayed});
  assert.equal(dialogs.length,2);
  dialogs[1].cb("deny");
  assert.equal(commands.at(-1).command,"evxInspect");
  boot({persistent_storage:true,unlimited_runtime:true});
  dialogs[2].cb("once");
  assert.deepEqual(plain(commands.at(-2).params.limits),{...displayed,storage_bytes:2*MiB});
  assert.deepEqual(plain(commands.at(-1).params.terminal_options.resource_limits),{...displayed,storage_bytes:2*MiB});
});

test("a legacy zero-byte grant covers a previously approved 2 MiB snapshot, then asks for a larger one", () => {
  const {boot,defaults,MiB,dialogs,commands,instance,replies} = configurableTerminal({}, {persistent_storage:true});
  const config = {persistent_storage:true,guest_ram_bytes:32*MiB,resource_limits:{...defaults,storage_bytes:2*MiB}};
  boot(config);
  assert.equal(dialogs.length,0);
  assert.equal(commands.at(-1).command,"evxRunOnce");
  boot({...config,resource_limits:{...defaults,storage_bytes:3*MiB}});
  assert.match(dialogs[0].body,/2 MiB → <\/span>3 MiB/);
  dialogs[0].cb("deny");
  instance.handleMessage({cmd:"evxResumeTerminal",params:{},id:5});
  assert.deepEqual(plain(replies.at(-1).result.resource_limits),defaults);
  assert.equal(replies.at(-1).result.guest_ram_bytes,32*MiB);
  assert.ok(!JSON.stringify(replies).includes("private-ticket"));
});

test("malformed, unsigned or excessive terminal settings fail before offering a grant", () => {
  const {boot,defaults,MiB,dialogs,commands,replies,payload} = configurableTerminal({});
  for (const override of [{host_calls:1.1},{wall_seconds:1},{fuel:Infinity},{storage_bytes:1},
    {fuel:"400"},{memory_bytes:32*MiB},{process_cpu_seconds:181},{host_calls:0},{unexpected_limit:1}]) {
    boot({guest_ram_bytes:32*MiB,resource_limits:{...defaults,...override}});
    assert.match(replies.at(-1).result.error,/outside/);
  }
  payload.host.terminal_resources = false;
  boot({guest_ram_bytes:32*MiB,resource_limits:defaults});
  assert.match(replies.at(-1).result.error,/does not support/);
  assert.equal(dialogs.length,0);
  assert.ok(commands.every(c=>c.command==="evxInspect"));
});

function binaryPayload(destinations) {
  const payload = savedTerminalPayload();
  const capabilities = ["session.binary", ...Object.keys(destinations)];
  payload.programs.lookup.capabilities = capabilities;
  payload.programs.lookup.destinations = destinations;
  payload.grant.capabilities = capabilities;
  payload.requested.capabilities = capabilities;
  return payload;
}

test("grants, tokens and saved sessions use the inspected build even if only files change", () => {
  const sourceDigest = "b".repeat(64);
  for (const [choice, session] of [["enable", false], ["once", false], ["start", true], ["enable", true], ["once", true]]) {
    const payload = session ? savedTerminalPayload() : inspectPayload();
    if (choice !== "start") payload.grant = null;
    payload.source_digest = sourceDigest;
    const {instance,dialogs,commands} = wrapper({}, {evxInspect: () => payload});
    const program = session ? "lookup" : "presence";
    instance.handleMessage({cmd:"evxRequest", id:50, params:{program, source_digest:"forged"}});
    payload.source_digest = "c".repeat(64);
    dialogs[0].cb(choice);
    const writes = commands.slice(1);
    assert.deepEqual(writes.map(c => c.command), choice === "start" ? ["evxRunOnce"] :
      !session && choice === "enable" ? ["evxGrant"] : ["evxGrant", "evxRunOnce"]);
    for (const write of writes) assert.equal(write.params.source_digest, sourceDigest);
  }
});

test("binary sessions show exact signed scopes on first approval and restart", () => {
  const peer = "epix1" + "q".repeat(38);
  const long = ("a".repeat(58) + ".").repeat(4) + "example.org:443";
  const destinations = {
    "network.tcp": ["example.org:143", "[2606:4700:4700::1111]:443"],
    "network.udp": ["example.org:53"],
    "network.http": [long],
    "network.ping": ["example.net"],
    "epix.connect": [peer],
  };
  for (const mode of ["deny", "enable", "once", "start"]) {
    const payload = binaryPayload(destinations);
    if (mode !== "start") payload.grant = null;
    const wall = mode === "start" ? 125 : 300;
    const {instance,dialogs,commands,replies} = wrapper({}, {
      evxInspect: () => payload,
      evxRunOnce: () => ({terminal:"private-id", wall_seconds:wall, binary:true, token:"never-forward"}),
    });
    instance.handleMessage({cmd:"evxRequest", params:{program:"lookup", binary:false,
      destinations:{"network.udp":["forged.example:53"]}}, id:44});
    const [dialog] = dialogs;
    assert.deepEqual(commands.map(c => c.command), ["evxInspect"]);
    assert.deepEqual(captions(dialog), mode === "start" ?
      ["Start session","Cancel"] : ["Enable and start","Allow once","Deny"]);
    assert.match(dialog.body, /send and receive binary data/);
    assert.doesNotMatch(dialog.body, /terminal text|Wildcard|forged\.example/);
    assert.match(dialog.body, /public Internet hosts/);
    assert.match(dialog.body, /Local addresses are blocked/);
    assert.match(dialog.body, /4 open sockets, 32 connections and 1 MiB per session/);
    assert.match(dialog.body, /Both sides can send requests and replies/);
    assert.match(dialog.body, /Peers learn this xite’s address/);
    assert.match(dialog.body, /trackers and the DHT/);
    assert.ok(dialog.body.includes(wall + " s of run time"));
    for (const target of Object.values(destinations).flat()) assert.ok(dialog.body.includes(">" + target + "</code>"));
    for (const label of ["TCP", "UDP", "HTTP and HTTPS", "ping", "EpixNet peer messages"]) {
      assert.ok(dialog.body.includes("Destinations for " + label + "</b>"));
    }
    dialog.cb(mode);
    if (mode === "deny") {
      assert.equal(commands.length, 1);
      assert.equal(replies[0].result.granted, false);
      continue;
    }
    const expected = mode === "start" ? ["evxInspect","evxRunOnce"] : ["evxInspect","evxGrant","evxRunOnce"];
    assert.deepEqual(commands.map(c => c.command), expected);
    assert.equal(commands.at(-1).params.terminal_digest, DIGEST);
    assert.deepEqual(plain(replies[0].result), {
      granted:true, mode:mode === "start" ? "enable" : mode, terminal:"private-id", binary:true, wall_seconds:wall
    });
  }
});

test("changed network grants show all programs and scopes before replacing the grant", () => {
  const payload = binaryPayload({"network.udp":["*"], "epix.connect":["*"]});
  payload.requested.programs.push("reader");
  payload.programs.reader = {
    ...terminalPayload().programs.lookup, capabilities:["terminal.io","network.tcp"],
    destinations:{"network.tcp":["example.org:993"]},
  };
  payload.requested.capabilities = [...payload.requested.capabilities, ...payload.programs.reader.capabilities];
  payload.grant.covers_declaration = false;
  payload.declaration_digest = "5".repeat(64);
  const {instance,dialogs,commands} = wrapper({}, {evxInspect:()=>payload});
  instance.handleMessage({cmd:"evxRequest", params:{program:"reader",choice:"start"}, id:45});
  assert.deepEqual(commands.map(c => c.command), ["evxInspect"]);
  assert.deepEqual(captions(dialogs[0]), ["Enable and start","Allow once","Deny"]);
  const [lookup,reader] = dialogs[0].body.split("<b>reader</b>");
  assert.match(lookup, /Wildcard network access \(\*\) for UDP/);
  assert.match(lookup, /Wildcard network access \(\*\) for EpixNet peer messages/);
  assert.doesNotMatch(lookup, /example\.org:993/);
  assert.match(reader, /example\.org:993/);
  assert.doesNotMatch(reader, /Wildcard network access/);
  assert.match(reader, /require new network approval/);
  assert.doesNotMatch(reader, /without another prompt/);
  dialogs[0].cb("enable");
  assert.equal(commands[1].command, "evxGrant");
  assert.equal(commands[1].params.declaration_digest, payload.declaration_digest);
  assert.equal(commands[2].params.terminal_digest, payload.declaration_digest);
});

test("no grant is offered for missing scopes or contradictory session modes", () => {
  for (const bad of [undefined, null, [], ["*", "example.net:53"], ["hidden\nname"], [false]]) {
    const payload = binaryPayload({"network.udp": [ "example.org:53" ]});
    payload.programs.lookup.destinations["network.udp"] = bad;
    const {instance,commands,dialogs,replies} = wrapper({}, {evxInspect:()=>payload});
    instance.handleMessage({cmd:"evxRequest", params:{program:"lookup"}, id:46});
    assert.equal(dialogs.length, 0);
    assert.deepEqual(commands.map(c=>c.command), ["evxInspect"]);
    assert.match(replies[0].result.error, /destinations/);
  }
  const payload = binaryPayload({});
  payload.programs.lookup.capabilities.push("terminal.io");
  const {instance,commands,dialogs,replies} = wrapper({}, {evxInspect:()=>payload});
  instance.handleMessage({cmd:"evxRequest", params:{program:"lookup"}, id:47});
  assert.equal(dialogs.length, 0);
  assert.deepEqual(commands.map(c=>c.command), ["evxInspect"]);
  assert.match(replies[0].result.error, /either text or binary/);
});

test("purchase delivery requires background consent for the current Xite", () => {
  const payload = inspectPayload();
  payload.programs.presence.capabilities = ["purchases.fulfill"];
  payload.programs.presence.allow_run_once = false;
  const { instance, dialogs, commands } = wrapper({}, { evxInspect: () => payload });
  instance.handleMessage({ cmd: "evxRequest", params: { program: "presence", xite: "other.epix" }, id: 8 });
  assert.deepEqual(captions(dialogs[0]), ["Enable EVX for this xite", "Deny"]);
  assert.match(dialogs[0].body, /Deliver purchases in the background/);
  assert.match(dialogs[0].body, /offers you approve on this Xite/);
  dialogs[0].cb("enable");
  assert.equal(commands[1].command, "evxGrant");
  assert.equal(commands[1].params.xite, "game.epix");
  assert.equal(commands[1].params.mode, "enable");
});
