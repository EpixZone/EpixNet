// Run: node --test ui/tests/wrapper-toast-text.test.cjs
// The wrapper's own toasts are trusted chrome and render their body as
// markup. Text it puts in one from elsewhere (a file name, the reason the
// node gave, which can quote what a page or a peer sent) must stay text.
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
// The wrapper module's own helper that reads a failed command's reason.
function helper(name) {
  const start = source.indexOf(`  ${name} = function`);
  assert.ok(start >= 0, `missing production helper ${name}`);
  const end = source.indexOf("\n  };", start);
  return source.slice(start, end + "\n  };".length);
}

function signWith(reply, inner_path) {
  const toasts = [];
  const results = [];
  const context = vm.createContext({});
  vm.runInContext(`var Wrapper = function() {}; var cmdError;
    ${helper("cmdError")}
    ${method("siteSign")}`, context);
  const button = { addClass() { return this; }, removeClass() { return this; } };
  const instance = Object.assign(Object.create(context.Wrapper.prototype), {
    xite_info: { privatekey: true },
    infopanel: { elem: { find() { return button; } } },
    notifications: { add(id, type, body) { toasts.push({ id, type, body }); } },
    ws: { cmd(cmd, params, cb) { cb(reply); } },
  });
  instance.siteSign(inner_path, ok => results.push(ok));
  return { toasts, results };
}

test("a failed sign shows the node's reason and the file name as text", () => {
  const { toasts, results } = signWith(
    { error: "Xite sign failed: <img src=x onerror=alert(1)> & co" },
    "data/<b>users</b>/content.json");
  assert.deepEqual(results, [false]);
  assert.equal(toasts.length, 1);
  assert.equal(toasts[0].type, "error");
  assert.equal(toasts[0].body,
    "Signing data/&lt;b&gt;users&lt;/b&gt;/content.json failed: " +
    "Xite sign failed: &lt;img src=x onerror=alert(1)&gt; &amp; co");
});

test("a plain reason reads as before", () => {
  const { toasts } = signWith({ error: "Private key not found" }, "content.json");
  assert.equal(toasts[0].body, "Signing content.json failed: Private key not found");
});
