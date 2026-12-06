// Run: node --test ui/tests/wrapper-pushstate-scope.test.cjs
// In path mode every xite's wrapper shares the node's origin, and the first
// path segment is the only thing in the address bar that says which xite is
// shown. wrapperPushState / wrapperReplaceState let a page rewrite the rest
// of that path; these check it can never leave its own segment.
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

const NODE = "http://127.0.0.1:42222";
const OWN = "epix1jx35ghg9gnv74rhc0qs2625kzyt75v0ma2z4s9";
const OTHER = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";

// The wrapper at `href`, with the browser's own history semantics: the URL a
// state call is given resolves against the current document URL.
function wrapperAt(href) {
  const location = new URL(href);
  const calls = [], logs = [];
  const window = {
    location,
    history: {
      state: null,
      pushState(state, title, url) { calls.push({ kind: "push", url: new URL(url, location.href) }); },
      replaceState(state, title, url) { calls.push({ kind: "replace", url: new URL(url, location.href) }); },
    },
  };
  const context = vm.createContext({ window, URL });
  vm.runInContext(`var Wrapper = function() {}; var indexOf = [].indexOf;
    ${method("handleMessage")}
    ${method("toRelativeQuery")}
  `, context);
  const wrapper = Object.assign(Object.create(context.Wrapper.prototype), { log(...args) { logs.push(args.join(" ")); } });
  // What the address bar would show after the page's state call.
  function navigate(cmd, query) {
    calls.length = 0;
    wrapper.handleMessage({ cmd, params: [{}, "", query], id: 1 });
    assert.equal(calls.length, 1, `${cmd} ${JSON.stringify(query)} made one history call`);
    return calls[0].url;
  }
  return { wrapper, navigate, logs };
}

const TRAVERSALS = [
  `/../${OTHER}/`,
  "/../Config",
  "/..",
  "/../",
  "/%2e%2e/Config",
  "/%2E%2E/Config",
  `/.%2E/${OTHER}/`,
  "/%2e./Config",
  "/..\\Config",
  "/\\..\\..\\Config",
  "/a/b/../../../Config",
  "/a/..\\..\\Config",
  "/.\t./Config",
  "/.\n./Config",
  "/./../Config",
  `/..?x=/${OWN}/`,
  `/..#/${OWN}/`,
];

test("a page cannot move the address bar out of its own xite path", () => {
  for (const start of [`${NODE}/${OWN}/`, `${NODE}/${OWN}`, `${NODE}/${OWN}/sub/page.html?a=1#frag`]) {
    for (const cmd of ["wrapperPushState", "wrapperReplaceState"]) {
      for (const query of TRAVERSALS) {
        const f = wrapperAt(start);
        const url = f.navigate(cmd, query);
        assert.equal(url.origin, NODE);
        assert.ok(url.pathname.startsWith(`/${OWN}/`) || url.pathname === `/${OWN}`,
          `${cmd} ${JSON.stringify(query)} from ${start} put ${url.href} in the address bar`);
      }
    }
  }
});

test("a refused state URL leaves the address bar where it was", () => {
  const start = `${NODE}/${OWN}/sub/page.html?a=1#frag`;
  const f = wrapperAt(start);
  assert.equal(f.navigate("wrapperReplaceState", "/../Config").href, start);
  assert.equal(f.logs.length, 1, "and the chrome logs the refusal");
});

test("a page still rewrites its own path, query and fragment", () => {
  const f = wrapperAt(`${NODE}/${OWN}/`);
  assert.equal(f.navigate("wrapperPushState", "/page/two?a=1#h").href, `${NODE}/${OWN}/page/two?a=1#h`);
  assert.equal(f.navigate("wrapperReplaceState", "/").href, `${NODE}/${OWN}/`);
  assert.equal(f.navigate("wrapperPushState", "?Topic:12").href, `${NODE}/${OWN}/?Topic:12`);
  assert.equal(f.navigate("wrapperPushState", "Topic:12").href, `${NODE}/${OWN}/?Topic:12`);
  assert.equal(f.navigate("wrapperReplaceState", "#anchor").href, `${NODE}/${OWN}/#anchor`);
  // Dot segments that stay inside the xite are the page's own business.
  assert.equal(f.navigate("wrapperReplaceState", "/a/../b").href, `${NODE}/${OWN}/b`);
  assert.equal(f.navigate("wrapperReplaceState", "/a/./b/..").href, `${NODE}/${OWN}/a/`);
  // A query or fragment that merely mentions `..` is not a path.
  assert.equal(f.navigate("wrapperReplaceState", "/list?next=/../x#/../y").href, `${NODE}/${OWN}/list?next=/../x#/../y`);
  assert.equal(f.navigate("wrapperPushState", "?a=/../Config").href, `${NODE}/${OWN}/?a=/../Config`);
  // Without a trailing slash on the address the xite keeps its segment.
  assert.equal(wrapperAt(`${NODE}/${OWN}`).navigate("wrapperPushState", "/page").href, `${NODE}/${OWN}/page`);
});

test("on its own origin (host mode) a xite owns the whole path", () => {
  const host = "http://talk.epix.localhost:42222";
  const f = wrapperAt(`${host}/`);
  assert.equal(f.navigate("wrapperPushState", "/topic/5").href, `${host}/topic/5`);
  assert.equal(f.navigate("wrapperReplaceState", "/a/../b").href, `${host}/b`);
});
