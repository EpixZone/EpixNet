const assert = require("node:assert/strict");
const { createRequire } = require("node:module");

// Follow web-ext's dependency tree even if npm installs nested copies.
const fromWebExt = createRequire(require.resolve("web-ext"));
const fromLinter = createRequire(fromWebExt.resolve("addons-linter"));
const fromCheerio = createRequire(fromLinter.resolve("cheerio"));
const fromSelectors = createRequire(fromCheerio.resolve("cheerio-select"));
const { load } = fromLinter("cheerio");
const { selectAll } = fromSelectors("css-select");

const $ = load(`
  <section><h1>Wallet</h1><script src="wallet.js"></script></section>
  <section><h1>Wallet</h1><script>inline</script></section>
  <section><h1>Help</h1><script src="help.js"></script></section>
`);

// The linter must be able to distinguish inline and external scripts.
assert.equal($("script:not([src])").text(), "inline");
const selector = "section:has(script[src]):contains(Wallet)";
assert.equal($(selector).find("script").attr("src"), "wallet.js");
// Exercise css-select's own adapter, including findAll and existsOne.
const matches = selectAll(selector, $.root()[0]);
assert.equal(matches.length, 1);
assert.equal(matches[0], $("section")[0]);
