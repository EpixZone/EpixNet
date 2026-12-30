// EPIX_BROWSER_TEST_TOOLS=/path/to/node_modules node ui/tests/xite-picker-browser.cjs
// Use production wrapper methods and real sandboxed, cross-origin documents.
// Only the node's HTML render and the app-specific port protocol are fixtures.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require(process.env.EPIX_BROWSER_TEST_TOOLS
  ? path.join(process.env.EPIX_BROWSER_TEST_TOOLS, "playwright") : "playwright");

const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");
const start = source.indexOf("  Wrapper = (function () {");
const end = source.indexOf("\n  origin = ", start);
assert.ok(start > 0 && end > start);
const wrapper = source.slice(start, end);
const caller = "epix1talk58lw26c0cyrtuu8axptne2p6zf33s7xxwu";
const provider = "epix1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sam286y";

function chromePage(address, src) {
  return `<iframe id="inner-iframe" sandbox="allow-same-origin allow-scripts"></iframe>
    <script>
      window.address = "${address}";
      window.wrapper_nonce = "fixtureNonce";
      window.iframe_src = "${src}";
      var Wrapper, indexOf = [].indexOf, slice = [].slice;
      ${wrapper}
      const frame = document.querySelector("iframe");
      window.chromeWrapper = Object.assign(Object.create(Wrapper.prototype), {
        inner: frame.contentWindow, log() {}, inner_ready: true,
        ws: {ws: {readyState: 1}}, opener_tested: false,
        handleMessage() {throw Error("picker command escaped to the node")}
      });
      window.addEventListener("message", event => chromeWrapper.onMessageInner(event));
      frame.onload = () => chromeWrapper.announceWebsocket();
      frame.src = iframe_src;
    </script>`;
}

function innerPage(address, parentOrigin) {
  return `<button id="open">Open</button><button id="again">Focus</button>
    <button id="close">Finish</button><textarea></textarea>
    <script>
      const origin = "${parentOrigin}";
      const wrapper_nonce = new URL(location.href).searchParams.get("wrapper_nonce");
      window.messages = [];
      window.target = "${provider}";
      function begin(files) {
        const {port1, port2} = new MessageChannel();
        window.session = port1;
        port1.onmessage = event => {
          messages.push(event.data);
          if (event.data.type === "ready" && files) port1.postMessage({type:"files", files});
        };
        parent.postMessage({cmd:"wrapperOpenPicker", wrapper_nonce, address:target}, origin, [port2]);
      }
      document.querySelector("#open").onclick = () => begin();
      document.querySelector("#again").onclick = () => session.postMessage({type:"focus"});
      document.querySelector("#close").onclick = () => session.postMessage({type:"done"});
      document.onpaste = event => begin([...event.clipboardData.files]);
      window.addEventListener("message", event => {
        if (event.source !== parent || event.origin !== origin) return;
        const message = event.data;
        if (message.cmd === "wrapperOpenedWebsocket") {
          window.supported = message.xitePicker;
          if ("${address}" === "${provider}") {
            parent.postMessage({cmd:"wrapperPickerReady", wrapper_nonce}, origin);
          }
        }
        if (message.cmd !== "wrapperPicker" || event.ports.length !== 1) return;
        window.session = event.ports[0];
        session.onmessage = async ({data}) => {
          if (data.type !== "files") return;
          const file = data.files[0];
          session.postMessage({type:"selected", name:file.name, size:file.size, mime:file.type});
        };
        session.postMessage({type:"ready", caller:message.address});
      });
    </script>`;
}

async function fixture(browser, hostMode) {
  const context = await browser.newContext({permissions: ["clipboard-read", "clipboard-write"]});
  const base = "http://127.0.0.1:42222";
  const callerUrl = hostMode ? "https://talk.epix/" : base + "/talk.epix/";
  const target = hostMode ? "https://" + provider + ".epix/?pick=1" : base + "/" + provider + "/?pick=1";
  const pages = new Map();
  for (const [address, url] of [[caller, callerUrl], [provider, target]]) {
    const prefix = address.length === 63 ? "" : "epix-";
    const {hostname, origin} = new URL(url);
    const site = hostMode
      ? "https://" + hostname.replace(".epix", ".content.epix")
      : "http://" + prefix + address + ".localhost:42222";
    const src = site + "/index.html?" + (address === caller ? "" : "pick=1&") + "wrapper_nonce=fixtureNonce";
    pages.set(url, chromePage(address, src));
    pages.set(src, innerPage(address, origin));
  }
  const errors = [];
  context.on("page", tab => tab.on("pageerror", err => errors.push(err.message)));
  context.setDefaultTimeout(10000);
  await context.route("**/*", route => {
    const body = pages.get(route.request().url());
    if (!body) return route.abort();
    return route.fulfill({contentType:"text/html", body});
  });
  const tab = await context.newPage();
  await tab.goto(callerUrl);
  const inner = tab.frames()[1];
  await inner.waitForFunction(() => window.supported);
  async function open(action) {
    const opened = context.waitForEvent("page");
    await action();
    const popup = await opened;
    await popup.waitForURL(target);
    await inner.waitForFunction(() => messages.some(message => message.type === "ready"));
    assert.equal(await popup.evaluate(() => window.opener === null), true);
    assert.equal(await inner.evaluate(() => messages.find(m => m.type === "ready").caller), caller);
    return popup;
  }
  return {context, tab, inner, errors, open};
}

async function check(browser, hostMode) {
  const {context, tab, inner, errors, open} = await fixture(browser, hostMode);
  try {
    const popup = await open(() => inner.click("#open"));
    for (const name of ["one", "two"]) {
      await inner.evaluate(name => session.postMessage({type:"files", files:[new File(["hello"], name)]}), name);
      await inner.waitForFunction(name => messages.some(m => m.name === name && m.size === 5), name);
    }
    await popup.evaluate(() => history.replaceState(null, "", "?folder=recent"));
    await tab.bringToFront();
    await inner.click("#again");
    await Promise.all([popup.waitForEvent("close"), inner.click("#close")]);
    await tab.bringToFront();
    await inner.evaluate(() => messages.length = 0);
    const next = await open(() => inner.click("#open"));
    await next.close();
    await inner.waitForFunction(() => messages.some(m => m.type === "cancel"));
    // A real clipboard image reaches the provider as a File via the
    // private port. The popup URL contains only the picker mode.
    await tab.bringToFront();
    await inner.evaluate(() => messages.length = 0);
    await tab.evaluate(async () => {
      const canvas = document.createElement("canvas");
      canvas.width = canvas.height = 1;
      const png = await new Promise(resolve => canvas.toBlob(resolve));
      await navigator.clipboard.write([new ClipboardItem({"image/png": png})]);
    });
    const pasted = await open(() => inner.press("textarea", "Control+v"));
    await inner.waitForFunction(() => messages.some(m => m.mime === "image/png" && m.size > 0));
    await Promise.all([
      pasted.waitForEvent("close"),
      pasted.frames()[1].evaluate(() => session.postMessage({type:"cancel"})),
    ]);
    await inner.waitForFunction(() => messages.some(m => m.type === "cancel"));
    assert.deepEqual(errors, []);
    console.log("Two batches, paste, completion and cancellation passed", hostMode ? "host" : "loopback");
  } finally {
    await context.close();
  }
}

(async () => {
  const browser = await chromium.launch(process.env.EPIX_CHROMIUM
    ? {executablePath: process.env.EPIX_CHROMIUM} : {});
  try {
    await check(browser, false);
    await check(browser, true);
  } finally {
    await browser.close();
  }
})().catch(err => { console.error(err); process.exitCode = 1; });
