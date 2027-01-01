// Driven by the ignored browser_closed_tracker_url_consent Rust test.
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const https = require("node:https");
const path = require("node:path");
const {execFileSync} = require("node:child_process");

function serve(dir) {
  const openssl = (...args) => execFileSync("openssl", args, {cwd: dir, stdio: "pipe"});
  const host = "newtrackon.com";
  openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Local EVX feed test CA",
    "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "ca.key", "-out", "ca.pem");
  openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + host, "-keyout", "feed.key", "-out", "feed.csr");
  fs.writeFileSync(path.join(dir, "extensions"), "subjectAltName=DNS:" + host + "\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n");
  openssl("x509", "-req", "-in", "feed.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
    "-days", "2", "-extfile", "extensions", "-out", "feed.pem");
  const read = name => fs.readFileSync(path.join(dir, name));
  const server = https.createServer({cert: read("feed.pem"), key: read("feed.key")}, (request, response) => {
    const primary = request.url === "/consent/primary";
    const fallback = request.url === "/consent/fallback";
    const expanded = fs.existsSync(path.join(dir, "primary-down"));
    const status = primary ? (expanded ? 503 : 200) : fallback ? 200 : 404;
    const record = {ms: Date.now(), tls_sni: request.socket.servername, method: request.method,
      host: request.headers.host, path: request.url, status};
    fs.appendFileSync(path.join(dir, "requests.jsonl"), JSON.stringify(record) + "\n");
    response.writeHead(status, {"Content-Type":"text/plain"});
    response.end(status === 200 ? "https://" + (primary ? "original" : "mirror") + ".example/announce\n" : "Unavailable\n");
  });
  server.listen(0, "127.0.0.1", () => console.log(server.address().port));
}

async function approve(port, xite, expected) {
  const {chromium} = require(process.env.EPIX_BROWSER_TEST_TOOLS
    ? path.join(process.env.EPIX_BROWSER_TEST_TOOLS, "playwright") : "playwright");
  const launch = await chromium.launchServer({headless: true,
    ...(process.env.EPIX_CHROMIUM ? {executablePath: process.env.EPIX_CHROMIUM} : {})});
  const processHandle = launch.process();
  const evidence = {browser_pid: processHandle.pid, browser_open_ms: Date.now(), urls: expected};
  try {
    const browser = await chromium.connect(launch.wsEndpoint());
    const context = await browser.newContext({viewport:{width:1100,height:900}});
    const origin = "http://127.0.0.1:" + port;
    // Native Xite addresses already fill one DNS label.
    const label = xite.length === 63 ? xite : "epix-" + xite;
    const localOrigins = new Set([origin, "http://" + label + ".localhost:" + port]);
    await context.route("**/*", route => localOrigins.has(new URL(route.request().url()).origin) ? route.continue() : route.abort());
    const page = await context.newPage();
    page.setDefaultTimeout(12000);
    await page.goto(origin + "/" + xite + "/");
    const frame = page.frameLocator("#inner-iframe");
    await frame.getByRole("button", {name:"Review tracker feeds"}).click();
    const allow = page.locator(".notification .button-choice-enable");
    await allow.waitFor();
    const notice = page.locator(".notification").filter({has: page.locator(".button-choice-enable")});
    await notice.evaluate(async node => {
      // The wrapper chains an 800 ms scale animation and a 700 ms width animation.
      if (window.jQuery) await new Promise(resolve => window.jQuery(node).promise("fx").done(resolve));
      else await new Promise(resolve => setTimeout(resolve, 1600));
      // Focus can initially scroll the safe Deny action into view at the far end.
      node.closest(".notifications").scrollTop = 0;
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    });
    const visible = await notice.innerText();
    for (const url of expected) assert.ok(visible.includes(url), "Missing feed from trusted prompt: " + url);
    const rendered = visible.match(/https:\/\/newtrackon\.com\/consent\/[a-z]+/g) || [];
    assert.deepEqual([...new Set(rendered)], expected);
    evidence.reviewed_ms = Date.now();
    if (process.env.EPIX_BROWSER_TEST_OUTPUT) {
      fs.mkdirSync(process.env.EPIX_BROWSER_TEST_OUTPUT, {recursive: true});
      const name = expected.length > 1 ? "review-expanded-feeds.png" : "review-original-feed.png";
      await page.screenshot({path: path.join(process.env.EPIX_BROWSER_TEST_OUTPUT, name)});
    }
    await page.waitForTimeout(550);
    evidence.approval_action_ms = Date.now();
    await allow.click();
    await frame.locator("output[data-approved='true']").waitFor();
    evidence.approved_ms = Date.now();
    await browser.close();
  } finally {
    await launch.close();
  }
  assert.notEqual(processHandle.exitCode ?? processHandle.signalCode, null, "Chromium must exit");
  evidence.browser_closed_ms = Date.now();
  console.log(JSON.stringify(evidence));
}
const [mode, ...args] = process.argv.slice(2);
if (mode === "serve") serve(args[0]);
else if (mode === "approve") approve(args[0], args[1], args.slice(2)).catch(e => {console.error(e);process.exitCode=1;});
else throw new Error("Expected serve or approve");
