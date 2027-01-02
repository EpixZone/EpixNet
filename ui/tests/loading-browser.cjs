// Run against the production wrapper, stylesheet, and script with a controlled
// WebSocket peer-discovery stream. No live peers or wallet are required.
// See docs/discovery-validation.md for setup and the boundaries of this test.
const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
const assert = require("node:assert/strict");
const tools = process.env.EPIX_BROWSER_TEST_TOOLS;
const { Server: WebSocketServer } = require(tools
  ? path.join(tools, "ws")
  : "ws");
const { chromium } = require(tools
  ? path.join(tools, "playwright")
  : "playwright");
const repo = path.resolve(__dirname, "../..");

// Playwright's waitForFunction evaluates its predicate with eval, which the
// production wrapper's Content-Security-Policy forbids. Poll with evaluate,
// which passes the function itself, so the fixture runs under the real CSP.
async function waitFor(page, predicate, arg, options = {}) {
  const deadline = Date.now() + (options.timeout ?? 30000);
  const interval = typeof options.polling === "number" ? options.polling : 100;
  for (;;) {
    if (await page.evaluate(predicate, arg)) return;
    if (Date.now() > deadline) throw new Error("waitFor: condition not met within the timeout");
    await page.waitForTimeout(interval);
  }
}
const out =
  process.env.EPIX_BROWSER_TEST_OUTPUT ||
  path.join(require("node:os").tmpdir(), "epix-discovery-browser-results");
fs.mkdirSync(out, { recursive: true });
const label = "discovery";
const address = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
const errors = [],
  commands = [],
  clients = new Set();
let wrapperRequests = 0,
  fileRequests = 0,
  ready = false,
  connected = false,
  nonce = 1;
const serverInfo = {
  tor_status: "Bootstrapping",
  tor_bootstrap_percent: 0,
  ip_external: false,
  i2p_status: "Ready",
};
let info = {
  address,
  peers: 0,
  size_limit: 10,
  next_size_limit: 20,
  settings: { size: 0, permissions: [], own: false },
  content: {},
  tasks: 0,
  bad_files: 0,
  started_task_num: 0,
  peers_serving: 0,
  clone_status: {
    state: "waiting",
    attempt: 1,
    reason: "tor_bootstrapping",
    next_retry_at: null,
  },
};
function source(name) {
  return fs.readFileSync(
    path.join(repo, "ui", name === "wrapper.html" ? name : "media/" + name)
  );
}
function push(cmd, params) {
  for (const ws of clients)
    if (ws.readyState === 1)
      ws.send(JSON.stringify({ cmd, params }));
}
function publish(delta) {
  info = { ...info, ...delta };
  push("setSiteInfo", info);
}
const server = http.createServer((req, res) => {
  const pathname = new URL(req.url, "http://localhost").pathname;
  if (pathname.startsWith("/uimedia/")) {
    const name = pathname.slice("/uimedia/".length);
    if (name.includes("..")) {
      res.writeHead(400).end();
      return;
    }
    try {
      const data = source(name);
      res
        .writeHead(200, {
          "Content-Type": name.endsWith(".js")
            ? "text/javascript"
            : name.endsWith(".css")
            ? "text/css"
            : name.endsWith(".svg")
            ? "image/svg+xml"
            : "image/png",
        })
        .end(data);
    } catch {
      res.writeHead(404).end();
    }
    return;
  }
  if (pathname === `/${address}/img/icon.png`) {
    res.writeHead(200, { "Content-Type": "image/png" }).end(source("img/fixbutton-right-down.png"));
    return;
  }
  if (pathname === `/${address}/index.html`) {
    fileRequests++;
    if (ready) {
      res
        .writeHead(200, {
          "Content-Type": "text/html",
          "Cache-Control": "no-store",
        })
        .end(
          '<!doctype html><html><head><title>Rare xite</title></head><body><h1 id="xite-ready">The rare xite is ready</h1>' +
          '<script>parent.postMessage({cmd:"innerReady",id:1,wrapper_nonce:new URLSearchParams(location.search).get("wrapper_nonce")},"*")</script>' +
          '<img src="slow.png"></body></html>'
        );
    } else {
      res
        .writeHead(503, {
          "Content-Type": "text/html",
          "Cache-Control": "no-store",
          "Retry-After": "30",
        })
        .end(
          // Mirrors the node's placeholder (lib.rs download_wait_response):
          // the frame is an opaque origin, so it announces its state itself.
          '<!doctype html><html data-epix-load-state="waiting"><head><script>try{var n=(location.search.match(/wrapper_nonce=([A-Za-z0-9]+)/)||[])[1];parent.postMessage({cmd:"innerLoadState",params:"waiting",wrapper_nonce:n},"*")}catch(e){}</script></head><body>Waiting for this xite</body></html>'
        );
    }
    return;
  }
  if (pathname === `/${address}/`) {
    wrapperRequests++;
    const vars = {
      title: "Rare xite",
      rev: "review",
      meta_tags: "",
      body_style: "",
      themeclass: "",
      homepage: `/${address}`,
      resolving_host: "",
      is_homepage: "false",
      ui_restrict: "false",
      site_file_server: "",
      xite_root: `/${address}/`,
      file_url: `/${address}/index.html`,
      query_string: "?wrapper_nonce=waiting",
      address,
      wrapper_nonce: "waiting",
      wrapper_key: address,
      ajax_key: "review",
      postmessage_nonce_security: "false",
      file_inner_path: "index.html",
      permissions: "[]",
      show_loadingscreen: String(!ready),
      server_url: `http://127.0.0.1:${server.address().port}`,
      script_nonce: "reviewnonce",
      sandbox_permissions: "",
      wake_lock_allowlist: "*",
      lang: "en",
    };
    let html = source("wrapper.html")
      .toString()
      .replace(/\{(\w+)\}/g, (all, key) => vars[key] ?? all);
    res
      .writeHead(200, {
        "Content-Type": "text/html",
        "Content-Security-Policy":
          "default-src 'none'; script-src 'nonce-reviewnonce' 'wasm-unsafe-eval'; img-src * blob: data:; media-src * blob: data:; font-src * data:; style-src 'self' blob: 'unsafe-inline'; connect-src *; frame-src *",
      })
      .end(html);
    return;
  }
  res
    .writeHead(200, { "Content-Type": "text/html" })
    .end(
      "<!doctype html><title>Connection settings</title>Connection settings"
    );
});
const wss = new WebSocketServer({ server });
wss.on("connection", (ws) => {
  clients.add(ws);
  ws.on("close", () => clients.delete(ws));
  ws.on("message", (raw) => {
    const msg = JSON.parse(raw);
    commands.push(msg);
    let result = "ok";
    if (msg.cmd === "siteInfo") result = info;
    if (msg.cmd === "announcerInfo")
      result = { address, stats: { tracker: { status: "announced" } } };
    if (msg.cmd === "serverInfo") result = serverInfo;
    if (msg.cmd === "notificationCount") result = { count: info.initial_sync ? 3 : 0 };
    if (msg.cmd === "connectionStatus") result = { connected };
    if (msg.cmd === "serverGetWrapperNonce") result = "review" + nonce++;
    if (msg.cmd === "ping") result = "pong";
    if (msg.id !== undefined)
      ws.send(JSON.stringify({ cmd: "response", to: msg.id, result }));
  });
});
(async () => {
  let browser;
  try {
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    browser = await chromium.launch({
      headless: true,
      executablePath: process.env.EPIX_TEST_CHROMIUM || undefined,
    });
    const page = await browser.newPage({
      viewport: { width: 1280, height: 900 },
    });
    page.on("pageerror", (e) => errors.push(e.message));
    // A fast waiting document can announce itself before the wrapper script
    // has arrived. Its one message must survive until the real page is ready.
    await page.route("**/uimedia/all.js?*", async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 250));
      await route.continue();
    });
    // Wait on the document's own ready state: the driver's load tracking can
    // miss the event while the waiting frame answers 503.
    await page.goto(`http://127.0.0.1:${server.address().port}/${address}/`, {
      waitUntil: "domcontentloaded",
    });
    await waitFor(page, () => document.readyState === "complete", null, { polling: 250 });
    async function shot(stage) {
      await page.screenshot({
        path: path.join(out, `${label}-${stage}.png`),
        fullPage: true,
      });
      return page.locator("body").innerText();
    }
    const tor = page.locator(".loading-tor");
    const progress = tor.getByRole("progressbar", { name: "Connecting to Tor" });
    await progress.waitFor({ state: "visible" });
    assert.equal(await progress.getAttribute("value"), null);
    assert.equal(await page.locator("#sync-status").isVisible(), false);
    serverInfo.tor_bootstrap_percent = 67;
    push("setTorProgress", 67);
    await waitFor(page, () => document.querySelector(".loading-tor progress")?.value === 67);
    assert.equal(await tor.locator("span").innerText(), "67%");
    const results = { label, bootstrap: await shot("bootstrapping") };
    serverInfo.tor_status = "Always";
    serverInfo.tor_bootstrap_percent = null;
    push("setServerInfo", serverInfo);
    await tor.waitFor({ state: "hidden" });
    publish({
      event: ["clone_status", "discovering"],
      clone_status: { state: "discovering", attempt: 1, reason: null, next_retry_at: null },
    });
    await waitFor(page, () => document.querySelector(".loading-retry-status")?.dataset.state === "discovering");
    results.initial = await shot("searching");
    const wrapperCountBeforeRetry = wrapperRequests;
    const documentBeforeRetry = await page.evaluate(() => {
      window.automaticRetryDocument = "same-wrapper";
      return performance.timeOrigin;
    });
    publish({
      event: ["file_failed", "content.json"],
      reason: "no_peers",
      clone_status: {
        state: "waiting",
        attempt: 2,
        reason: "no_peers",
        next_retry_at: Date.now() / 1000 + 3,
      },
    });
    const automaticRetry = setTimeout(() => publish({
      event: ["clone_status", "discovering"],
      clone_status: { state: "discovering", attempt: 3, reason: null, next_retry_at: null },
    }), 3000);
    await page.waitForTimeout(300);
    results.waiting = await shot("waiting");
    const countdown = page.locator(".loading-retry-note");
    const firstCountdown = await countdown.innerText();
    await page.waitForTimeout(1100);
    results.countdownAdvanced =
      firstCountdown !== (await countdown.innerText());
    results.retryButtons = await page.locator(".button-retry").count();
    await waitFor(page, () => document.querySelector(".loading-attempt")?.textContent === "Attempt 3");
    clearTimeout(automaticRetry);
    results.automaticAttempt = await page.locator(".loading-attempt").innerText();
    results.automaticFeedback = await page.locator(".loading-retry-note").innerText();
    results.automatic = await shot("automatic-retry");
    results.automaticReloaded = wrapperRequests !== wrapperCountBeforeRetry || await page.evaluate(
      (origin) => window.automaticRetryDocument !== "same-wrapper" || performance.timeOrigin !== origin,
      documentBeforeRetry
    );
    publish({
      event: ["file_added", "index.html"],
      settings: { size: 9000, permissions: [], own: false },
      content: { title: "Rare xite" },
      tasks: 6,
      bad_files: 6,
      started_task_num: 6,
      peers: 2,
      peers_serving: 1,
      clone_status: {
        state: "downloading",
        attempt: 3,
        reason: null,
        next_retry_at: null,
      },
    });
    await page.waitForTimeout(250);
    // The index arrived first. The node reports its count without sending
    // file_done for the page while required assets are still missing.
    publish({ event: null, tasks: 5, bad_files: 5 });
    await waitFor(page, () => document.querySelector(".transfer-count")?.textContent === "1 of 6 files");
    assert.equal(await page.locator(".loadingscreen").isVisible(), true);
    assert.equal(fileRequests, 1);
    // A concurrent update has the live file count. Ignore peer counts,
    // unrelated totals and late snapshots with a lower count.
    publish({ update_phase: "checking", progress: { done: 5, total: 6 } });
    publish({ update_phase: "updating", progress: { done: 4, total: 5 } });
    publish({ update_phase: "updating", progress: { done: 2, total: 6 } });
    await waitFor(page, () => document.querySelector(".transfer-count")?.textContent === "2 of 6 files");
    publish({ update_phase: "updating", progress: { done: 1, total: 6 } });
    await page.waitForTimeout(150);
    assert.equal(await page.locator(".transfer-count").innerText(), "2 of 6 files");
    assert.equal(fileRequests, 1);
    publish({
      event: ["file_done", "index.html"],
      update_phase: null,
      progress: null,
      tasks: 3,
      bad_files: 3,
      clone_status: {
        state: "downloading",
        attempt: 3,
        reason: null,
        next_retry_at: null,
      },
    });
    await page.waitForTimeout(300);
    results.partial = await shot("partial");
    results.partialOverlay =
      (await page.locator(".loadingscreen").isVisible()) &&
      !(await page
        .locator(".loadingscreen")
        .evaluate((el) => el.classList.contains("done")));
    await page.setViewportSize({ width: 360, height: 800 });
    publish({
      event: ["file_failed", "style.css"],
      reason: "files_unavailable",
      clone_status: {
        state: "waiting",
        attempt: 3,
        reason: "files_unavailable",
        next_retry_at: Date.now() / 1000 + 30,
      },
    });
    await page.waitForTimeout(300);
    results.mobile = await shot("mobile");
    results.savedProgress = await page.locator(".transfer-count").innerText();
    results.waitingTransferText = await page
      .locator(".transfer-peers")
      .innerText();
    await page.emulateMedia({ colorScheme: "dark" });
    await page.waitForTimeout(450);
    results.dark = await shot("dark");
    const settingsLink = page.locator(".loading-config");
    results.settingsTapTarget = await settingsLink.boundingBox();
    await settingsLink.focus();
    results.settingsKeyboardFocus = await settingsLink.evaluate(
      (el) => document.activeElement === el
    );
    const details = page.locator(".loading-details summary");
    if (await details.count()) {
      await details.focus();
      await page.keyboard.press("Enter");
      results.detailsExpanded = await details.evaluate(
        (el) => el.parentElement.open
      );
    }
    results.mobileOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > innerWidth
    );
    await page.emulateMedia({ reducedMotion: "reduce" });
    results.reducedMotion = await page.evaluate(() =>
      Array.from(document.querySelectorAll(".loadingscreen *"))
        .filter((el) => {
          const s = getComputedStyle(el);
          return (
            s.animationName !== "none" && parseFloat(s.animationDuration) > 0.01
          );
        })
        .map((el) => el.className)
    );
    // An incidental image can hold back the iframe load event even after
    // the document introduced itself. The wrapper should already be usable.
    let image;
    await page.route("**/slow.png", route => { image = route; }, { times: 1 });
    ready = true;
    publish({
      event: ["file_done", "style.css"],
      content: { title: "Rare xite", favicon: "img/icon.png" },
      // The node can finish before the last worker count arrives.
      tasks: 3,
      bad_files: 3,
      clone_status: {
        state: "complete",
        attempt: 3,
        reason: null,
        next_retry_at: null,
      },
    });
    await page.waitForTimeout(2800);
    // The inner frame is an opaque origin (no allow-same-origin), so the
    // wrapper page cannot read its document; ask the frame itself.
    results.completedFrame = await page
      .frameLocator("#inner-iframe")
      .locator("#xite-ready")
      .textContent({ timeout: 5000 })
      .catch(() => null);
    assert.ok(image, "the image is still pending");
    assert.equal(await page.locator(".progressbar").isVisible(), false);
    assert.equal(await page.locator(".loadingscreen").count(), 0);
    await image.abort();
    results.completed = await shot("completed");
    results.icons = await page.locator('head link[rel="icon"]').evaluateAll(
      links => links.map(link => new URL(link.href).pathname)
    );
    results.overlayDismissed =
      (await page.locator(".loadingscreen").count()) === 0;
    results.retryCommands = commands.filter((c) => c.cmd === "networkRetry");
    results.errors = errors;
    results.wrapperRequests = wrapperRequests;
    results.fileRequests = fileRequests;
    fs.writeFileSync(
      path.join(out, `${label}-results.json`),
      JSON.stringify(results, null, 2)
    );
    console.log(JSON.stringify(results, null, 2));
    {
      assert.equal(results.retryButtons, 0);
      assert.equal(results.countdownAdvanced, true);
      assert.equal(results.automaticReloaded, false);
      assert.equal(results.automaticAttempt, "Attempt 3");
      assert.match(results.automaticFeedback, /automatically/i);
      assert.deepEqual(results.retryCommands, []);
      assert.equal(results.partialOverlay, true);
      assert.equal(results.mobileOverflow, false);
      assert.equal(results.savedProgress, "3 of 6 files");
      assert.equal(results.waitingTransferText, "Downloaded files are kept");
      assert.ok(results.settingsTapTarget.height >= 44);
      assert.equal(results.settingsKeyboardFocus, true);
      assert.equal(results.detailsExpanded, true);
      assert.equal(results.reducedMotion.length, 0);
      assert.ok(results.completedFrame);
      assert.equal(results.overlayDismissed, true);
      assert.equal(results.wrapperRequests, 1);
      assert.deepEqual(results.icons, [`/${address}/img/icon.png`]);
      assert.deepEqual(errors, []);
    }

    // Reopen the saved page. Leave file work outstanding through the entire
    // connection sequence to ensure it cannot hold the dialog open.
    info = {
      ...info, event: null, clone_status: null, initial_sync: true, next_size_limit: info.size_limit,
      settings: { ...info.settings, serving: true },
      sync_step: "connecting", sync_status: "waiting", tasks: 6,
    };
    await page.goto(`http://127.0.0.1:${server.address().port}/${address}/`);
    const panel = page.locator("#sync-status");
    const signal = page.locator(".fixbutton-signal");
    const frame = page.locator("#inner-iframe");
    await panel.waitFor({ state: "visible" });
    const waitingHeight = (await frame.boundingBox()).height;
    push("setSyncStep", { address, step: "verifying" });
    await page.locator('#sync-status[data-step="verifying"]').waitFor();
    await signal.waitFor({ state: "visible" });
    assert.equal(await signal.getAttribute("data-state"), "connecting");
    assert.equal(await signal.evaluate(el => getComputedStyle(el).pointerEvents), "none");
    const unread = page.locator(".fixbutton-badge");
    assert.equal(await unread.innerText(), "3");
    const countBox = await unread.boundingBox();
    assert.ok(countBox.y + countBox.height <= (await signal.boundingBox()).y);
    await shot("connecting-phone");
    connected = true;
    push("setSyncStep", { address, step: "checking" });
    await page.locator('#sync-status[data-step="complete"]').waitFor();
    assert.equal(await panel.locator(".sync-count").innerText(), "100%");
    assert.equal(await panel.locator("i.done").count(), 3);
    assert.equal(await signal.isVisible(), false);
    await shot("connected");
    publish({ sync_step: "receiving", sync_status: "updating", tasks: 5 });
    await panel.waitFor({ state: "hidden", timeout: 3000 });
    assert.equal(await signal.isVisible(), false);
    assert.ok((await frame.boundingBox()).height > waitingHeight);
    assert.equal(await unread.innerText(), "3");
    await shot("connected-phone");
    await page.setViewportSize({ width: 1280, height: 900 });
    connected = false;
    await signal.waitFor({ state: "visible", timeout: 10000 });
    assert.equal(await signal.getAttribute("data-state"), "offline");
    assert.equal(await panel.isVisible(), false);
    await shot("disconnected-desktop");
    connected = true;
    await signal.waitFor({ state: "hidden", timeout: 10000 });
    assert.equal(await panel.isVisible(), false);
    assert.deepEqual(errors, []);
  } finally {
    if (browser) await browser.close();
    for (const ws of clients) ws.terminate();
    wss.close();
    server.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
