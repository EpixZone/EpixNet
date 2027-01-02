// Run: EPIX_BROWSER_TEST_TOOLS=/path/to/node_modules node ui/tests/sidebar-properties-browser.cjs
// Requires Playwright, ws, Cargo, and cached serde_json dependencies (cargo build is offline).
// Production wrapper, sidebar renderer, JS, CSS and globe run against local WebSocket fixtures.
// This verifies browser rendering and command wiring, not backend command execution or disk persistence.
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const http = require("node:http");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const dependencies = process.env.EPIX_BROWSER_TEST_TOOLS;
const {chromium} = require(dependencies ? path.join(dependencies, "playwright") : "playwright");
const {Server: WebSocketServer} = require(dependencies ? path.join(dependencies, "ws") : "ws");
const repo = path.resolve(__dirname, "../..");
const sourceRoot = process.env.EPIX_BROWSER_TEST_SOURCE || repo;
const output = process.env.EPIX_BROWSER_TEST_OUTPUT || fs.mkdtempSync(path.join(os.tmpdir(), "epix-sidebar-properties-"));
fs.mkdirSync(output, {recursive: true});
const render = require("./helpers/sidebar-renderer.cjs")(sourceRoot, output);
const address = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
const includes = ["data/users/content.json", "data/groups/content.json"];
const developer = "epix10n4u87k4fs8dwnd36ll5kwycr5lhwte8srtkj3";
const walletSigner = "epix10e0525sfrf53yh2aljmm3sn9jq5njk7l3tzn82";
const account = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
const payload = "EpixNet Xite update v1\nXite: " + address + "\nSigner: " + walletSigner + "\nSHA-256: " + "ab".repeat(32);
const signature = "0x" + "12".repeat(64) + "1b";
const directoryKey = Buffer.from(Array.from({length: 1952}, (_, i) => (i * 17 + 37) % 256)).toString("base64");
const ownerDirectoryKey = Buffer.alloc(1952, 7).toString("base64");
const directoryFingerprint = crypto.createHash("sha256").update(Buffer.from(directoryKey, "base64")).digest("hex");
let directories;
function directoryState() {
  const local = !info.privatekey || !!info.localPublisher;
  const public_key = local ? directoryKey : ownerDirectoryKey;
  return {owner: address, available: true, can_manage: info.privatekey, revision: String(revision),
    public_key, fingerprint: crypto.createHash("sha256").update(Buffer.from(public_key, "base64")).digest("hex"),
    directories: directories.map(({directory, granted}) => ({directory, can_sign: granted && local,
      delegates: granted ? [{fingerprint: directoryFingerprint, local}] : []}))};
}
let revision, signers, wrongDomain, publishFailure, modifiedFiles;
function signerState() {
  return {owner: address, identity: developer, signers, signs_required: 1, revision: String(revision),
    can_manage: info.privatekey, legacy_evx: info.legacy, can_sign: !info.legacy && signers.includes(developer)};
}
const hint = scale => `width=device-width, initial-scale=${scale}, minimum-scale=0.25, maximum-scale=4, user-scalable=yes`;
const commands = [], requests = [], clients = new Set(), errors = [];
const production = new Map();
for (const name of ["ui/wrapper.html", "ui/media/all.js", "ui/media/all.css",
  "crates/epix-plugins/src/sidebar.rs", "crates/epix-plugins/media/sidebar/all.js",
  "crates/epix-plugins/media/sidebar/epixkit.js",
  "crates/epix-plugins/src/sidebar_details.rs", "crates/epix-plugins/src/sidebar_i18n.rs",
  "crates/epix-plugins/media/sidebar/all.css", "crates/epix-plugins/media/sidebar/globe/all.js"]) {
  production.set(name, fs.readFileSync(path.join(sourceRoot, name)));
}
for (const name of fs.readdirSync(path.join(sourceRoot, "crates/epix-plugins/media/sidebar/languages"))) {
  const relative = "crates/epix-plugins/media/sidebar/languages/" + name;
  production.set(relative, fs.readFileSync(path.join(sourceRoot, relative)));
}
const provenance = Object.fromEntries([...production].map(([name, bytes]) =>
  [name, crypto.createHash("sha256").update(bytes).digest("hex")]));
let scale = 1, nonce = 1, globalSettings = {}, peerFailure = false, signFailure = false, holdUpdateCompletion = false, info;
let heldCommand = null;
const heldReplies = [];
function releaseReplies() {heldCommand = null; for (const reply of heldReplies.splice(0)) reply();}
function reset() {
  revision = 1;
  directories = [];
  signers = [];
  wrongDomain = false;
  publishFailure = false;
  modifiedFiles = [];
  info = {
    address, peers: 3, peers_serving: 3, connected_peers: 2, size_limit: 100, next_size_limit: 100, default_peer_limit: 8,
    auth_address: "epix1fixtureauthor", cert_user_id: null, privatekey: false,
    sidebar_language: "en",
    // Real response shape, illustrative UI data only. Backend coverage lives
    // in the real-server suite, not these fixtures.
    sidebar_details: {
      max_peer_limit: 128,
      connected_by_network: {total: 2, onion: 1, i2p: 1, local: 0, ip: 0, rns: 0},
      storage: {files: 124, total: 24 * 1024 * 1024, types: [
        {name: "HTML", bytes: 102400}, {name: "CSS", bytes: 51200}, {name: "JavaScript", bytes: 1048576},
        {name: "Images", bytes: 4194304}, {name: "JSON", bytes: 2097152}, {name: "User data", bytes: 16777216}, {name: "Other", bytes: 894976}]},
      free_bytes: 160 * 1024 * 1024 * 1024,
      database: {path: "cache/fixture.sqlite", bytes: 262144, feeds: 3},
      identity_quota: {used: 512, limit: 2097152},
    },
    settings: {size: 24 * 1024 * 1024, serving: true, favorite: false, own: false,
      permissions: [], download_optional: true, autodownloadoptional: false, autodownload_bigfile_size_limit: 0,
      size_optional: 32 * 1024 * 1024, optional_downloaded: 8 * 1024 * 1024,
      cache: {bad_files: {"index.html": 1, "data/post.json": 1}}},
    content: {title: "Properties fixture", description: "Fixture description", domain: "fixture.epix", files: 124,
      donate: "https://fixture.example/support", "donate-generic": "Keep stored metadata",
      "donate-btc": "bc1qexampleaddress123", "donate-xmr": "moneroexampleaddress123", "donate-ada": "addr1exampleaddress123"},
    optional_progress: {total_files: 3, done_files: 1, failed_files: 1, percent: 25,
      current: "data/media/cover.jpg", status: "Downloading 25%", files: [
        {path: "data/media/one.jpg", size: 2000000, state: "done"},
        {path: "data/media/cover.jpg", size: 8000000, state: "active"},
        {path: "data/media/three.jpg", size: 4000000, state: "failed"}]},
    tasks: 0, bad_files: 0, started_task_num: 0,
    clone_status: {state: "complete", attempt: 1, reason: null, next_retry_at: null},
  };
  peerFailure = false;
  signFailure = false;
  holdUpdateCompletion = false;
}
reset();
function fixtureHtml() {
  info.sidebar_details.peer_share_url = `http://127.0.0.1:${server.address().port}/${address}/?epixnet_peers=8.8.8.8%3A42222`;
  return render({address, info, includes, received: 13002342, sent: 3334471,
    peer_map_open: globalSettings.sidebar_peer_map_open !== false});
}
function source(name) {
  if (name === "wrapper.html") return production.get("ui/wrapper.html");
  if (name === "all.js" || name === "all.css") return Buffer.concat([
    production.get("ui/media/" + name), Buffer.from("\n"),
    ...(name === "all.js" ? [Buffer.from(";\n"), production.get("crates/epix-plugins/media/sidebar/epixkit.js")] : []),
    production.get("crates/epix-plugins/media/sidebar/" + name)]);
  if (name.startsWith("globe/")) return production.get("crates/epix-plugins/media/sidebar/" + name) ||
    fs.readFileSync(path.join(sourceRoot, "crates/epix-plugins/media/sidebar", name));
  return fs.readFileSync(path.join(sourceRoot, "ui/media", name));
}
function publish() {
  for (const ws of clients) if (ws.readyState === 1) ws.send(JSON.stringify({cmd: "setSiteInfo", params: info}));
}
function publishUpdate(requestId) {
  info.event = ["updated"]; info.content_updated = true; info.update_applied = false;
  info.update_request_id = requestId;
  publish(); delete info.event; delete info.update_request_id;
}
const server = http.createServer((req, res) => {
  const pathname = new URL(req.url, "http://localhost").pathname;
  requests.push(pathname);
  if (pathname.startsWith("/uimedia/")) {
    const name = pathname.slice(9);
    if (name.includes("..")) return res.writeHead(400).end();
    try {
      const type = name.endsWith(".js") ? "text/javascript" : name.endsWith(".css") ? "text/css" :
        name.endsWith(".svg") ? "image/svg+xml" : name.endsWith(".jpg") ? "image/jpeg" : "image/png";
      return res.writeHead(200, {"Content-Type": type}).end(source(name));
    } catch { return res.writeHead(404).end(); }
  }
  if (pathname === "/EpixNet-Internal/Zip") return res.writeHead(200, {
    "Content-Type": "application/zip", "Content-Disposition": "attachment; filename=xite.zip",
  }).end(Buffer.from("PK\x05\x06" + "\x00".repeat(18), "binary"));
  if (pathname === `/${address}/`) {
    const vars = {
      title: "Properties fixture", rev: "test", meta_tags: `<meta name="viewport" id="viewport" content="${hint(scale)}">`,
      body_style: "", themeclass: "", homepage: "/home", resolving_host: "", is_homepage: "false", ui_restrict: "false",
      site_file_server: "", file_url: `/${address}/index.html`, query_string: "?wrapper_nonce=waiting", address,
      wrapper_nonce: "waiting", wrapper_key: address, ajax_key: "fixture", postmessage_nonce_security: "false",
      file_inner_path: "index.html", permissions: "[]", show_loadingscreen: "false",
      server_url: `http://127.0.0.1:${server.address().port}`, script_nonce: "fixturenonce",
      sandbox_permissions: "", wake_lock_allowlist: "*", lang: "en",
    };
    const html = source("wrapper.html").toString().replace(/\{(\w+)\}/g, (all, key) => vars[key] ?? all);
    return res.writeHead(200, {"Content-Type": "text/html", "Content-Security-Policy":
      "default-src 'none'; script-src 'nonce-fixturenonce' 'wasm-unsafe-eval'; img-src * blob: data:; media-src * blob: data:; font-src * data:; style-src 'self' blob: 'unsafe-inline'; connect-src *; frame-src *"}).end(html);
  }
  res.writeHead(200, {"Content-Type": "text/html"}).end("<!doctype html><title>Fixture</title><p>Fixture content</p>");
});
const wss = new WebSocketServer({server});
wss.on("connection", ws => {
  clients.add(ws); ws.on("close", () => clients.delete(ws));
  ws.on("message", raw => {
    const message = JSON.parse(raw), {cmd, params} = message;
    commands.push({cmd, params});
    let result = "ok", changed = false;
    const first = Array.isArray(params) ? params[0] : params;
    if (cmd === "siteInfo") result = {...info, content: {...info.content, viewport: hint(scale)}};
    else if (cmd === "sidebarGetHtmlTag") result = fixtureHtml();
    else if (cmd === "sidebarGetPeers") result = [51.5, -0.1, 0.02, 48.9, 2.3, 0.025, 40.7, -74, 0.03];
    else if (cmd === "serverInfo") result = {tor_status: "Disabled", ip_external: false, i2p_status: "Ready", user_settings: globalSettings};
    else if (cmd === "userGetGlobalSettings") result = globalSettings;
    else if (cmd === "userSetGlobalSettings") globalSettings = {...globalSettings, ...first};
    else if (cmd === "announcerInfo") result = {address, stats: {tracker: {status: "announced"}}};
    else if (cmd === "serverGetWrapperNonce") result = "fixture" + nonce++;
    else if (cmd === "notificationCount") result = {count: 0};
    else if (cmd === "ping") result = "pong";
    else if (cmd === "peerAdd") result = peerFailure ? {error: "Invalid <peer> endpoint"} : "updated";
    else if (cmd === "sitePause" || cmd === "siteResume") {info.settings.serving = cmd === "siteResume"; changed = true;}
    else if (cmd === "siteFavourite" || cmd === "siteUnfavourite") {info.settings.favorite = cmd === "siteFavourite"; changed = true;}
    else if (cmd === "siteSetOwned") {info.settings.own = first; changed = true;}
    else if (cmd === "siteRecoverPrivatekey") {info.privatekey = true; changed = true;}
    else if (cmd === "userSetSitePrivatekey") {info.privatekey = !!first; changed = true;}
    else if (cmd === "siteSetDownloadoptional") {info.settings.download_optional = first; changed = true;}
    else if (cmd === "siteSetAutodownloadoptional") {info.settings.autodownloadoptional = first; if (first) info.settings.download_optional = true; changed = true;}
    else if (cmd === "siteSetLimit") {info.size_limit = Number(first); changed = true;}
    else if (cmd === "siteSetPeerLimit") {info.settings.peer_limit = params.peer_limit; changed = true;}
    else if (cmd === "siteSetAutodownloadBigfileLimit") {info.settings.autodownload_bigfile_size_limit = Number(params.limit ?? first); changed = true;}
    else if (cmd === "siteDownloadOptionalPrevious") result = {status: "started"};
    else if (cmd === "sidebarCancelOptionalDownload") {
      info.sidebar_details.pending_downloads = info.sidebar_details.pending_downloads.filter(file => file !== params.inner_path);
      changed = true;
    }
    else if (cmd === "siteUpdate") {
      result = "Updated";
      if (!holdUpdateCompletion) setTimeout(() => publishUpdate(params.update_request_id), 30);
    }
    else if (cmd === "certXid") {info.cert_user_id = "fixture.epix"; changed = true;}
    else if (cmd === "certSet") {info.cert_user_id = null; changed = true;}
    else if (cmd === "fileGet") result = JSON.stringify({...info.content, includes: Object.fromEntries(includes.map(name => [name, {}]))});
    else if (cmd === "fileRules") result = {signers: [params.inner_path === "content.json" ? address : info.auth_address], signs_required: 1};
    else if (cmd === "siteListModifiedFiles") result = {modified_files: modifiedFiles};
    else if (cmd === "fileWrite") {info.content = {...info.content, ...JSON.parse(Buffer.from(params[1], "base64").toString())}; changed = true;}
    else if (cmd === "fileWriteSign") result = {error: "fileWriteSign does not sign root manifests"};
    else if (cmd === "siteSign") result = signFailure ? {error: "Fixture signing failure"} : "ok";
    else if (cmd === "siteSignHybrid") {
      // Only the explicit enrollment receipt can authorize a subsequent publish.
      result = signFailure ? "ok" : "hybrid-v1";
      if (!signFailure) {
        info.content.epix_publisher = {v: 1, ml_dsa_65: "fixture-public-key"};
        changed = true;
      }
    }
    else if (cmd === "sitePublish" && publishFailure) result = {error: "No peers available"};
    else if (cmd === "siteDirectoryList") result = directoryState();
    else if (cmd === "siteDirectoryFingerprint") result = params.public_key === directoryKey ? directoryFingerprint : {error: "Invalid key"};
    else if (cmd === "siteDirectoryChange" || cmd === "siteDirectorySign") {
      if (params.revision !== String(revision)) result = {error: "Directory access changed. Refresh and try again."};
      else if (cmd === "siteDirectoryChange") {
        directories = [{directory: params.directory, granted: params.action === "grant"}];
        revision++;
        result = directoryState();
        if (params.action === "grant") result.initial_path = params.directory + "/content.json";
      } else if (signFailure) result = {error: "Directory signing failed"};
    }
    else if (cmd === "siteSignerList") result = signerState();
    else if (cmd === "siteSignerReview" || (cmd === "siteSignerChange" && params.action === "threshold")) {
      result = {...signerState(), pending: {policy: true, bundle: "signed change", signers, approved: [address],
        signs_required: 2, digest: "a".repeat(64)}};
    }
    else if (cmd === "siteSignerAddress") result = walletSigner;
    else if (cmd === "siteSignerPrepare") {
      result = {identity: walletSigner, revision: String(revision), modified: 17, payload: wrongDomain ? "invalid domain" : payload};
    } else if (["siteSignerChange", "siteSignerSign", "siteSignerComplete"].includes(cmd)) {
      if (params.revision !== String(revision)) result = {error: "Signer list changed. Refresh and try again."};
      else {
        if (cmd === "siteSignerChange") {
          if (params.action === "add") signers.push(params.signer);
          else signers = signers.filter(signer => signer !== params.signer);
        }
        revision++;
        result = signerState();
      }
    }
    const reply = () => {if (message.id !== undefined) ws.send(JSON.stringify({cmd: "response", to: message.id, result}));};
    if (cmd === heldCommand) heldReplies.push(reply); else reply();
    if (changed) setImmediate(publish);
  });
});

// The production CSP forbids the eval used by Playwright's waitForFunction.
async function waitFor(page, predicate, argument, timeout = 5000) {
  const deadline = Date.now() + timeout;
  while (!(await page.evaluate(predicate, argument))) {
    if (Date.now() > deadline) throw new Error("Browser condition timed out: " + predicate.toString());
    await page.waitForTimeout(50);
  }
}
async function command(page, name, action) {
  const offset = commands.length;
  await action();
  const deadline = Date.now() + 5000;
  while (!commands.slice(offset).some(item => item.cmd === name)) {
    if (Date.now() > deadline) throw new Error("Expected command " + name);
    await page.waitForTimeout(25);
  }
  return commands.slice(offset).find(item => item.cmd === name);
}
async function open(page) {
  await waitFor(page, () => window.sidebar && sidebar.wrapper.xite_info);
  await page.evaluate(() => {sidebar.startDrag(); sidebar.moved("x"); sidebar.fixbutton_targetx = sidebar.fixbutton_initx - sidebar.width; sidebar.stopDrag();});
  await page.locator(".sidebar-container.loaded").waitFor();
  await page.waitForTimeout(550);
}
async function tab(page, name) {
  await page.locator("#sidebar-tab-" + name).click();
  assert.equal(await page.locator("#sidebar-tab-" + name).getAttribute("aria-selected"), "true");
  assert.equal(await page.locator("#sidebar-panel-" + name).isVisible(), true);
}
async function refresh(page, title) {
  info.content.title = title;
  await command(page, "sidebarGetHtmlTag", () => page.evaluate(() => sidebar.updateHtmlTag()));
  await waitFor(page, text => document.querySelector(".sidebar h1").textContent === text, title);
}
async function clearTimedNotifications(page) {
  // This suite triggers many operations faster than a person. Let their real
  // timed notifications close before testing pointer access to the popup menu.
  await waitFor(page, () => document.querySelectorAll(".notifications .notification:not(.template)").length === 0, null, 15000);
}
async function noOverflow(page) {
  const result = await page.evaluate(() => {
    const content = document.querySelector(".sidebar .content"), bounds = content.getBoundingClientRect();
    const offenders = [...content.querySelectorAll("*")].filter(element => {
      if (!element.getClientRects().length) return false;
      const style = getComputedStyle(element);
      if (style.visibility === "hidden" || style.display === "none") return false;
      const rect = element.getBoundingClientRect();
      return rect.width > 1 && (rect.left < bounds.left - 1 || rect.right > bounds.right + 1);
    }).map(element => element.id || element.className || element.tagName);
    return {client: content.clientWidth, scroll: content.scrollWidth, offenders};
  });
  assert.ok(result.scroll <= result.client + 1, JSON.stringify(result));
  assert.deepEqual(result.offenders, [], JSON.stringify(result));
}

async function watchGlobe(page) {
  await waitFor(page, () => sidebar.globe && sidebar.globe.points && document.querySelector(".globe canvas"));
  await waitFor(page, () => sidebar.globe.scene.children.some(mesh => {
    const texture = mesh.material?.uniforms?.texture?.value;
    return texture?.image?.complete && texture.image.naturalWidth > 0;
  }));
  await page.evaluate(() => {
    const globe = sidebar.globe, render = globe.renderer.render;
    window.globeFrames = {count: 0, position: null};
    globe.renderer.render = function(scene, camera) {
      window.globeFrames.count++;
      window.globeFrames.position = [camera.position.x, camera.position.y, camera.position.z];
      return render.apply(this, arguments);
    };
  });
  await waitFor(page, () => window.globeFrames.count > 2);
  assert.equal(await page.locator("#globe-zoom-in, #globe-zoom-out, #globe-reset, .sidebar-globe-controls").count(), 0);
  assert.equal((await page.locator("#sidebar-peer-map-panel").innerText()).trim(), "", "The map has no visible instructions or control labels");
  assert.equal(await page.locator("#sidebar-peer-map-panel button").count(), 0);
  assert.match(await page.locator(".globe").getAttribute("aria-label"), /arrow keys/);
  assert.equal(await page.evaluate(() => sidebar.globe.renderer.getClearAlpha()), 0, "The canvas exposes the themed panel background");
  assert.ok(await page.evaluate(() => sidebar.globe.points.geometry.vertices.length > 0), "Fixture peers render through the production globe");
}

async function globePalette(page) {
  return page.evaluate(() => sidebar.globe.scene.children.map(mesh => {
    const colors = {};
    for (const [name, uniform] of Object.entries(mesh.material?.uniforms || {})) {
      const value = uniform.value;
      if (value && typeof value.r === "number") colors[name] = [value.r, value.g, value.b];
    }
    return colors;
  }).filter(colors => Object.keys(colors).length));
}

async function waitForGlobePalette(page, expected, differs = false) {
  const serialized = JSON.stringify(expected), deadline = Date.now() + 5000;
  while ((JSON.stringify(await globePalette(page)) === serialized) === differs) {
    if (Date.now() > deadline) throw new Error("Globe palette did not respond to the theme");
    await page.waitForTimeout(50);
  }
}

async function setGlobeTheme(page, theme, previousPalette) {
  await page.evaluate(theme => {
    document.body.classList.remove("theme-light", "theme-dark");
    if (theme !== "system") document.body.classList.add("theme-" + theme);
  }, theme);
  if (previousPalette) await waitForGlobePalette(page, previousPalette, true);
  await page.waitForTimeout(150);
  const palette = await globePalette(page);
  assert.ok(palette.length > 0, "The WebGL globe has themed material colors");
  return palette;
}

async function globeInteraction(page) {
  const globe = page.locator(".globe"), box = await globe.boundingBox();
  const before = await page.evaluate(() => window.globeFrames.position);
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width / 2 + 65, box.y + box.height / 2 + 20, {steps: 8});
  await page.mouse.up();
  await waitFor(page, before => Math.hypot(...window.globeFrames.position.map((v, i) => v - before[i])) > 20, before);
  const distance = await page.evaluate(() => Math.hypot(...window.globeFrames.position));
  await page.mouse.wheel(0, -200);
  // Wait for most of the wheel animation before reversing it with a key.
  // Sampling its first frame can still be farther out than the key's target.
  await waitFor(page, before => Math.hypot(...window.globeFrames.position) < before - 160, distance);
  const zoomed = await page.evaluate(() => Math.hypot(...window.globeFrames.position));
  await globe.focus(); await globe.press("ArrowDown");
  await waitFor(page, before => Math.hypot(...window.globeFrames.position) > before + 30, zoomed);
  await page.evaluate(() => sidebar.globe.reset());
  await page.waitForTimeout(500);
}

async function testHybridSigning(newPage) {
  reset();
  info.settings.own = true;
  modifiedFiles = ["index.html"];
  const page = await newPage({viewport: {width: 390, height: 844}, isMobile: true, hasTouch: true});
  const toggle = page.locator("#checkbox-hybrid");
  const quick = page.locator("#infopanel-hybrid");
  const requestsSince = start => commands.slice(start).filter(item => ["siteSign", "siteSignHybrid", "sitePublish"].includes(item.cmd));
  async function choose(enable) {
    const button = page.locator(enable ? ".button-choice-enable-hybrid" : ".button-choice-cancel");
    await button.waitFor();
    await page.waitForTimeout(550); // Trusted wrapper choice guard.
    await button.tap();
    await button.waitFor({state: "detached"});
  }

  await tab(page, "manage");
  await noOverflow(page);
  const labelOffset = await page.locator("#button-sign-publish").evaluate(button => {
    const range = document.createRange();
    range.selectNodeContents(button);
    const label = range.getBoundingClientRect();
    const box = button.getBoundingClientRect();
    return (label.top + label.bottom - box.top - box.bottom) / 2;
  });
  assert.ok(Math.abs(labelOffset) <= 2, `Sign and publish label is ${labelOffset}px off center`);
  assert.equal(await toggle.isChecked(), false);
  await page.evaluate(() => {
    window.ui_restrict = true;
    sidebar.wrapper.hybridSigning.refresh();
  });
  assert.equal(await toggle.isVisible(), false, "A gateway never offers owner key enrollment");
  await page.evaluate(() => {
    window.ui_restrict = false;
    sidebar.wrapper.xite_info.content.signs_required = 2;
    sidebar.wrapper.hybridSigning.refresh();
  });
  assert.equal(await toggle.isDisabled(), true, "A quorum cannot enroll a new owner key");
  await page.evaluate(() => {
    sidebar.wrapper.xite_info.content.signs_required = 1;
    sidebar.wrapper.hybridSigning.refresh();
  });
  await page.locator('.contents-content[data-content-path="data/users/content.json"]').tap();
  assert.equal(await toggle.isVisible(), false, "An include cannot enroll the root");
  await page.locator('.contents-content[data-content-path="content.json"]').tap();
  await toggle.check();
  assert.equal(await quick.isChecked(), true);
  await refresh(page, "Pending hybrid selection");
  assert.equal(await toggle.isChecked(), true);

  const start = commands.length;
  await page.locator("#button-sign-publish").tap();
  await choose(false);
  assert.deepEqual(requestsSince(start), [], "Cancellation must leave the root untouched");
  assert.equal(await toggle.isEnabled(), true);
  await toggle.check();
  signFailure = true;
  await page.locator("#button-sign-publish").tap();
  await choose(true);
  const prompt = page.locator(".notification-ask").filter({has: page.locator('input[type="password"]')});
  await prompt.locator('input[type="password"]').fill("fixture-owner-key");
  const attempt = await command(page, "siteSignHybrid", () => prompt.getByRole("link", {name: "Sign", exact: true}).tap());
  assert.equal(attempt.params.privatekey, "fixture-owner-key");
  await waitFor(page, () => document.querySelector(".notifications").textContent.includes("did not confirm hybrid signing"));
  assert.deepEqual(requestsSince(start).map(item => item.cmd), ["siteSignHybrid"], "An ordinary ok cannot trigger publication");
  assert.equal(await toggle.isEnabled(), true);

  signFailure = false;
  info.privatekey = true;
  publishFailure = true;
  await page.reload();
  await page.locator(".infopanel-container.visible #infopanel-hybrid").waitFor();
  assert.equal(await quick.isChecked(), false, "An unconfirmed enrollment is not persisted");
  await quick.check();
  const retry = commands.length;
  await page.locator(".infopanel .button-submit").tap();
  const publish = await command(page, "sitePublish", () => choose(true));
  const signed = requestsSince(retry);
  assert.deepEqual(signed.map(item => item.cmd), ["siteSignHybrid", "sitePublish"]);
  assert.equal(signed[0].params.inner_path, "content.json");
  assert.equal(signed[0].params.privatekey, "stored");
  assert.equal(publish.params.sign, false);
  assert.equal(publish.params.inner_path, "content.json");
  await waitFor(page, () => document.querySelector(".notifications").textContent.includes("Publishing failed"));
  assert.equal(await quick.isVisible(), false);
  assert.equal(await page.locator(".infopanel .hybrid-mode").innerText(), "Enabled");
  await open(page);
  await tab(page, "manage");
  assert.equal(await toggle.isVisible(), false);
  assert.equal(await page.locator(".sidebar .hybrid-mode").innerText(), "Enabled");
  await noOverflow(page);
  await page.close();
  reset();
}

async function testNativeSigning(newPage) {
  reset();
  info.settings.own = true;
  info.privatekey = true;
  info.content.epix_publisher = {v: 2, secp256k1: "fixture-owner", ml_dsa_65: "fixture-key"};
  modifiedFiles = ["index.html"];
  const page = await newPage({viewport: {width: 390, height: 844}, isMobile: true, hasTouch: true});
  async function checkStatus(panel) {
    const signing = page.locator(panel + " .hybrid-signing");
    await signing.locator(".hybrid-status").waitFor();
    assert.equal(await signing.getByRole("switch").count(), 0);
    assert.equal(await signing.locator(".hybrid-mode").innerText(), "Built in");
    assert.match(await signing.innerText(), /This address requires both secp256k1 and post-quantum ML-DSA-65/);
    assert.doesNotMatch(await signing.innerText(), /Locked/);
  }
  await tab(page, "manage");
  await checkStatus(".sidebar");
  await refresh(page, "Native publisher");
  await checkStatus(".sidebar");
  await page.locator(".sidebar .hybrid-signing").screenshot({path: path.join(output, "native-publisher.png")});
  await noOverflow(page);
  await page.locator('.contents-content[data-content-path="data/users/content.json"]').tap();
  assert.equal(await page.locator(".sidebar .hybrid-status").isVisible(), false);
  await page.reload();
  await checkStatus(".infopanel-container.visible");
  await page.locator(".infopanel").screenshot({path: path.join(output, "native-quick-publish.png")});
  const start = commands.length;
  await command(page, "sitePublish", () => page.locator(".infopanel .button-submit").tap());
  assert.deepEqual(commands.slice(start).map(c => c.cmd).filter(c => ["siteSign", "siteSignHybrid", "sitePublish"].includes(c)),
    ["siteSign", "sitePublish"], "A native root skips the legacy enrollment flow");
  await page.close();
  reset();
}

async function testDirectoryPublishing(newPage) {
  reset();
  info.privatekey = true;
  info.content.epix_publisher = {v: 2, secp256k1: "fixture-owner", ml_dsa_65: "fixture-key"};
  const directory = "web/images";
  const root = {inner_path: "content.json", sign: false, publish_status: true};
  const child = {...root, inner_path: directory + "/content.json"};
  let page = await newPage();
  const ready = () => waitFor(page, () => document.querySelector("#directory-publishing").getAttribute("aria-busy") === "false");
  async function capture(name) {
    const panel = page.locator("#directory-publishing");
    await panel.evaluate(node => node.scrollIntoView({block: "center"}));
    await page.waitForTimeout(250); // Let touch feedback fade before capturing.
    const box = await panel.boundingBox();
    await page.screenshot({path: path.join(output, name + ".png"), clip: {
      x: box.x - 14, y: box.y, width: box.width + 28, height: box.height + 12,
    }});
  }
  async function choose(selector, expected, approve = true) {
    const offset = commands.length;
    await page.locator(selector).press("Enter");
    const button = page.locator(approve ? ".button-choice-confirm" : ".button-choice-cancel");
    await button.waitFor();
    const text = await page.locator(".notification .signer-confirm").innerText();
    assert.ok(text.includes(address) && text.includes(directory + "/"), text);
    if (selector !== ".directory-owner-sign") assert.ok(text.includes(directoryFingerprint), text);
    assert.match(text, expected);
    await page.waitForTimeout(550);
    if (selector === ".directory-revoke" && !approve) await page.screenshot({path: path.join(output, "directory-revoke-mobile.png")});
    await button.click();
    await ready();
    await button.waitFor({state: "detached"});
    return commands.slice(offset).filter(c => ["siteDirectoryChange", "siteDirectorySign", "siteSign", "sitePublish"].includes(c.cmd));
  }
  await tab(page, "manage");
  await ready();
  assert.equal(await page.locator("#xite-signers h2").innerText(), "Root co-signers");
  assert.match(await page.locator("#signers-policy").innerText(), /both owner keys/);
  const key = page.locator("#directory-public-key"), input = page.locator("#directory-path");
  const grant = "#directory-grant", warning = /HTML and JavaScript can run as this Xite/;
  const initial = commands.length;
  await input.fill("../web");
  await key.fill("invalid");
  await page.locator(grant).click();
  assert.match(await page.locator("#directory-status").innerText(), /relative directory/);
  await input.fill(directory + "/");
  await page.locator(grant).click();
  assert.match(await page.locator("#directory-status").innerText(), /ML-DSA-65/);
  assert.ok(!commands.slice(initial).some(item => item.cmd === "siteDirectoryFingerprint"));
  await key.fill(directoryKey);
  await refresh(page, "Field notes");
  assert.equal(await key.inputValue(), directoryKey);
  assert.deepEqual(await choose(grant, warning, false), []);
  revision++;
  assert.deepEqual(await choose(grant, warning), [
    {cmd: "siteDirectoryChange", params: {action: "grant", directory, public_key: directoryKey, revision: "1"}},
  ]);
  assert.match(await page.locator("#directory-status").innerText(), /Refresh/);
  await page.locator("#directory-refresh").click();
  await ready();
  assert.deepEqual(await choose(grant, warning), [
    {cmd: "siteDirectoryChange", params: {action: "grant", directory, public_key: directoryKey, revision: "2"}},
    {cmd: "sitePublish", params: root},
    {cmd: "sitePublish", params: child},
  ]);
  assert.equal(await key.inputValue(), "");
  assert.equal(await page.locator(".directory-publisher code").innerText(), directoryFingerprint);
  await noOverflow(page);
  await capture("directory-owner");
  info.localPublisher = true;
  await page.locator("#directory-refresh").click();
  await ready();
  assert.equal(await page.locator(".directory-owner-sign").isVisible(), true);
  assert.deepEqual(await choose(".directory-sign", /local files/), [
    {cmd: "siteDirectorySign", params: {directory, revision: "3"}},
    {cmd: "sitePublish", params: child},
  ]);
  delete info.localPublisher;
  await page.close();

  info.privatekey = false;
  const mobile = {viewport: {width: 320, height: 760}, isMobile: true, hasTouch: true};
  page = await newPage(mobile);
  await tab(page, "manage");
  await ready();
  assert.equal(await page.locator("#form-directory-grant").isVisible(), false);
  assert.equal(await page.locator(".directory-revoke, .directory-owner-sign").count(), 0);
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.locator("#directory-share summary").tap();
  await capture("directory-publisher-mobile");
  await page.locator("#directory-copy").tap();
  await waitFor(page, () => document.querySelector("#directory-status").textContent.includes("copied"));
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), directoryKey);
  await noOverflow(page);
  signFailure = true;
  const sign = {cmd: "siteDirectorySign", params: {directory, revision: "3"}};
  assert.deepEqual(await choose(".directory-sign", /local files/), [sign]);
  assert.match(await page.locator("#directory-status").innerText(), /signing failed/);
  signFailure = false;
  publishFailure = true;
  assert.deepEqual(await choose(".directory-sign", /local files/), [sign, {cmd: "sitePublish", params: child}]);
  assert.match(await page.locator("#directory-status").innerText(), /No peers/);
  publishFailure = false;
  const retry = await command(page, "sitePublish", () => page.locator("#directory-publish").tap());
  await ready();
  assert.deepEqual(retry.params, child);
  assert.equal(await page.locator("#directory-target").innerText(), child.inner_path);
  await page.close();

  info.privatekey = true;
  page = await newPage({...mobile, colorScheme: "dark"});
  await tab(page, "manage");
  await ready();
  await noOverflow(page);
  await capture("directory-owner-mobile");
  const revoke = ".directory-revoke", notice = /syncing the root.*must sign it again/;
  assert.deepEqual(await choose(revoke, notice, false), []);
  assert.deepEqual(await choose(revoke, notice), [
    {cmd: "siteDirectoryChange", params: {action: "revoke", directory, fingerprint: directoryFingerprint, revision: "3"}},
    {cmd: "sitePublish", params: root},
  ]);
  assert.equal(await page.locator(revoke).count(), 0);
  assert.deepEqual(await choose(".directory-owner-sign", /both owner keys/), [
    {cmd: "siteDirectorySign", params: {directory, revision: "4", as_owner: true}},
    {cmd: "sitePublish", params: child},
  ]);
  info.privatekey = false;
  await page.locator("#directory-refresh").tap();
  await ready();
  assert.equal(await page.locator(".directory-sign, .directory-owner-sign, .directory-revoke").count(), 0);
  assert.equal(await page.locator("#directory-publish").isVisible(), false);
  await tab(page, "overview");
  await page.evaluate(() => {window.ui_restrict = true;});
  const start = commands.length;
  await tab(page, "manage");
  assert.equal(await page.locator("#directory-publishing").isVisible(), false);
  assert.ok(!commands.slice(start).some(item => item.cmd === "siteDirectoryList"));
  await page.close();
  reset();
}

// Exercise trusted confirmations with real browser clicks. Check the exact
// message and selected account with controlled providers for both wallets.
async function testXiteSigners(newPage) {
  reset();
  info.privatekey = true;
  let page = await newPage();
  await tab(page, "manage");
  const ready = () => waitFor(page, () => document.querySelector("#xite-signers").getAttribute("aria-busy") === "false");
  async function choose(selector, confirm = true, checkDialog) {
    await page.locator(selector).click();
    const button = page.locator(confirm ? ".button-choice-confirm" : ".button-choice-cancel");
    await button.waitFor();
    if (checkDialog) await checkDialog();
    await page.waitForTimeout(550);
    await button.click();
    await ready();
    await button.waitFor({state: "detached"});
  }
  async function accept(selector, commandName) {
    const offset = commands.length;
    await choose(selector);
    const requests = commands.slice(offset).filter(item => item.cmd.startsWith("siteSigner") || item.cmd === "sitePublish");
    assert.deepEqual(requests.map(item => item.cmd), commandName === "siteSignerComplete"
      ? ["siteSignerPrepare", commandName, "sitePublish"] : [commandName, "sitePublish"]);
    assert.deepEqual(requests.at(-1).params, {inner_path: "content.json", sign: false, publish_status: true});
    return requests.at(-2).params;
  }
  const input = page.locator("#signer-address");
  await input.waitFor();
  assert.equal(await page.locator("#directory-publishing").isVisible(), false);
  assert.equal(await page.locator("#xite-signers h2").innerText(), "Delegated addresses");
  assert.equal(await page.locator("#signers-list code").count(), 0);
  assert.equal(await page.locator("#signer-wallet-connect").innerText(), "Connect wallet");
  await input.fill(developer);
  await refresh(page, "Signer draft retained");
  assert.equal(await input.inputValue(), developer);
  const add = "#form-addsigner button";
  const threshold = page.locator("#signers-required");
  await threshold.selectOption("2");
  assert.equal(await page.locator("#signers-apply").isVisible(), false);
  await choose(add, false, async () => {
    assert.match(await page.locator(".signer-confirm").innerText(), /2 of 2 signatures/);
  });
  assert.deepEqual(signers, []);
  await threshold.selectOption("1");
  await choose(add, false, async () => {
    const warning = await page.locator(".notification .signer-confirm").innerText();
    assert.match(warning, /independently.*including EVX code/);
    assert.match(warning, /Only the owner can add or remove addresses/);
    assert(warning.includes(address) && warning.includes(developer));
  });
  assert.deepEqual(signers, []);
  assert.deepEqual(await accept(add, "siteSignerChange"), {action: "add", signer: developer, revision: "1"});
  assert.equal(await input.inputValue(), "");
  assert.equal(await page.locator("#signers-list code").textContent(), developer);
  assert.equal(await threshold.inputValue(), "1");
  assert.equal(await threshold.locator("option").count(), 2);
  await threshold.selectOption("2");
  const start = commands.length;
  await choose("#signers-apply", true, async () => {
    assert.match(await page.locator(".signer-confirm").innerText(), /2 of 2 signatures/);
  });
  assert.deepEqual(commands.slice(start).filter(c => c.cmd === "siteSignerChange").map(c => c.params),
    [{action: "threshold", required: 2, revision: "2"}]);
  assert.equal(await page.locator("#signers-progress").innerText(), "1 of 2 signed");
  assert.equal(await page.locator("#signer-owner-sign").isVisible(), false);
  assert.equal(await page.locator("#signers-publish").isVisible(), false);
  const bundle = await page.locator("#signers-bundle").inputValue();
  await page.locator("#signers-clear").click();
  await ready();
  await page.locator("#signers-transfer summary").click();
  await page.locator("#signers-import").fill(bundle);
  await page.locator("#signers-load").click();
  await ready();
  assert.equal(await page.locator("#signers-progress").innerText(), "1 of 2 signed");
  assert.equal(commands.slice(start).some(c => c.cmd === "sitePublish"), false);
  await page.locator("#signers-clear").click();
  await ready();
  assert.deepEqual(await accept(".signer-remove", "siteSignerChange"), {action: "remove", signer: developer, revision: "2"});
  assert.equal(await page.locator("#signer-local-sign").isVisible(), false);
  await input.fill(walletSigner);
  revision++;
  await choose(add);
  assert.match(await page.locator("#signers-status").innerText(), /Refresh/);
  assert.deepEqual(signers, []);
  await page.locator("#signers-refresh").click();
  await ready();
  publishFailure = true;
  await accept(add, "siteSignerChange");
  assert.match(await page.locator("#signers-status").innerText(), /No peers/);
  publishFailure = false;
  const retry = await command(page, "sitePublish", () => page.locator("#signers-publish").click());
  await ready();
  assert.deepEqual(retry.params, {inner_path: "content.json", sign: false, publish_status: true});
  assert.equal(await page.locator("#signers-publish").innerText(), "Publish again");
  await page.locator("#xite-signers").screenshot({path: path.join(output, "manage-signers.png")});
  await page.close();

  info.privatekey = false;
  info.content.evx = {version: 1, programs: {}, jobs: {}};
  signers.push(developer);
  page = await newPage();
  await tab(page, "manage");
  await page.locator("#signer-local-sign").waitFor();
  assert.equal(await page.locator("#form-addsigner").isVisible(), false);
  assert.equal(await page.locator(".signer-remove").count(), 0);
  assert.equal(await page.locator("#checkbox-owned").isChecked(), false);
  assert.deepEqual(await accept("#signer-local-sign", "siteSignerSign"), {identity: developer, revision: "5"});
  assert.equal(await page.locator("#signer-local-sign").innerText(), "Sign and publish");
  assert.equal(await page.locator("#signer-wallet button:visible").count(), 1);
  const connect = "#signer-wallet-connect", sign = "#signer-wallet-sign";
  await page.locator(connect).click();
  await ready();
  assert.match(await page.locator("#signers-status").innerText(), /Epix Wallet/);
  await page.evaluate(({account, walletSigner, signature}) => {
    const bytes = hex => Uint8Array.from(hex.slice(2).match(/../g), h => parseInt(h, 16));
    window.signatures = [];
    window.selected = account;
    window.bech32 = walletSigner;
    window.keplr = {
      async enable(chain) {window.chain = chain;},
      async getKey(chain) {
        if (chain !== window.chain) throw new Error("Unexpected chain");
        return {address: bytes(window.selected), bech32Address: window.bech32};
      },
      async signEthereum(chain, signer, data, mode) {
        window.signatures.push({chain, signer, message: new TextDecoder().decode(data), mode});
        return bytes(signature);
      },
      get bitcoin() {throw new Error("Unexpected wallet API");},
      ethereum: {isMetaMask: true, isKeplr: true, request() {throw new Error("Wrong provider");}}
    };
    window.ethereum = {async request() {throw new Error("Epix Wallet should open first");}};
  }, {account, walletSigner, signature});
  const lookup = await command(page, "siteSignerAddress", () => page.locator(connect).click());
  assert.deepEqual(lookup.params, {account});
  await ready();
  assert.equal(await page.locator("#signer-wallet-address").innerText(), walletSigner);
  await choose(sign, false);
  wrongDomain = true;
  await choose(sign);
  assert.match(await page.locator("#signers-status").innerText(), /prepared message/);
  assert.deepEqual(await page.evaluate(() => signatures), []);
  wrongDomain = false;
  assert.deepEqual(await accept(sign, "siteSignerComplete"), {account, modified: 17, revision: "6", signature});
  assert.deepEqual(await page.evaluate(() => signatures), [{
    chain: "epix_1916-1", signer: walletSigner, message: payload, mode: "message"
  }]);
  await page.evaluate(() => {window.selected = "0x" + "bc".repeat(20);});
  await choose(sign);
  assert.match(await page.locator("#signers-status").innerText(), /account changed/);
  assert.equal(await page.evaluate(() => signatures.length), 1);
  await page.evaluate(() => {window.bech32 = "invalid"; window.ethereum = window.keplr.ethereum;});
  await page.locator(connect).click();
  await ready();
  assert.match(await page.locator("#signers-status").innerText(), /does not match/);
  assert.equal(await page.locator(sign).isVisible(), false);

  await page.evaluate(({account, signature}) => {
    delete window.keplr;
    delete window.ethereum;
    window.selected = account;
    window.signatures = [];
    const provider = {async request({method, params}) {
      if (["eth_requestAccounts", "eth_accounts"].includes(method)) return [window.selected];
      if (method !== "personal_sign") throw new Error("Unexpected method");
      if (window.rejectSign) throw new Error("User rejected the request");
      window.signatures.push(params);
      if (window.switchAccount) window.selected = "0x" + "ff".repeat(20);
      return signature;
    }};
    window.addEventListener("eip6963:requestProvider", () => {
      const detail = {info: {uuid: "fixture", name: "MetaMask", rdns: "io.metamask"}, provider};
      window.dispatchEvent(new CustomEvent("eip6963:announceProvider", {detail}));
    });
  }, {account, signature});
  await page.locator(connect).click();
  await ready();
  assert.equal(await page.locator("#signer-wallet-name").innerText(), "MetaMask");
  assert.equal(await page.locator("#signer-wallet-address").innerText(), walletSigner);
  await page.evaluate(() => {window.rejectSign = true;});
  await choose(sign);
  assert.match(await page.locator("#signers-status").innerText(), /rejected/);
  assert.equal(revision, 7);
  await page.evaluate(() => {window.rejectSign = false;});
  assert.deepEqual(await accept(sign, "siteSignerComplete"), {account, modified: 17, revision: "7", signature});
  assert.deepEqual(await page.evaluate(() => signatures), [["0x" + Buffer.from(payload).toString("hex"), account]]);
  await page.evaluate(() => {window.switchAccount = true;});
  await choose(sign);
  assert.match(await page.locator("#signers-status").innerText(), /account changed/);
  assert.equal(revision, 8);

  // A second, legacy provider should appear alongside the announced wallet.
  await page.evaluate(account => {
    window.ethereum = {isRabby: true, request: async ({method}) => {
      if (method !== "eth_requestAccounts") throw new Error("Unexpected request");
      window.rabbyRequests++;
      return [account];
    }};
    window.rabbyRequests = 0;
  }, account);
  assert.equal(await page.locator(connect).innerText(), "Change wallet");
  await choose(connect, false);
  assert.equal(await page.evaluate(() => window.rabbyRequests), 0);
  assert.equal(await page.locator("#signer-wallet-name").innerText(), "MetaMask");
  await page.locator(connect).click();
  const rabby = page.locator(".notification .button-confirm", {hasText: "Rabby"});
  await rabby.waitFor();
  await page.waitForTimeout(550);
  await rabby.click();
  await ready();
  assert.equal(await page.evaluate(() => window.rabbyRequests), 1);
  assert.equal(await page.locator("#signer-wallet-name").innerText(), "Rabby");
  info.legacy = true;
  await page.locator("#signers-refresh").click();
  await ready();
  assert.match(await page.locator("#signers-policy").innerText(), /re-add/);
  assert.equal(await page.locator(sign).isVisible(), false);
  info.legacy = false;
  signers = [];
  await page.locator("#signers-refresh").click();
  await ready();
  assert.equal(await page.locator("#signer-local-sign").isVisible(), false);
  assert.equal(await page.locator(sign).isVisible(), false);
  assert.equal(await page.locator("#signer-local-address").innerText(), developer);
  await page.close();
  reset();
}

(async () => {
  let browser;
  const results = {provenance, cases: [], errors};
  try {
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    browser = await chromium.launch({headless: true});
    const url = `http://127.0.0.1:${server.address().port}/${address}/`;
    async function newPage(options = {}) {
      const page = await browser.newPage({viewport: {width: 1280, height: 900}, ...options});
      page.setDefaultTimeout(5000);
      page.on("pageerror", error => errors.push(error.message));
      await page.goto(url); await open(page); return page;
    }
    await testDirectoryPublishing(newPage);
    results.cases.push("native directory grants, delegated publishing, retry, revocation and owner signing");
    await testXiteSigners(newPage);
    results.cases.push("delegated addresses, stale revisions, direct EVX publishing, wallet confirmation and revocation");
    await testHybridSigning(newPage);
    await testNativeSigning(newPage);
    results.cases.push("mobile hybrid enrollment and read-only status on both native publishing panels");
    const page = await newPage();
    assert.equal(await page.locator(".sidebar-donation, .sidebar-donation-note").count(), 0);
    assert.equal(await page.locator('.sidebar a[href="https://fixture.example/support"], .sidebar a[href^="bitcoin:"], .sidebar a[href^="monero:"], .sidebar a[href^="web+cardano:"]').count(), 0,
      "Donation metadata never adds a sidebar section or link");
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
    await waitFor(page, () => sidebar.globe && sidebar.globe.points && document.querySelector(".globe canvas"));
    assert.equal(await page.locator("#sidebar-peer-map-toggle").getAttribute("aria-expanded"), "true");
    await command(page, "userSetGlobalSettings", () => page.locator("#sidebar-peer-map-toggle").click());
    assert.equal(globalSettings.sidebar_peer_map_open, false);
    assert.equal(await page.locator("#sidebar-peer-map-panel").isVisible(), false);
    await refresh(page, "Map refresh");
    assert.equal(await page.locator("#sidebar-peer-map-toggle").getAttribute("aria-expanded"), "false");
    await page.reload(); await open(page);
    assert.equal(await page.locator("#sidebar-peer-map-toggle").getAttribute("aria-expanded"), "false");
    await command(page, "userSetGlobalSettings", () => page.locator("#sidebar-peer-map-toggle").press("Enter"));
    await waitFor(page, () => sidebar.globe && sidebar.globe.points && document.querySelector(".globe canvas"));
    assert.equal(await page.locator("#sidebar-peer-map-panel").isVisible(), true);
    await watchGlobe(page);
    await globeInteraction(page);
    const lightPalette = await setGlobeTheme(page, "light");
    const lightMap = await page.locator(".globe canvas").screenshot();
    await page.evaluate(() => {window.themeGlobeCanvas = sidebar.globe.renderer.domElement;});
    const darkPalette = await setGlobeTheme(page, "dark", lightPalette);
    const darkMap = await page.locator(".globe canvas").screenshot();
    assert.notDeepEqual(darkMap, lightMap, "The actual WebGL image changes with the theme");
    assert.equal(await page.evaluate(() => sidebar.globe.renderer.domElement === window.themeGlobeCanvas), true, "Theme changes preserve the globe instance");
    assert.deepEqual(await setGlobeTheme(page, "light", darkPalette), lightPalette);
    await page.emulateMedia({colorScheme: "dark"});
    assert.deepEqual(await setGlobeTheme(page, "system", lightPalette), darkPalette);
    await page.emulateMedia({colorScheme: "light"});
    await waitForGlobePalette(page, lightPalette);
    results.cases.push("map default, fixture preference reload, reopen, production WebGL, drag/wheel/keyboard, and live light/dark/system themes");

    info.sidebar_language = "de";
    await refresh(page, "Untranslated xite title");
    assert.equal(await page.locator("#sidebar-tab-overview").textContent(), "Übersicht");
    assert.equal(await page.locator("#sidebar-tab-files").textContent(), "Dateien");
    assert.equal(await page.locator("#sidebar-tab-manage").textContent(), "Verwalten");
    assert.equal(await page.locator(".sidebar-peer-map-state").textContent(), "Ausblenden");
    await command(page, "userSetGlobalSettings", () => page.locator("#sidebar-peer-map-toggle").click());
    assert.equal(await page.locator(".sidebar-peer-map-state").textContent(), "Anzeigen");
    await command(page, "userSetGlobalSettings", () => page.locator("#sidebar-peer-map-toggle").click());
    info.sidebar_language = "en";
    await refresh(page, "English restored");
    results.cases.push("interface locale updates tabs and map state without translating xite titles");

    const peerLimit = page.locator("#input-peer-limit");
    assert.equal(await page.locator('label[for="input-peer-limit"]').textContent(), "Maximum outbound peers per network");
    const peerHelp = page.locator("#peer-limit-help");
    assert.match(await peerHelp.textContent(), /Tor and I2P count separately\. IP via Tor counts toward Tor\./);
    assert.match(await peerHelp.textContent(), /Leave blank to use the default \(8\)\.$/);
    assert.equal(await page.locator(".sidebar-peer-total b").textContent(), "2");
    assert.equal(await page.locator(".sidebar").getByText(/^(Known|Connectable|Total peers)$/).count(), 0);
    const networkRows = () => page.locator(".sidebar-peer-networks tr")
      .evaluateAll(rows => rows.map(row => Array.from(row.cells, cell => cell.textContent)));
    assert.deepEqual(await networkRows(), [
      ["Network", "Connected"], ["Tor (Onion)", "1"],
      ["I2P", "1"], ["Local", "0"],
    ]);
    info.sidebar_details.connected_by_network = {total: 1, onion: 0, i2p: 0, local: 0, ip: 1, rns: 1};
    await refresh(page, "Network connections changed");
    assert.equal(await page.locator(".sidebar-peer-total b").textContent(), "1");
    assert.deepEqual((await networkRows()).slice(1), [
      ["Tor (Onion)", "0"], ["I2P", "0"], ["Local", "0"],
      ["IP", "1"], ["RNS", "1"],
    ]);
    results.cases.push("only connected Xite hosts by network, including idle I2P and active IP and RNS");
    assert.equal(await peerLimit.inputValue(), "");
    assert.equal(await peerLimit.getAttribute("placeholder"), "8");
    for (const invalid of ["0", "1.25", "129"]) {
      await peerLimit.fill(invalid);
      assert.equal(await peerLimit.evaluate(el => el.checkValidity()), false);
    }
    await peerLimit.fill("16");
    await refresh(page, "Peer limit draft retained");
    assert.equal(await peerLimit.inputValue(), "16");
    const override = await command(page, "siteSetPeerLimit", () => peerLimit.press("Enter"));
    assert.deepEqual(override.params, {peer_limit: 16});
    await refresh(page, "Saved override");
    assert.equal(await peerLimit.inputValue(), "16");
    await peerLimit.fill("");
    const inherit = await command(page, "siteSetPeerLimit", () => page.locator("#button-peer-limit").click());
    assert.deepEqual(inherit.params, {peer_limit: null});
    info.default_peer_limit = 10;
    await refresh(page, "Default peer limit changed");
    assert.equal(await peerLimit.inputValue(), "");
    assert.equal(await peerLimit.getAttribute("placeholder"), "10");
    assert.match(await peerHelp.textContent(), /default \(10\)\.$/);
    results.cases.push("per-network limit for a Xite, numeric validation, draft retention and inheritance");

    await page.locator("#peer-endpoint").fill("  192.0.2.10:42424  ");
    const added = await command(page, "peerAdd", () => page.locator("#peer-endpoint").press("Enter"));
    assert.deepEqual(added.params, {peer: "192.0.2.10:42424", site_address: address});
    await waitFor(page, () => document.querySelector("#peer-endpoint").value === "");
    peerFailure = true; await page.locator("#peer-endpoint").fill("bad-peer");
    await command(page, "peerAdd", () => page.locator("#form-addpeer [type=submit]").click());
    assert.equal(await page.locator("#peer-endpoint").inputValue(), "bad-peer"); peerFailure = false;
    await waitFor(page, () => document.querySelector("#peer-add-status").textContent.includes("Invalid <peer> endpoint"));
    await refresh(page, "Peer error retained");
    assert.ok((await page.locator("#peer-add-status").textContent()).includes("Invalid <peer> endpoint"));
    await command(page, "certXid", () => page.locator("#button-identity").click());
    await command(page, "certSet", () => page.locator("#button-cert-disconnect").click());
    await page.locator("#link-copypeers").click();
    const copiedPeers = await page.evaluate(() => navigator.clipboard.readText());
    assert.ok(copiedPeers.includes(address) && copiedPeers.includes("epixnet_peers="), "Copy uses the supplied peer share URL");
    for (const [id, name] of [["button-update", "siteUpdate"], ["button-pause", "sitePause"],
      ["button-resume", "siteResume"], ["button-favourite", "siteFavourite"], ["button-unfavourite", "siteUnfavourite"]]) {
      if (name === "siteUpdate") holdUpdateCompletion = true;
      const request = await command(page, name, () => page.locator("#" + id).click());
      if (name === "siteUpdate") {
        assert.equal(request.params.address, address);
        assert.equal(typeof request.params.update_request_id, "string");
        publishUpdate("unrelated-update");
        await waitFor(page, () => sidebar.wrapper.xite_info.update_request_id === "unrelated-update");
        assert.equal(await page.evaluate(() => sidebar.update_requested), true,
          "An unrelated update event cannot complete this action");
        assert.equal(await page.locator(".notification").filter({hasText: "Xite is already up to date."}).count(), 0);
        publishUpdate(request.params.update_request_id);
        await waitFor(page, () => !sidebar.update_requested && !document.querySelector("#button-update").classList.contains("loading"));
        holdUpdateCompletion = false;
      }
    }
    results.cases.push("peer submission and failure retention, identity, update, serving and favorite actions");

    await tab(page, "files");
    await page.locator("#sidebar-panel-files .sidebar-details summary").click();
    assert.ok(await page.locator(".sidebar-storage-types").isVisible());
    await refresh(page, "Storage details refresh");
    assert.equal(await page.locator("#sidebar-panel-files .sidebar-details").evaluate(details => details.open), true,
      "Live refresh keeps an opened storage breakdown open");
    assert.ok((await page.locator("#sidebar-panel-files").textContent()).includes("Available disk space"));
    await noOverflow(page);
    const selected = ["first/manual.pdf", "second/Jo's <guide> & tools/manual.pdf"];
    info.sidebar_details.pending_downloads = selected;
    await refresh(page, "Pending downloads");
    const rows = page.locator(".sidebar-downloads .sidebar-detail-path");
    assert.deepEqual(await rows.allTextContents(), selected);
    const cancel = await command(page, "sidebarCancelOptionalDownload", () => page.locator(".cancel-download").last().click());
    assert.deepEqual(cancel.params, {inner_path: selected[1]});
    await waitFor(page, () => document.querySelectorAll(".cancel-download").length === 1);
    assert.deepEqual(await rows.allTextContents(), [selected[0]]);
    assert.equal(info.settings.autodownloadoptional, false);
    info.sidebar_details.pending_downloads = [];
    await refresh(page, "Last selected download finished");
    assert.equal(await page.locator(".sidebar-downloads").count(), 0);
    results.cases.push("individual downloads show exact paths and cancel only the selected file");
    await page.locator("#input-xitelimit").fill("250");
    const limit = await command(page, "siteSetLimit", () => page.locator("#button-xitelimit").click());
    assert.equal(Array.isArray(limit.params) ? limit.params[0] : limit.params, "250");
    heldCommand = "siteSetLimit";
    await page.locator("#input-xitelimit").fill("275");
    await command(page, "siteSetLimit", () => page.locator("#button-xitelimit").click());
    await page.locator("#input-xitelimit").fill("450");
    await command(page, "sidebarGetHtmlTag", async () => releaseReplies());
    await refresh(page, "Late storage save response");
    assert.equal(await page.locator("#input-xitelimit").inputValue(), "450", "A completed save cannot clear a newer limit draft");
    await command(page, "siteSetDownloadoptional", () => page.locator("#checkbox-downloadoptional").uncheck());
    await command(page, "siteSetAutodownloadoptional", () => page.locator("#checkbox-autodownloadoptional").check());
    await waitFor(page, () => document.querySelector("#checkbox-downloadoptional").checked);
    await page.locator("#input-autodownload_bigfile_size_limit").fill("25");
    const bigLimit = await command(page, "siteSetAutodownloadBigfileLimit", () => page.locator("#button-autodownload_bigfile_size_limit").click());
    assert.equal(Number(bigLimit.params.limit), 25);
    await command(page, "siteDownloadOptionalPrevious", () => page.locator("#button-autodownload_previous").click());
    await page.locator("#optional-files-toggle").click();
    await page.locator("#optional-file-list").waitFor({state: "visible"});
    assert.equal(await page.locator("#browse-files").getAttribute("href"), "/list/" + address);
    assert.equal(await page.locator("#sidebar-panel-files #link-directory").isVisible(), true);
    await command(page, "serverShowdirectory", () => page.locator("#link-directory").click());
    const downloadEvent = page.waitForEvent("download"); await page.locator("#link-zip").click();
    assert.equal((await downloadEvent).suggestedFilename(), "xite.zip");
    info.settings.size_optional = 0; info.optional_progress = null;
    await refresh(page, "No optional files"); assert.equal(await page.locator("#checkbox-downloadoptional").count(), 0);
    info.settings.size_optional = 32 * 1024 * 1024;
    await refresh(page, "Optional files restored"); assert.equal(await page.locator("#checkbox-downloadoptional").count(), 1);
    results.cases.push("files, storage limit, conditional optional files, dependency, progress and ZIP");

    await tab(page, "manage");
    for (const [id, name] of [["button-dbreload", "dbReload"], ["button-dbrebuild", "dbRebuild"]]) {
      await command(page, name, () => page.locator("#" + id).click());
    }
    await command(page, "siteRecoverPrivatekey", () => page.locator("#checkbox-owned").check());
    await page.locator("#privatekey-forget").waitFor({state: "visible"});
    await page.locator("#settings-title").fill("Edited title");
    await page.locator("#settings-description").fill("Edited description");
    await page.locator("#settings-xid-name").fill("edited.epix");
    await waitFor(page, () => sidebar.wrapper.xite_info.privatekey === true);
    const written = await command(page, "fileWrite", () => page.locator("#button-settings").click());
    const saved = JSON.parse(Buffer.from(written.params[1], "base64").toString());
    assert.equal(saved.title, "Edited title"); assert.equal(saved.description, "Edited description"); assert.equal(saved.domain, "edited.epix");
    assert.equal(saved.donate, "https://fixture.example/support", "Metadata edits preserve stored donation fields without displaying them");
    assert.equal(saved["donate-btc"], "bc1qexampleaddress123");
    await waitFor(page, () => !sidebar.pending_actions["#button-settings"]);
    heldCommand = "fileWrite";
    await page.locator("#settings-title").fill("Submitted title");
    await command(page, "fileWrite", () => page.locator("#button-settings").click());
    await page.locator("#settings-title").fill("Newer title draft");
    await command(page, "sidebarGetHtmlTag", async () => releaseReplies());
    await refresh(page, "Late settings save response");
    assert.equal(await page.locator("#settings-title").inputValue(), "Newer title draft", "A completed save cannot clear newer metadata edits");
    await waitFor(page, () => !sidebar.pending_actions["#button-settings"]);
    await page.evaluate(() => {
      window.metadataNotices = [];
      const add = sidebar.wrapper.notifications.add;
      sidebar.wrapper.notifications.add = function(id, type, body) {
        if (id === "file-write") window.metadataNotices.push({type, body});
        return add.apply(this, arguments);
      };
    });
    heldCommand = "siteSign";
    await page.locator("#settings-title").fill("Awaiting signature");
    const signRequest = await command(page, "siteSign", () => page.locator("#button-settings").click());
    assert.equal(signRequest.params.inner_path, "content.json");
    assert.equal(signRequest.params.privatekey, "stored");
    assert.equal(await page.evaluate(() => window.metadataNotices.some(item => item.body.includes("saved and signed"))), false,
      "Saving bytes alone cannot report signing success");
    await page.locator("#settings-title").fill("Draft changed while signing");
    await command(page, "sidebarGetHtmlTag", async () => releaseReplies());
    await waitFor(page, () => window.metadataNotices.some(item => item.type === "done" && item.body.includes("saved and signed")));
    await refresh(page, "Late signature result");
    assert.equal(await page.locator("#settings-title").inputValue(), "Draft changed while signing");
    signFailure = true; heldCommand = "siteSign";
    await page.evaluate(() => {window.metadataNotices = [];});
    await page.locator("#settings-title").fill("Unsigned saved metadata");
    await command(page, "siteSign", () => page.locator("#button-settings").click());
    await page.locator("#settings-title").fill("Newer draft after failed signature");
    releaseReplies();
    await waitFor(page, () => window.metadataNotices.some(item => item.type === "error" && item.body.includes("Settings saved, but signing failed")));
    assert.equal(await page.evaluate(() => window.metadataNotices.some(item => item.type === "done")), false);
    await refresh(page, "Signing failure refresh");
    assert.equal(await page.locator("#settings-title").inputValue(), "Newer draft after failed signature");
    signFailure = false;
    await page.locator('.contents-content[data-content-path="data/users/content.json"]').click();
    assert.equal(await page.locator("#input-contents").inputValue(), "data/users/content.json");
    assert.equal(await page.locator('.contents-content[data-content-path="data/users/content.json"]').getAttribute("aria-pressed"), "true");
    const published = await command(page, "sitePublish", () => page.locator("#button-sign-publish").click());
    assert.equal(published.params.inner_path, "data/users/content.json"); assert.equal(published.params.sign, true);
    assert.equal(published.params.publish_status, true);
    await clearTimedNotifications(page);
    await page.locator("#menu-sign-publish").click();
    await page.locator(".menu.visible .menu-item").filter({hasText: /^Sign$/}).evaluate(item => {item.focus(); window.focusedPublishItem = item;});
    await refresh(page, "Live publishing refresh");
    assert.equal(await page.evaluate(() => document.activeElement === window.focusedPublishItem && window.focusedPublishItem.isConnected), true,
      "Live updates preserve the focused publishing menu item");
    const signed = await command(page, "siteSign", () => page.locator(".menu.visible .menu-item").filter({hasText: /^Sign$/}).click());
    assert.equal(signed.params.inner_path, "data/users/content.json");
    await clearTimedNotifications(page);
    await page.locator("#menu-sign-publish").click();
    const publishOnly = await command(page, "sitePublish", () => page.locator(".menu.visible .menu-item").filter({hasText: /^Publish$/}).click());
    assert.equal(publishOnly.params.sign, false);
    assert.equal(publishOnly.params.publish_status, true);
    results.cases.push("maintenance, ownership recovery, metadata, manifest choice, sign and publish variants");

    await page.locator("#settings-title").fill("Unsaved title draft");
    await page.locator("#input-contents").fill("custom/content.json");
    await page.locator("#input-contents").evaluate(input => {input.focus(); input.setSelectionRange(2, 9);});
    await refresh(page, "Live server title");
    assert.equal(await page.locator("#sidebar-tab-manage").getAttribute("aria-selected"), "true");
    assert.equal(await page.locator("#settings-title").inputValue(), "Unsaved title draft");
    assert.equal(await page.locator("#input-contents").inputValue(), "custom/content.json");
    assert.deepEqual(await page.locator("#input-contents").evaluate(input => [document.activeElement === input, input.selectionStart, input.selectionEnd]), [true, 2, 9]);
    assert.equal(await page.locator('.contents-content[aria-pressed="true"]').count(), 0);
    await page.locator('.contents-content[data-content-path="content.json"]').click();
    await refresh(page, "Root manifest retained");
    assert.equal(await page.locator('.contents-content[data-content-path="content.json"]').getAttribute("aria-pressed"), "true");
    await tab(page, "files"); await page.locator("#input-xitelimit").fill("400");
    await refresh(page, "Storage draft retained"); assert.equal(await page.locator("#input-xitelimit").inputValue(), "400");
    await tab(page, "overview"); await page.locator("#peer-endpoint").fill("rns:unfinished");
    await refresh(page, "Peer draft retained"); assert.equal(await page.locator("#peer-endpoint").inputValue(), "rns:unfinished");
    results.cases.push("active tab, drafts, focus, text selection and manifest selection survive live refresh");
    results.cases.push("delayed saves retain newer edits, peer error survives refresh and publishing menu focus remains intact");
    await page.screenshot({path: path.join(output, "desktop.png")});
    await tab(page, "files");
    await Promise.all([page.waitForURL("**/list/" + address), page.locator("#browse-files").click()]);
    assert.ok(requests.includes("/list/" + address), "Browse files uses the current xite route");
    await page.close();

    reset();
    const cleanDesktop = await newPage();
    await watchGlobe(cleanDesktop);
    for (const theme of ["light", "dark"]) {
      await setGlobeTheme(cleanDesktop, theme);
      await cleanDesktop.screenshot({path: path.join(output, `desktop-globe-${theme}.png`)});
    }
    await cleanDesktop.close();
    for (const setup of [{width: 320, scale: 1}, {width: 390, scale: 1}, {width: 390, scale: 0.5}]) {
      scale = setup.scale;
      info.sidebar_details.pending_downloads = ["downloads/" + "long-".repeat(20) + "archive.zip"];
      const mobile = await newPage({viewport: {width: setup.width, height: 844}, isMobile: true, hasTouch: true});
      const networks = mobile.locator(".sidebar-peer-networks");
      await networks.screenshot({path: path.join(output, `peer-networks-${setup.width}-scale-${scale}.png`)});
      assert.equal(await networks.getByRole("row", {name: "I2P 1", exact: true}).count(), 1);
      await mobile.locator("#input-peer-limit").fill("12");
      const saved = await command(mobile, "siteSetPeerLimit", () => mobile.locator("#button-peer-limit").tap());
      assert.deepEqual(saved.params, {peer_limit: 12});
      for (const name of ["overview", "files", "manage"]) {await tab(mobile, name); await noOverflow(mobile);}
      await tab(mobile, "files");
      await command(mobile, "sidebarCancelOptionalDownload", () => mobile.locator(".cancel-download").tap());
      await mobile.locator(".sidebar-downloads").waitFor({state: "detached"});
      await tab(mobile, "manage");
      await mobile.screenshot({path: path.join(output, `mobile-${setup.width}-scale-${scale}.png`)});
      if (setup.width === 390 && scale === 1) {
        await tab(mobile, "overview");
        await watchGlobe(mobile);
        for (const theme of ["light", "dark"]) {
          await setGlobeTheme(mobile, theme);
          await mobile.screenshot({path: path.join(output, `mobile-globe-${theme}.png`)});
        }
      }
      await mobile.close();
    }
    results.cases.push("320px, 390px and reduced author viewport scale fit every tab");
    scale = 1;
    for (const mode of ["delete", "blacklist", "saved-key"]) {
      reset(); info.privatekey = mode === "saved-key";
      const deleting = await newPage(); await tab(deleting, "manage"); await deleting.locator("#button-delete").click();
      if (mode === "saved-key") {
        assert.ok(await deleting.locator(".notification").filter({hasText: "saved private key"}).isVisible());
        assert.equal(await deleting.locator(".button-confirm").filter({hasText: "Blacklist"}).count(), 0);
        await command(deleting, "siteDelete", () => deleting.getByText("Forget private key and delete xite", {exact: true}).click());
      } else if (mode === "blacklist") {
        await deleting.getByText("Blacklist", {exact: true}).click();
        await deleting.locator('.notification input[placeholder="Reason"]').fill("Fixture reason");
        const blocked = await command(deleting, "siteblockAdd", () => deleting.locator('.notification:has(input[placeholder="Reason"]) .button').click());
        assert.deepEqual(blocked.params, [address, "Fixture reason"]);
      } else await command(deleting, "siteDelete", () => deleting.getByText("Delete this xite", {exact: true}).click());
      await deleting.close();
    }
    results.cases.push("ordinary delete, blacklist reason and saved signing key warning");
    assert.deepEqual(errors, [], "No production browser errors");
    console.log(JSON.stringify(results, null, 2));
  } catch (error) {
    results.failure = error.stack;
    results.recentCommands = commands.slice(-20);
    results.fixtureSettings = info.settings;
    results.browserState = [];
    let index = 0;
    for (const context of browser?.contexts() || []) for (const page of context.pages()) {
      results.browserState.push(await page.evaluate(() => ({
        settings: window.sidebar?.wrapper.xite_info?.settings,
        checkboxes: [...document.querySelectorAll(".sidebar input[type=checkbox]")].map(input =>
          ({id: input.id, checked: input.checked, attribute: input.getAttribute("checked"), disabled: input.disabled})),
      })).catch(() => null));
      await page.screenshot({path: path.join(output, `failure-${index++}.png`)}).catch(() => {});
    }
    throw error;
  } finally {
    fs.writeFileSync(path.join(output, "results.json"), JSON.stringify(results, null, 2));
    console.log("Sidebar properties artifacts: " + output);
    if (browser) await browser.close();
    for (const client of clients) client.terminate();
    await new Promise(resolve => wss.close(resolve)); await new Promise(resolve => server.close(resolve));
  }
})().catch(error => {console.error(error); process.exitCode = 1;});
