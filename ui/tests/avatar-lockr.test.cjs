const assert = require("node:assert/strict");
const { test } = require("node:test");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");

const helper = readFileSync(join(__dirname, "../media/epix-avatar.js"), "utf8");
const lockr = "epix1da5w4e578naeam55ww0uz4mfm0qplh9khr0vdff4et43ag0rykaqaza802";
const alice = "epix://" + lockr + "/data/users/alice.epix/avatar.png?sha512=" + "b".repeat(64);
const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
const dataUrl = "data:image/png;base64," + png;
const flush = () => new Promise(setImmediate);

function image() {
  return {
    style: {}, errors: 0, isConnected: true,
    dispatchEvent(event) { assert.equal(event.type, "error"); this.errors++; },
    setAttribute(name, value) { this[name] = value; },
    removeAttribute(name) { delete this[name]; }
  };
}

function client() {
  const visible = new Map(), calls = [];
  class Observer {
    constructor(callback) { this.callback = callback; }
    observe(element) { this.element = element; visible.set(element, this.callback); }
    disconnect() { visible.delete(this.element); }
  }
  const page = {
    site_info: { auth_address: "first" },
    cmd(command, args, reply) { calls.push({ command, args, reply }); }
  };
  const window = { parent: {}, Page: page, IntersectionObserver: Observer };
  vm.runInNewContext(helper, { window, atob, URL, Event, setTimeout, clearTimeout });
  const show = element => visible.get(element)([{ isIntersecting: true }]);
  return { avatar: window.EpixAvatar, page, calls, show, visible };
}

test("only the designated Lockr, a canonical xID and an exact revision are eligible", async () => {
  const { avatar, calls, visible } = client();
  assert.equal(avatar.profileAddress, lockr);
  for (const label of ["a", "0-x", "a".repeat(64)]) {
    assert.ok(avatar.isProfilePicture(alice.replace("alice", label)));
  }
  for (const source of [
    alice.replace(lockr, "epix1other"), alice.replace("alice", "-a"), alice.replace("alice", "a-"),
    alice.replace("alice", "a".repeat(65)), alice.replace("alice", "Alice"), alice.replace("alice", "evil/../alice"),
    alice.replace("alice", "%61lice"), alice.replace(".epix/", ".other/"), alice.replace("png", "svg"),
    alice.slice(0, -1), alice + "#tracking", alice + "&extra=1", "  EPIX://photos.epix/avatar.png", "\x00 ep\nix://other"
  ]) {
    const slot = image();
    assert.equal(avatar.isProfilePicture(source), false);
    await avatar.bind(slot, source, 32);
    assert.equal(slot.src, undefined);
    assert.equal(slot.errors, 1);
  }
  assert.equal(calls.length, 0);
  assert.equal(visible.size, 0);
});

test("visible Lockr avatars share a single signed file read across sizes and never prompt", async () => {
  const { avatar, calls, show, visible } = client();
  const first = image(), second = image();
  const small = avatar.bind(first, alice, 18);
  const large = avatar.bind(second, alice, 80, { background: true });
  visible.get(first)([{ isIntersecting: false }]);
  await flush();
  assert.equal(calls.length, 0);
  show(first);
  show(second);
  await flush();
  assert.equal(visible.size, 0);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].command, "publicFileGet");
  assert.deepEqual({ ...calls[0].args }, { url: alice });
  calls[0].reply(png);
  await Promise.all([small, large]);
  assert.equal(first.src, dataUrl);
  assert.equal(second.style.backgroundImage, 'url("' + dataUrl + '")');
  assert.equal(await avatar.get(alice, 36), dataUrl);
  assert.equal(calls.length, 1);
});

test("rebinding, removal and an identity change cancel stale visibility and image replies", async () => {
  const { avatar, page, calls, show, visible } = client();
  const slot = image();
  const waiting = avatar.bind(slot, alice, 18);
  await avatar.bind(slot, "", 18);
  await waiting;
  assert.equal(visible.size, 0);
  const removed = avatar.bind(slot, alice, 18);
  slot.isConnected = false;
  show(slot);
  await removed;
  assert.equal(calls.length, 0);
  slot.isConnected = true;
  const pending = avatar.bind(slot, alice, 32);
  show(slot);
  await flush();
  page.site_info.auth_address = "next";
  calls[0].reply(png);
  await pending;
  assert.equal(slot.src, undefined);
  const retry = avatar.bind(slot, alice, 32);
  show(slot);
  await flush();
  assert.equal(calls.length, 2);
  calls[1].reply(null);
  await retry;
  assert.equal(slot.src, undefined);
  assert.equal(slot.errors, 1);
});

test("unsupported nodes, invalid data and excessive dimensions cannot become image URLs", async () => {
  const { avatar, page, show } = client();
  const wide = Buffer.from(png, "base64");
  wide.writeUInt32BE(65535, 16);
  for (const value of [null, {error: "offline"}, "https://example.org/raw", wide.toString("base64"),
    "not a picture", Buffer.alloc(256 * 1024 + 1).toString("base64")]) {
    page.cmd = () => Promise.resolve(value);
    const slot = image();
    const wait = avatar.bind(slot, alice, 40, { background: true });
    show(slot);
    await wait;
    assert.equal(slot["data-avatar-missing"], "");
    assert.equal(slot.style.backgroundImage, undefined);
  }
  page.cmd = () => Promise.reject(new Error("Unavailable"));
  assert.equal(await avatar.get(alice, 48), null);
  page.cmd = () => Promise.resolve(png);
  assert.equal(await avatar.get(alice, 48), dataUrl);
});

// Uses the same optional Chromium installation as fixbutton-hit-area.test.cjs.
const tools = process.env.EPIX_BROWSER_TEST_TOOLS || join(__dirname, "coverage-tools/node_modules");
let chromium;
try { ({ chromium } = require(join(tools, "playwright"))); }
catch (error) { if (error.code !== "MODULE_NOT_FOUND") throw error; }

test("Copy image address uses the verified Lockr URL inside a sandboxed Xite", {
  skip: !chromium && "Playwright is not installed"
}, async t => {
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(4000);
  await page.route("https://reader.test/", route => route.fulfill({
    contentType: "text/html",
    body: '<iframe sandbox="allow-scripts" srcdoc="<img width=44 height=44><a><span>Photo</span></a>"></iframe>'
  }));
  await page.goto("https://reader.test/");
  await page.context().grantPermissions(["clipboard-read"], { origin: page.url() });
  const frame = page.frames()[1];
  await frame.addScriptTag({ content: helper });
  const bob = alice.replace("alice", "bob").replace(/b{64}$/, "d".repeat(64));
  await frame.evaluate(async ({alice, bob, png}) => {
    window.Page = { cmd: () => Promise.resolve(png) };
    const link = document.querySelector("a");
    link.onmousedown = () => { window.openedAccount = true; };
    await EpixAvatar.bind(document.querySelector("img"), alice, 44);
    await EpixAvatar.bind(link, bob, 44, {background: true});
  }, {alice, bob, png});
  const image = frame.locator("img");
  const copy = frame.getByRole("button", {name: "Copy image address"});
  assert.equal(await image.getAttribute("src"), dataUrl);
  await image.click({button: "right"});
  await copy.click();
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), alice);
  await frame.locator("span").click({button: "right"});
  await copy.press("Enter");
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), bob);
  assert.equal(await frame.evaluate(() => !!window.openedAccount), false);

  await image.click({button: "right"});
  await page.keyboard.press("Escape");
  assert.equal(await copy.count(), 0);
  await image.click({button: "right"});
  await frame.evaluate(() => { Page.user_identity_generation = 2; });
  await copy.click();
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), bob);
  await frame.evaluate(() => { delete Page.user_identity_generation; });
  await image.click({button: "right"});
  await image.evaluate(el => EpixAvatar.bind(el, "local.png", 44));
  assert.equal(await copy.count(), 0);
  // Legacy pictures and Shift + right-click still get the browser menu.
  for (const [target, shiftKey] of [[image, false], [frame.locator("span"), true]]) {
    assert.ok(await target.evaluate((el, shiftKey) => el.dispatchEvent(
      new MouseEvent("contextmenu", {bubbles: true, cancelable: true, shiftKey})
    ), shiftKey));
  }
  await frame.evaluate(() => { document.execCommand = () => false; });
  await frame.locator("span").click({button: "right"});
  await copy.click();
  const address = frame.getByLabel("Lockr image address");
  assert.equal(await address.inputValue(), bob);
  assert.ok(await address.evaluate(el => el.selectionStart === 0 && el.selectionEnd === el.value.length));
  await frame.locator("body").click({position: {x: 1, y: 1}});
  assert.equal(await address.count(), 0);
});
