const assert = require("node:assert/strict");
const { test } = require("node:test");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");

const helper = readFileSync(join(__dirname, "../media/epix-avatar.js"), "utf8");
const lockr = "epix1da5w4e578naeam55ww0uz4mfm0qplh9khr0vdff4et43ag0rykaqaza802";
const alice = "epix://" + lockr + "/data/users/alice.epix/avatar.png?sha512=" + "b".repeat(64);
const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
const origin = "http://127.0.0.1:42231";
const imageUrl = origin + "/" + alice.slice("epix://".length);
const flush = () => new Promise(setImmediate);

function image() {
  return {
    style: {}, errors: 0, isConnected: true,
    dispatchEvent(event) { assert.equal(event.type, "error"); this.errors++; },
    setAttribute(name, value) { this[name] = value; },
    removeAttribute(name) { delete this[name]; }
  };
}

function client(wrapper = origin) {
  const visible = new Map(), calls = [];
  class Observer {
    constructor(callback) { this.callback = callback; }
    observe(element) { this.element = element; visible.set(element, this.callback); }
    disconnect() { visible.delete(this.element); }
  }
  const page = {
    site_info: { auth_address: "first" },
    cmd(command, args, reply) {
      if (command === "wrapperAvatarThumbnailVersion") return reply({version: 1, origin: wrapper});
      calls.push({ command, args, reply });
    }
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
  assert.deepEqual({ ...calls[0].args }, { url: alice, prepare_only: true });
  calls[0].reply(true);
  await Promise.all([small, large]);
  assert.equal(first.src, imageUrl);
  assert.equal(second.style.backgroundImage, 'url("' + imageUrl + '")');
  assert.equal(await avatar.get(alice, 36), imageUrl);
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
  calls[0].reply(true);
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

test("old nodes and untrusted responses cannot replace the verified URL", async () => {
  const { avatar, page, show } = client();
  for (const value of [null, false, {error: "offline"}, "https://example.org/raw", png]) {
    page.cmd = () => Promise.resolve(value);
    const slot = image();
    const wait = avatar.bind(slot, alice, 40);
    show(slot);
    await wait;
    assert.equal(slot.errors, 1);
    assert.equal(slot.src, undefined);
  }
  page.cmd = () => Promise.reject(new Error("Unavailable"));
  assert.equal(await avatar.get(alice, 48), null);
  for (const origin of ["file:///tmp", "https://reader.test/untrusted/path"]) {
    const other = client(origin);
    const read = other.avatar.get(alice, 48);
    other.calls[0].reply(true);
    assert.equal(await read, null);
  }
});

test("a host-mode Xite points directly to the Lockr host and retains the pin", async () => {
  const { avatar, calls } = client("https://talk.epix");
  const read = avatar.get(alice, 56);
  calls[0].reply(true);
  assert.equal(await read, alice.replace("epix://" + lockr, "https://" + lockr + ".epix"));
});

// Uses the same optional Chromium installation as fixbutton-hit-area.test.cjs.
const tools = process.env.EPIX_BROWSER_TEST_TOOLS || join(__dirname, "coverage-tools/node_modules");
let chromium;
try { ({ chromium } = require(join(tools, "playwright"))); }
catch (error) { if (error.code !== "MODULE_NOT_FOUND") throw error; }

test("a native image keeps its direct Lockr URL and browser context menu", {
  skip: !chromium && "Playwright is not installed"
}, async t => {
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  const requests = [];
  await page.route("**/*", route => {
    const request = route.request();
    if (request.url() === origin + "/") {
      return route.fulfill({contentType: "text/html",
        body: '<iframe sandbox="allow-scripts" srcdoc="<img width=44 height=44>"></iframe>'});
    }
    if (request.url() !== imageUrl) return route.abort();
    requests.push(request.headers());
    return route.fulfill({contentType: "image/png", body: Buffer.from(png, "base64")});
  });
  await page.goto(origin);
  const frame = page.frames()[1];
  await frame.addScriptTag({ content: helper });
  const result = await frame.evaluate(async ({alice, origin}) => {
    window.Page = {
      cmd(name, params) {
        if (name === "wrapperAvatarThumbnailVersion") return Promise.resolve({version: 1, origin});
        return Promise.resolve(name === "publicFileGet" && params.prepare_only && params.url === alice);
      }
    };
    const image = document.querySelector("img");
    await EpixAvatar.bind(image, alice, 44);
    await image.decode();
    const nativeMenu = image.dispatchEvent(new MouseEvent("contextmenu", {bubbles: true, cancelable: true}));
    return {url: image.currentSrc, nativeMenu, width: image.naturalWidth};
  }, {alice, origin});
  assert.deepEqual(result, {url: imageUrl, nativeMenu: true, width: 1});
  assert.equal(requests.length, 1);
  assert.equal(requests[0].referer, undefined);
});
