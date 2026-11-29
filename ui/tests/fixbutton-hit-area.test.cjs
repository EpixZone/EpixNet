// Run: node --test ui/tests/fixbutton-hit-area.test.cjs
// The wrapper's floating button takes taps only inside its visible circle.
// Its box used to run 16px below the logo on phones and swallow taps meant
// for the page under it (a xite's tab row right below its header).
// Needs Chromium through Playwright: EPIX_BROWSER_TEST_TOOLS=<node_modules>,
// or `npm ci --prefix ui/tests/coverage-tools`. Skipped when neither exists.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");

function loadChromium() {
  const tools = process.env.EPIX_BROWSER_TEST_TOOLS || path.join(__dirname, "coverage-tools/node_modules");
  for (const name of ["playwright", "playwright-core"]) {
    try {
      return require(path.join(tools, name)).chromium;
    } catch {}
  }
  return null;
}
const chromium = loadChromium();

const wrapper = fs.readFileSync(path.join(__dirname, "../wrapper.html"), "utf8");
const controls = wrapper.match(/<div id="wrapper-controls">[\s\S]*?<\/div>\s*<\/div>/);
const css = fs.readFileSync(path.join(__dirname, "../media/all.css"), "utf8");

test("only the visible circle of the floating button takes taps on a phone", {
  skip: !chromium && "Playwright is not installed",
}, async (t) => {
  assert.ok(controls, "wrapper.html still has the wrapper-controls block");
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage({
    viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2,
  });
  await page.setContent('<!doctype html><meta name="viewport" content="width=device-width, initial-scale=1">' +
    '<iframe id="inner-iframe" style="position:absolute;inset:0;width:100%;height:100%;border:0"></iframe>' +
    controls[0]);
  await page.addStyleTag({ content: css });
  const result = await page.evaluate(() => {
    const logo = document.querySelector(".fixbutton-bg").getBoundingClientRect();
    const box = document.querySelector(".fixbutton").getBoundingClientRect();
    const cx = logo.left + logo.width / 2, cy = logo.top + logo.height / 2, radius = logo.width / 2;
    const onButton = (x, y) => !!document.elementFromPoint(x, y)?.closest(".fixbutton");
    const missed = [], stray = [];
    for (let degrees = 0; degrees < 360; degrees += 10) {
      const angle = degrees * Math.PI / 180;
      const inside = [cx + (radius - 3) * Math.cos(angle), cy + (radius - 3) * Math.sin(angle)];
      const outside = [cx + (radius + 3) * Math.cos(angle), cy + (radius + 3) * Math.sin(angle)];
      if (!onButton(...inside)) missed.push(inside);
      if (onButton(...outside)) stray.push(outside);
    }
    // The strip under the logo that the old 40x60 box covered.
    for (let y = cy + radius + 3; y < box.top + 60; y += 2) {
      for (let x = box.left; x < box.right; x += 4) {
        if (onButton(x, y)) stray.push([x, y]);
      }
    }
    return { radius, centre: onButton(cx, cy), missed, stray };
  });
  assert.ok(result.radius > 20, "the logo is finger-sized");
  assert.ok(result.centre, "the centre of the logo is tappable");
  assert.deepEqual(result.missed, [], "points inside the logo must stay tappable");
  assert.deepEqual(result.stray, [], "points outside the logo must reach the page");
});

// A finger's tap is moved onto a nearby link by the browser (Chromium's
// touch adjustment), so taps up to about 10 px below the logo reached the
// button and opened the Dashboard, although the point under the finger was
// the page. The wrapper cancels a touch that starts outside the drawn circle.
test("a touch that starts outside the drawn circle never acts on the button", () => {
  const vm = require("node:vm");
  const source = fs.readFileSync(path.join(__dirname, "../media/all.js"), "utf8");
  const start = source.indexOf("/* ---- Fixbutton.coffee ---- */");
  const end = source.indexOf("/* ---- Infopanel.coffee ---- */", start);
  assert.ok(start >= 0 && end > start, "all.js still has the Fixbutton module");
  // The phone layout's logo: a 60 px circle.
  const logo = { getBoundingClientRect: () => ({ left: 388, top: 14, width: 60, height: 60 }) };
  const listeners = [];
  const button = {
    querySelector: (selector) => (selector === ".fixbutton-bg" ? logo : null),
    addEventListener: (type, listener, options) => listeners.push({ type, listener, options }),
  };
  const jquery = () => ({ on() { return this; }, stop() { return this; }, animate() { return this; } });
  const context = vm.createContext({
    $: jquery,
    document: { querySelector: (selector) => (selector === ".fixbutton" ? button : null) },
  });
  context.window = context;
  vm.runInContext(source.slice(start, end), context);
  new context.Fixbutton();
  assert.equal(listeners.length, 1, "one touch guard on the button");
  assert.equal(listeners[0].type, "touchstart");
  assert.equal(listeners[0].options.capture, true, "it runs before the button's own handlers");
  assert.equal(listeners[0].options.passive, false, "it can cancel the touch");
  // A touchstart: `touches` holds every finger on the screen (the oldest
  // first), `changedTouches` the fingers that just touched.
  const press = (resting, landing) => {
    const event = {
      currentTarget: button, touches: resting.concat(landing), changedTouches: landing,
      cancelled: false, stopped: false,
      preventDefault() { this.cancelled = true; },
      stopImmediatePropagation() { this.stopped = true; },
    };
    listeners[0].listener(event);
    return event;
  };
  const at = (x, y) => ({ clientX: x, clientY: y });
  const touch = (x, y) => press([], [at(x, y)]);
  const centre = [418, 44];
  for (const [label, x, y] of [
    ["the centre", ...centre], ["just inside the bottom", 418, 73], ["just inside the left", 389, 44],
    ["inside on a diagonal", 418 - 20, 44 + 20],
  ]) {
    const event = touch(x, y);
    assert.equal(event.cancelled || event.stopped, false, `a touch at ${label} reaches the button`);
  }
  for (const [label, x, y] of [
    ["4 px below", 418, 78], ["8 px below", 418, 82], ["11 px below", 418, 85],
    ["in the box corner, outside the circle", 391, 17], ["6 px left", 382, 44],
  ]) {
    const event = touch(x, y);
    assert.equal(event.cancelled && event.stopped, true, `a touch ${label} the logo is cancelled`);
  }
  // Only the finger that just touched counts, whatever else rests on the
  // screen: a thumb resting on the page does not cancel a tap in the middle
  // of the logo, and a finger resting on the logo does not let a near miss
  // below it through.
  const resting = at(200, 600), below = at(418, 80);
  let event = press([resting], [at(...centre)]);
  assert.equal(event.cancelled || event.stopped, false, "a tap on the logo while a thumb rests on the page reaches the button");
  event = press([at(...centre)], [below]);
  assert.equal(event.cancelled && event.stopped, true, "a near miss while a finger rests on the logo is cancelled");
  event = press([], [below, at(...centre)]);
  assert.equal(event.cancelled || event.stopped, false, "two fingers landing together, one on the logo, reach the button");
  const none = { currentTarget: button, touches: [], changedTouches: [], preventDefault() { throw new Error("cancelled"); } };
  listeners[0].listener(none);
});
