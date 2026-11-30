// Run through the evx_console integration test. Both xites and the node are temporary.
const assert = require("node:assert/strict");
const path = require("node:path");
const {mkdirSync} = require("node:fs");
const {chromium} = require(process.env.EPIX_BROWSER_TEST_TOOLS
  ? path.join(process.env.EPIX_BROWSER_TEST_TOOLS, "playwright") : "playwright");
const [, , port, first, second] = process.argv;
const origin = "http://127.0.0.1:" + Number(port);
const output = process.env.EPIX_BROWSER_TEST_OUTPUT;
const button = (page, name) => page.getByRole("button", {name, exact: true});
const timeout = {timeout: 12000};

async function snapshot(page, name) {
  if (output) {
    mkdirSync(output, {recursive: true});
    await page.screenshot({path: path.join(output, name + ".png")});
  }
}

async function grant(page) {
  await button(page, "Review and enable EVX").click(timeout);
  const enable = page.locator(".notification .button-choice-enable");
  await enable.waitFor(timeout);
  // The native consent dialog deliberately ignores activations during its first 500ms.
  await page.waitForTimeout(550);
  await enable.click(timeout);
  await button(page, "Turn off EVX").waitFor(timeout);
}

async function test() {
  const browser = await chromium.launch({headless: true});
  const page = await browser.newPage({viewport: {width: 1280, height: 900}});
  try {
    page.setDefaultTimeout(12000);
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.goto(origin + "/" + first + "/");
    await page.locator('.fixbutton-bg[aria-keyshortcuts="ArrowDown"]').waitFor(timeout);
    const handle = page.locator(".fixbutton-bg");
    await handle.waitFor(timeout);
    const box = await handle.boundingBox();
    const x = box.x + box.width / 2, y = box.y + box.height / 2;
    await page.mouse.move(x, y);
    await page.mouse.down();
    await page.waitForTimeout(145);
    await page.mouse.move(x, 600, {steps: 16});
    await page.mouse.up();
    const warning = page.locator(".console-row").filter({hasText: "Literal <peer>"});
    await warning.waitFor(timeout);
    await page.locator('[data-filter="Warning"]').click();
    assert.equal(await page.locator('.console-row:not([data-level="WARNING"]):not([data-level="WARN"])').count(), 0);
    await warning.click();
    assert.match(await page.locator(".console-log-detail").innerText(), /Literal <peer>/);
    assert.equal(await page.locator(".console-log-detail peer").count(), 0);
    await page.locator('[data-filter="All"]').click();
    const other = await browser.newPage();
    await other.goto(origin + "/" + second + "/#EpixNet:Console:EVX");
    await grant(other);
    const secondEvents = page.locator(".console-row").filter({hasText: second});
    await secondEvents.first().waitFor(timeout);
    assert.match(await page.locator(".console-log-detail pre").innerText(), /Literal <peer>/,
      "new log events preserve the inspected entry");
    await page.locator(".console-pause").click();
    assert.equal(await page.locator(".console-pause").getAttribute("aria-pressed"), "true");
    const count = await secondEvents.count();
    await button(other, "Pause").click();
    await button(other, "Resume").waitFor(timeout);
    assert.equal(await secondEvents.count(), count);
    await page.locator(".console-pause").click();
    await secondEvents.filter({hasText: "paused job"}).first().waitFor(timeout);
    await button(other, "Resume").click();
    await other.close();
    const search = page.getByRole("searchbox", {name: "Filter log text"});
    await search.fill("Literal <peer>");
    assert.equal(await page.locator(".console-row").count(), 1);
    await search.fill("");
    await snapshot(page, "node-logs");
    await page.locator('[data-view="evx"]').click();
    const storage = page.getByLabel("Workspace storage in MiB");
    assert.equal(await storage.isDisabled(), true);
    await grant(page);
    assert.equal(await storage.inputValue(), "1");
    await storage.fill("2");
    await button(page, "Save limits").click();
    await page.getByText("Resource limits saved.", {exact: true}).waitFor(timeout);
    await page.reload();
    await storage.waitFor(timeout);
    assert.equal(await storage.inputValue(), "2");
    await button(page, "Pause").click();
    await button(page, "Resume").click(timeout);
    await button(page, "Run now").click(timeout);
    await page.locator(".evx-console-feedback").filter({hasText: /Succeeded|scheduled occurrence already ran/}).waitFor(timeout);
    const recent = page.locator(".evx-console-section").filter({has: page.getByRole("heading", {name: "Recent runs", exact: true})});
    await recent.getByRole("button", {name: /calc, Succeeded/}).first().waitFor(timeout);
    await snapshot(page, "current-xite");
    await page.goto(origin + "/" + second + "/#EpixNet:Console:EVX");
    assert.equal(await storage.inputValue(), "1", "the second xite keeps its own signed default");
    await button(page, "Run once").click(timeout);
    await page.locator(".evx-console-feedback").filter({hasText: "Succeeded"}).waitFor(timeout);
    await recent.getByRole("button", {name: /calc, Succeeded/}).first().waitFor(timeout);
    await page.getByLabel("EVX activity scope").selectOption("all");
    const activity = page.locator(".evx-console-activity");
    await activity.getByRole("link", {name: first, exact: true}).first().waitFor(timeout);
    await activity.getByRole("link", {name: second, exact: true}).first().waitFor(timeout);
    await page.locator(".console-evx").evaluate(el => el.scrollTop = 0);
    await snapshot(page, "all-xites");
    await activity.getByRole("link", {name: first, exact: true}).first().click();
    await storage.waitFor(timeout);
    assert.equal(await storage.inputValue(), "2");
    await page.setViewportSize({width: 390, height: 844});
    await page.locator(".controls-narrow .console-evx").waitFor(timeout);
    await page.locator(".console-container > .console").evaluate(el => Promise.all(el.getAnimations().map(animation => animation.finished.catch(() => {}))));
    await snapshot(page, "mobile-evx");
    assert.ok(await page.locator(".console-evx").evaluate(el => el.scrollWidth <= el.clientWidth + 1),
      "tables scroll inside the pane at narrow widths");
    await page.locator(".console-close").click();
    await page.locator(".console-container").waitFor({state: "detached"});
    await handle.focus();
    await handle.press("ArrowDown");
    await page.locator('[data-view="logs"]').waitFor(timeout);
    await page.locator('[data-view="logs"]').click();
    await snapshot(page, "mobile-logs");
    await warning.click();
    await page.locator(".console-back").waitFor(timeout);
    assert.ok(await page.locator(".console-log-detail").isVisible());
    await page.locator(".console-back").click();
    assert.ok(await warning.isVisible());
    assert.deepEqual(errors, []);
    process.stdout.write("Desktop drag, logs, native consent, persistent limits, two xites, job controls, run history and narrow layout passed.\n");
  } catch (error) {
    await snapshot(page, "failed-view");
    console.error(await page.evaluate(() => ({
      location: location.pathname + location.hash,
      text: document.querySelector(".console-top")?.innerText.slice(0, 600),
      opened: window.sidebar?.console.opened,
      connected: window.sidebar?.wrapper.ws.connected,
      errors: document.querySelector(".notifications")?.innerText.slice(0, 300)
    })));
    throw error;
  } finally { await browser.close(); }
}
test().catch(error => { console.error(error); process.exitCode = 1; });
