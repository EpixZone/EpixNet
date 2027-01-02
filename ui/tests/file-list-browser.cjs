// Called by the isolated file_list_opens_properties test with a disposable Xite.
const assert = require("node:assert/strict");
const path = require("node:path");
const tools = process.env.EPIX_BROWSER_TEST_TOOLS;
const {chromium} = require(tools ? path.join(tools, "playwright") : "playwright");
const [, , port, address] = process.argv;
assert.match(port, /^\d+$/);
assert.match(address, /^epix1[a-z0-9]+$/);

async function screenshot(page, name) {
  const output = process.env.EPIX_BROWSER_TEST_OUTPUT;
  if (!output) return;
  await page.screenshot({path: path.join(output, name + ".png"), animations: "disabled"});
}

async function openProperties(page, distance) {
  // Wait for the sidebar plugin to install the gesture handler.
  const logo = page.locator(".fixbutton-bg[aria-keyshortcuts]");
  await logo.waitFor();
  const box = await logo.boundingBox();
  const x = box.x + box.width / 2, y = box.y + box.height / 2;
  await page.mouse.move(x, y);
  await page.mouse.down();
  await page.mouse.move(x + distance, y, {steps: 6});
  await page.mouse.up();
  await page.locator(".sidebar-container.loaded").waitFor();
  assert.equal(await page.locator("#browse-files").getAttribute("href"), "/list/" + address);
}

async function inspectManage(page, name) {
  await page.locator("#sidebar-tab-manage").click();
  await page.locator("#sidebar-panel-manage #button-delete").waitFor();
  // The handle uses jQuery and the drawer has its own CSS transition.
  await page.evaluate(() => new Promise(resolve => window.sidebar.fixbutton.promise().done(() => resolve())));
  await page.waitForFunction(() => document.querySelector(".sidebar").getAnimations().length === 0);
  const bounds = await page.evaluate(() => ({
    handleRight: document.querySelector(".fixbutton").getBoundingClientRect().right,
    drawerLeft: document.querySelector(".sidebar").getBoundingClientRect().left
  }));
  assert.ok(bounds.handleRight <= bounds.drawerLeft, "the open drawer keeps the icon clear of the controls");
  await screenshot(page, name);
}

async function closeProperties(page) {
  await page.locator(".sidebar .close").click();
  await page.locator(".sidebar-container").waitFor({state: "detached"});
}

async function touchProperties(browser, url) {
  const page = await browser.newPage({viewport: {width: 390, height: 844}, isMobile: true, hasTouch: true});
  page.setDefaultTimeout(10000);
  await page.goto(url);
  const logo = page.locator(".fixbutton-bg[aria-keyshortcuts]");
  await logo.waitFor();
  const box = await logo.boundingBox();
  const x = box.x + box.width / 2, y = box.y + box.height / 2;
  const touch = await page.context().newCDPSession(page);
  await touch.send("Input.dispatchTouchEvent", {type: "touchStart", touchPoints: [{x, y}]});
  await touch.send("Input.dispatchTouchEvent", {type: "touchMove", touchPoints: [{x: x + 20, y}]});
  await touch.send("Input.dispatchTouchEvent", {type: "touchEnd", touchPoints: []});
  await page.locator(".sidebar-container.loaded #button-unfavourite").waitFor();
  assert.equal(page.url(), url);
  await inspectManage(page, "file-list-mobile-properties");
  await page.close();
}

async function test() {
  const browser = await chromium.launch({headless: true});
  try {
    const page = await browser.newPage({viewport: {width: 1280, height: 900}});
    page.setDefaultTimeout(10000);
    const documents = [];
    page.on("request", request => {
      if (request.isNavigationRequest()) documents.push(new URL(request.url()).pathname);
    });
    const root = "/list/" + address;
    const url = "http://127.0.0.1:" + port + root;
    await page.goto(url);
    const files = page.frameLocator("#inner-iframe");
    const folder = files.getByRole("link", {name: "docs/", exact: true});
    await folder.waitFor();
    assert.equal(await page.locator("#inner-iframe").getAttribute("sandbox"), "allow-top-navigation-by-user-activation allow-downloads");

    await screenshot(page, "file-list");
    await openProperties(page, 36);
    await page.locator("#button-favourite").click();
    await page.locator("#button-unfavourite").waitFor();
    await inspectManage(page, "file-list-properties");
    await closeProperties(page);

    await folder.click();
    await files.getByRole("link", {name: "notes.txt", exact: true}).waitFor();
    await openProperties(page, -230);
    await page.locator("#button-unfavourite").waitFor();
    await closeProperties(page);
    await page.locator(".fixbutton-bg").press("ArrowRight");
    await page.locator(".sidebar-container.loaded #button-unfavourite").waitFor();
    await closeProperties(page);
    assert.deepEqual(documents, [root, root + "/docs"], "Browsing and managing must never request the Xite home page");

    // A deliberate click still opens the listed Xite, including its redirect.
    await page.locator(".fixbutton-bg").click();
    await files.getByRole("heading", {name: "Redirect destination"}).waitFor();
    await touchProperties(browser, url);
  } finally {
    await browser.close();
  }
}

test().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
