// Run through crates/epix-ui/tests/config_page.rs on an isolated loopback node.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {chromium} = require(process.env.EPIX_BROWSER_TEST_TOOLS
  ? path.join(process.env.EPIX_BROWSER_TEST_TOOLS, "playwright") : "playwright");
const [, , port, root] = process.argv;
const url = "http://127.0.0.1:" + Number(port) + "/Config";
const output = process.env.EPIX_BROWSER_TEST_OUTPUT;
const config = () => JSON.parse(fs.readFileSync(path.join(root, "private", "config.json"), "utf8"));

async function snapshot(page, name) {
  if (output) {
    fs.mkdirSync(output, {recursive: true});
    await page.screenshot({path: path.join(output, name + ".png")});
  }
}

async function run() {
  const browser = await chromium.launch({channel: process.env.EPIX_BROWSER_CHANNEL});
  try {
    const page = await browser.newPage({viewport: {width: 1280, height: 900}});
    const errors = [];
    const posts = [];
    page.on("pageerror", error => errors.push(error.message));
    page.on("request", request => {
      if (request.method() === "POST") posts.push(new URLSearchParams(request.postData()));
    });
    page.setDefaultTimeout(5000);
    const field = name => page.locator('[name="' + name + '"]');
    const category = name => page.getByRole("link", {name, exact: true}).click();
    const search = page.getByRole("searchbox");
    const visibleKeys = () => page.locator(".setting:visible").evaluateAll(rows => rows.map(r => r.dataset.key));
    await page.goto(url);
    assert.deepEqual(errors, []);
    assert.deepEqual(await visibleKeys(), ["language", "startup_browser", "ui_port", "log_level"]);
    assert.equal(await page.evaluate(() => document.documentElement.scrollHeight), 900);
    await snapshot(page, "general");
    await field("ui_port").fill("65536");
    await category("Storage");
    assert.ok(!await page.locator("#field-data_dir").isEditable(), "fixed test profile cannot be relocated");
    await page.getByRole("button", {name: "Save settings"}).click();
    assert.ok(await field("ui_port").isVisible(), "reveal a hidden invalid input before focusing it");
    await page.locator(".undo:visible").click();
    await category("Network");
    await field("ip_external").fill("192.0.2.1");
    await page.locator("#review").click();
    await field("ip_external").fill("");
    assert.ok(await field("ip_external").isVisible(), "clearing text mid-edit keeps the field visible");
    await field("ip_external").fill("192.0.2.2");
    await page.locator(".undo:visible").click();
    assert.ok(await page.locator("#bottom-save").isHidden());
    await category("Tor & I2P");
    await snapshot(page, "routing");
    await page.evaluate(() => { document.body.className = "theme-dark"; });
    await snapshot(page, "dark");
    await page.evaluate(() => { document.body.className = "theme-light"; });
    assert.equal(await field("tor").inputValue(), "enable");
    await page.keyboard.press("/");
    assert.ok(await search.evaluate(input => input === document.activeElement));
    await search.fill("port");
    await search.press("Enter");
    assert.ok(await field("ui_port").evaluate(el => el === document.activeElement));
    assert.deepEqual(await visibleKeys(), ["ui_port", "fileserver_port", "ip_external", "i2p_sam_port", "mesh_peers"]);
    await snapshot(page, "search");
    await search.fill("unknown_option");
    assert.equal(await page.locator("#results").innerText(), "No matching settings");
    await page.locator("#clear").click();
    assert.ok(await field("tor").isVisible());
    await search.fill("open_browser");
    assert.deepEqual(await visibleKeys(), ["startup_browser"]);
    await field("startup_browser").selectOption("system");
    await search.fill("autodownloadoptional_default");
    assert.deepEqual(await visibleKeys(), ["optional_files"]);
    await field("optional_files").selectOption("prefetch_only");
    await page.setViewportSize({width: 1280, height: 1050});
    await category("Channels");
    await field("channel_enabled").uncheck();
    await category("Network");
    await field("fileserver_port").fill("26553");
    await page.locator("#review").click();
    assert.deepEqual(await visibleKeys(), ["startup_browser", "fileserver_port", "optional_files", "channel_enabled"]);
    assert.ok(await page.locator("#bottom-save").evaluate(el =>
      el.contains(document.elementFromPoint(innerWidth / 2, innerHeight - 35))));
    await snapshot(page, "review");
    assert.equal(posts.length, 0);
    async function save() {
      await Promise.all([
        page.waitForEvent("load"),
        page.getByRole("button", {name: "Save settings"}).click()
      ]);
    }
    await save();
    assert.deepEqual([...posts[0].keys()].sort(), ["channel_enabled", "csrf", "fileserver_port", "optional_files", "startup_browser"]);
    const stored = config();
    assert.equal(stored.channel_enabled, "false");
    assert.equal(stored.fileserver_port, "26553");
    assert.equal(stored.browser, "system");
    assert.equal(stored.download_optional_default, "false");
    assert.equal(stored.autodownloadoptional_default, "true");
    assert.equal(stored.trackers, undefined);
    assert.equal(stored.optional_files, undefined);
    assert.ok(await page.locator("#restart-btn").isVisible());
    await page.locator("#pending").click();
    assert.deepEqual(await visibleKeys(), ["fileserver_port"]);
    await page.locator(".reset:visible").click();
    assert.equal(await field("fileserver_port").inputValue(), "26552");
    assert.ok(await page.locator("#restart-btn").isHidden());
    await page.locator(".undo:visible").click();
    assert.equal(await field("fileserver_port").inputValue(), "26553");
    await category("Network");
    await page.locator("[data-key=fileserver_port] .reset").click();
    await save();
    assert.ok(await field("fileserver_port").isVisible(), "save returns to the active category");
    assert.ok(await page.locator("#bottom-restart").isHidden());
    await category("Storage");
    assert.equal(await field("optional_files").inputValue(), "prefetch_only");
    await field("full_retention").check();
    await category("Identities");
    page.once("dialog", dialog => dialog.dismiss());
    await page.locator('[value="identityDiscover"]').click();
    assert.equal(posts.length, 2, "cancelled action preserves unsaved changes");
    page.once("dialog", dialog => dialog.accept());
    await page.locator("#discard").click();
    assert.ok(await page.locator("#bottom-save").isHidden());
    assert.ok(!await field("full_retention").isChecked());

    for (const width of [390, 320]) {
      await page.setViewportSize({width, height: 844});
      await page.goto(url + "#tor-i2p");
      assert.ok(await field("tor").isVisible());
      const picker = page.getByRole("combobox", {name: "Category"});
      const top = await picker.boundingBox();
      const header = await page.locator("header").boundingBox();
      assert.ok(top.y >= header.height, "category picker must clear the sticky header");
      await snapshot(page, "phone-" + width);
      for (const id of await page.locator("section").evaluateAll(nodes => nodes.map(n => n.id))) {
        await picker.selectOption(id);
        assert.ok(await page.locator("#" + id).isVisible());
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width, id);
      }
    }
    await page.locator("#category").selectOption("storage");
    await snapshot(page, "storage-320");
    await field("full_retention").check();
    await snapshot(page, "edit-320");
    assert.ok(await page.locator("#bottom-save").evaluate(el => el.scrollWidth === el.clientWidth));
    await page.locator(".undo:visible").click();
    await page.locator("#category").selectOption("epix-chain");
    await page.locator("button[value=xidClearCache]").click();
    await page.locator(".notification-done").waitFor();
    assert.deepEqual([...posts.at(-1).keys()].sort(), ["action", "csrf"]);

    const basic = await browser.newPage({javaScriptEnabled: false});
    basic.setDefaultTimeout(5000);
    await basic.goto(url);
    assert.ok(await basic.locator("#general").isVisible());
    assert.ok(await basic.locator("#channels").isVisible());
    await basic.locator("[name=channel_enabled]").check();
    await basic.locator("[name=startup_browser]").selectOption("none");
    await Promise.all([basic.waitForEvent("load"), basic.getByRole("button", {name: "Save settings", exact: true}).click()]);
    assert.equal(config().channel_enabled, "true");
    assert.equal(config().browser, "system");
    assert.equal(config().open_browser, "false");
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}
run().catch(error => { console.error(error); process.exitCode = 1; });
