// Build wrapper_fixture and evx-worker before running this integration test.
// EPIX_BROWSER_TEST_TOOLS points at a node_modules directory with Playwright.
const assert = require("node:assert/strict");
const {spawn} = require("node:child_process");
const {mkdtempSync, readFileSync, rmSync} = require("node:fs");
const {tmpdir} = require("node:os");
const {createInterface} = require("node:readline");
const path = require("node:path");
const {chromium} = require(process.env.EPIX_BROWSER_TEST_TOOLS
  ? path.join(process.env.EPIX_BROWSER_TEST_TOOLS, "playwright") : "playwright");

async function check(browser, url, proxy) {
  const page = await browser.newPage(proxy ? {ignoreHTTPSErrors:true, proxy:{server:"http://" + proxy}} : {});
  page.setDefaultTimeout(20000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("console", msg => {
    if (msg.type() === "error" && /compiler|worker-src|evx-source/i.test(msg.text())) errors.push(msg.text());
  });
  await page.goto(url);
  await page.waitForFunction(() => window.epixframe && window.EvxSource && window.document.title.includes("Sandbox fixture"));
  const inner = page.frameLocator("#inner-iframe").locator("body");
  // Follow the public EpixFrame path from a genuine sandboxed Xite.
  const command = (name, params) => inner.evaluate((_, [name, params]) =>
    Promise.race([window.cmd(name,params), new Promise((_, reject) =>
      setTimeout(() => reject(new Error(name + " timed out")), 20000))]), [name, params]);
  const target = {program:"calc"};
  const source = await command("evxSource",target);
  assert.equal(source.status, "unverified", JSON.stringify(source));
  assert.match(source.source, /return 19 \+ 23/);
  assert.match(source.sdk, /expectReply/);
  const compiled = await command("evxCompile",{source:source.source});
  assert.equal(compiled.wasm_sha256, source.wasm_sha256, JSON.stringify(compiled));
  assert.equal(JSON.parse(compiled.recipe).profile, source.profile);
  assert.ok(compiled.wasm_b64);
  const example = readFileSync(path.resolve(__dirname, "../../tools/evx-compiler/example/refresh.ts"), "utf8");
  const sdkBuild = await command("evxCompile", {source:example});
  assert.equal(sdkBuild.wasm_sha256, "1ae8cd9e1e585e20a7ab1b9a9169590345e696ab3bf61fb880dbf90337d97d3d", sdkBuild.error);
  // A page cannot substitute a prebuilt artifact, change the setting, or
  // choose the source used in a verification, even if it knows the hashes.
  for (const [name,params] of [
    ["evxCheckBuild",{...target, compiler_sha256:source.compiler_sha256, fingerprint:source.fingerprint, wasm_b64:compiled.wasm_b64}],
    ["evxSetSourcePolicy",{required:false}],
    ["evxVerify",{...target,source:source.source}],
    ["evxSource",{...target,xite:"other"}],
    ["evxCompile",{source:source.source,transform:"file.js"}],
    ["evxCompile",{source:'@external("env", "read") declare function read(): i32; export function run(): i32 { return read(); }'}],
  ]) {
    assert.ok((await command(name,params)).error, name);
  }
  assert.equal((await command("evxSource",target)).status, "unverified");
  const verified = await command("evxVerify",target);
  assert.equal(verified.status, "verified", JSON.stringify(verified));
  assert.equal(verified.rebuilt_sha256,source.wasm_sha256);
  const changed = await command("evxVerify",{program:"changed"});
  assert.equal(changed.status, "mismatch", JSON.stringify(changed));
  assert.notEqual(changed.rebuilt_sha256,changed.wasm_sha256);
  const before = await command("evxInspect",{});
  assert.equal(before.grant, null);
  assert.equal(before.require_verified_source,true);
  const local = await page.evaluate(() => new Promise(resolve =>
    window.epixframe.cmd("evxSource", {program:"calc"}, resolve)));
  assert.equal(local.status,"verified");
  await page.reload();
  await page.waitForFunction(() => window.epixframe && window.EvxSource && window.document.title.includes("Sandbox fixture"));
  const reloaded = await command("evxInspect",{});
  assert.equal(reloaded.require_verified_source,true);
  assert.equal(reloaded.declaration.programs.calc.source.status,"verified");
  assert.equal(reloaded.declaration.programs.changed.source.status,"mismatch");
  // The real consent prompt should distinguish the programs. A verification
  // by itself has not granted anything.
  const decision = command("evxRequest",{program:"changed"});
  const prompt = page.locator(".notification .evx-console-source-prompt");
  await prompt.waitFor();
  assert.match(await prompt.innerText(), /Source mismatch/);
  assert.match(await prompt.innerText(), /Source verified/);
  assert.equal(await page.locator(".notification .button-choice-once").getAttribute("aria-disabled"),"true");
  await page.waitForTimeout(550);
  await page.locator(".notification .button-choice-deny").click();
  assert.equal((await decision).granted,false);
  // Choose the verified program and exercise a real allow-once token.
  await prompt.waitFor({state:"hidden"});
  const approved = command("evxRequest", target);
  const once = page.locator(".notification .button-choice-once");
  await once.waitFor();
  assert.equal(await once.getAttribute("aria-disabled"), "false");
  await page.waitForTimeout(550);
  await once.click();
  const outcome = await approved;
  assert.equal(outcome.granted, true, JSON.stringify(outcome));
  assert.equal(outcome.result?.value, 42, JSON.stringify(outcome));
  assert.deepEqual(errors, []);
  await page.close();
}

async function run(browser, hostMode) {
  const target = process.env.CARGO_TARGET_DIR || path.resolve(__dirname,"../../target");
  const suffix = process.platform === "win32" ? ".exe" : "";
  const tmp = mkdtempSync(path.join(tmpdir(), "evx-source-"));
  const args = hostMode ? ["--source", "--host"] : ["--source"];
  const fixture = spawn(path.resolve(target,"debug/examples/wrapper_fixture"+suffix),args,{
    env:{...process.env, TMPDIR:tmp, TEMP:tmp, TMP:tmp, EVX_WORKER:process.env.EVX_WORKER || path.resolve(target,"debug/evx-worker"+suffix)},
    stdio:["ignore","pipe","inherit"]
  });
  let timer;
  const closed = new Promise(resolve => fixture.once("close", resolve));
  try {
    const [url, proxy] = await new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error("Fixture startup timed out")), 20000);
      fixture.once("error", reject);
      fixture.once("exit", () => reject(new Error("Fixture stopped")));
      createInterface({input:fixture.stdout}).on("line", line => {
        const match = /^fixture (https?:\/\/\S+)(?: proxy (\S+) ca .*)?$/.exec(line);
        if (match) resolve(match.slice(1));
      });
    });
    clearTimeout(timer);
    assert.equal(Boolean(proxy), hostMode);
    await check(browser, url, proxy);
    console.log("EVX signed source browser checks passed in " + (hostMode ? "host" : "loopback") + " mode");
  } finally {
    clearTimeout(timer);
    fixture.kill();
    await closed;
    rmSync(tmp, {recursive:true, force:true});
  }
}

(async () => {
  const browser = await chromium.launch({headless:true});
  try {
    await run(browser, false);
    await run(browser, true);
  } finally {
    await browser.close();
  }
})().catch(error => {console.error(error); process.exitCode=1;});
