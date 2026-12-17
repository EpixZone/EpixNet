import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { compile as build, sha256 } from "./local.mjs";
import test from "node:test";

const file = path => readFile(new URL(path, import.meta.url));
const gzip = await file("evx-compiler.js.gz");
const sample = (await file("example/refresh.ts")).toString();

test("bundled compiler matches its pin and the fixed build profile", async () => {
  assert.equal((await file("evx-compiler.sha256")).toString(), sha256(gzip) + "\n");
  assert.deepEqual(JSON.parse(await file("example/build.json")), {
    profile: "assemblyscript-0.28.21-evx-v1",
  });
});

test("reproduces the reference build and distinguishes a changed instruction", async () => {
  const { wasm, error } = await build(sample);
  assert.ok(wasm instanceof Uint8Array, error);
  assert.equal(sha256(wasm), "1ae8cd9e1e585e20a7ab1b9a9169590345e696ab3bf61fb880dbf90337d97d3d");
  const module = new WebAssembly.Module(wasm);
  assert.deepEqual(WebAssembly.Module.imports(module), [{ module: "evx", name: "call", kind: "function" }]);
  assert.deepEqual(WebAssembly.Module.exports(module).map(item => item.name).sort(), ["memory", "run"]);
  assert.deepEqual((await build(sample + "\n// A comment")).wasm, wasm);
  const changed = await build(sample.replace("return 0", "return 1"));
  assert.equal(sha256(changed.wasm), "59b1f708b21f25022058ae9f7accefc0b0c32a77b7aeaa7f7095b77f1321824a");
});

test("a runtime initializer runs inside run and can allocate memory", async () => {
  const { wasm, error } = await build(`
    import { request } from "./evx";
    const message = request("{}");
    export function run(): i32 { return message.length; }
  `);
  assert.ok(wasm, error);
  let called = false;
  const { instance } = await WebAssembly.instantiate(wasm, {
    evx: {
      call(input, length, output, capacity) {
        called = true;
        const bytes = new Uint8Array(instance.exports.memory.buffer);
        assert.equal(new TextDecoder().decode(bytes.subarray(input, input + length)), "{}");
        assert.equal(capacity, 4096);
        bytes.set(new TextEncoder().encode('{"ok":true}'), output);
        return 11;
      },
    },
  });
  assert.equal(called, false);
  assert.equal(instance.exports.run(), 11);
  assert.equal(called, true);
});

test("source size counts UTF-8 bytes and input must be text", async () => {
  for (const source of [false, {}, "a".repeat(65537), "é".repeat(32769)]) {
    assert.match((await build(source)).error, /64 KiB/);
  }
});

test("local CLI builds, compares, and refuses to replace an existing file", async t => {
  const dir = await mkdtemp(join(tmpdir(), "evx-compiler-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const cli = fileURLToPath(new URL("evx.mjs", import.meta.url));
  const target = join(dir, "job.wasm");
  const source = join(dir, "job.ts");
  await writeFile(source, sample);
  const run = (action, expected) => {
    const result = spawnSync(process.execPath, [cli, action, source, target], { encoding: "utf8" });
    assert.equal(result.status, expected, result.stderr);
  };
  run("build", 0);
  run("verify", 0);
  await writeFile(target, "different");
  run("verify", 1);
  run("build", 2);
  assert.equal(await readFile(target, "utf8"), "different");
  await writeFile(source, Buffer.of(0xff));
  run("verify", 2);
});

test("no publisher imports or configuration, no invalid entry, bounded errors", async () => {
  const invalid = [
    ['import { run } from "../package"; export { run };', /not found/],
    ['import { run } from "https://example.invalid"; export { run };', /not found/],
    ["export function start(): i32 { return 1; }", /named run/],
    ["export function run(x: i32): i32 { return x; }", /Expected run/],
    ["?".repeat(4096), /ERROR/],
  ];
  for (const [source, expected] of invalid) {
    const { wasm, error } = await build(source);
    assert.equal(wasm, undefined);
    assert.match(error, expected);
    assert.ok(error.length <= 2048);
    assert.doesNotMatch(error, /\n\s+at evalmachine/);
  }
});
