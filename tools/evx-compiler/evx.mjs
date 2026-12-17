import { readFile, stat, writeFile } from "node:fs/promises";
import { compile, sha256 } from "./local.mjs";

async function readInput(path, max) {
  const meta = await stat(path);
  if (!meta.isFile() || meta.size > max) throw new Error("Expected a file up to " + max + " bytes.");
  return readFile(path);
}

async function main() {
  const [action, input, target, extra] = process.argv.slice(2);
  if (!["build", "verify"].includes(action) || !input || !target || extra !== undefined) {
    throw new Error("Usage: node evx.mjs build|verify program.ts program.wasm");
  }
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const source = text.decode(await readInput(input, 65536));
  const { wasm, error } = await compile(source);
  if (error || !(wasm instanceof Uint8Array)) throw new Error(error || "No compiler output.");
  console.log("Build SHA-256", sha256(wasm));
  if (action === "build") {
    await writeFile(target, wasm, { flag: "wx" });
    console.log("Wrote", wasm.length, "bytes to", target);
    return;
  }
  const reference = await readInput(target, 512 * 1024);
  console.log("File  SHA-256", sha256(reference));
  if (!reference.equals(wasm)) {
    console.error("Mismatch. The two Wasm files differ.");
    process.exitCode = 1;
    return;
  }
  console.log("Exact byte match. Publisher signatures and EVX validation are checked in EpixNet.");
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 2;
});
