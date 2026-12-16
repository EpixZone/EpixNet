import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { gzipSync } from "fflate";

process.chdir(fileURLToPath(new URL(".", import.meta.url)));

const result = await build({
  entryPoints: ["worker.mjs"],
  platform: "browser",
  // Lazy initialization moves all top-level await into the worker callback.
  // Disable native dynamic import entirely in the emitted classic worker.
  format: "esm",
  target: "es2022",
  supported: { "dynamic-import": false },
  bundle: true,
  write: false,
  minify: true,
  charset: "utf8",
  define: { "globalThis.process": "undefined", "import.meta.url": '""' },
  external: ["fs", "path", "url", "module", "node:module"],
  plugins: [{
    name: "offline",
    setup(build) {
      build.onLoad({ filter: /evx-sdk\.ts$/ }, async ({ path }) => ({
        contents: (await readFile(path, "utf8")).replaceAll("\r\n", "\n"),
        loader: "text",
      }));
      // The upstream compiler fetches a tiny power function via a data URL.
      // Decode it in memory so the worker can run with connect-src 'none'.
      build.onLoad({ filter: /assemblyscript\.js$/ }, async ({ path }) => {
        const js = await readFile(path, "utf8");
        const inline = js.replace(
          /WebAssembly\.instantiateStreaming\(fetch\((\w+)\)\)/,
          'WebAssembly.instantiate(Uint8Array.from(atob($1.split(",")[1]), c => c.charCodeAt(0)))'
        );
        if (inline === js) throw new Error("Unexpected AssemblyScript power function.");
        return { contents: inline };
      });
    },
  }],
});

const notice = [
  "EpixNet bundles AssemblyScript, Binaryen and long.js for offline compilation.",
  "The worker inlines AssemblyScript's embedded math helper and adapts initialization to EVX.",
  await readFile("node_modules/assemblyscript/NOTICE", "utf8"),
  await readFile("node_modules/assemblyscript/LICENSE", "utf8"),
].join("\n\n");
const program = Buffer.from("/*\n" + notice + "\n*/\n" + result.outputFiles[0].text);
const gzip = gzipSync(program, { level: 9, mtime: 0 });
const digest = createHash("sha256").update(gzip).digest("hex");
for (const [path, data] of [
  ["evx-compiler.js.gz", gzip],
  ["evx-compiler.sha256", Buffer.from(digest + "\n")],
]) {
  if (process.argv.includes("--check")) {
    if (!(await readFile(path)).equals(data)) throw new Error(path + " is out of date");
  } else {
    await writeFile(path, data);
  }
}
console.log(digest, gzip.length, "bytes");
