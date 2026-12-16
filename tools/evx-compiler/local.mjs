// Offline authoring helper. Only the pinned compiler is a JavaScript program.
// The AssemblyScript input is data, and the output is never instantiated.
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { Script } from "node:vm";
import { isMainThread, parentPort, Worker, workerData } from "node:worker_threads";
import { gunzipSync } from "node:zlib";

export const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

if (!isMainThread) {
  const asset = name => readFile(new URL(name, import.meta.url));
  const gzip = await asset("evx-compiler.js.gz");
  const pin = await asset("evx-compiler.sha256");
  if (sha256(gzip) !== pin.toString().trim()) throw new Error("Compiler checksum mismatch.");

  // Use the browser build as shipped. Supply no filesystem, networking or
  // module-loading functions in the context.
  let reply;
  const scope = {
    TextEncoder, TextDecoder, atob, performance, crypto,
    postMessage(message) { reply = message; },
    close() {},
  };
  scope.self = scope;
  new Script(gunzipSync(gzip).toString()).runInNewContext(scope, {
    contextCodeGeneration: { strings: false, wasm: true },
  });
  await scope.onmessage({ data: { source: workerData } });
  if (!reply || scope.onmessage !== null) throw new Error("Invalid compiler response.");
  parentPort.postMessage(reply);
}

export function compile(source) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL(import.meta.url), {
      workerData: source,
      env: {},
      execArgv: [],
      resourceLimits: { maxOldGenerationSizeMb: 256 },
    });
    const timer = setTimeout(() => {
      reject(new Error("Compilation timed out."));
      worker.terminate();
    }, 15000);
    let reply;
    worker.once("message", message => { reply = message; });
    worker.once("error", reject);
    worker.once("exit", code => {
      clearTimeout(timer);
      if (code || !reply) reject(new Error("Compiler exited without a response."));
      else resolve(reply);
    });
  });
}
