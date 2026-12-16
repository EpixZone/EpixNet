import asc from "assemblyscript/asc";
import binaryen from "binaryen";
import sdk from "../../ui/media/evx-sdk.ts";

// EVX admits a fresh instance and calls run once. Any AssemblyScript runtime
// setup belongs inside that call, never in a Wasm start section.
function prepareEntry(module) {
  const entry = module.getExport("run");
  const symbol = entry && binaryen.getExportInfo(entry);
  if (!symbol || symbol.kind !== binaryen.ExternalFunction) {
    throw new Error("Export a function named run with the signature run(): i32.");
  }
  const fn = binaryen.getFunctionInfo(module.getFunction(symbol.value));
  if (fn.params !== binaryen.none || fn.results !== binaryen.i32) {
    throw new Error("Expected run(): i32 with no parameters.");
  }
  const start = module.getStart();
  if (!start) return;
  const init = binaryen.getFunctionInfo(start);
  module.setStart(0);
  module.removeExport("run");
  module.addFunction("EVX::entry", binaryen.none, binaryen.i32, [], module.block(null, [
    module.call(init.name, [], binaryen.none),
    module.call(fn.name, [], binaryen.i32),
  ], binaryen.i32));
  module.addFunctionExport("EVX::entry", "run");
}

export async function compile(source) {
  // Only the two virtual files and AssemblyScript's built-in library exist.
  // No publisher-supplied configuration, compiler flags, plugins or path names.
  const files = new Map([["refresh.ts", source], ["evx.ts", sdk]]);
  let wasm;
  let diagnostics = "";
  const { error } = await asc.main(
    ["refresh.ts", "--runtime", "stub", "--use", "abort=", "-Oz", "--outFile", "refresh.wasm"],
    {
      readFile: name => files.get(name) ?? null,
      listFiles: () => [],
      stderr: {
        write(chunk) {
          if (diagnostics.length >= 2048) return;
          const text = typeof chunk === "string" ? chunk : new TextDecoder().decode(chunk);
          diagnostics += text.slice(0, 2048 - diagnostics.length);
        },
      },
      transforms: [{ afterCompile: prepareEntry }],
      writeFile(name, data) {
        if (wasm || name !== "refresh.wasm" || !(data instanceof Uint8Array)) {
          throw new Error("Unexpected output from AssemblyScript.");
        }
        if (data.length > 512 * 1024) throw new Error("Compiled Wasm exceeds 512 KiB.");
        wasm = data.slice();
      },
    }
  );
  if (error || !wasm) {
    // Keep source diagnostics, not the compiler's internal call stack.
    const message = diagnostics.split(/\n\s+at /, 1)[0].trim();
    throw new Error(message || error?.message || "No Wasm output.");
  }
  return wasm;
}
