// The wrapper starts a fresh worker for each build and owns its deadline.
self.onmessage = async ({ data }) => {
  self.onmessage = null;
  try {
    const source = data?.source;
    if (typeof source !== "string" || source.length > 65536 ||
        new TextEncoder().encode(source).length > 65536) {
      throw new Error("Expected at most 64 KiB of AssemblyScript source.");
    }
    // esbuild inlines this module. Initialize Binaryen only after the size check.
    const { compile } = await import("./compiler.mjs");
    const wasm = await compile(source);
    self.postMessage({ wasm }, [wasm.buffer]);
  } catch (error) {
    const message = String(error?.message || "AssemblyScript compilation failed.");
    self.postMessage({ error: message.slice(0, 2048) });
  } finally {
    self.close();
  }
};
