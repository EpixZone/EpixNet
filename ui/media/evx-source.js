// Compiler calls run in the local wrapper. Pages can supply source for a
// build, but a verification always begins with the node's signed snapshot.
(function () {
  "use strict";
  const compiler = document.currentScript.dataset.compiler;
  const maxSource = 64 * 1024;
  const maxWasm = 512 * 1024;
  let building = false;

  function request(wrapper, name, params) {
    return new Promise((resolve, reject) => {
      const ws = wrapper.ws;
      const id = ws.next_message_id;
      const timer = setTimeout(() => finish({error: "EVX source request timed out."}), 30000);
      function finish(result) {
        clearTimeout(timer);
        if (ws.waiting_cb && ws.waiting_cb[id] === finish) delete ws.waiting_cb[id];
        if (!result || typeof result !== "object" || result.error) {
          reject(new Error(result && result.error || "EVX source request failed."));
        } else {
          resolve(result);
        }
      }
      try { ws.cmd(name, params, finish); }
      catch (error) { clearTimeout(timer); reject(error); }
    });
  }

  function compile(source) {
    if (typeof source !== "string" || source.length > maxSource ||
        new TextEncoder().encode(source).length > maxSource) {
      throw new Error("Expected up to 64 KiB of AssemblyScript.");
    }
    if (!/^[0-9a-f]{64}$/.test(compiler)) throw new Error("Missing EVX compiler. Reload EpixNet.");
    return new Promise((resolve, reject) => {
      const worker = new Worker("/uimedia/evx-compiler-" + compiler + ".js");
      function finish(error, value) {
        clearTimeout(timer);
        worker.terminate();
        if (error) reject(new Error(error));
        else resolve(value);
      }
      const timer = setTimeout(() => finish("Compilation timed out."), 15000);
      worker.onerror = () => finish("The built-in EVX compiler could not run.");
      worker.onmessageerror = () => finish("Invalid compiler response.");
      worker.onmessage = ({data}) => {
        const bytes = data && data.wasm;
        if (!(bytes instanceof Uint8Array) || !bytes.length || bytes.length > maxWasm) {
          finish(data && data.error || "Invalid or oversized compiler output.");
          return;
        }
        let raw = "";
        for (let offset = 0; offset < bytes.length; offset += 8192) {
          raw += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
        }
        finish(null, btoa(raw));
      };
      worker.postMessage({source});
    });
  }

  async function cmd(wrapper, name, params) {
    if (window.ui_restrict) throw new Error("EVX source tools require a local node.");
    const build = name === "evxCompile";
    if (!build && name !== "evxSource" && name !== "evxVerify") throw new Error("Unknown EVX source command.");
    const keys = build ? ["source"] : ["xite", "program", "fingerprint"];
    if (!params || typeof params !== "object" || Array.isArray(params) ||
        Object.keys(params).some(key => !keys.includes(key))) {
      throw new Error("Invalid EVX source parameters.");
    }
    if (!build && (typeof params.program !== "string" || !params.program || params.program.length > 256 ||
        (params.xite != null && (typeof params.xite !== "string" || params.xite.length > 256)) ||
        (params.fingerprint != null && (typeof params.fingerprint !== "string" || !/^[a-f0-9]{64}$/.test(params.fingerprint))))) {
      throw new Error("Invalid EVX program or source fingerprint.");
    }

    const target = build ? {} : {xite: params.xite, program: params.program, fingerprint: params.fingerprint};
    if (name === "evxSource") return request(wrapper, "evxSource", target);
    if (building) throw new Error("An EVX build is already in progress.");
    building = true;
    try {
      const input = build ? null : await request(wrapper, "evxSource", target);
      if (!build) {
        if (target.fingerprint && input.fingerprint !== target.fingerprint) throw new Error("The program changed. Inspect it again.");
        if (input.status === "unavailable") return input;
        if (!input.fingerprint || input.compiler_sha256 !== compiler) throw new Error("EVX compiler changed. Reload EpixNet.");
        target.fingerprint = input.fingerprint;
      }
      const wasm_b64 = await compile(build ? params.source : input.source);
      // This elevated call has no page-controlled binary or status field.
      const checked = await request(wrapper, "evxCheckBuild", {...target, compiler_sha256: compiler, wasm_b64});
      if (build) return {...checked, wasm_b64};
      if (checked.fingerprint !== input.fingerprint) throw new Error("The program changed. Inspect it again.");
      return {...input, ...checked};
    } finally {
      building = false;
    }
  }

  window.EvxSource = Object.freeze({cmd});
})();
