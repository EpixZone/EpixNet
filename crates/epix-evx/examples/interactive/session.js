"use strict";

// Copy this file into a Xite. Pass its promise-based wrapper command
// function, the signed program name, and an output callback. terminal.io
// exchanges strings. session.binary exchanges Uint8Array chunks.
// A program that declares terminal.storage can opt into its saved snapshot
// for this launch with { persistentStorage: true }.
async function openEvxSession(command, program, onOutput, options = {}) {
  const persistentStorage = options?.persistentStorage === true && Object.hasOwn(options, "persistentStorage");
  const request = { program };
  if (persistentStorage) request.terminal_options = { persistent_storage: true };
  const reply = await command("evxRequest", request);
  if (reply?.error) throw new Error(reply.error);
  if (!reply?.granted) return null;
  if (!reply.terminal) throw new Error("The node did not open an interactive session.");

  const terminal = reply.terminal;
  // Older wrappers omit the field for temporary sessions. Never start
  // exchanging data with an unexpected or unconfirmed storage mode.
  const enabled = reply.persistent_storage === undefined ? false : reply.persistent_storage;
  if (enabled !== persistentStorage) {
    await command("evxTerminal", { terminal, stop: true }).catch(() => {});
    throw new Error("EVX did not open the requested storage mode.");
  }
  const binary = reply.binary === true;
  const bytes = binary ? new Uint8Array(8192) : null;
  let length = 0;
  let pending = "";
  let closing = false;
  const encoder = new TextEncoder();

  function write(value) {
    if (closing) throw new Error("Session closed");
    if (binary) {
      if (!(value instanceof Uint8Array)) throw new TypeError("Expected Uint8Array");
      if (value.length > bytes.length - length) throw new Error("Input queue full");
      bytes.set(value, length);
      length += value.length;
      return;
    }
    if (typeof value !== "string") throw new TypeError("Expected text");
    if (value.length > 8192 || encoder.encode(pending + value).length > 8192) throw new Error("Input queue full");
    pending += value;
  }

  function takeInput() {
    if (binary) {
      const n = Math.min(1024, length);
      const encoded = btoa(String.fromCharCode(...bytes.subarray(0, n)));
      bytes.copyWithin(0, n, length);
      length -= n;
      return { input_b64: encoded };
    }
    // At most 1,024 UTF-8 bytes, without splitting a code point.
    const input = Array.from(pending).slice(0, 256).join("");
    pending = pending.slice(input.length);
    return { input };
  }

  function receive(part) {
    if (part.error) throw new Error(part.error);
    if (binary) {
      if (part.output_b64) onOutput(Uint8Array.from(atob(part.output_b64), c => c.charCodeAt(0)));
    } else if (part.output) {
      onOutput(part.output);
    }
  }

  async function exchange() {
    try {
      while (!closing) {
        const part = await command("evxTerminal", { terminal, ...takeInput() });
        receive(part);
        if (part.done) return part.message;
      }
      const end = await command("evxTerminal", { terminal, stop: true });
      receive(end);
      return end.message;
    } catch (error) {
      // A failed exchange can have consumed its input. Never replay it.
      if (!closing) await command("evxTerminal", { terminal, stop: true }).catch(() => {});
      throw error;
    } finally {
      pending = "";
      bytes?.fill(0);
      closing = true;
    }
  }

  const finished = exchange();
  return {
    write,
    finished,
    binary,
    persistentStorage,
    wallSeconds: reply.wall_seconds,
    stop() {
      closing = true;
      return finished;
    }
  };
}
