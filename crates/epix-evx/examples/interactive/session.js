"use strict";

// Copy this file into a Xite. Pass its promise-based wrapper command
// function, the signed program name, and a callback for UTF-8 output.
async function openEvxSession(command, program, onOutput) {
  const reply = await command("evxRequest", { program });
  if (reply?.error) throw new Error(reply.error);
  if (!reply?.granted) return null;
  if (!reply.terminal) throw new Error("The node did not open an interactive session.");

  const terminal = reply.terminal;
  let pending = "";
  let closing = false;
  const encoder = new TextEncoder();

  function write(text) {
    if (closing) throw new Error("Session closed");
    if (typeof text !== "string") throw new TypeError("Expected text");
    if (encoder.encode(pending + text).length > 8192) throw new Error("Input queue full");
    pending += text;
  }

  async function exchange() {
    try {
      while (!closing) {
        // At most 1,024 UTF-8 bytes, without splitting a code point.
        const input = Array.from(pending).slice(0, 256).join("");
        pending = pending.slice(input.length);
        const part = await command("evxTerminal", { terminal, input });
        if (part.error) throw new Error(part.error);
        if (part.output) onOutput(part.output);
        if (part.done) return part.message;
      }
      const end = await command("evxTerminal", { terminal, stop: true });
      if (end.error) throw new Error(end.error);
      return end.message;
    } catch (error) {
      // A failed exchange can have consumed its input. Never replay it.
      if (!closing) await command("evxTerminal", { terminal, stop: true }).catch(() => {});
      throw error;
    } finally {
      pending = "";
      closing = true;
    }
  }

  const finished = exchange();
  return {
    write,
    finished,
    wallSeconds: reply.wall_seconds,
    stop() {
      closing = true;
      return finished;
    }
  };
}
