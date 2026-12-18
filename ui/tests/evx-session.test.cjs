"use strict";

// Exercise the same standalone browser script that a Xite includes.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {test} = require("node:test");
const vm = require("node:vm");

const script = fs.readFileSync(path.resolve(__dirname, "../../crates/epix-evx/examples/interactive/session.js"), "utf8");
const context = vm.createContext({Uint8Array, TextEncoder, atob, btoa});
vm.runInContext(script, context);
const open = context.openEvxSession;

async function start(binary, next) {
  const polls = [], output = [];
  let release;
  const first = new Promise(resolve => { release = resolve; });
  const session = await open(async (name, params) => {
    if (name === "evxRequest") {
      assert.equal(params.program, "decoder");
      return {granted:true, terminal:"session-id", wall_seconds:42, ...(binary ? {binary:true} : {})};
    }
    assert.equal(name, "evxTerminal");
    assert.equal(params.terminal, "session-id");
    polls.push(params);
    if (polls.length === 1) return first;
    if (params.stop) return {done:true, message:"stopped"};
    return next(params, polls.length - 1);
  }, "decoder", chunk => output.push(chunk));
  assert.equal(session.binary, binary);
  assert.equal(session.persistentStorage, false);
  assert.equal(session.wallSeconds, 42);
  return {session, polls, output, release};
}

test("binary input is snapshotted, bounded and streamed unchanged through base64", async () => {
  const {session, polls, output, release} = await start(true, (params, n) => ({
    output_b64: params.input_b64, done: n === 8, message:"complete"
  }));
  assert.throws(() => session.write("text"), /Uint8Array/);
  const value = Uint8Array.from({length:8192}, (_,i) => (i*29 + 177) % 256);
  const expected = value.slice();
  session.write(value.subarray(0, 113));
  session.write(value.subarray(113));
  value.fill(0);
  assert.throws(() => session.write(new Uint8Array(1)), /queue full/);
  assert.equal(polls.length, 1);
  assert.equal(polls[0].input_b64, "");
  release({output_b64:""});
  assert.equal(await session.finished, "complete");
  assert.equal(polls.length, 9);
  assert.ok(polls.every(p => !("input" in p)));
  assert.ok(output.every(chunk => chunk instanceof Uint8Array && chunk.length === 1024));
  assert.deepEqual(new Uint8Array(Buffer.concat(output)), expected);
  assert.throws(() => session.write(new Uint8Array(1)), /closed/);
});

test("text sessions preserve Unicode input with legacy replies", async () => {
  const {session, polls, output, release} = await start(false, (params,n) => ({
    output:params.input, done:n === 2
  }));
  assert.throws(() => session.write(new Uint8Array(2)), /Expected text/);
  const text = "😀".repeat(256) + "é";
  session.write(text);
  assert.throws(() => session.write("😀".repeat(2048)), /queue full/);
  release({output:""});
  await session.finished;
  assert.deepEqual(polls.map(p=>Buffer.byteLength(p.input)), [0,1024,2]);
  assert.equal(output.join(""), text);
});

test("binary session stop waits for its outstanding poll and drops unsent input", async () => {
  const {session, polls, output, release} = await start(true, () => assert.fail("Unexpected extra poll"));
  session.write(Uint8Array.of(1));
  const stop = session.stop();
  assert.equal(stop, session.finished);
  assert.equal(session.stop(), stop);
  assert.equal(polls.length, 1);
  release({output_b64:"AP8="});
  assert.equal(await stop, "stopped");
  assert.deepEqual(output, [Uint8Array.of(0,255)]);
  assert.equal(polls.length, 2);
  assert.equal(polls[1].stop, true);
  assert.ok(!polls[1].input_b64);
});

test("a failed binary exchange closes without replaying any bytes", async () => {
  const {session, polls, release} = await start(true, () => ({error:"denied"}));
  session.write(Uint8Array.of(255));
  release({});
  await assert.rejects(session.finished, /denied/);
  assert.deepEqual(polls.map(p => p.input_b64), ["","/w==",undefined]);
  assert.equal(polls[2].stop, true);
});

test("denial and approval errors never start an exchange", async () => {
  const commands = [];
  assert.equal(await open(async name => { commands.push(name); return {granted:false}; }, "decoder"), null);
  await assert.rejects(open(async name => { commands.push(name); return {error:"offline"}; }, "decoder"), /offline/);
  assert.deepEqual(commands, ["evxRequest","evxRequest"]);
});

test("a notebook can ask for its saved snapshot and handle a denied launch", async () => {
  for (const granted of [true, false]) {
    const output = [];
    const session = await open(async (name, params) => {
      if (name === "evxRequest") {
        assert.equal(params.program, "notebook");
        assert.equal(params.terminal_options.persistent_storage, true);
        return granted ? {granted, terminal:"notes", persistent_storage:true} : {granted};
      }
      assert.equal(name, "evxTerminal");
      assert.equal(granted, true);
      return {done:true, output:"Saved note"};
    }, "notebook", text => output.push(text), {persistentStorage:true});
    if (granted) {
      assert.equal(session.persistentStorage, true);
      await session.finished;
      assert.deepEqual(output, ["Saved note"]);
    } else {
      assert.equal(session, null);
      assert.deepEqual(output, []);
    }
  }
});

test("snapshot access requires an explicit boolean and matching confirmation before any I/O", async () => {
  for (const [options, mode] of [
    [{persistentStorage:true}, undefined],
    [{persistentStorage:true}, false],
    [undefined, true],
    [{persistentStorage:"true"}, true],
    [Object.create({persistentStorage:true}), true],
  ]) {
    const commands = [];
    await assert.rejects(open(async (name, params) => {
      commands.push({name, ...params});
      if (name === "evxRequest") {
        return {granted:true, terminal:"notes", persistent_storage:mode};
      }
      return {done:true, output:"Do not display"};
    }, "notebook", () => assert.fail("Unexpected output"), options), /storage mode/);
    assert.equal(commands.length, 2);
    if (mode === true) assert.deepEqual(commands[0], {name:"evxRequest", program:"notebook"});
    assert.deepEqual(commands[1], {name:"evxTerminal", terminal:"notes", stop:true});
  }
});
