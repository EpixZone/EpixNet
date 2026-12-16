# EVX AssemblyScript compiler

The EpixNet wrapper builds a program or verifies a signed one on the local machine. It starts a fresh worker for each compilation. The worker receives source text, compiles it in memory and exits. It never executes the resulting Wasm.

## Build a local file

With Node.js 20 or later, run the following from the repository root. The CLI uses the worker bundled with EpixNet and needs no installed npm packages or network access.

```sh
node tools/evx-compiler/evx.mjs build tools/evx-compiler/example/refresh.ts refresh.wasm
node tools/evx-compiler/evx.mjs verify tools/evx-compiler/example/refresh.ts refresh.wasm
```

The example asks the EVX broker to refresh trackers and requires an exact acknowledgement. Compiling it makes no broker calls. The build command refuses to overwrite a file. Verification compares the full output with the named file. Exit code 0 means success, 1 means the bytes differ, and 2 means the operation failed.

Use the CLI for local development. Before granting access, use EpixNet's verification flow. It also checks the signed Xite files and validates the module against the EVX Wasm profile. A match does not assess what the code does.

## Publish a program

Keep the program's source and Wasm together under the same base name, for example `evx/refresh.ts` and `evx/refresh.wasm`. Place [build.json](example/build.json) in that directory. Include all three in the root manifest's signed `files` map and point the EVX program entry at the Wasm. The directory can hold several programs with the same profile. Only the Wasm is a runtime entry. No SDK file needs to be published.

The profile `assemblyscript-0.28.21-evx-v1` takes one UTF-8 source file up to 64 KiB. It accepts [AssemblyScript](https://www.assemblyscript.org/introduction.html), a TypeScript variant with explicit Wasm types. Export `run(): i32`. The compiler reads the entry at a fixed virtual path, `refresh.ts`, so local filenames cannot affect the output. It can import the standard library and the built-in [EVX SDK](../../ui/media/evx-sdk.ts) at `./evx`. It cannot load packages, custom transforms or publisher-selected switches.

```ts
import { expectReply } from "./evx";

export function run(): i32 {
  expectReply('{"op":"trackers.refresh"}', '{"ok":true,"queued":true}');
  return 0;
}
```

The SDK sends messages through `evx.call` and uses 4 KiB each for input and output. `expectReply` stops the guest if the reply differs. `request(message)` returns a string, including any broker error reply. The stub runtime retains allocations until the invocation ends. For repeated calls with a fixed expected reply, `expectReply` avoids allocating a string for each response.

The fixed compiler options are `--runtime stub --use abort= -Oz`. A built-in transform puts runtime initialization at the beginning of the exported entry when needed. EVX controls the first call to the guest. The worker caps output at 512 KiB. More restrictive host limits still apply.

## Reproduce the compiler

From this directory, use Node.js 20 or later and npm 10 or later. Only this maintainer step requires the locked build dependencies.

```sh
npm ci --ignore-scripts
npm run check
npm test
```

`npm run check` rebuilds the gzip bundle in memory and compares both bytes and SHA-256 against the checked-in files. `npm run build` replaces both files. Keep the profile stable for published Xites. Changes to the generated Wasm, SDK behavior or toolchain require a new profile and matching tests.

[build.mjs](build.mjs) combines the worker, SDK and pinned compiler components. It decodes AssemblyScript's embedded math helper in memory so the worker can run without network or data URL access. The bundled script includes the Apache 2.0 license, AssemblyScript's NOTICE and the copyright notices for AssemblyScript, Binaryen and long.js. The exact versions and package integrity hashes are in [package-lock.json](package-lock.json).

## Test the wrapper

From the repository root, use a local Playwright installation with Chromium.
Set `EPIX_BROWSER_TEST_TOOLS` to its `node_modules` directory if it is outside
the repository.

```sh
cargo build --locked -p evx-worker
cargo build --locked -p epix-evx --example wrapper_fixture
node ui/tests/evx-console-browser.cjs
node ui/tests/evx-source-browser.cjs
```

The signed fixture tests both loopback and HTTPS host mode. It checks exact
matches, different source producing different bytes, persistent results,
permission prompts and rejection of page-supplied builds. See the
[wrapper command examples](../../docs/evx.md#call-the-compiler-from-a-xite).
