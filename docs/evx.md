# EVX: sandboxed execution for xite programs

EVX (Epix Virtual eXecution) runs untrusted WebAssembly programs published by
xites on the user's own machine, inside the EpixNet application, with access
only to explicitly granted capabilities. This document describes the runtime
as implemented in the `evx-*` crates. The product plan, security review and
prior-art research live outside this repository in the planning documents;
this page is the engineering reference for what exists in the tree.

Status: milestones 1 through 3 received an end-to-end implementation review.
The review fixes, regression evidence and release gates are tracked in
[`evx-review.md`](evx-review.md). Platform acceptance is tracked in
[`evx-platforms.md`](evx-platforms.md).
The candidate evidence checklist and source handoff procedure are in
[`evx-release-review.md`](evx-release-review.md).

A signed declaration is inspected inertly, granted through trusted wrapper
consent or the operator socket, and run once or on a durable background
schedule. macOS uses a confined child. Linux adds Landlock plus seccomp and
refuses execution when required confinement is unavailable. Windows runs the
same direct worker backend inside less-privileged AppContainers and Job
Objects, through the Pulley interpreter; see
[`evx-windows-backend.md`](evx-windows-backend.md). Pulley is also tested
as an interpreter backend on the Unix hosts. A separate macOS Developer ID
package can select the signed XPC backend; App Store and mobile product
integration remain open. The Android fixture does not enable product
execution. Mobile OS wake and chain operations remain separate work.
An external independent security review remains a release gate.
Compiler-free Pulley and mobile limits are described in
[`evx-mobile.md`](evx-mobile.md). Workspace read provenance and explicit
recovery are described in [`evx-workspace-provenance.md`](evx-workspace-provenance.md).

## Operator console

Pull down the fix icon, or focus it and press the down arrow. Open **EVX** and choose
**This xite** to review its signed programs and schedules, enable EVX, pause or resume a job,
or run it now. In **Resource limits**, compare the signed request, the current grant and the
host ceiling. Enter a new workspace quota in MiB and select **Save limits**. **Use signed
defaults** loads the defaults into the editor for review before saving.

Choose **All xites** to inspect active, queued, scheduled and recent runs on this node.
Selecting a completed run shows its outcome, timing, resource measurements and message.
The **Logs** tab shows the node log. Select an entry to read or copy its original text.

The local wrapper and operator socket can read `evxActivity {}` for node-wide activity or pass
`{"xite":"<address>"}` for a single xite. Each of the four lists returns up to 50 records after
filtering. `running` follows a request from acquiring its xite's execution lock through host-side
effects and completion. `queued` lists requests waiting for that lock. `scheduled` lists jobs of
enabled background grants in due order. `runs` lists retained completions newest first, including
host status and error messages. Times are Unix seconds. The current xite's detailed job status
also remains available through `evxStatus`.

`evxWorkspaceUsage` accepts the same optional xite parameter and defaults to the bound xite.
It reports the bytes and entries in the persistent EVX workspace, the current enabled grant's
storage limit, and the host ceiling. A missing workspace reports zero. A missing, expired or
revoked grant has a null limit. Usage fields are null when the workspace cannot be measured safely,
including an assigned Apple XPC workspace whose guest files are owned by its scoped file service.
Both commands work with EVX execution disabled. Pages and shared-gateway visitors cannot access
them. The operator socket may select another xite. A quota editor may pass both
`expected_generation` and `expected_limits_generation` to `evxSetLimits` to reject a save if
another operator has replaced the grant or changed the limits since the editor loaded them.
For persistent grants, the operator can increase the workspace quota above the publisher's request
up to the host ceiling. Lowering it preserves stored files. A staged replacement needs room for
both the existing file and the new bytes until commit. An allow-once token uses the program's
signed limits, clamped to the host ceiling.

## Crates

| Crate | Role | Trust |
| --- | --- | --- |
| `evx-api` | Shared types: closed capability set, limits, grants, IPC frames, strict JSON decoding, path and identifier validation. No I/O. | Dependency leaf |
| `evx-runtime` | Wasm feature profile, structural validator, Wasmtime engine configuration, precompilation, execution with fuel, epoch deadline and store limits. | Trusted code, hostile input |
| `evx-workspace` | Handle-relative workspace file operations: link-refusing reads, staged writes with a commit step, quota accounting, the cross-process lease. `openat` and `flock` on Unix, NT handle-relative opens and an exclusive directory handle on Windows. | Trusted code, used inside the confined helper |
| `evx-worker` | The confined binary. Modes `run`, `compile`, `file`, `file-read` and a harness-only `probe`. Confines itself before reading any input. | Untrusted after a guest starts |
| `evx-supervisor` | Broker, workspace lease, child processes, kernel resource observations, commit authorization, effect-outcome semantics. | Trusted |
| `evx-activation` | Ed25519-signed activation envelopes, immutable closure capture, two-phase admission, shared-source record verification. | Trusted |
| `evx-state` | SQLite durable model: grants with separate authority and limits generations, cumulative budgets, idempotent occurrences, atomic checkpoint plus outbox, mock destination. | Trusted |
| `evx-host` | Binds activation to the supervisor; JSON-on-stdin CLI for harnesses. | Trusted |
| `evx-declaration` | Strict parser and manifest binder for the signed `evx` section of a root `content.json`: programs, jobs, capability requests, limits; unsupported items disable only the affected work. | Dependency leaf, hostile input |
| `epix-evx` | The node's EVX plugin: grant store and workspaces under `private/evx/`, the `evx*` WebSocket commands (inspect, status, request, grant, revoke, limits, run once) and the activation of a xite's declared program through `evx-host`. | Trusted |
| `evx-windows-native` | Win32 primitives with no EVX policy: AppContainer profiles, Job Objects, LPAC launch and token validation, named pipes, ACLs, process accounting. Empty on other targets. | Trusted |
| `evx-windows` | The Windows native acceptance fixture: six LPAC/Job Object isolation cases and a real compile/run fixture, built on `evx-windows-native`. | Acceptance fixture |
| `evx-android` | Pulley execution and JNI bridge for a separate Android isolated service. Native accounting, lifecycle acceptance and product integration remain pending. | Platform work in progress |

Signed envelope verification also accepts a host-selected bounded reader through
`ActivationLoader::verify_reader`. Signature, identity, capability, version and
closure checks precede every read. Per-file and aggregate limits apply to the
returned bytes. The existing Unix descriptor reader remains available; other
platform hosts must provide their own confined source. Both this envelope path
and the node's signed-content path compile without Unix filesystem dependencies.

## Execution boundary

```text
EpixNet node (epix-evx plugin)
  -> read the xite's root content.json bytes; require the owner's signature and a complete core
  -> evx-declaration: parse the evx section strictly, bind entry + dependencies to the manifest hashes
  -> consent: the wrapper's dialog (Enable / Allow once / Deny) or the operator socket; a page can only ask
  -> evx-state: persistent xite grant (capabilities, profiles, limits, generations), allow-once tokens, run history
  -> evx-host: verify the content activation, capture closure, check binding against grant
  -> evx-supervisor: compile in a confined child, lease workspace, persist admission and version floor
       -> evx-worker run      (no filesystem, no network, no fork/exec; Wasmtime, fuel, epoch, store limits)
            evx.call -------> supervisor authorizes request under grant generation
       -> evx-worker file-read (read-only workspace authority)
       -> evx-worker file      (staged write; commit needs supervisor ack)
  -> reap children, release lease, report RunResult
```

Three layers hold the guest:

1. **Wasm profile.** MVP plus mutable globals, sign extension, saturating
   conversions, multi-value and bulk memory. SIMD, reference types, GC,
   exceptions, tail calls, threads, memory64, multi-memory and the component
   model are disabled at both the validator and the engine. The single import
   is `evx.call(i32,i32,i32,i32) -> i32`. Required exports are `run` and
   `memory`. Start functions and declared memory maxima are refused.
2. **Authority.** Every broker request is decoded strictly (duplicate keys,
   non-finite numbers and extra fields are refused), checked against the
   grant's capabilities and the activation's declared capabilities, and
   re-checked under the grant generation at the file commit boundary. A
   limits change during a helper's lifetime denies that commit.
3. **OS confinement.** On macOS the worker applies a deny-default Seatbelt profile to
   itself through `sandbox_init` before reading its first frame: no network,
   no fork or exec, no Mach lookups, no executable file mappings, read access
   to system libraries and its own binary only, plus one workspace directory
   for the file helper. Hard `RLIMIT_CPU`, `RLIMIT_NOFILE` and `RLIMIT_CORE`
   apply on top. The supervisor samples CPU and RSS from the kernel and kills
   on deadline; it never trusts a worker's own measurements. Linux uses
   Landlock ABI 3 filesystem rules and a seccomp syscall allowlist, installed before
   input. Unsupported kernels fail closed. Child launch seals inherited
   descriptors except the protocol streams and the explicit workspace lease.

## Effect semantics

A write is staged by the file helper as `.pending-<random>`, synced, then the
helper reports `prepared`. The supervisor re-authorizes the original request,
checks the limits generation and the deadlines, and only then sends `commit`.
Any failure after that point yields `effect_unknown`: the file may have
changed and the caller must reconcile before retrying. A helper that blocks is
killed at the native-call deadline without stalling the supervisor. The
workspace lease is an `flock` on the directory descriptor; the helper inherits
it, so a supervisor crash leaves the lease with the helper until the helper is
stopped.

Before authorizing a write, the host durably records its content digest outside
the workspace. Read responses must match an authorized digest before any bytes
reach the guest or response history. This protects against file substitution
that link-count checks alone cannot exclude. An uncertain write retains the
previous and pending digests until explicit host reconciliation. Existing
unregistered files are preserved but not automatically trusted.

Scheduled admission also persists an `execution_started` marker before the
worker starts. After a crash, only reservations that never reached admission
may run in their still-current slot. Admitted reservations close as
`effect_unknown` and require explicit reconciliation before the job resumes.
This is conservative: a crash just before spawning can also require review.
It avoids claiming exactly-once execution for non-transactional file writes.
Completed rows may be pruned, but replay and reconciliation guards survive
publisher removal and re-registration of a job. Limits updates modify limits
atomically and never restore a revoked grant.

## Fixes carried from the proof of concept review

- A denied signed update no longer advances the version floor: `verify` is
  separate from `admit`, and compilation happens between them.
- Durable budgets have separate authority and limits generations. Current
  process limits are enforced live; reducing fixed Wasm memory or fuel limits
  cancels the invocation so it cannot continue under the old store limits.
- Workspace paths reject `..`-prefixed components (covering macOS named forks),
  control and format characters, and the staging prefix.
- The sandbox profile no longer grants the whole interpreter tree; it names the
  system library roots, the binary and the workspace.

## Tests

The suites cover strict parsers, restricted Wasm features, signatures,
workspace containment, hostile IPC, live revocation and limits, durable
recovery, management authority, and the node's real worker path. Current
executed counts and boundaries are in the review report; a test count alone
is not a security guarantee.

```sh
cargo test -p evx-api -p evx-declaration -p evx-runtime -p evx-workspace \
  -p evx-activation -p evx-state -p evx-worker -p evx-supervisor \
  -p evx-host -p epix-evx --locked
cargo test -p evx-runtime --features pulley --locked
python3 packaging/macos/test-evx-package.py
```

The supervisor and host integration tests build and launch the real
`evx-worker` binary and the `hostile_peer` example themselves.

The supervisor and host integration tests run on macOS and Linux. Linux
acceptance requires `EVX_REQUIRE_LINUX_CONFINEMENT=1` and a kernel with
Landlock ABI 3 or newer. The refusal test also runs on kernels without it. Interpreter tests
on a desktop do not establish iOS device support.

## Known limits and remaining milestones

- Ordinary IPC JSON bodies are capped at 131,072 bytes. Compiler artifact
  replies and the initial guest frame have a separate 262,144-byte ceiling.
  Base64 and envelope overhead leave source inputs below 96 KiB and compiled
  artifacts below 192 KiB. Compiler stdout and stderr together are capped at
  262,144 bytes. The validator's 1 MiB module ceiling is
  a structural bound, not a promise that a module fits this transport.
  Oversized compiler inputs and guest initialization frames fail before
  the corresponding child is spawned. Larger programs need a separately
  bounded transport design and resource tests.
- Direct node execution now requires a durable host lifecycle journal. Legacy
  nonempty roots without it receive a reboot barrier and remain inspectable.
  A verified OS boot change permits process recovery while preserving uncertain
  workspace effects. Corrupt metadata remains refused; see
  [`evx-direct-lifecycle.md`](evx-direct-lifecycle.md).
- The Apple XPC adapter now exercises authentication, execution, file effects,
  termination, accounting and restart quarantine in signed development bundles.
  A trusted opt-in development node assembly also tests consent, manual runs,
  scheduling, file recovery and revocation through that backend.
  The Developer ID node bootstrap and package assembly now have signed fixture
  coverage, including installation under `/Applications`. Actual release signing
  and version/device acceptance remain required. App Store packaging still needs
  a compatible outer host and separate acceptance; see
  [`evx-platforms.md`](evx-platforms.md).
- Pulley removes executable-code generation at execution time. Its compiler
  still needs containment, and iOS needs a device-tested host, interruption
  handling and explicit memory policy. Windows executes through Pulley inside
  AppContainers; see [`evx-windows.md`](evx-windows.md) and
  [`evx-windows-backend.md`](evx-windows-backend.md). The Android
  isolated-service runtime adapter has no product admission path; see
  [`evx-android.md`](evx-android.md).
  The node includes EVX on macOS, Linux and Windows with its `evx` feature
  enabled. Mobile targets and the native messaging host omit execution and
  management commands. The supervisor, worker, host and workspace crates
  share one code base across the three desktop platforms; only the child
  launch, measurement and termination mechanics and the workspace lease
  differ per platform.
- Linux positive containment passed on Debian 13 ARM64 with Landlock ABI 6.
  Broader supported-kernel, architecture and package coverage remains required;
  see [`evx-linux-acceptance.md`](evx-linux-acceptance.md).
- RSS is sampled, not capped. Native allocations can overshoot between polls.
- Background jobs run inside the desktop node. Mobile OS wake, general publication,
  retained streams, shared-data APIs, chain operations and the resource
  dashboard remain separate work.
- The trusted UI boundary includes escaped template values, single-pass
  substitution, framing restrictions and authenticated wrapper commands.
  See [`wrapper-sandbox.md`](wrapper-sandbox.md).
- Bounded fuzz campaigns and a separate internal review are documented in
  [`evx-review.md`](evx-review.md). Longer campaigns, OS-specific crash testing,
  and an external independent audit remain release gates.


## Signed tracker contributions

A xite can declare the argument-free `trackers.refresh` capability and a
`{"type":"daily_utc","minute":720,"missed":"coalesce"}` job. The UTC minute
ranges from 0 through 1439. New daily jobs wait for their first scheduled
minute. An existing overdue job can catch up when the node returns.

Publishing starts disabled on every installation. The user selects an xID
and approves the xite's EVX request. A successful guest invocation that asks
for a refresh lets the node download the feeds listed in the root-signed
`sources.json`. The node writes and signs that user's
`data/users/<auth address>/trackers.txt` and announces the child manifest.
Closing the browser leaves the job running in the desktop
node. Revoking the grant stops future contributions. A successful local
signature can precede delivery when no peers are online.

The guest supplies at least 4,096 writable output bytes to `evx.call`. The
broker replies `{"ok":true,"queued":true}` to an accepted request. The
node performs one refresh after the guest returns successfully. Fetching and
publication share the remaining invocation wall time, up to 30 seconds. The
run history reports whether the node signed the contribution locally and
whether any peer acknowledged it.

Before **Enable** or **Run once**, the trusted wrapper shows the full HTTPS URL
of each feed and its fallbacks in order. EpixNet obtains these URLs from the
verified xite and stores the approved destinations with a persistent grant.
The node checks every destination before fetching any feed, including fallbacks
that a successful primary might never need. The HTTPS host restrictions and
redirect blocking still apply.

A publisher can update the data at an approved URL. Removing or reordering URLs
within a persistent grant also allows the schedule to continue. Adding a new
path or fallback requires approval, even on a previously approved host. The
affected scheduled job waits until the user approves the revised list.
Reviewing new URLs keeps the resource limits saved for that tracker grant.
An allow-once token binds the exact set of destinations at approval. A changed
set requires a new token.

Approval also binds the selected xID signing address. Selecting another identity
requires its own approval. A page can request the wrapper's opt-out confirmation
with `evxRequestRevoke`.

EVX state schema 11 adds the approved tracker URLs to the signing identity
introduced in schema 10. Existing tracker grants require one new approval
before they can fetch again. Other capabilities keep their existing grants.
Older node versions refuse a newer EVX database.

### Choosing which list the node reads

In **Settings > Network > Announcer list xite**, enter one of the following
paths, replacing `<address>` with the shared xite address.

| Source | Setting |
| --- | --- |
| Newest verified user list | `{data_dir}/<address>/data/users/{newest_dir}/trackers.txt` |
| A trusted xID, including your own | `{data_dir}/<address>/data/users/mud.epix/trackers.txt` |

The same user paths also work in **Tracker files**, one path per line.
Beacon requests a sync and resolves the settings on every discovery cycle
(about five minutes, plus sync time). It ranks available contributions by
their signed modification time and breaks ties by directory name. It checks
the signed file size and hashes and the contributor's chain-linked identity.
The named form considers only that xID's contributions, including lists
stored under one of its signing addresses. A reader can use either option
without enabling EVX publishing. The selected snapshot is replaced on refresh.
