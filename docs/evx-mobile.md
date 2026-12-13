# EVX on iOS and Android

The iOS and Android apps include EVX. Each xite needs your permission before
it can run a program. Scheduled jobs wait for a live EpixNet peer for that
xite. The phone controls when background work can run.

**Only enable publishers you trust.** The mobile interpreter runs inside
the app process. A flaw in the interpreter could crash the app or expose
your node, wallet or other xites. A signature identifies the publisher.
It cannot establish that a program is safe.

## Granting access

1. Open the xite, pull down the fix icon and choose **EVX** > **This xite**.
2. Choose **Review and enable EVX**. Check the publisher, programs, permissions,
   limits and schedules. For tracker contributions, also check the signing
   identity and every feed URL, including fallbacks.
3. Choose **Enable EVX for this xite** to allow scheduled work with the page
   closed. This also covers signed updates from the same publisher within
   the approved permissions and limits.

For a single foreground run, choose **Review and run once** on an eligible
program and then **Allow once**. This grants no future access.

Use **Pause** or **Resume** to control one job. **Turn off EVX** revokes
the xite's grant. The console shows when each job is due and records the
outcome of recent runs.

## What runs on the phone

The node checks the signed declaration and file hashes against the current
grant. The `mobile-wasmi-v1` backend creates a fresh Wasmi interpreter for
each binary `wasm-core-v1` program. It shares the desktop Wasm validator and
ABI, with tighter resource limits. The sole import, `evx.call`, suspends
execution for a typed request. The guest has no direct network, filesystem
or native API access. The app loads no publisher-supplied engine artifacts
and uses neither WASI nor a JIT.

| Resource | Mobile ceiling |
| --- | --- |
| Wasm binary | 64 KiB |
| Linear memory | 4 MiB |
| Value stack and recursion | 256 KiB and depth 128 |
| Fuel, including function translation | 10,000,000 units |
| Host calls, including malformed requests | 64 |
| Guest wall time | 30 seconds |
| Host call time | 5 seconds |
| Workspace per xite | 128 text entries of 2 KiB each, 256 KiB total |

The effective grant can set lower limits. The interpreter checks cancellation
at fuel refills and broker calls. It also treats the CPU allowance as a wall
time limit. Guest limits do not cap the whole app's memory or measure CPU
and resident memory separately for each program. The desktop worker runs
in a separate process. The [mobile isolation experiments](evx-mobile-isolation.md)
and [Android isolated service](evx-android.md) remain separate from the apps.

## Storage and publication

The node keeps grants, job history and workspaces under `private/evx/`.
`workspace.read` and `workspace.write` operate on a private in-memory copy
of the xite's `workspace.json`. Changes commit together after a successful
run and a final permission and deadline check. If the node cannot confirm
the commit, the job pauses with `effect_unknown`. Review the run and use
**Recover workspace** before resuming.

A guest with `trackers.refresh` can queue a refresh. After a successful run,
the node checks the approved signing identity and feed URLs before fetching,
signing and sharing the contribution. The guest cannot choose a destination
or read the signing key. A local signature and a peer acknowledgement are
separate outcomes. See [signed tracker contributions](evx.md#signed-tracker-contributions).

## From wake to sleep

When the app leaves the foreground it asks Android JobScheduler or iOS
BGTaskScheduler for a network-connected opportunity at the next eligible
time. A schedule gives the earliest start. The OS may defer it for power,
connectivity or usage reasons. Missed slots do not build up a backlog.
Disabling all schedules removes the request.

The job can boot a cold node. Before spending a slot, EVX requires a live
EDX peer exchange for the xite. It tries known peers and tracker discovery
for up to 15 seconds within the OS allowance. If no peer answers, the job
remains due for retry. A saved peer or a network connection alone cannot
satisfy the test.

Only one scheduled program runs at a time. A normal wake waits for node
effects including the publication attempt and the durable result. A peer
can still disconnect after the probe. Check the run history for an
acknowledgement or a local-only signature. EVX releases the OS job, clears
the indicator and waits without a scheduler timer until another opportunity
or a foreground session. The OS manages the host process. An expired
opportunity cannot authorize work in a later wake. The app caps each wake
at 120 seconds on Android and 90 seconds on iOS. The OS can end it sooner.

On Android, allow notifications to see the EVX icon and silent notification
during a wake. On iOS, tap the toolbar network icon to turn on the optional
app icon badge. Declining notification permission leaves scheduling available.

## Testing

Run `python3 scripts/test-evx-mobile.py` on macOS or Linux for the mobile
service with a real loopback EDX peer, temporary identities and local feed
responses. The test checks a delayed peer, a signed publication, the stored
result, duplicate prevention, offline cancellation and workspace recovery
from a guest trap. With an Android NDK toolchain configured for Cargo, add
`--android emulator-5554` using the actual ARM64 emulator serial to run both
binaries inside the emulator.

The [Android app test](../shells/android/tests/run-evx-emulator.py) uses
a disposable emulator and a debug APK. The [iOS instructions](../ios/README.md#test-evx-on-ios)
cover the simulator and physical device. The app tests inject the OS wake
and use a signed calculation with a known result. Check natural delivery
on devices separately.
