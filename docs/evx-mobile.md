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

For a [foreground text session](evx-terminal.md#running-a-terminal-on-a-phone),
start the program from the xite. Review its signed destinations and optional
snapshot quota before choosing **Allow once**. The broker supports scoped
HTTP(S), TCP, UDP, ping where available and EpixNet peer messages. Direct
traffic can expose your IP address. Offline and proxy policy still apply.
Each terminal launch asks again, even on a xite enabled for scheduled jobs.

The app stops the guest on backgrounding. A persistent program can restore
its last committed snapshot on the next approved launch. Temporary sessions
cannot read or change that snapshot. See the [developer example](evx-terminal.md#adding-mobile-networking-and-storage-to-a-xite)
for the declaration, page API and guest calls.

| Resource | Ordinary mobile program ceiling |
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
at fuel refills and broker calls. For ordinary programs it treats the CPU allowance
as a wall time limit. Guest limits do not cap the whole app's memory or measure CPU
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
Disabling all schedules and periodic sync removes the request.

The job can boot a cold node. Before spending a slot, EVX requires a live
EDX peer exchange for the xite. It tries known peers and tracker discovery
for up to 15 seconds. When several xites are due, EVX shares the remaining
wake time among their peer checks and reserves time for execution. If an
older job has no reachable peer, it stays due for a later wake while EVX
checks the other xites. A saved peer or a network connection alone cannot
satisfy the test.

If an EVX run fails with periodic sync off, the Android app rechecks the
schedule. If work is still due, the app requests one retry after a minute.
Another failure leaves retries to Android’s exponential backoff. A future
schedule keeps its own start time, and an empty schedule cancels the wake.

If a due xite’s declaration or a required file is unavailable, EVX pauses
the job and requests another check in five minutes, subject to the daily
budget and the OS schedule. This request survives a restart. A verified
inspection can clear that pause. Jobs you paused yourself or that require
workspace recovery still wait for your action.

Only one scheduled program runs at a time. A normal wake waits for node
effects including the publication attempt and the durable result. A peer
can still disconnect after the probe. Check the run history for an
acknowledgement or a local-only signature. EVX releases the OS job, clears
the indicator and waits without a scheduler timer until another opportunity
or a foreground session. The OS manages the host process. An expired
opportunity cannot authorize work in a later wake. The app caps each wake
at 120 seconds on Android and 90 seconds on iOS. The OS can end it sooner.

On Android, allow notifications to see the status icon and silent notification
during a wake. On iOS, tap the toolbar network icon to turn on the optional
app icon badge. Declining notification permission leaves scheduling available.

## Periodic xite sync

On iOS or Android, open the network status panel, follow the link to
**Background sync** in Config, and enter a whole number of minutes. Use
0 (the default) to turn it off. Values from 1 to 10080 request a check
at intervals up to a week. Save the settings and leave the app. The first
check is eligible immediately. After a completed pass, the interval starts
again. The OS can defer or suppress execution, especially on battery power,
without network connectivity, or after a force stop. Frequent checks can
increase data and power use.

The node stores the interval as `mobile_sync_interval_minutes`. Turning
periodic sync off preserves notification preferences and leaves separately
approved EVX jobs enabled. Sync works even if you decline notifications.

Each opportunity shares the existing OS request and deadline with EVX.
The update coordinator checks serving xites through the existing routing
and registration checks, with up to four active passes. It checks signed
root and user content, merge files and pool shards. Paused xites are
excluded. It saves incomplete work under `private/mobile-sync.json` so
large collections can finish over multiple wakes. Once the requested
interval elapses, all active xites become eligible again even if a slow
peer never finishes. Unreachable peers can leave a local copy unchanged.
The shell releases the task after the pass or on cancellation. No extra
always-on service or in-process wake timer is installed.

## Background alerts

Config sets a shared sync interval. Each xite asks separately for permission
to alert you on this device. In Epix Mail, open **Settings**, turn on
**Background alerts on this device**, and confirm the xite address in
EpixNet. Allow notifications for EpixNet in your phone’s settings. You can
turn off the xite’s switch at any time. Browser pop-ups, EVX execution
grants and the iOS activity badge have their own controls.

The node stores approved addresses in `private/mobile-notifications.json`.
Global and per-xite mutes suppress alerts without deleting those approvals.
During each sync, the node checks two sources.

* **Epix Mail** checks for newly indexed, unread incoming messages in an
  enabled, unarchived inbox. A cursor in `private/channels.db` tracks the
  last accounted-for message. Previous mail and sent messages do not
  trigger a new alert.
* **Other xites** use the dashboard notification count for each approved
  active address. The node stores aggregate counts in
  `private/mobile-activity.json`. The first snapshot establishes a baseline.
  A later sweep alerts only when the count increases over the previous
  foreground or completed sync baseline. A change that leaves the count
  unchanged will not generate an alert.

The shell posts at most one generic notification for the batch. If both
sources have updates, the alert reads “New mail and xite activity”. It
contains no xite names, identities, subjects or message text. The shell
acknowledges the batch only after the OS accepts the notification.
Returning to the foreground lets the open app handle current activity.

### Adding a switch to another xite

Use the local wrapper’s session. Its address identifies the calling xite.
The xite cannot pass a different address, change the sync interval or choose
the system alert text. A xite needs a dashboard notification count to
generate activity alerts.

```js
Page.cmd("mobileNotificationStatus", [], showPreference)

// Call only when the user changes the switch.
function changePreference(enabled) {
  Page.cmd("mobileNotificationSet", {enabled}, showPreference)
}
```

Both commands return an object such as
`{"supported":true,"enabled":false,"interval_minutes":15}`. Show the switch
only if `supported` is true. Older nodes may return an error or ignore the
command. `enabled` reports the stored choice even if the interval is zero,
the xite is muted or OS permission is unavailable. The wrapper asks for
confirmation before enabling a new grant. If the user declines, the reply
retains the previous value. Render the returned state and handle errors
without assuming the grant changed.

## Testing

Run `python3 scripts/test-evx-mobile.py` on macOS or Linux for the mobile
service with a real loopback EDX peer, temporary identities and local feed
responses. The test checks a delayed peer, a signed publication, the stored
result, duplicate prevention, offline cancellation, progress past an
offline xite, a cold recheck after a missing file and workspace recovery
from a guest trap. With an Android NDK toolchain configured for Cargo, add
`--android emulator-5554` using the actual ARM64 emulator serial to run both
binaries inside the emulator.

The [Android app test](../shells/android/tests/run-evx-emulator.py) uses
a disposable emulator and a debug APK. The [iOS instructions](../ios/README.md#test-evx-on-ios)
cover the simulator and physical device. The app tests inject the OS wake
and use a signed calculation with a known result. Pass `--wait-for-retry`
on Android to let the OS dispatch the recovery wake after a peer outage.
Check natural delivery on devices separately.

### Cold recipient lab

The opt-in `mobile_sync_lab` integration test runs the same node sweep on
a host. Use a dedicated EpixChain devnet with two linked test identities,
the directory xite, a signed mail xite and peered EpixNet clients. Verify both bundles, send and
read a control message, then shut down the recipient. Use a disposable
copy of its data root, with all chain endpoints and peers set to the lab.
The commands below provision a one-minute interval and a mail grant in
the stopped test copy. Set `EPIX_LAB_MAIL_XITE` to the lab’s signed mail
address if it differs from the default. This test updates the local inbox
and acknowledges the simulated alert without posting a system notification.

```sh
export EPIX_TEST_SYNC_ROOT=/path/to/disposable/recipient
export EPIX_CMT_RPC_URL=http://127.0.0.1:36657
export EPIX_XID_RPC_URL=http://127.0.0.1:11317
export EPIX_LAB_MAIL_XITE=epix1pvta40a8d944w3npr9ztqrfh3wec53hh2je4fa
python3 - <<'PY'
import json
import os
from pathlib import Path

os.umask(0o077)
private = Path(os.environ["EPIX_TEST_SYNC_ROOT"]) / "private"
assert (private / "channels.db").is_file()
config = private / "config.json"
settings = json.loads(config.read_text())
settings["mobile_sync_interval_minutes"] = "1"
config.write_text(json.dumps(settings))
file = private / "mobile-notifications.json"
grants = json.loads(file.read_text()) if file.exists() else {}
grants[os.environ["EPIX_LAB_MAIL_XITE"]] = True
file.write_text(json.dumps(grants))
PY
cargo test --locked -p epix-node --no-default-features --test mobile_sync_lab -- --ignored --nocapture
```

While the recipient process is closed, send it a new Epix Mail message
and wait for the sender's outbox to drain. Once the saved interval elapses,
repeat the command with `EPIX_TEST_NEW_MAIL=1`. Wait another interval and
repeat with that variable unset. The three runs should report no alert,
one alert, then no duplicate. Each run checks that an immediate extra wake
skips the sweep. Verify platform delivery separately on a fresh device
profile with the same signed fixtures.
