# Interactive EVX sessions

A Xite can exchange text with a running core Wasm program on Android, iOS
and desktop. The page owns the interface. It can send button presses, form
values or newline-delimited JSON and render results in its own controls.
The guest keeps its state between calls. Desktop also supports binary sessions.

The local wrapper handles consent. The node brokers the stream, verified
dependency reads, snapshot storage and approved network operations.

## Running a terminal on a phone

Open `linux.epix`, choose **5 minutes** and select **Temporary** or
**Persistent**. Tap **Boot Linux**, review the destinations and storage
choice and choose **Allow once**. To test a persistent boot, run
`echo hello > /root/note` and `poweroff`. Wait for shutdown, start another
persistent session and run `cat /root/note`. A temporary session has no
access to the saved snapshot. With direct access enabled, try
`net get https://example.org/` in either mode.

Only one interactive program can run at a time on a phone. Each launch
requires fresh consent. Leaving the foreground stops execution and closes
the sockets. A program can restore its last committed snapshot on its next
approved launch. Unsaved RAM, live connections and input are lost at exit.
Binary sessions, custom resources and unlimited runtime remain desktop only.

The mobile terminal ceiling is 64 MiB of Wasm memory, 300 billion fuel,
16,384 calls, 5 seconds per call, 60 seconds of active execution and
300 seconds elapsed, including startup. Execution ends at the first limit
reached. Active execution excludes broker waits and time spent suspended
by the host. The guest shares the app process. These limits do not measure or cap
the memory of the whole app. Ordinary mobile programs retain their
smaller budgets.

## Keeping a terminal responsive on a phone

When the guest has nothing to send, call `terminal.io` with empty output
and a positive `wait_ms`. After repeated empty reads, EVX measures how much
fuel and active time the guest uses between polls. If that pace would
leave little time for user commands, the host waits before resuming the
interpreter. Input, peer messages, shutdown and revocation interrupt that
pause. After input or output, EVX gives the guest 1.5 seconds for
follow-up work. It retains the previous idle rate and excludes the
command from the next sample. The broker still honors the requested
I/O timeout.

This applies to any mobile text session. A guest that treats a poll as a
clock tick can advance more slowly while idle. Use a zero wait for work
that is ready to run. Busy loops still consume fuel and active time, and
reaching either limit ends the session. Persistent sessions receive the
existing shutdown signal in the final seconds so they can save data.

## Adding mobile networking and storage to a Xite

Use `evxInspect` to check `host.mobile_interpreter` and
`host.mobile_interactive`. Older mobile hosts lack the latter flag and
only support temporary offline terminals. In a signed `wasm-core-v1`
program with `allow_run_once: true`, declare the capabilities it uses.
For example, a notebook that fetches a public reference and saves drafts
could include the following fields.

```json
{
  "capabilities": [
    {"api": "terminal.io"},
    {"api": "terminal.storage"},
    {"api": "network.http", "destinations": ["example.org:443"]}
  ],
  "limits": {"storage_bytes": 1048576}
}
```

On a user action, call the [session helper](../crates/epix-evx/examples/interactive/session.js)
with `openEvxSession(command, "notebook", render, { persistentStorage: true })`.
The lower-level request is `evxRequest` with
`{ program: "notebook", terminal_options: { persistent_storage: true } }`.
Omit the option for a temporary session. The wrapper shows the exact network
scopes and storage choice. Mobile tokens bind both choices to the approved
program and signed declaration. Scheduled jobs cannot use these permissions.

In the guest, use [network calls](#direct-connections) through `evx.call`.
For storage, send `{"op":"terminal.storage","operation":{"action":"status"}}`.
If enabled, read the previous snapshot in chunks with `read` and a byte
`offset`. To checkpoint, use `begin`, sequential `append` operations with
`offset` and `data_b64`, then `commit` with the total `bytes`. Check each
reply. Commit changes while the app is active so an interruption leaves the
last complete snapshot available. The maximum snapshot is 4 MiB per Xite
and program. A signed zero-byte legacy storage request gets 2 MiB.

## Opening a session

Declare a program with `allow_run_once` and exactly one of `terminal.io`
or `session.binary`. It can also request `program.read` and the
[network capabilities](#network-permissions). Scheduled jobs
and native file helpers cannot use interactive programs.

1. On a user action, send `evxRequest` with the program name to the local
   wrapper. The wrapper inspects the signed declaration and presents the
   program, publisher, limits, capabilities and network implications.
2. Denial starts nothing. After approval the wrapper passes the inspected
   declaration digest to `evxRunOnce`. A one-use token stays in the wrapper.
   On desktop, Enable stores a grant. Later desktop boots can reuse it with
   `boot_intent: true`
   when the wrapper sees a browser user gesture and the grant covers the
   declaration and session settings. The service rechecks the declaration
   and grant before execution.
3. The page receives a random `terminal` identifier and `wall_seconds`.
   Send `evxTerminal` with the identifier and optional UTF-8 `input`.
   Each response contains `output`, `done` and an optional `message`.
   Keep one exchange in flight, polling with empty input between keys.
4. Send `stop: true` with the identifier to terminate. Revocation, worker
   exit, resource exhaustion and a lack of polling for about 30 seconds
   also end the session.

The channel is bound to a single socket and its Xite. A page can call
`evxResumeTerminal` after refresh. The wrapper supplies a private ticket
from session storage or the same browser profile's local storage. The node
transfers ownership to the new socket and replays up to 64 KiB of output.
If the ticket is unavailable, the node reports that a terminal is running.
The local wrapper can ask the user to confirm reconnecting and issue a
replacement ticket. Gateway visitors cannot open or attach to a session.
Treat terminal input as visible to the Xite's code. The node holds the
ticket and transcript in memory and leaves them out of EVX run history.

## Example with two buttons

The [session helper](../crates/epix-evx/examples/interactive/session.js)
accepts a promise-based Xite command function, a program name and an
output callback. Copy it into your Xite and call it from a user action.

```js
const session = await openEvxSession(command, "counter", text => {
  count.textContent = text.slice(-1);
});
if (session) {
  plus.onclick = () => session.write("+");
  minus.onclick = () => session.write("-");
  stop.onclick = () => session.stop();
  await session.finished;
}
```

A declined request returns `null`. The helper serializes polls, buffers
keystrokes and closes the session on an error. Handle failures and disable
controls on exit as shown in [counter.js](../crates/epix-evx/examples/interactive/counter.js).
Output is a UTF-8 stream. One read can contain several messages or part
of a message. Buffer incomplete records if you use JSON lines.

To try it in an existing Xite, compile [counter.wat](../crates/epix-evx/examples/interactive/counter.wat)
with `wat2wasm counter.wat -o counter.wasm`. Copy the Wasm and both scripts
to the Xite root, add this entry to `evx.programs` in your version 1
declaration and sign the updated files.

```json
{
  "counter": {
    "runtime_profile": "wasm-core-v1",
    "entry": "counter.wasm",
    "allow_run_once": true,
    "capabilities": [{"api": "terminal.io"}],
    "limits": {"wall_seconds": 60, "host_calls": 512, "fuel": 1000000}
  }
}
```

Add these controls and call `connectCounter(command)` when the wrapper
connection opens. The counter wraps between zero and nine. It requests
only text I/O. No data files, network grant or workspace are needed.

```html
<output id="count">0</output>
<button id="start" disabled>Start</button>
<button data-step="-" disabled>Subtract</button>
<button data-step="+" disabled>Add</button>
<button id="stop" disabled>Stop</button>
<output id="status"></output>
<script src="session.js"></script>
<script src="counter.js"></script>
```

## Binary data

Use [echo.wat](../crates/epix-evx/examples/interactive/echo.wat) with
`"capabilities": [{"api":"session.binary"}]` to try a byte stream.
The wrapper returns `binary: true` with the handle. The same helper
accepts and returns `Uint8Array` chunks, including zeros and non-UTF-8 bytes.

```js
const session = await openEvxSession(command, "echo", bytes => {
  console.log(Array.from(bytes));
});
if (session) {
  session.write(Uint8Array.of(0, 127, 128, 255));
  stop.onclick = () => session.stop();
  await session.finished;
}
```

At the wrapper boundary `evxTerminal` uses `input_b64` and `output_b64`
in binary mode. Each value in a field ending in `_b64` is standard
padded base64. Limits count decoded bytes. Keep a buffer or frame records
in the application if individual message boundaries matter.

## Bounds and host calls

Desktop allows one live terminal per Xite and four per service. The
input queue holds 8 KiB, with at most 1,024 bytes per exchange. Pending
output is bounded at 256 KiB. Overflow stops the run. A single attached
worker has an 8 MiB aggregate output quota and at most 16,385 frames.
Approved persistent sessions have a 64 MiB aggregate IPC quota to transfer
snapshots within the same frame and call limits.
Ordinary workers keep their existing quotas.

| Limit | Ordinary desktop | Interactive desktop |
| --- | ---: | ---: |
| Timed session | 30 s | 600 s |
| CPU time | 30 s | 180 s |
| Fuel | 1 billion | 1,000 billion |
| Broker calls | 256 | 16,384 |
| Time per call | 5 s | 30 s |
| Linear memory | 64 MiB | 192 MiB |
| Resident memory | 512 MiB | 1,024 MiB |
| Workspace | 16 MiB | 0 |
| Persistent terminal snapshot | 0 | 4 MiB |

These are ceilings. The signed declaration supplies default limits.
On desktop nodes with `evxInspect.host.terminal_resources`, a text terminal
can submit a full `terminal_options.resource_limits` object using the same
fields as its declaration. The wrapper also accepts `guest_ram_bytes`
in whole MiB from 32 to 128, leaving at least 1 MiB of extra Wasm memory.
Check `declaration.programs[program].host_ceiling` before requesting limits.

The wrapper shows increases before boot. **Allow and remember** keeps the
highest approved value for each field. **Allow once** binds that boot's
budget to its single-use token. The node checks the selected limits again
at admission. A smaller budget remains in force for the invocation even
after a policy refresh. `evxStatus.active_limits` reports the live broker
budget separately from `grant.limits`. Session and reconnect responses
include the chosen resource settings and the remaining wall time.

A desktop wrapper can explicitly request an unlimited wall clock for the chosen
foreground session. The approval dialog describes the request. Fuel, CPU,
memory, broker quotas, detachment and revocation continue to apply.

A signed program can declare `terminal.storage`. If the user enables
persistent storage, the broker uses `storage_bytes` for the current Xite
and program. Earlier grants with zero workspace bytes retain their original
2 MiB snapshot allowance. A smaller quota than the saved archive blocks
the boot and leaves the archive intact. The guest can read the prior snapshot,
stage sequential chunks of up to 2 KiB and commit a complete replacement.
The node checks live authority before replacing the saved file.
The supervisor checks policy and resource use while waiting on the host.
The worker uses the existing `evx.call` import.

| Request | Behavior |
| --- | --- |
| `terminal.io` | Send up to 3,000 output bytes as hex. Wait up to `wait_ms` (0 to 250) for input. Return up to 1,024 bytes as hex. |
| `session.binary` | Send up to 3,000 bytes as `output_b64`. Wait 0 to 250 ms with `wait_ms` and get up to 1,024 bytes as `input_b64`. |
| `terminal.storage` | Check the session storage mode or transfer a snapshot with a bounded request. |
| `program.read` | Read at most 3,000 bytes from `offset` in the concatenation of signed dependencies. Return `data_b64` and `bytes`, plus the selected `guest_ram_bytes` at offset zero when configured. |
| `network.ping` | Request a single echo by `host`. Return broker-measured `micros` or an error. |

Only programs declaring `program.read` may include opaque dependency
data. The entry must still be core Wasm. Activation verifies size, hash,
signed order and the existing per-file and aggregate bounds. The guest
cannot select a host path.

## Network permissions

Each capability has a separate destination list in the signed program.
This example lets a dashboard fetch an API and send peer messages.

```json
{
  "capabilities": [
    {"api":"session.binary"},
    {"api":"network.http","destinations":["api.example.org:443"]},
    {"api":"epix.connect","destinations":["*"]}
  ]
}
```

List 1 to 16 exact lowercase destinations or a single `"*"`. TCP, UDP
and HTTP use `host:port`, with brackets around IPv6 literals.
HTTP scope applies to both schemes on that port and all paths.
`epix.connect` uses full Xite addresses in both directions.
`network.ping` accepts hosts without ports and full Xite addresses.
Only the original ping declaration can omit the list, which means wildcard.

The trusted approval dialog lists the signed destinations for each program.
A one-time token covers a single program and digest. Only desktop can
store a network grant for later boots. Changing the
EVX declaration, including any destination, requires new network consent.
A legacy grant missing this digest cannot authorize networking. The
session keeps the approved scopes of its own program.

## Direct connections

TCP, UDP and HTTP use only public unicast destinations, including with
wildcard approval. The broker checks the exact scope before DNS and pins
the actual connection to one checked IP. Private, loopback, link-local,
special and overlay destinations are blocked. Offline policy, no clearnet
route or an active node proxy disables direct access. Direct traffic
can expose the operator's IP address and guest data. A raw TCP stream
does not provide TLS. Use HTTPS for authenticated web requests.

The session allows four open TCP or UDP sockets. Each socket attempt,
HTTP request and peer exchange uses one of 32 attempts, including failures
after admission. All share 1 MiB of application data in both directions.
Direct opens, sends, web requests and outbound peer requests share a
burst of 16, then eight per second. Each host call also has its own
deadline. A failed or timed-out send might already have taken effect.

Use `evx.call` with requests like the following. Each line is one call.
Replace `1` with the `handle` returned by `open`. Handles are local to
the current run and protocol. The worker can never bind a listening port.

```jsonl
{"op":"network.tcp","action":"open","host":"example.org","port":80}
{"op":"network.tcp","action":"send","handle":1,"data_b64":"SGVsbG8="}
{"op":"network.tcp","action":"receive","handle":1,"wait_ms":2000}
{"op":"network.tcp","action":"close","handle":1}
```

Use the same four actions with `network.udp` for a connected datagram
socket. TCP transfers up to 2,800 bytes per call. UDP accepts one datagram
of at most 1,200 bytes. `send` returns `bytes`. Set `wait_ms` from 0 to
3,000 to receive `data_b64`, `bytes` and `eof`. A TCP stream can return
a partial read. A zero-length UDP packet is valid. A wait with no data
returns the error `no data` and keeps the handle. Close handles after use.
Ending the session releases its sockets.

```json
{"op":"network.http","method":"GET","url":"https://api.example.org/status","data_b64":""}
```

HTTP supports GET, POST, PUT, PATCH and DELETE. Supply an absolute URL
of up to 1,024 printable ASCII characters and up to 2,800 body bytes.
The response contains `status`, `data_b64` and `truncated` if the body
exceeded 2,800 bytes. The broker uses a fresh client with no cookies,
custom headers, URL credentials, redirects or automatic decompression.
All operations return `ok`. Failures include a short `error` string.

## Encrypted peer messages

Each peer runs a serving, owned Xite with a saved key and an active,
approved session. The receiver polls and replies through the broker.
The sender uses the destination's full Xite address. Replace the
placeholder and use the received `id` for the reply.

```jsonl
{"op":"epix.connect","action":"receive","wait_ms":1000}
{"op":"epix.connect","action":"request","address":"epix1…","data_b64":"SGVsbG8="}
{"op":"epix.connect","action":"reply","id":1,"data_b64":"SGk="}
```

`receive` waits up to 3,000 ms and returns `id`, authenticated sender
`address` and `data_b64` or the error `no message`. Poll while accepting
requests. Discovery checks for a poll within the past four seconds.
Each session holds at most four pending messages. Reply once within
2.5 seconds of delivery. `request` returns the reply as `bytes` and
`data_b64`. Each direction carries up to 2,800 bytes. This is a single
request and response, with no automatic retry or persistent connection.

The node probes candidate peers using a fresh Noise NN handshake per
candidate. The destination address is in the prologue. The caller
verifies the target owner's signature on the handshake hash before
sending its identity or data. The first verified target receives the
encrypted request, including the source owner's signature. Role-specific
signature prefixes distinguish target and source. The recipient consumes
the handshake once, checks the sender against the live scope, and encrypts
the response. An owner signature authenticates a Xite address. Applications
still need their own authorization for sensitive actions. Discovery can
disclose the target address to candidate peers, trackers and the DHT.

## Ping

Ping has its own wildcard and rate limit. Each session can issue a
burst of eight requests and then gains one request per second. Offline
policy disables ping. Direct DNS and ICMP also require a permitted
clearnet route and no configured HTTPS proxy. Hostname resolution filters
out private and special addresses before connecting to the selected IP.
Exact loopback literals `127.0.0.1` and `::1` are allowed for testing.
The host uses an ICMP datagram socket, fills its own payload and checks
the echoed bytes. Host support and permission to open ping sockets are
required. The guest cannot specify ports, raw bytes or socket options.

A full Xite address selects encrypted EDX. The caller tries known peers
and may query Epix trackers and the DHT, which exposes the requested
address to discovery services. At most eight distinct peers are tried,
four concurrently. Peers advertise protocol support with `EVX_PING`.
Each `EvxPing` request includes the target address and a fresh 32-byte
nonce. The owner signs the following UTF-8 string with no trailing newline.

```text
EpixNet/EDX/EVX-PING/v1
<address>
<lowercase hex nonce>
```

Only an owned, serving Xite on an online node with EVX enabled and a
running ping-authorized session can answer. The node limits inbound
signing to a burst of eight followed by 20 per second across all links.
The caller verifies the signature against the requested Xite address.
An ordinary seeder has no key to sign for that address. A valid reply
proves control of the Xite key. It does not attest the guest image or
expose a remote shell.

## Tests

```sh
cargo test --locked -p evx-api -p evx-declaration -p evx-activation \
  -p evx-supervisor -p evx-worker -p epix-evx
cargo test --locked -p epix-edx
cargo test --locked -p epix-runtime --lib edx
node --test ui/tests/wrapper-evx.test.cjs ui/tests/evx-session.test.cjs
```

The service test `interactive_counter_and_ordinary_calculation_share_a_xite`
signs a Xite with the example counter and a separate one-shot calculation.
It runs both under one grant and checks input, state updates and shutdown
against a confined worker. The runtime test also exercises discovery with
a controlled peer finder.
