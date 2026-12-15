# Interactive EVX terminals

A desktop Xite can attach a serial terminal to a confined core Wasm
program. Linux.epix uses a RISC-V emulator with a signed kernel and
initramfs. The parent node handles all terminal and network operations.
The child retains its existing filesystem, process and network confinement.

## Opening a session

Declare a program with `allow_run_once` and `terminal.io`. The only
additional capabilities allowed on that program are `program.read` and
`network.ping`. Scheduled jobs, native file helpers and the mobile
interpreter cannot use interactive programs.

1. On a user action, send `evxRequest` with the program name to the local
   wrapper. The wrapper inspects the signed declaration and presents the
   program, publisher, limits, capabilities and network implications.
2. Denial starts nothing. After approval the wrapper passes the inspected
   declaration digest to `evxRunOnce`. A one-use token stays in the wrapper.
   Enable stores a grant. Later boots offer **Start session** if that grant
   is still valid and covers the declaration. This keeps the saved limits
   and requires a new click. The service rechecks the declaration and grant
   before execution.
3. The page receives a random `terminal` identifier and `wall_seconds`.
   Send `evxTerminal` with the identifier and optional UTF-8 `input`.
   Each response contains `output`, `done` and an optional `message`.
   Keep one exchange in flight, polling with empty input between keys.
4. Send `stop: true` with the identifier to terminate. Revocation, worker
   exit, resource exhaustion and a lack of polling for about 15 seconds
   also end the session.

The channel is bound to its original socket and Xite. Gateway visitors
cannot open or attach to it. The page can send and receive arbitrary
terminal text. Treat input as visible to its publisher's code.
Session handles, terminal input and output stay out of EVX run history.

## Bounds and host calls

The node allows one live terminal per Xite and four per service. The
input queue holds 8 KiB, with at most 1,024 bytes per exchange. Pending
output is bounded at 256 KiB. Overflow stops the run. A single attached
worker has an 8 MiB aggregate output quota and at most 16,385 frames.
Ordinary workers keep their existing quotas.

| Limit | Ordinary desktop | Interactive desktop |
| --- | ---: | ---: |
| Wall time | 30 s | 300 s |
| CPU time | 30 s | 60 s |
| Fuel | 1 billion | 300 billion |
| Broker calls | 256 | 16,000 |
| Time per call | 5 s | 5 s |
| Linear memory | 64 MiB | 64 MiB |
| Resident memory | 512 MiB | 512 MiB |
| Workspace | 16 MiB | 0 |

These are ceilings. Signed requests and operator limits can lower them.
The supervisor checks policy and resource use while waiting on the host.
The worker uses the existing `evx.call` import.

| Request | Behavior |
| --- | --- |
| `terminal.io` | Send up to 3,000 output bytes as hex. Wait up to `wait_ms` (0 to 250) for input. Return up to 1,024 bytes as hex. |
| `program.read` | Read at most 3,000 bytes from `offset` in the concatenation of signed dependencies. Return `data_b64` and `bytes`. |
| `network.ping` | Request a single echo by `host`. Return broker-measured `micros` or an error. |

Only programs declaring `program.read` may include opaque dependency
data. The entry must still be core Wasm. Activation verifies size, hash,
signed order and the existing per-file and aggregate bounds. The guest
cannot select a host path.

## Network policy

The wildcard covers echo destinations only. Each session can issue a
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
cargo test --locked -p epix-runtime --lib evx_ping
node --test ui/tests/wrapper-evx.test.cjs
```

The Linux.epix source includes a browser test in `tests/e2e.cjs`.
It imports the signed ZIP, clones through the real wrapper and uses two
temporary desktop nodes with a known loopback EDX route. The runtime
test also exercises discovery with a controlled peer finder.
