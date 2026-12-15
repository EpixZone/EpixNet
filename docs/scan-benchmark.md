# Pool scan benchmark

How long does a node need to scan a channel pool for mail addressed to it?
This harness answers that with the node's own scanner, and with a model of the
probe that times each primitive. It exists to check the scan gate of the
per-xite pools design (`docs/channel-per-xite-pools.md`, 14.7): a cold scan of
100,000 records on one core.

It is an example of `epix-channel`:
`crates/epix-channel/examples/scan_bench/`.

## What it runs

A scan reads the pool from disk one shard file at a time and tests every
record against one identity, on the calling thread. Nothing in the pool is
addressed to that identity, which is the normal case and the costly one: a
record that is not yours must still be tried.

The pool is synthetic: the container of a channel pool (`epix-pool-2`) with a
random 20480-byte `ct` in every record. A record for someone else is random
bytes to the scanner by design, so random records are the honest input.

| Scan kind | Scanner |
| --- | --- |
| `next` | The node's pass over a shard, `epix_envelope::scan_batch`, with the real engine and a private index on disk |
| `next-model` | A **model** of the first-contact probe, built from the primitives, which counts and times each one |

`next` is what the gate is run on. For each record it does what a node does:
8 session tag lookups, two mark lookups, and 8 first-contact probes with every
held generation. The "no first contact for me" marks of a shard's records are
written in one transaction. The harness moves every held generation onto the
week of the shard it scans, so each record is tried with all of them. A node
tries a generation only on records of the 18 weeks it covers, and a pool of
100,000 records spans more weeks than that, so a node does less than this
figure, never more. One test seals a real record to each generation the
scanner holds and requires the scan not to rule it out, so a "no" for a
synthetic record is the real probe saying no.

`next-model` (`model.rs`) does the cryptographic work of the receiver as the
design states it, with the real primitives. Per slot (8 per record): one
Elligator2 decode, one X25519, a 1658-byte mask (one HKDF for its key, then
a ChaCha20 keystream), one Kemeleon decode. Then per prekey generation tried:
one X25519, one ML-KEM-1024 decapsulation, one SHA-256 over 1722 bytes, one
HKDF and one AEAD attempt on the 96-byte header. It keeps no index: use it to
see where the time of a probe goes, and to compare two machines step by step.

Three tests tie the model to the design:

- One restates the key schedule with literal labels and explicit
  concatenations (the mask, `th1`, the header key) and requires the model's
  helpers to agree with it. The mask's keystream is also checked against the
  test vector of RFC 8439 and against the AEAD of the same RFC.
- One seals a real first contact (the sender's side of the same schedule) and
  requires the model to open it with the right generation and with no other,
  so the model cannot skip work and still pass.
- One checks how often each primitive runs. For a cold scan with `G`
  generations that is 8 Elligator2 decodes, 8 Kemeleon decodes, `8 x (1 + G)`
  X25519 and `8 x G` decapsulations per record, the numbers the gate is
  stated in. Every model run prints these counts.

Both kinds use the fastest primitives the engine has, and the report names
them under `backends`, so a result from another machine says what it measured:

- X25519: the receiver's keys are kept ready (`curve::DhSecret`). With the
  engine's `kept-dh` feature a kept key runs on AWS-LC where AWS-LC has an
  assembly X25519 (x86_64 and aarch64 on Linux, Android, Apple systems and
  the BSDs), and `backends.x25519` reads `aws-lc`. On Windows AWS-LC has no
  assembly and measured 3.6 times slower than the engine's own X25519 (196
  against 54 microseconds), so there a kept key runs the engine's own and the
  report reads `curve25519-elligator2`.
- ML-KEM: AVX2 on x86_64 where the processor has it, Neon on aarch64,
  portable code otherwise (`backends.ml_kem`). The Neon path compiles but has
  not run anywhere yet; its first run is the phone test below.

The node is built with the `kept-dh` feature on (the owner's ruling of
2026-12-07; `crates/epix-plugins/Cargo.toml`), so on the platforms above a
node's scan runs the same X25519 as this benchmark.

`--index FILE` keeps the private index of a `next` scan, and with it the
marks of 14.7: a record that was probed and did not open is never probed
again. Scanning the same pool a second time with the same index costs the
lookups and no probe, which is the rotation run of the gate (a new generation
probes nothing again). Without `--index` every scan is a cold scan.
`--marks FILE` does the same for the model. A run that found marks says so; it
is not a cold scan.

## Measured

On 2026-12-14, one core of an Intel Xeon Gold 5122 at 3.6 GHz (x86_64 Linux
under WSL2, `aws-lc` and `avx2`), 10,000 records, three generations, index on
disk:

| Run | Minutes per 100,000 records |
| --- | --- |
| `next`, cold | 5.1 to 5.2 |
| `next`, second scan with the same index, four generations | 0.3 |
| `next-model`, cold | 4.7 |

These figures extrapolate from 10,000 records. Peak memory of the `next`
scan was 26 MB. Before the marks of a shard were written in one transaction,
the estimated cold scan time was 8.8 minutes.

On the same machine with Rust builds in progress, a full scan of 100,000
records in 624 shards took 538.3 seconds before the tag lookup change. The
scanner shared a physical core with other work. It exceeded the desktop
limit of 360 seconds. Peak memory was 27 MB.

To compare rescans, the two versions ran against the same 100,000 records
and the same index, with four generations. The original scanner took 35.4
and 60.8 seconds. Checking eight tags together in one indexed query took
26.6 and 26.1 seconds. The runs alternated in the order original, batched,
batched, original. All four reused 100,000 marks. CPU load varied during
these measurements.

With the Rust builds stopped, the batched scanner ran on one logical CPU
on the same WSL2 host. Both passes read all 100,000 records in 624 shards
(2.76 GB). Neither pass skipped a record or found a broken shard.

| Run | Time | Earlier marks reused | Peak RSS |
| --- | ---: | ---: | ---: |
| Cold, three generations | 324.2 s | 0 | 26.5 MiB |
| Same index after rotation, four generations | 7.2 s | 100,000 | 26.6 MiB |

The cold run took 5 minutes 24 seconds, within the 6-minute desktop limit.
The host was shared and the load differed from the earlier runs, so the
difference in cold times cannot be attributed to batching alone. The phone
run is still open.

## What it does not measure

- A pool with mail in it. Opening and storing a message is rare and is not
  what a scan spends its time on.
- The generations a node really tries. See above: the harness tries every
  generation on every record.
- The model differs from the node's scanner in these ways: it does no session
  tag lookups, its marks are a set in memory that is written to a flat file
  at the end, it does not wipe secrets, and it does a little more than a
  receiver must in two places (one HKDF per slot for the header nonce, and a
  base64 decode of the whole `ct` although the probe reads only the first
  15,360 bytes).
- Storage speed. A pool that was just built is in the page cache, so the
  `read` phase is memory speed. On a phone, drop the cache or reboot before
  the scan if flash speed matters.
- Battery use, and whether a send started during a scan is staged in time.
  Both need the real node on a real phone. (A scan does not hold the lock
  that sending waits on while it rules records out; see 14.7.)
- Memory use in the node. The node reads one shard file at a time, as this
  harness does, and keeps 24 bytes of each record it read only for the pass
  that decides whether an old key generation may be deleted.
- Ingest. Records are taken as already admitted: the proof of work and the
  signature are checked when a record arrives, not when it is scanned.

## Run

```sh
cargo test -p epix-channel --example scan_bench
cargo build --release -p epix-channel --example scan_bench
B=target/release/examples/scan_bench

$B build --kind next --dir /tmp/pool-next --records 100000
taskset -c 2 $B scan --kind next --dir /tmp/pool-next --generations 3 \
    --index /tmp/pool-next/index.db --json cold.json
taskset -c 2 $B scan --kind next --dir /tmp/pool-next --generations 4 \
    --index /tmp/pool-next/index.db --json rotation.json
taskset -c 2 $B scan --kind next-model --dir /tmp/pool-next --generations 3 \
    --json model.json
```

Notes:

- 100,000 records take 2.76 GB on disk.
- `build` needs a directory with no pool in it. The same seed (`--seed`,
  default 1) builds the same pool, so two runs scan identical bytes.
- A scan of a directory with no pool is an error. A scan pointed at a pool of
  another class reports every shard as broken and scans nothing.
- An option that does not apply to the chosen command and kind is refused.
- Pin the scan to a core whose hyperthread sibling is idle.
- A debug build prints a warning: its timings mean nothing.

The result is JSON: records, shards, broken shards, skipped records, bytes
read, seconds by phase (file read, JSON parse, base64 decode, probe),
milliseconds per record, minutes per 100,000 records, and for the model the
count and the mean time of each primitive. For `next` the decode phase is part
of the probe and reads 0, and the time the harness spends counting marks is
left out of the total. Peak memory and the processor name are read from
`/proc` and are null where there is none.

## On a phone

The gate names a phone. The binary is a plain command-line program, so it can
be pushed to a device and run from a shell. The steps below use the
repository's Android build tools (`docs/install/android.md`, steps 1 to 3:
Rust, the NDK with `ANDROID_NDK_HOME` set, and `cargo-ndk`). **They have not
been run yet**: the machine the harness was written on has no NDK.

First run the engine's tests on an aarch64 machine, because the Neon ML-KEM
path and AWS-LC's aarch64 X25519 have not run anywhere yet. On an Apple
Silicon Mac that is one command:

```sh
cargo test -p epix-pairwise-engine
```

Without one, build the test program for the phone and run it there:

```sh
cargo ndk -t arm64-v8a test --no-run -p epix-pairwise-engine --lib
# cargo prints the path of the test program it built; push that file
adb push target/aarch64-linux-android/debug/deps/epix_pairwise_engine-<hash> /data/local/tmp/engine_tests
adb shell chmod +x /data/local/tmp/engine_tests
adb shell /data/local/tmp/engine_tests
```

Every test must pass, among them `every_backend_gives_the_same_answers`,
`scrub_replaces_every_part_of_the_private_key` and the three
`kept_secret_agrees_with_dh` tests.

Then the benchmark. Start with 10,000 records to see that it works, then run
the gate's 100,000 (2.76 GB on the phone):

```sh
cargo ndk -t arm64-v8a build --release -p epix-channel --example scan_bench
adb push target/aarch64-linux-android/release/examples/scan_bench /data/local/tmp/
adb shell chmod +x /data/local/tmp/scan_bench
B=/data/local/tmp/scan_bench; P=/data/local/tmp/pool
adb shell $B build --kind next --dir $P --records 100000
adb shell $B scan --kind next --dir $P --generations 3 --index $P/index.db --json /data/local/tmp/cold.json
adb shell $B scan --kind next --dir $P --generations 4 --index $P/index.db --json /data/local/tmp/rotation.json
adb pull /data/local/tmp/cold.json; adb pull /data/local/tmp/rotation.json
adb shell rm -r $P /data/local/tmp/scan_bench /data/local/tmp/engine_tests
```

What to read in `cold.json`: `scan.minutes_per_100k_records` is the gate's
number; `backends` should read `aws-lc` and `neon`. A `next-model` run on the
same pool gives the time of each primitive (`micros_each`). Keep the phone plugged in, awake and cool: a phone that
gets hot slows its processor down, and a run made that way overstates the
cost. Note the phone model with the result.

A shell run measures processor time on that phone. It does not measure the
app under battery and screen-off limits.
