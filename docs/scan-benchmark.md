# Pool scan benchmark

How long does a node need to scan a channel pool for mail addressed to it?
This harness answers that for the pool of today and, ahead of the code, for the
pool of v0.7 (the post-quantum handshake, section 14 of the per-xite pools
design, which is not in this repository yet). It exists to set and later to
check the scan gate of that design (14.7): a cold scan of 100,000 records on
one core.

It is an example of `epix-channel`:
`crates/epix-channel/examples/scan_bench/`.

## What it runs

A scan reads the pool from disk one shard at a time and tests every record
against one identity, on the calling thread. Nothing in the pool is addressed
to that identity, which is the normal case and the costly one: a record that
is not yours must still be tried.

| Kind | Records | Scanner |
| --- | --- | --- |
| `today` | Real `epix-pool-1` records, made by the real send path (real engine, proof of work, signature), 8192-byte `ct` | The node's receive path, `epix_envelope::process_record`, with the real engine and a private index on disk |
| `next-model` | The container of today with a random 20480-byte `ct` | A **model** of the v0.7 first-contact probe |

`next-model` is a model because the v0.7 handshake, record layout and scanner
are not built yet. `model.rs` does the cryptographic work of the receiver as
the design states it, with the real primitives. Per slot (8 per record): one
Elligator2 decode, one X25519, a 1658-byte mask (one HKDF for its key, then
a ChaCha20 keystream), one Kemeleon decode. Then per prekey generation tried:
one X25519, one ML-KEM-1024 decapsulation, one SHA-256 over 1722 bytes, one
HKDF and one AEAD attempt on the 96-byte header. A record for someone else is random bytes to the scanner by design, so
random records are the honest input.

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
  stated in. Every run prints these counts.

The model uses the fastest primitives the engine has, and the report names
them under `backends`, so a result from another machine says what it measured:

- X25519: the receiver's keys are kept ready (`curve::DhSecret`). With the
  engine's `kept-dh` feature, which this benchmark turns on, a kept key runs
  on AWS-LC where AWS-LC has an assembly X25519 (x86_64 and aarch64 on Linux,
  Android, Apple systems and the BSDs), and `backends.x25519` reads `aws-lc`.
  On Windows AWS-LC has no assembly and measured 3.6 times slower than the
  engine's own X25519 (196 against 54 microseconds), so there a kept key runs
  the engine's own and the report reads `curve25519-elligator2`.
- ML-KEM: AVX2 on x86_64 where the processor has it, Neon on aarch64,
  portable code otherwise (`backends.ml_kem`). The Neon path compiles but has
  not run anywhere yet; its first run is the phone test below.

The `kept-dh` feature is off in a node build, and the desktop node does not
link AWS-LC today. The scanner's work package turns it on (the owner's ruling
of 2026-12-07); until then the X25519 times of the model are what the scan
will cost, not what a node build contains.

A run prints the mean time of each step, so two runs can be
compared step by step. The Elligator2 decode and the hash did not change
between the builds measured so far; if their times differ between two runs,
the machine was loaded differently and the totals are not comparable.

`--marks FILE` keeps the "no first contact for me" marks of 14.7: a record
that was probed and did not open is never probed again. Scanning the same pool
a second time with the marks does no Kemeleon decode and no decapsulation. A
run that loaded marks says so; it is not a cold scan.

## What it does not measure

- The real v0.7 scanner. When it exists, the gate is run on it, not on the
  model. The model differs from a real receiver in these ways:
  - It does no session tag lookups and keeps no "processed" rows. Today's
    scanner does 9 index lookups per record, and they are in the `today`
    number.
  - Its marks are a set in memory, written to a flat file at the end. The
    design keeps them in the channel's private file, with two more checks
    before a mark is written.
  - It tries every generation on every record. The design tries a generation
    only on records of the weeks it covers. A pool of 100,000 v0.7 records
    spans about 40 weeks, more than three generations cover (18 weeks each),
    so a real scanner will probe part of this pool with fewer generations
    than the model does. The gate's own figure, 100,000 records all covered
    by three generations, is above what one pool can hold.
  - It does not wipe secrets and does not check the record's class, version
    or day.
  - It does a little more than a receiver must in two places: one HKDF per
    slot for the header nonce (the design does not state the nonce), and it
    decodes the whole `ct` from base64 although the probe reads only the
    first 15,360 bytes.
- Storage speed. A pool that was just built is in the page cache, so the
  `read` phase is memory speed. On a phone, drop the cache or reboot before
  the scan if flash speed matters.
- Battery use, and whether a send started during a scan is staged in time.
  Both need the real node on a real phone.
- Today's memory use in the node. The node of today loads the whole pool into
  memory before it scans; this harness reads one shard at a time, as the
  design requires of the new scanner.
- Ingest. Records are taken as already admitted: the proof of work and the
  signature are checked when a record arrives, not when it is scanned. That is
  why `build --kind today` uses a low proof-of-work difficulty (`--pow-bits`,
  default 4): 20 bits for each of 100,000 records would take hours to build.

## Run

```sh
cargo test -p epix-channel --example scan_bench
cargo build --release -p epix-channel --example scan_bench
B=target/release/examples/scan_bench

$B build --kind today --dir /tmp/pool-today --records 100000
taskset -c 2 $B scan --kind today --dir /tmp/pool-today --json today.json

$B build --kind next --dir /tmp/pool-next --records 100000
taskset -c 2 $B scan --kind next-model --dir /tmp/pool-next --generations 3 \
    --marks /tmp/pool-next/marks --json cold.json
taskset -c 2 $B scan --kind next-model --dir /tmp/pool-next --generations 4 \
    --marks /tmp/pool-next/marks --json rotation.json
```

Notes:

- 100,000 records take 1.12 GB on disk for `today` and 2.76 GB for `next`.
- `build` needs a directory with no pool in it. The same seed (`--seed`,
  default 1) builds the same `next` pool, so two runs scan identical bytes.
- A scan of a directory with no pool is an error. A scan pointed at the other
  kind of pool reports every shard as broken and scans nothing.
- An option that does not apply to the chosen command and kind is refused.
- Pin the scan to a core whose hyperthread sibling is idle.
- A debug build prints a warning: its timings mean nothing.

The result is JSON: records, shards, broken shards, skipped records, bytes
read, seconds by phase (file read, JSON parse, base64 decode, probe),
milliseconds per record, minutes per 100,000 records, and for the model the
count and the mean time of each primitive. For `today` the decode phase is
part of the probe and reads 0. Peak memory and the processor name are read
from `/proc` and are null where there is none.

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
adb shell $B scan --kind next-model --dir $P --generations 3 --marks $P/marks --json /data/local/tmp/cold.json
adb shell $B scan --kind next-model --dir $P --generations 4 --marks $P/marks --json /data/local/tmp/rotation.json
adb pull /data/local/tmp/cold.json; adb pull /data/local/tmp/rotation.json
adb shell rm -r $P /data/local/tmp/scan_bench /data/local/tmp/engine_tests
```

What to read in `cold.json`: `scan.minutes_per_100k_records` is the gate's
number; `backends` should read `aws-lc` and `neon`; `micros_each` gives the
time of each step. Keep the phone plugged in, awake and cool: a phone that
gets hot slows its processor down, and a run made that way overstates the
cost. Note the phone model with the result.

A shell run measures processor time on that phone. It does not measure the
app under battery and screen-off limits.
