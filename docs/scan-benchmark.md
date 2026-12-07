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

The model uses the fastest primitives the engine has: the receiver's X25519
keys are kept ready (`curve::DhSecret`, which runs on AWS-LC), and ML-KEM runs
on AVX2 where the processor has it. Two limits on what that shows:

- `curve::DhSecret` sits behind the engine's `kept-dh` feature, which is off
  in a node build. The desktop node does not link AWS-LC today, so a scanner
  that uses it adds that library to the node. That is a decision for the
  scanner's own work package; until then the X25519 times of the model are
  what the scan could cost, not what a node build contains.
- The gains are for x86_64 on Linux. AWS-LC has an assembly X25519 for x86_64
  and aarch64 on Linux, Apple and BSD systems only; on Windows it has not been
  measured and may be slower than the engine's own. On aarch64 ML-KEM still
  runs the portable code, because the Neon backend is not wired in.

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
be pushed to a device and run from a shell. The steps below follow the
repository's Android build (`docs/install/android.md`); they have not been run
yet, because no NDK was at hand when the harness was written:

```sh
rustup target add aarch64-linux-android
export ANDROID_NDK_HOME=...        # an installed NDK
T=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin
CC_aarch64_linux_android=$T/aarch64-linux-android26-clang \
AR_aarch64_linux_android=$T/llvm-ar \
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$T/aarch64-linux-android26-clang \
    cargo build --release --target aarch64-linux-android \
    -p epix-channel --example scan_bench
adb push target/aarch64-linux-android/release/examples/scan_bench /data/local/tmp/
adb shell /data/local/tmp/scan_bench build --kind next --dir /data/local/tmp/pool --records 100000
adb shell /data/local/tmp/scan_bench scan --kind next-model --dir /data/local/tmp/pool --generations 3
```

A shell run measures processor time on that phone. It does not measure the
app under battery and screen-off limits.
