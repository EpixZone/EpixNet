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
|---|---|---|
| `today` | Real `epix-pool-1` records, made by the real send path (real engine, proof of work, signature), 8192-byte `ct` | The node's receive path, `epix_envelope::process_record`, with the real engine and a private index on disk |
| `next-model` | The container of today with a random 20480-byte `ct` | A **model** of the v0.7 first-contact probe |

`next-model` is a model because the v0.7 handshake, record layout and scanner
are not built yet. `model.rs` does the receiver's work exactly as the design
states it, with the real primitives. Per slot (8 per record): one Elligator2
decode, one X25519, a 1658-byte HKDF mask, one Kemeleon decode. Then per
prekey generation tried: one X25519, one ML-KEM-1024 decapsulation, one
SHA-256 over 1722 bytes, one HKDF and one AEAD attempt on the 96-byte header.
A record for someone else is random bytes to the scanner by design, so random
records are the honest input.

Two things keep the model honest. Its tests seal a real first contact (the
sender's side of the same schedule) and require the model to open it with the
right generation and with no other, so the model cannot skip work and still
pass. And every run prints how often each primitive ran: for a cold scan with
`G` generations that is 8 Elligator2 decodes, 8 Kemeleon decodes, `8 x (1 + G)`
X25519 and `8 x G` decapsulations per record, the numbers the gate is stated in.

`--marks FILE` keeps the "no first contact for me" marks of 14.7: a record
that was probed and did not open is never probed again. Scanning the same pool
a second time with the marks does no Kemeleon decode and no decapsulation.

## What it does not measure

- The real v0.7 scanner. The model has no sessions, no store and no replay
  rule. When the scanner exists, the gate is run on it, not on the model.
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

100,000 records take about 1.2 GB on disk for `today` and 2.8 GB for `next`.
The same seed (`--seed`, default 1) builds the same `next` pool, so two runs
scan identical bytes. A debug build prints a warning: its timings mean nothing.

The result is JSON: records, shards, bytes read, seconds by phase (file read,
JSON parse, base64 decode, probe), milliseconds per record, minutes per
100,000 records, peak memory, and for the model the count and the mean time
of each primitive.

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
