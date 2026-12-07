# WP3: Lab and Scan Benchmark Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** make the mail lab ready for the per-xite pool work (a lab-signed Epix
Mail that declares a channel, on every lab node, treated by the node as Epix
Mail) and measure what a pool scan costs, today and after the post-quantum
handshake, on 100,000 records.

**Architecture:** three independent parts. (1) A seam in the node: one
function that names the Epix Mail xite, which a lab can point at another
address through the environment. (2) A benchmark example in `epix-channel`
that builds a pool on disk and scans it, once with today's real scanner and
once with a model of the new first-contact probe built from the real
primitives. (3) Lab tooling outside the repository that builds a lab-owned
copy of Epix Mail with the channel declaration of spec section 4, puts it in a
new seed, and passes the seam to every node.

**Tech stack:** Rust (`epix-plugins`, `epix-channel`, `epix-pairwise-engine`),
bash and Python in the lab toolkit (not in the repository).

**Spec:** `docs/channel-per-xite-pools.md`, sections 4, 6.2, 6.3, 14.3, 14.4,
14.5 and 14.7. Master plan: `2026-12-05-v0.7-release-plan.md`, WP3.

## Global constraints

- The benchmark's model of the new probe is not the implementation. WP5, WP6
  and WP9 replace it; gate G3 is run on the real scanner. Every output of the
  model says "model".
- The model performs, per slot, exactly the receiver work of spec 14.3 and
  14.7: one Elligator2 decode, one X25519 (`DH2`), a 1658-byte HKDF mask, one
  Kemeleon decode; then per generation tried: one X25519 (`DH3`), one
  decapsulation, one SHA-256 over `ctx | tag | W` (1722 bytes), one HKDF and
  one AEAD attempt on the 112-byte header block with `th1` as associated data.
- Sizes: slot 1888 bytes, 8 slots, tag 32 bytes, cell 1658, fixed part 15,360,
  bucket 20480.
- The seam changes nothing when the variable is unset. A malformed value is
  refused and the real address is used.
- Today's node must stay unaffected by a root that carries the new
  declaration: `PoolRule::parse` returns `None` for any class other than
  `epix-pool-1`, so the lab Mail's pool is inert on current builds.
- Lab rules: nothing in a lab reaches the real network; the lab Mail's signing
  key stays in the lab toolkit and never enters a seed or a node dir.
- Disk: one cargo run at a time, `CARGO_INCREMENTAL=0`, benchmark pools are
  deleted after each run.

## Review focus

1. The variable is set to a string that is not an address, or to an empty
   string: the node uses the real Mail address and says so in its log.
2. A pool directory that holds a shard that is not JSON, or a record whose
   `ct` is not base64 or has the wrong length: the scan counts it as skipped
   and continues; it does not stop or panic.
3. A record count that does not fill a whole shard, and a count of zero: the
   builder writes what was asked and the scan reports zero work without
   dividing by zero.
4. A slot that IS a first contact for the scanning identity (the model's
   positive control): the model opens it with the right generation and with no
   other. Without this the model could skip work and still report a time.
5. A second scan over the same pool with the marks of the first: zero Kemeleon
   decodes and zero decapsulations, by counter.

---

### Task 1: the Mail address seam

**Files:**
- Modify: `crates/epix-plugins/src/channel.rs`
- Create: `crates/epix-plugins/tests/mail_seam.rs`
- Modify: `docs/channels.md` (one paragraph in "Config (node)")

**Interfaces:**
- Produces: `pub fn mail_xite() -> &'static str` (the address the node treats
  as Epix Mail), `pub const MAIL_XITE_ENV: &str = "EPIX_LAB_MAIL_XITE"`, and
  `fn mail_xite_from(value: Option<&str>) -> Result<String, String>` (pure;
  `Ok(real address)` when unset or blank, `Ok(value)` for a valid address,
  `Err(reason)` for a malformed one).

- [x] Step 1: tests in `channel.rs` (`mod mail_seam_tests`):
  `unset_or_blank_means_the_real_mail_xite`,
  `a_valid_address_replaces_it` (uses `epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c`),
  `a_malformed_value_is_refused` (`"not-an-address"`, `"epix1"`), and an
  integration test, `crates/epix-plugins/tests/mail_seam.rs`
  (`the_mail_privilege_follows_the_named_xite`): with the variable set, a
  page of the named xite reads `channelSessionInfo` with no grant, a page of
  the real Mail address is refused. One test per binary, because the
  variable is read once per process.
- [x] Step 2: run, expect a compile failure (function missing).
- [x] Step 3: implement. `mail_xite()` reads the variable once (`OnceLock`),
  validates with `epix_crypt::is_valid_address`, falls back to
  `EPIX_MAIL_XITE` on error. Replace the constant with `mail_xite()` at the
  uses that decide the Mail privilege and the client xite: the `clients`
  pre-seed, `channel_client_ok`, `client_app_scope`, `client_xite_for_app`,
  the feed source and `channelInfo`'s `client_xite`. The legacy uses
  (`migrate_hub_xite`, `configured_legacy_xites`, `legacy_mail_xite`) keep the
  constant: they name where the old pool and old mailboxes were. Log one WARN
  line at channel start when the seam is active, one ERROR line when the value
  was refused.
- [x] Step 4: run the new tests and the existing `channel` tests of
  `epix-plugins`; expect all to pass.
- [x] Step 5: commit.

### Task 2: the scan benchmark

**Files:**
- Create: `crates/epix-channel/examples/scan_bench/main.rs` (arguments, report)
- Create: `crates/epix-channel/examples/scan_bench/pool.rs` (build and read shards)
- Create: `crates/epix-channel/examples/scan_bench/model.rs` (the new probe, modelled)
- Create: `crates/epix-channel/examples/scan_bench/today.rs` (today's real scanner)
- Modify: `crates/epix-channel/Cargo.toml` (`[[example]] name = "scan_bench"`,
  `test = true`; dev-dependencies `epix-pairwise-engine`, `sha2`)
- Create: `docs/scan-benchmark.md`

**Interfaces:**
- `pool::build_v1(dir, records, seed) -> io::Result<BuildStats>`: real
  `epix-pool-1` records made by the real send path (real engine, proof of work
  at a low difficulty, real signature), bucket 8192, none addressed to the
  scanner.
- `pool::build_v2(dir, records, seed) -> io::Result<BuildStats>`: synthetic
  records in today's container shape with a 20480-byte random `ct`
  (a record for someone else is random to the scanner by design).
- `pool::for_each_shard(dir, f)`: one shard in memory at a time.
- `model::Scanner::new(identity_seed, generations: usize)`,
  `Scanner::probe_record(&mut self, ct: &[u8]) -> ProbeOutcome`,
  `model::Counters { elligator, x25519, mask, kemeleon, decaps, hash, hkdf, aead }`,
  `model::seal_first_contact(...)` (test-only sender side, for the positive
  control), `model::Marks` (16-byte record ids).
- `today::scan(dir, db_path) -> ScanStats`: `epix_envelope::process_record`
  with `PairwiseEngine` and a file-backed `ChannelDb` holding one identity.

- [x] Step 1: tests first, in the example's modules:
  `v2_pool_has_the_asked_count_and_sizes`, `zero_records_scan_reports_zero`,
  `a_broken_shard_and_a_bad_record_are_skipped_not_fatal`,
  `model_opens_a_first_contact_for_the_right_generation_only`,
  `model_counts_the_work_of_spec_14_7` (per record, G generations: 8 Elligator
  decodes, 8 Kemeleon decodes, 8 x (1 + G) X25519, 8 x G decapsulations),
  `a_marked_pool_costs_no_kem_work`, `v1_pool_scans_with_no_match`.
- [x] Step 2: run `cargo test -p epix-channel --example scan_bench`, expect
  compile failures.
- [x] Step 3: implement the four modules.
- [x] Step 4: run the tests, expect all to pass.
- [x] Step 5: `docs/scan-benchmark.md`: what it measures, what it does not
  (battery, the 2-second send, the real scanner), how to run it, how to build
  it for a phone.
- [x] Step 6: commit.

### Task 3: lab Mail, new seed, seam wired in (lab toolkit, outside the repository)

**Files (in the lab toolkit, outside the repository):**
- Create: `tools/build-lab-mail.sh` (offline, in a namespace with no network:
  `siteCreate` once, copy Epix Mail's tracked files from a git revision, write
  the root with the section 4 declaration, `siteSign`, `siteVerify`)
- Create: `tools/make-seed-mail.sh` (seed `mail` = seed `chan` plus the lab
  Mail and its `xites.json` entry, no key)
- Create: `keys/mail-author/` (the offline data dir that owns the lab Mail and
  holds its key, mode 700, never copied) and `keys/lab-mail.address`
- Modify: `lib/common.sh` (`LAB_MAIL_ADDR` read from the seed's `.lab-mail`)
- Modify: `lab-up.sh`, `node-restart.sh` (default seed `mail`; pass
  `EPIX_LAB_MAIL_XITE`; peer the nodes for the lab Mail)
- Create: `tools/page-ws.py`, `page.sh` (open a page websocket as a xite, send one command)
- Create: `scan-bench.sh` (build a pool, run the benchmark pinned to one core,
  store the result under `bench/results/`)
- Modify: `README.md`

- [x] Step 1: build the lab Mail and the seed; `siteVerify` passes; the root
  carries `channel` and the `epix-pool-2` rule.
- [x] Step 2: lab `w1`, two nodes, on a build of this branch. Evidence in
  `labs/w1/evidence/wp3.txt`:
  1. every node holds the lab Mail with a verified root;
  2. the node log has the seam line, and `channelInfo` names the lab Mail as
     `client_xite`;
  3. a page websocket of the lab Mail may call `channelInfo` with no grant;
     a page websocket of another xite is refused; on a node restarted
     without the variable the lab Mail page is refused too;
  4. mail both ways still arrives (regression);
  5. the old binary (`bin/epix-server-main`) starts on the new seed and mail
     still works (the declaration is inert).
- [x] Step 3: update the README and the lab memory note.

### Task 4: the numbers

- [x] Step 1: release build of the example; `scan-bench.sh` with 100,000
  records: today's scanner, then the model with 1, 2, 3 and 4 generations,
  then the marked second pass. One pinned core. Delete each pool after its run.
- [x] Step 2: write the measured numbers into spec 14.7 and 14.10 (replacing
  "not measured yet" where a number now exists) and into the master plan's
  ruling 5.
- [ ] Step 3: phone build: documented, NOT built or run (no NDK on the build
  machine). The owner names the phone (ruling 5).

### Task 5: review and hand-over

- [x] Whole-branch review, fixes with a failing test first, pull request for
  the repository part, and the documents pull request (spec and plans).

## Outcome (2026-12-07)

Pull request 828. One desktop core, 100,000 records: today's scanner 1.22 ms
per record (2.0 minutes); the model 5.13, 6.26, 7.39 and 8.52 ms per record
with 1, 2, 3 and 4 generations (8.6, 10.4, 12.3 and 14.2 minutes); a second
scan with marks 2 seconds. The numbers are in spec 14.7.

Follow-up, same day (pull request 833): the probe was made cheaper with a
faster Kemeleon decoder, ML-KEM on AVX2, a ChaCha20 mask and a kept X25519 key
on AWS-LC. The same run now gives 1.88, 2.43, 3.00 and 3.60 ms per record with
1, 2, 3 and 4 generations (3.1, 4.0, 5.0 and 6.0 minutes), with today's
scanner at 1.17 ms as the control. The owner then ruled: the scanner uses
AWS-LC's X25519 except on Windows (measured 3.6 times slower there), the
desktop limit is 6 minutes, and the owner runs the phone test before 833
merges.

Rulings made while building:

- The seam is an environment variable honoured by every build, with a warning
  in the log. A build feature would have kept it out of release binaries, but
  the lab rehearsal (WP20) must run the release build. Cost if wrong: an
  operator can give a xite the Mail page privilege without it showing in the
  permission list. The owner accepted this on 2026-12-07: the variable
  stays honoured by every build.
- The benchmark is an example of `epix-channel` with `test = true`, not a new
  crate. Cost if wrong: its dev-dependency on the pairwise engine lengthens
  that crate's test build a little.
- The v0.7 pool is random bytes in today's container, because a record for
  someone else is random to the scanner by design. Cost if wrong: none for
  timing; the pool cannot be used to test the real scanner's parsing.
- The model tries every generation on every record and ignores weeks. Cost if
  wrong: the real scanner will be faster than the model on a pool that spans
  more weeks than its generations cover.
- A week of a built pool closes at 75% mean fill or when a shard is full, so
  no shard passes the cap. Cost if wrong: pools span more weeks than a busy
  real pool would.
