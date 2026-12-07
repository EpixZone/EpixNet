# ML-KEM Wrapper and Kemeleon Implementation Plan (v0.7 WP1 and WP2)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** give the pairwise engine a small ML-KEM-1024 wrapper and a tested Kemeleon encoding that turns an ML-KEM-1024 ciphertext into 1658 bytes that look random, and back.

**Architecture:** two new modules in `crates/epix-pairwise-engine`: `pq.rs` (the only file that names the ML-KEM crate) and `kemeleon.rs` (pure functions, in-house big-number code, no new runtime dependency). Nothing calls them yet: the handshake (WP5) wires them in. A second Kemeleon implementation lives in the test tree, is written first and from this document only, and produces the frozen vectors that the real one must match.

**Tech stack:** Rust (stable, edition 2021 crate). New dependency `libcrux-ml-kem = "=0.0.12"` (Apache-2.0, allowed by `deny.toml`). Test-only: `ml-kem` 0.3 (RustCrypto), `fips203` 0.5, `num-bigint` 0.4.

**Spec:** `docs/channel-per-xite-pools.md` sections 14.3 and 14.5, and the review notes on the Kemeleon cell and the first-contact tag (kept outside the repository). Master plan: `docs/superpowers/plans/2026-12-05-v0.7-release-plan.md`.

## Global Constraints

- ML-KEM-1024 only: public key 1568 bytes, ciphertext 1568, shared secret 32, key seed 64 (`d | z`).
- Kemeleon cell: 1498 + 160 = 1658 bytes, little-endian, layout exactly as in "Frozen encoding" below.
- The published `kemeleon` crate is not a reference and is not a dependency.
- `kemeleon.rs` has no branch, table index or loop bound that depends on ciphertext or cell bytes, with two stated exceptions (the accept test and the zero rule).
- Encoder randomness is a 32-byte seed supplied by the caller. It is never derived from a key, tag, DH output or shared secret, and never stored or logged.
- No em-dashes in docs or comments. Commits only when the owner asks; never a `Co-Authored-By` or "Generated with" line.
- Disk is tight: run one test target at a time with `CARGO_INCREMENTAL=0`, and stop if free space drops below 3 GB.
- `cargo` lives in `~/.cargo/bin`; add it to `PATH` first.

## Frozen encoding

This section is the definition. The draft (draft-irtf-cfrg-kemeleon-02) is not stable on byte order, so nothing here says "as in the draft".

Constants: `q = 3329`. A ciphertext `ct` is `c1 = ct[0..1408]` (1024 values of 11 bits) followed by `c2 = ct[1408..1568]` (256 values of 5 bits). Value `i` of a packed string with width `w` is bits `[w*i, w*i + w)`, where bit `b` of the string is bit `b % 8` of byte `b / 8` (least significant first).

`Compress11(x) = ((x * 2048 + 1664) / 3329) mod 2048` for `x` in `0..3329`.
`P(y)`, for `y` in `0..2048`, is the set of `x` with `Compress11(x) = y`. It is the range `lo..=hi` with `lo = (3329*y + 383) >> 11` and `hi = (3329*y + 1664) >> 11`, and `hi - lo` is 0 or 1.

`stream = HKDF-SHA256(salt = empty, ikm = seed, info = "epix-channel/kemeleon-rand/v2")`, 1024 bytes:

| Stream bytes | Use |
|---|---|
| 0 to 127 | preimage bits: value `i` uses bit `i % 8` of byte `i / 8` |
| 128 | spare bits: `stream[128] & 0xE0` |
| 129 to 1023 | zero-rule draws, used in order |

`encode(ct, seed) -> cell or reject`:

1. For `i` in `0..1024`: `y` = value `i` of `c1`; `u[i] = lo(y) + (bit_i & (hi(y) - lo(y)))`.
2. `x = u[0] + u[1]*3329 + ... + u[1023]*3329^1023`. Reject if `x >= 2^11981`.
3. `cell[0..1498]` = `x`, little-endian. Then `cell[1497] |= stream[128] & 0xE0`.
4. Zero rule. Draw position `p = 129`. For `j` in `0..256`, if value `j` of `c2` is 0: take `b = stream[p]`, `p += 1`, and repeat while `b >= 210`; reject if `b % 105 == 0`. Reject if a draw is needed and `p` is already 1024 (the stream is used up).
5. `cell[1498..1658] = c2`.

`decode(cell) -> ct` (never fails):

1. `x` = `cell[0..1498]` little-endian, with byte 1497 masked by `0x1F`.
2. For `i` in `0..1024`: `u = x mod 3329`, `x = x / 3329`, value `i` of `c1` = `Compress11(u)`.
3. `ct = c1 | cell[1498..1658]`.

Expected acceptance: 61.8% (step 2) times 92.6% (step 4) = 57.2%.

Decisions made in this plan: little-endian (the direction the draft's authors moved to), and the seed expansion and zero-rule sampler above (the draft leaves both to the implementer). The owner was shown them on 2026-12-05 and said to start building; spec 14.5 now records them.

## Review Focus

1. A byte-order or digit-order mistake: encoder and decoder written by one hand round-trip either way. Pinned by the reversed-bytes vector and the oracle differential (Tasks 4, 6).
2. Spare bits left at zero (the published crate's defect): 3 bits of evidence per record. Pinned by the 8-values vector and the spare-bits statistic (Tasks 4, 6).
3. A cell at the edges: all zero, all `0xFF`, and `x = 2^11981 - 1` must decode without panic and with the high bits ignored (Task 5).
4. An invalid public key from a hostile bundle (coefficient `>= 3329`, wrong length): `pk_valid` is false and `encaps` returns `None`, with no panic (Task 2).
5. A ciphertext altered in transit: `decaps` returns a different secret and never panics (ML-KEM implicit rejection), so only the AEAD fails later (Task 2).

---

### Task 1: Dependency and trial builds

**Files:**
- Modify: `crates/epix-pairwise-engine/Cargo.toml`

- [ ] **Step 1: Add the dependencies**

```toml
# [dependencies]
libcrux-ml-kem = { version = "=0.0.12", default-features = false, features = ["mlkem1024"] }

# [dev-dependencies]
ml-kem = { version = "0.3", features = ["hazmat"] }
fips203 = { version = "0.5", default-features = false, features = ["ml-kem-1024"] }
num-bigint = "0.4"
```

- [ ] **Step 2: Build on the host**

Run: `cargo build -p epix-pairwise-engine`
Expected: success. Record the minimum Rust version that `cargo` reports for the new crates (`libcrux-ml-kem` declares none; `fips203` and `ml-kem` need 1.85) and compare with the CI toolchain (stable).

- [ ] **Step 3: Check the other targets CI builds**

Run, one at a time: `cargo check -p epix-pairwise-engine --target <t>` for `x86_64-pc-windows-msvc`, `aarch64-linux-android`, `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-apple-darwin`.
Expected: success on each target that is installed locally. A target that cannot be checked here is listed in the task report, to be checked in CI.

- [ ] **Step 4: Licence and advisory check**

Run: `cargo deny check licenses advisories`
Expected: no new failure (all new crates are Apache-2.0 or MIT).

- [ ] **Step 5: Commit** (only when the owner asks) `chore(channel): add ML-KEM-1024 dependency`

### Task 2: `pq.rs`, the ML-KEM wrapper

**Files:**
- Create: `crates/epix-pairwise-engine/src/pq.rs`
- Modify: `crates/epix-pairwise-engine/src/lib.rs` (add `pub mod pq;` beside the other modules, line 19)

**Interfaces:**
- Produces:

```rust
pub const PK_LEN: usize = 1568;
pub const CT_LEN: usize = 1568;
pub const SEED_LEN: usize = 64;
pub const SS_LEN: usize = 32;

/// Expanded private key. Wiped on drop. Never serialised: callers store the seed.
pub struct PqSecret { /* private */ }
impl PqSecret {
    /// `seed` = d | z, as in FIPS 203 ML-KEM.KeyGen_internal(d, z).
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self;
    pub fn public(&self) -> [u8; PK_LEN];
    pub fn decaps(&self, ct: &[u8; CT_LEN]) -> [u8; SS_LEN];
}
/// The FIPS 203 encapsulation-key check (every coefficient below 3329).
pub fn pk_valid(pk: &[u8; PK_LEN]) -> bool;
/// `None` when `pk` fails `pk_valid`. `m` is 32 bytes of fresh randomness.
pub fn encaps(pk: &[u8; PK_LEN], m: &[u8; 32]) -> Option<([u8; CT_LEN], [u8; SS_LEN])>;
```

- Consumes from `libcrux_ml_kem::mlkem1024`: `generate_key_pair([u8; 64]) -> MlKem1024KeyPair`, `encapsulate(&MlKem1024PublicKey, [u8; 32]) -> (MlKem1024Ciphertext, [u8; 32])`, `decapsulate(&MlKem1024PrivateKey, &MlKem1024Ciphertext) -> [u8; 32]`, `validate_public_key(&MlKem1024PublicKey) -> bool`. The key and ciphertext types convert with `From<[u8; N]>`, `From<&[u8; N]>` and `as_slice()`. The expanded private key is 3168 bytes.

- [ ] **Step 1: Write the failing tests** (unit tests at the bottom of `pq.rs`)

```rust
#[test]
fn round_trip_and_determinism() {
    let sk = PqSecret::from_seed(&[7u8; 64]);
    let pk = sk.public();
    assert_eq!(pk, PqSecret::from_seed(&[7u8; 64]).public());
    let (ct, ss) = encaps(&pk, &[9u8; 32]).unwrap();
    assert_eq!((ct, ss), encaps(&pk, &[9u8; 32]).unwrap());
    assert_eq!(sk.decaps(&ct), ss);
    assert_ne!(encaps(&pk, &[10u8; 32]).unwrap().0, ct);
}

#[test]
fn altered_ciphertext_gives_another_secret_without_panic() {
    let sk = PqSecret::from_seed(&[7u8; 64]);
    let (mut ct, ss) = encaps(&sk.public(), &[9u8; 32]).unwrap();
    ct[0] ^= 1;
    assert_ne!(sk.decaps(&ct), ss);
    assert_eq!(sk.decaps(&ct), sk.decaps(&ct));
}

#[test]
fn invalid_public_key_is_refused() {
    // First coefficient set to 0xFFF = 4095, which is not below 3329.
    let mut pk = PqSecret::from_seed(&[7u8; 64]).public();
    pk[0] = 0xFF;
    pk[1] |= 0x0F;
    assert!(!pk_valid(&pk));
    assert!(encaps(&pk, &[9u8; 32]).is_none());
    assert!(pk_valid(&PqSecret::from_seed(&[7u8; 64]).public()));
}
```

- [ ] **Step 2: Run to see them fail**

Run: `cargo test -p epix-pairwise-engine --lib pq::`
Expected: FAIL, `pq` items not defined.

- [ ] **Step 3: Implement `pq.rs`**

Hold the 3168-byte expanded key in a buffer that `zeroize` wipes on drop, and build the libcrux key type from it per call. No other file may name `libcrux_ml_kem`.

- [ ] **Step 4: Run to see them pass**

Run: `cargo test -p epix-pairwise-engine --lib pq::`
Expected: 3 passed.

- [ ] **Step 5: Commit** (only when the owner asks) `feat(channel): ML-KEM-1024 wrapper`

### Task 3: Known answers and cross-checks for `pq.rs`

**Files:**
- Create: `crates/epix-pairwise-engine/tests/data/mlkem1024_acvp.json`
- Create: `crates/epix-pairwise-engine/tests/pq_kat.rs`

**Interfaces:**
- Consumes: Task 2's `PqSecret`, `encaps`, `pk_valid`.

- [ ] **Step 1: Vendor the NIST vectors**

From the NIST ACVP server repository (`usnistgov/ACVP-Server`, `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json` and `ML-KEM-encapDecap-FIPS203/internalProjection.json`) take the first 10 ML-KEM-1024 key generation cases (`d`, `z`, `ek`) and the first 10 ML-KEM-1024 encapsulation cases (`ek`, `m`, `c`, `k`). Save them as one JSON file `{"keygen":[{"d","z","ek"}],"encaps":[{"ek","m","c","k"}]}` with hex strings, and note the source commit in a `"source"` field.

- [ ] **Step 2: Write the tests**

```rust
#[test]
fn nist_keygen_vectors() {
    // for each case: PqSecret::from_seed(&(d | z)).public() == ek
}

#[test]
fn nist_encaps_vectors() {
    // for each case: encaps(&ek, &m) == Some((c, k))
}

#[test]
fn three_implementations_agree() {
    // for i in 0..200: seed = SHA-256("pq-x" | i) | SHA-256("pq-y" | i), m = SHA-256("pq-m" | i)
    // ours:     pk, (ct, ss), decaps
    // ml-kem:   ml_kem::ml_kem_1024::DecapsulationKey::from_seed(seed), its encapsulation key,
    //           encapsulate_deterministic(&m), decapsulate
    // fips203:  ml_kem_1024::KG::keygen_from_seed(d, z), encaps_from_seed(&m), try_decaps
    // assert pk, ct and ss are byte-equal across all three, and each decapsulates the others' ct to ss
}
```

The `ml-kem` calls above were checked against its 0.3.2 source. Confirm the `fips203` 0.5 call names from its docs before writing that part.

- [ ] **Step 3: Run**

Run: `cargo test -p epix-pairwise-engine --test pq_kat`
Expected: 3 passed. A mismatch in seed order (`d | z` versus `z | d`) shows here; fix `pq.rs`, not the test.

- [ ] **Step 4: Commit** (only when the owner asks) `test(channel): ML-KEM-1024 known answers and cross-checks`

### Task 4: Kemeleon oracle and frozen vectors

To keep this implementation independent, the worker on this task reads only "Frozen encoding" above. It must be finished before Task 5 starts, and the Task 5 worker must not copy from it.

**Files:**
- Create: `crates/epix-pairwise-engine/tests/kemeleon_oracle/mod.rs`
- Create: `crates/epix-pairwise-engine/examples/gen_kemeleon_vectors.rs`
- Create: `crates/epix-pairwise-engine/tests/data/kemeleon_vectors.json`

**Interfaces:**
- Produces (test tree only):

```rust
pub fn oracle_encode(ct: &[u8; 1568], seed: &[u8; 32]) -> Option<[u8; 1658]>;
pub fn oracle_decode(cell: &[u8; 1658]) -> [u8; 1568];
/// Which rule rejected: 0 = accepted, 1 = x too large, 2 = zero rule.
pub fn oracle_reject_reason(ct: &[u8; 1568], seed: &[u8; 32]) -> u8;
```

- [ ] **Step 1: Write the oracle**

Use `num_bigint::BigUint` for `x`, a 2048-entry table of `P(y)` built by trying every `x` in `0..3329` with `Compress11` (not the closed formula), and the `hkdf` crate directly for the stream (not `crypto::kdf`). Clarity over speed.

- [ ] **Step 2: Write the vector generator**

Inputs are fixed: `pk = PqSecret::from_seed(&[7u8; 64]).public()`, `m_k = SHA-256("kemeleon-m" | k as u32 LE)`, `seed_k = SHA-256("kemeleon-seed" | k as u32 LE)`, `k = 0, 1, 2, ...`. The generator walks `k` upward and writes, as hex, into `kemeleon_vectors.json`:

| Name | Content |
|---|---|
| `accepted` | the first 3 `k` whose ciphertext encodes: `ct`, `seed`, `cell` |
| `rejected_large` | the first `k` with reject reason 1: `ct`, `seed` |
| `zero_rule` | the first ciphertext that reason 2 rejects under `seed_k` and that encodes under some `seed_j`: `ct`, both seeds, the `cell` |
| `spare_bits` | the first accepted `cell` with byte 1497 rewritten to each of the 8 spare values, and the one `ct` all 8 decode to |
| `reversed` | that `cell` with bytes 0 to 1497 reversed, and the `ct` it decodes to (must differ from the original) |
| `edges` | `ct` for the all-zero cell, the all-`0xFF` cell, and the cell whose first 1498 bytes are `2^11981 - 1` |

- [ ] **Step 3: Generate and check the oracle against itself**

Run: `cargo run -q -p epix-pairwise-engine --example gen_kemeleon_vectors`
Expected: the file is written; the generator asserts `oracle_decode(cell) == ct` for every accepted case and prints the acceptance rate over the first 2000 `k`, which must be between 0.54 and 0.60.

- [ ] **Step 4: Commit** (only when the owner asks) `test(channel): Kemeleon reference implementation and frozen vectors`

### Task 5: `kemeleon.rs`

**Files:**
- Create: `crates/epix-pairwise-engine/src/kemeleon.rs`
- Modify: `crates/epix-pairwise-engine/src/lib.rs` (add `pub mod kemeleon;`)
- Create: `crates/epix-pairwise-engine/tests/kemeleon_vectors.rs`

**Interfaces:**
- Consumes: `crypto::kdf(context, salt, ikm, out)` for the stream.
- Produces:

```rust
pub const CELL_LEN: usize = 1658;
/// `None` means "encapsulate again with fresh randomness". Never encode one ciphertext twice.
pub fn encode(ct: &[u8; 1568], seed: &[u8; 32]) -> Option<[u8; CELL_LEN]>;
/// Accepts every input.
pub fn decode(cell: &[u8; CELL_LEN]) -> [u8; 1568];
```

- [ ] **Step 1: Write the failing tests**

In `tests/kemeleon_vectors.rs`, one test per row of the Task 4 table, reading `tests/data/kemeleon_vectors.json`:

```rust
#[test] fn accepted_vectors()      { /* encode(ct, seed) == Some(cell); decode(cell) == ct */ }
#[test] fn rejected_large_vector() { /* encode(ct, seed) == None */ }
#[test] fn zero_rule_vector()      { /* None under the first seed, Some(cell) under the second */ }
#[test] fn spare_bits_vectors()    { /* all 8 cells decode to the same ct */ }
#[test] fn reversed_vector()       { /* decode(reversed) == its recorded ct, != the original ct */ }
#[test] fn edge_vectors()          { /* decode gives the recorded ct for each, no panic */ }
```

And a unit test in `kemeleon.rs` for the closed formula:

```rust
#[test]
fn preimage_range_matches_compress() {
    for y in 0u32..2048 {
        let (lo, hi) = preimage_range(y);
        assert!(hi - lo <= 1 && hi < 3329);
        for x in 0u32..3329 {
            assert_eq!(compress11(x) == y, (lo..=hi).contains(&x));
        }
    }
}
```

- [ ] **Step 2: Run to see them fail**

Run: `cargo test -p epix-pairwise-engine --test kemeleon_vectors`
Expected: FAIL, `kemeleon` not defined.

- [ ] **Step 3: Implement `kemeleon.rs`**

Fixed-size limb arrays on the stack, wiped before return. Use only multiplications, shifts, and divisions by a compile-time constant (`3329`, or `3329 * 3329 = 11082241` to take two values per pass with 32-bit limbs held in `u64` arithmetic). Loop bounds may depend on the pass number, never on data. The accept test (`x >= 2^11981`) and the zero rule may branch.

- [ ] **Step 4: Run to see them pass**

Run: `cargo test -p epix-pairwise-engine --test kemeleon_vectors` and `cargo test -p epix-pairwise-engine --lib kemeleon::`
Expected: all pass.

- [ ] **Step 5: Commit** (only when the owner asks) `feat(channel): Kemeleon encoding for ML-KEM-1024 ciphertexts`

### Task 6: Differential, round-trip and distribution tests

**Files:**
- Create: `crates/epix-pairwise-engine/tests/kemeleon_props.rs`

**Interfaces:**
- Consumes: `kemeleon::{encode, decode}`, `pq`, the oracle from Task 4 (`mod kemeleon_oracle;`).

Inputs are deterministic: ciphertexts from `encaps(pk, SHA-256("prop-m" | i))` with the Task 4 `pk`, seeds `SHA-256("prop-seed" | i)`, random cells from an HKDF stream keyed by `i`.

- [ ] **Step 1: Write the tests**

| Test | Count | Assertion |
|---|---|---|
| `differential_quick` | 2,000 | `encode == oracle_encode` (same cell or both `None`); `decode == oracle_decode` on 2,000 random cells |
| `differential_full` (`#[ignore]`) | 100,000 | the same |
| `round_trip_million` (`#[ignore]`) | 1,000,000 ciphertexts | every accepted one decodes back; acceptance rate within 0.570 to 0.574 |
| `distribution` (`#[ignore]`) | 200,000 accepted cells, and 200,000 random 1658-byte strings as the comparison | see below |

`distribution` uses the measures an attacker who has removed the mask would use, each as a chi-square statistic that must stay below the critical value at one in a million, `crit(k) = k * (1 - 2/(9k) + 4.753 * sqrt(2/(9k)))^3` for `k` degrees of freedom:

1. The 1023 low values `u[0..1023]` from `decode`'s division, pooled, against uniform on `0..3329` (3328 degrees).
2. The top 13 bits of `x` (below the spare bits), against uniform on 8192 buckets.
3. The 3 spare bits, against uniform on 8.
4. The 256 values of `c2`, pooled, against uniform on 32.
5. Each byte position's value over all cells is not tested alone: a byte-level test is not enough and is not counted as evidence.

Three controls must be detected (statistic above `crit`), or the test is not measuring anything: an encoder that always takes `lo(y)` (measure 1), cells with the spare bits cleared (measure 3), and an encoder with the zero rule switched off (measure 4). Build the controls from the oracle with a test-only switch.

- [ ] **Step 2: Run the quick test**

Run: `cargo test -p epix-pairwise-engine --test kemeleon_props`
Expected: `differential_quick` passes; 3 ignored.

- [ ] **Step 3: Run the release-gating tests**

Run, one at a time: `cargo test --release -p epix-pairwise-engine --test kemeleon_props -- --ignored <name>`
Expected: all pass. Record the acceptance rate and the five statistics in the task report.

- [ ] **Step 4: Commit** (only when the owner asks) `test(channel): Kemeleon differential, round-trip and distribution tests`

### Task 7: Cost measurement (gate G1)

**Files:**
- Create: `crates/epix-pairwise-engine/examples/bench_pq.rs`

- [ ] **Step 1: Write the example**

Time, over 2,000 runs each in a release build, and print the median in microseconds: `PqSecret::from_seed`, `encaps`, `decaps`, `kemeleon::encode` (accepted inputs only), `kemeleon::decode`, and the full sender loop (encapsulate and encode until accepted).

- [ ] **Step 2: Run on the lab machine**

Run: `cargo run --release -q -p epix-pairwise-engine --example bench_pq`
Expected: six numbers. Also build with `libcrux-ml-kem` features `simd256` (x86-64) and report the difference.

- [ ] **Step 3: Report for gate G1**

Report `decode + 2 * decaps` per slot, times 8 slots, as the added scan cost per record and identity. Gate G1 passes when Tasks 5 and 6 are green and this number is on record. Whether a faster decode (split by `3329^512` with precomputed reciprocals) is needed is decided at gate G3 against the phone budget; it is not built now. If it is built later, this decoder stays as its test oracle.

---

## Not in this plan

- The mask, `th1`, `fc_key` and the first-contact slot (WP5). The whole-slot distribution test with the tag (1920 bytes) belongs there.
- Storing prekey seeds (WP7).
- Spec edits. At gate G0 the text of spec 14.5 must match "Frozen encoding" above.
