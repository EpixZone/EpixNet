//! Independent reference ("oracle") for the frozen Kemeleon cell encoding of an
//! ML-KEM-1024 ciphertext. Written only from the frozen definition, for use by
//! tests and by `examples/gen_kemeleon_vectors.rs`. It favours clarity over
//! speed: big-integer arithmetic through `num_bigint::BigUint`, a brute-force
//! preimage table, and bit-at-a-time packing.
//!
//! Definition summary (see the frozen spec for the authoritative text):
//!
//! * `ct` is 1568 bytes: `c1 = ct[0..1408]` (1024 values of 11 bits) followed
//!   by `c2 = ct[1408..1568]` (256 values of 5 bits).
//! * encode lifts every 11-bit value of `c1` to one of its `Compress11`
//!   preimages in `0..3329`, reads the 1024 lifted values as the base-3329
//!   digits of an integer `x`, rejects when `x >= 2^11981`, stores `x` in 1498
//!   little-endian bytes, fills the 3 unused top bits with random spare bits,
//!   applies the zero rule to `c2`, and appends `c2` unchanged.
//! * decode masks the spare bits, takes `x` apart into base-3329 digits and
//!   compresses each digit back to 11 bits.

#![allow(dead_code)]

use hkdf::Hkdf;
use num_bigint::BigUint;
use sha2::Sha256;

/// The ML-KEM modulus.
pub const Q: u32 = 3329;
/// Ciphertext length in bytes.
pub const CT_LEN: usize = 1568;
/// Length of `c1` in bytes (1024 values of 11 bits).
pub const C1_LEN: usize = 1408;
/// Length of `c2` in bytes (256 values of 5 bits).
pub const C2_LEN: usize = 160;
/// Number of values in `c1`.
pub const C1_VALUES: usize = 1024;
/// Number of values in `c2`.
pub const C2_VALUES: usize = 256;
/// Bit width of a `c1` value.
pub const C1_WIDTH: usize = 11;
/// Bit width of a `c2` value.
pub const C2_WIDTH: usize = 5;
/// Length in bytes of the integer part of a cell.
pub const X_LEN: usize = 1498;
/// Cell length in bytes: `X_LEN + C2_LEN`.
pub const CELL_LEN: usize = 1658;
/// encode rejects when `x >= 2^X_BITS`.
pub const X_BITS: u64 = 11981;
/// The three bits of cell byte 1497 that `x` never uses.
pub const SPARE_MASK: u8 = 0xE0;
/// Length of the HKDF stream in bytes.
pub const STREAM_LEN: usize = 1024;
/// Index of the stream byte that carries the spare bits.
pub const STREAM_SPARE_INDEX: usize = 128;
/// Index of the first zero-rule draw in the stream.
pub const STREAM_DRAW_START: usize = 129;
/// HKDF info string for the stream.
pub const STREAM_INFO: &[u8] = b"epix-channel/kemeleon-rand/v2";

/// Reject reason: accepted.
pub const REASON_ACCEPTED: u8 = 0;
/// Reject reason: `x >= 2^11981` (step 2).
pub const REASON_X_TOO_LARGE: u8 = 1;
/// Reject reason: the zero rule (step 4), including running out of draws.
pub const REASON_ZERO_RULE: u8 = 2;

/// Deliberate defects, for negative controls in statistical tests.
#[derive(Clone, Copy, Default)]
pub struct Knobs {
    /// Ignore the preimage bits and always take the first member of `P(y)`.
    pub always_first_preimage: bool,
    /// Skip the OR of the spare bits into cell byte 1497 (step 3).
    pub clear_spare_bits: bool,
    /// Skip step 4 entirely, so the zero rule never rejects.
    pub no_zero_rule: bool,
}

// ---------------------------------------------------------------------------
// Bit packing
// ---------------------------------------------------------------------------

/// Bit `b` of a byte string: bit `b % 8` of byte `b / 8`, least significant
/// bit first.
pub fn get_bit(bytes: &[u8], b: usize) -> u8 {
    (bytes[b / 8] >> (b % 8)) & 1
}

/// Set bit `b` of a byte string to `bit` (0 or 1), same numbering as `get_bit`.
pub fn set_bit(bytes: &mut [u8], b: usize, bit: u8) {
    let mask = 1u8 << (b % 8);
    if bit & 1 == 1 {
        bytes[b / 8] |= mask;
    } else {
        bytes[b / 8] &= !mask;
    }
}

/// Value `i` of a packed string with width `width`: bits
/// `[width*i, width*i + width)`, the lowest bit position being the least
/// significant bit of the value.
pub fn read_value(bytes: &[u8], width: usize, i: usize) -> u16 {
    let mut value = 0u16;
    for k in 0..width {
        let bit = get_bit(bytes, width * i + k) as u16;
        value |= bit << k;
    }
    value
}

/// Write `value` (its low `width` bits) as value `i` of a packed string.
pub fn write_value(bytes: &mut [u8], width: usize, i: usize, value: u16) {
    for k in 0..width {
        let bit = ((value >> k) & 1) as u8;
        set_bit(bytes, width * i + k, bit);
    }
}

/// Read `count` values of `width` bits from a packed string.
pub fn read_values(bytes: &[u8], width: usize, count: usize) -> Vec<u16> {
    (0..count).map(|i| read_value(bytes, width, i)).collect()
}

/// Pack values of `width` bits into `ceil(width * values.len() / 8)` bytes.
pub fn write_values(values: &[u16], width: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; (width * values.len()).div_ceil(8)];
    for (i, &value) in values.iter().enumerate() {
        write_value(&mut bytes, width, i, value);
    }
    bytes
}

// ---------------------------------------------------------------------------
// Compress11 and its preimage table
// ---------------------------------------------------------------------------

/// `Compress11(x) = ((x * 2048 + 1664) / 3329) mod 2048` for `x` in `0..3329`.
pub fn compress11(x: u16) -> u16 {
    assert!((x as u32) < Q, "compress11 input out of range");
    let y = ((x as u32) * 2048 + 1664) / Q;
    (y % 2048) as u16
}

/// The table `P`: entry `y` (for `y` in `0..2048`) is the list of every `x` in
/// `0..3329` with `Compress11(x) = y`, in ascending order. Built by trying
/// every `x`; no closed formula is used.
pub fn preimage_table() -> Vec<Vec<u16>> {
    let mut table: Vec<Vec<u16>> = vec![Vec::new(); 2048];
    for x in 0..Q as u16 {
        // x ascends, so each list ends up in ascending order.
        table[compress11(x) as usize].push(x);
    }
    table
}

// ---------------------------------------------------------------------------
// Randomness stream
// ---------------------------------------------------------------------------

/// `HKDF-SHA256(salt = empty, ikm = seed, info = "epix-channel/kemeleon-rand/v2")`,
/// 1024 bytes.
pub fn stream(seed: &[u8; 32]) -> [u8; STREAM_LEN] {
    let empty_salt: &[u8] = &[];
    let hk = Hkdf::<Sha256>::new(Some(empty_salt), seed);
    let mut out = [0u8; STREAM_LEN];
    hk.expand(STREAM_INFO, &mut out)
        .expect("1024 bytes is within the HKDF-SHA256 limit");
    out
}

/// Preimage bit `i` (for `i` in `0..1024`): bit `i % 8` of stream byte `i / 8`.
/// These are stream bytes 0 to 127.
fn preimage_bit(stream: &[u8; STREAM_LEN], i: usize) -> u8 {
    assert!(i < C1_VALUES);
    get_bit(&stream[0..128], i)
}

// ---------------------------------------------------------------------------
// Encode
// ---------------------------------------------------------------------------

/// The shared encode routine. `Ok(cell)` on acceptance, `Err(reason)` with
/// `REASON_X_TOO_LARGE` or `REASON_ZERO_RULE` on rejection. Step 2 is checked
/// before step 4.
fn encode_inner(ct: &[u8; CT_LEN], seed: &[u8; 32], knobs: Knobs) -> Result<[u8; CELL_LEN], u8> {
    let c1 = &ct[0..C1_LEN];
    let c2 = &ct[C1_LEN..CT_LEN];
    let stream = stream(seed);
    let table = preimage_table();

    // Step 1: lift every 11-bit value of c1 to a preimage in 0..3329.
    let mut u = vec![0u16; C1_VALUES];
    for i in 0..C1_VALUES {
        let y = read_value(c1, C1_WIDTH, i);
        let members = &table[y as usize];
        u[i] = match members.len() {
            1 => members[0],
            2 => {
                let bit = if knobs.always_first_preimage {
                    0
                } else {
                    preimage_bit(&stream, i)
                };
                if bit == 0 {
                    members[0]
                } else {
                    members[1]
                }
            }
            n => panic!("P({y}) has {n} members, expected 1 or 2"),
        };
    }

    // Step 2: x = u[0] + u[1]*3329 + ... + u[1023]*3329^1023.
    let q = BigUint::from(Q);
    let mut x = BigUint::from(0u32);
    let mut power = BigUint::from(1u32); // 3329^i
    for &digit in &u {
        x += BigUint::from(digit) * &power;
        power *= &q;
    }
    // Reject if x >= 2^11981.
    let limit = BigUint::from(1u32) << X_BITS;
    if x >= limit {
        return Err(REASON_X_TOO_LARGE);
    }

    // Step 3: cell[0..1498] = x, little-endian, then OR in the spare bits.
    let mut cell = [0u8; CELL_LEN];
    let x_bytes = x.to_bytes_le();
    assert!(x_bytes.len() <= X_LEN);
    cell[..x_bytes.len()].copy_from_slice(&x_bytes);
    assert_eq!(
        cell[X_LEN - 1] & SPARE_MASK,
        0,
        "x < 2^11981 leaves the spare bits clear"
    );
    if !knobs.clear_spare_bits {
        cell[X_LEN - 1] |= stream[STREAM_SPARE_INDEX] & SPARE_MASK;
    }

    // Step 4: the zero rule over the 5-bit values of c2.
    if !knobs.no_zero_rule {
        let mut p = STREAM_DRAW_START;
        for j in 0..C2_VALUES {
            if read_value(c2, C2_WIDTH, j) != 0 {
                continue;
            }
            // Take a byte; keep taking the next byte while it is >= 210.
            let b = loop {
                if p == STREAM_LEN {
                    // A byte is needed and the stream is used up.
                    return Err(REASON_ZERO_RULE);
                }
                let b = stream[p];
                p += 1;
                if b < 210 {
                    break b;
                }
            };
            if b % 105 == 0 {
                return Err(REASON_ZERO_RULE);
            }
        }
    }

    // Step 5: cell[1498..1658] = c2.
    cell[X_LEN..CELL_LEN].copy_from_slice(c2);
    Ok(cell)
}

/// encode(ct, seed): the 1658-byte cell, or `None` when the pair is rejected.
pub fn oracle_encode(ct: &[u8; 1568], seed: &[u8; 32]) -> Option<[u8; 1658]> {
    encode_inner(ct, seed, Knobs::default()).ok()
}

/// Same as oracle_encode with deliberate defects switched on, for negative
/// controls in statistical tests.
pub fn oracle_encode_with(ct: &[u8; 1568], seed: &[u8; 32], knobs: Knobs) -> Option<[u8; 1658]> {
    encode_inner(ct, seed, knobs).ok()
}

/// 0 = accepted, 1 = x too large (step 2), 2 = zero rule (step 4). Step 2 is
/// checked first.
pub fn oracle_reject_reason(ct: &[u8; 1568], seed: &[u8; 32]) -> u8 {
    match encode_inner(ct, seed, Knobs::default()) {
        Ok(_) => REASON_ACCEPTED,
        Err(reason) => reason,
    }
}

// ---------------------------------------------------------------------------
// Decode
// ---------------------------------------------------------------------------

/// The 1024 base-3329 digits u[0..1024] that decode extracts from a cell
/// (before Compress11).
pub fn oracle_digits(cell: &[u8; 1658]) -> Vec<u16> {
    // Step 1: x = cell[0..1498] little-endian, byte 1497 masked by 0x1F.
    let mut x_bytes = cell[0..X_LEN].to_vec();
    x_bytes[X_LEN - 1] &= !SPARE_MASK; // same as & 0x1F
    let mut x = BigUint::from_bytes_le(&x_bytes);

    // Step 2: u = x mod 3329, x = x / 3329, 1024 times.
    let q = BigUint::from(Q);
    let mut digits = Vec::with_capacity(C1_VALUES);
    for _ in 0..C1_VALUES {
        let u = &x % &q;
        x = &x / &q;
        // u < 3329, so it has at most one 32-bit limb.
        let u = u.to_u32_digits().first().copied().unwrap_or(0);
        digits.push(u as u16);
    }
    digits
}

/// decode(cell): the 1568-byte ciphertext. Never fails.
pub fn oracle_decode(cell: &[u8; 1658]) -> [u8; 1568] {
    let digits = oracle_digits(cell);
    let values: Vec<u16> = digits.iter().map(|&u| compress11(u)).collect();
    let c1 = write_values(&values, C1_WIDTH);
    assert_eq!(c1.len(), C1_LEN);

    // Step 3: ct = c1 | cell[1498..1658].
    let mut ct = [0u8; CT_LEN];
    ct[0..C1_LEN].copy_from_slice(&c1);
    ct[C1_LEN..CT_LEN].copy_from_slice(&cell[X_LEN..CELL_LEN]);
    ct
}
