//! Kemeleon: an encoding that makes an ML-KEM-1024 ciphertext look like random
//! bytes (rejection form, 1568 bytes in, 1658 bytes out).
//!
//! A raw ML-KEM ciphertext is recognisable: its 11-bit and 5-bit values are
//! biased. The first-contact slot must be indistinguishable from a dummy slot
//! even to someone who can remove the X25519 mask, so the ciphertext is carried
//! in this form. The byte layout is pinned by `tests/kemeleon_vectors.rs` and
//! restated by the independent reference in `tests/kemeleon_oracle`. Its
//! specification (section 14.5 of the per-xite pools design) is not in this
//! repository yet. The layout is ours, because the IRTF draft is not stable on
//! byte order.
//!
//! Layout of a cell:
//!
//! | Bytes | Contents |
//! |---|---|
//! | 0 to 1497 | `x = u[0] + u[1]*3329 + ... + u[1023]*3329^1023`, little-endian |
//! | 1497, top 3 bits | spare: random on encode, ignored on decode |
//! | 1498 to 1657 | `c2`, the last 160 ciphertext bytes, unchanged |
//!
//! About 57% of ciphertexts are encodable. On `None` the caller encapsulates
//! again with fresh randomness; one ciphertext is never encoded twice.
//!
//! Side channels: the big-number arithmetic and the bit packing have no
//! branch, table index or loop bound that depends on the ciphertext or the
//! cell, and they divide by multiplying with a reciprocal, never with a divide
//! instruction. Two steps do branch on data, by design: the accept test on
//! `x`, and the zero rule, which looks at the 5-bit values of `c2` and at the
//! encoder's own random draws. Their outcomes are not secret from the sender
//! (a rejection is a retry) and are not visible in the pool.

use crate::crypto;
use zeroize::Zeroize;

/// Length of an encoded cell.
pub const CELL_LEN: usize = 1658;

const CT_LEN: usize = 1568;
/// Bytes of `c1`: 1024 values of 11 bits.
const C1_LEN: usize = 1408;
/// Bytes of the big number `x`.
const X_LEN: usize = 1498;
/// Values in `c1`.
const N: usize = 1024;
/// The ML-KEM modulus.
const Q: u64 = 3329;
/// Two values are handled per big-number pass, in base `Q * Q`.
const PAIR: u64 = Q * Q;
/// 32-bit limbs of `x`: 375 * 32 = 12000 bits, and `x < 3329^1024 < 2^11982`.
const LIMBS: usize = 375;
/// `x` is accepted when it is below `2^11981`, which is bit 13 of limb 374.
const TOP_LIMB_BITS: u32 = 13;

const RAND_CONTEXT: &str = "epix-channel/kemeleon-rand/v2";
const STREAM_LEN: usize = 1024;
/// Stream byte that supplies the 3 spare bits.
const SPARE_AT: usize = 128;
/// First stream byte of the zero-rule draws.
const DRAWS_AT: usize = 129;

/// `ceil(2^80 / PAIR)`. For every `v < 2^56`, `(v * PAIR_RECIP) >> 80` is
/// exactly `v / PAIR`: `PAIR_RECIP * PAIR - 2^80 = 2473646`, which is at most
/// `2^(80 - 56)`, the condition for an exact quotient (Granlund and Montgomery,
/// "Division by invariant integers using multiplication").
const PAIR_RECIP: u128 = (1u128 << 80) / PAIR as u128 + 1;
/// `ceil(2^40 / Q)`. Exact for every `v < 2^24`: `Q_RECIP * Q - 2^40 = 3177`,
/// at most `2^(40 - 24)`.
const Q_RECIP: u64 = (1u64 << 40) / Q + 1;

/// `(v / PAIR, v % PAIR)` for `v < PAIR * 2^32`, without a divide instruction
/// and without any step that depends on the value.
#[inline]
fn divmod_pair(v: u64) -> (u64, u64) {
    let q = ((v as u128 * PAIR_RECIP) >> 80) as u64;
    (q, v - q * PAIR)
}

/// `(v / Q, v % Q)` for `v < 2^24`, without a divide instruction and without
/// any step that depends on the value.
#[inline]
fn divmod_q(v: u64) -> (u64, u64) {
    let q = (v * Q_RECIP) >> 40;
    (q, v - q * Q)
}

/// ML-KEM `Compress` with 11 bits: `round(2048 * x / 3329) mod 2048`.
#[inline]
fn compress11(x: u32) -> u32 {
    (divmod_q(x as u64 * 2048 + 1664).0 & 0x7FF) as u32
}

/// The values `lo..=hi` that `compress11` maps to `y`. There are 1 or 2.
#[inline]
fn preimage_range(y: u32) -> (u32, u32) {
    ((3329 * y + 383) >> 11, (3329 * y + 1664) >> 11)
}

/// Value `i` of a string packed `width` bits at a time, least significant bit
/// first. Reads up to three bytes; a byte past the end counts as zero.
#[inline]
fn read_value(packed: &[u8], i: usize, width: usize) -> u32 {
    let bit = i * width;
    let at = bit / 8;
    let byte = |k: usize| packed.get(at + k).copied().unwrap_or(0) as u32;
    let window = byte(0) | byte(1) << 8 | byte(2) << 16;
    (window >> (bit % 8)) & ((1 << width) - 1)
}

/// Encode `ct` using the caller's 32-byte `seed` for every random choice.
///
/// `seed` must be fresh from the operating system for each call. It must never
/// be derived from a key, a tag, a DH output or the shared secret, and never
/// stored: whoever learns it can tell the cell from random bytes.
///
/// Returns `None` when this ciphertext cannot be encoded (about 43% of the
/// time). The caller then encapsulates again.
pub fn encode(ct: &[u8; CT_LEN], seed: &[u8; 32]) -> Option<[u8; CELL_LEN]> {
    let mut stream = [0u8; STREAM_LEN];
    crypto::kdf(RAND_CONTEXT, &[], seed, &mut stream);

    // x = sum of u[i] * Q^i, built from the top pair down (Horner, base Q*Q).
    let mut x = [0u32; LIMBS];
    for pass in 1..=N / 2 {
        let i = N - 2 * pass;
        let mut u = [0u64; 2];
        for (k, slot) in u.iter_mut().enumerate() {
            let y = read_value(ct, i + k, 11);
            let (lo, hi) = preimage_range(y);
            let bit = (stream[(i + k) / 8] >> ((i + k) % 8)) as u32 & 1;
            *slot = (lo + (bit & (hi - lo))) as u64;
        }
        // After `pass` pairs the number is below PAIR^pass < 2^(24 * pass).
        let active = (24 * pass).div_ceil(32).min(LIMBS);
        let mut carry = u[1] * Q + u[0];
        for limb in x.iter_mut().take(active) {
            let t = *limb as u64 * PAIR + carry;
            *limb = t as u32;
            carry = t >> 32;
        }
        debug_assert_eq!(carry, 0);
        u.zeroize();
    }

    let mut ok = x[LIMBS - 1] >> TOP_LIMB_BITS == 0;

    // Zero rule: each 5-bit value of c2 that is 0 rejects with probability
    // exactly 1/105 (an unbiased draw below 210, rejecting on 0 and 105).
    let c2 = &ct[C1_LEN..];
    let mut p = DRAWS_AT;
    'values: for j in 0..256 {
        if read_value(c2, j, 5) != 0 {
            continue;
        }
        loop {
            let Some(&b) = stream.get(p) else {
                ok = false;
                break 'values;
            };
            p += 1;
            if b < 210 {
                ok &= b != 0 && b != 105;
                break;
            }
        }
    }

    let mut cell = [0u8; CELL_LEN];
    if ok {
        for (chunk, limb) in cell[..X_LEN].chunks_mut(4).zip(x.iter()) {
            chunk.copy_from_slice(&limb.to_le_bytes()[..chunk.len()]);
        }
        cell[X_LEN - 1] |= stream[SPARE_AT] & 0xE0;
        cell[X_LEN..].copy_from_slice(c2);
    }
    x.zeroize();
    stream.zeroize();
    ok.then_some(cell)
}

/// Decode a cell back to the ciphertext. Every input is accepted, so a decoded
/// value carries no "this was valid" signal.
pub fn decode(cell: &[u8; CELL_LEN]) -> [u8; CT_LEN] {
    let mut x = [0u32; LIMBS];
    for (limb, chunk) in x.iter_mut().zip(cell[..X_LEN].chunks(4)) {
        let mut b = [0u8; 4];
        b[..chunk.len()].copy_from_slice(chunk);
        *limb = u32::from_le_bytes(b);
    }
    // Drop the 3 spare bits: byte 1497 is the second byte of the top limb.
    x[LIMBS - 1] &= (1 << TOP_LIMB_BITS) - 1;

    let mut ct = [0u8; CT_LEN];
    let (mut acc, mut nbits, mut out) = (0u32, 0u32, 0usize);
    for pass in 0..N / 2 {
        // Before this pass the number is below 2^(11981 - 23 * pass).
        let active = (11981 - 23 * pass).div_ceil(32);
        let mut rem = 0u64;
        for limb in x[..active].iter_mut().rev() {
            let (q, r) = divmod_pair(rem << 32 | *limb as u64);
            *limb = q as u32;
            rem = r;
        }
        let (u1, u0) = divmod_q(rem);
        for u in [u0, u1] {
            acc |= compress11(u as u32) << nbits;
            nbits += 11;
            while nbits >= 8 {
                ct[out] = acc as u8;
                out += 1;
                acc >>= 8;
                nbits -= 8;
            }
        }
    }
    debug_assert_eq!((out, nbits), (C1_LEN, 0));
    ct[C1_LEN..].copy_from_slice(&cell[X_LEN..]);
    x.zeroize();
    ct
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn divmod_matches_integer_division() {
        // divmod_q: every input a decode pass or compress11 can feed in.
        for v in 0..(1u64 << 24) {
            assert_eq!(divmod_q(v), (v / Q, v % Q));
        }
        // divmod_pair: the extremes of its range, and the values just below,
        // at and just above multiples of PAIR, where a reciprocal that is too
        // small or too large first gives a wrong quotient.
        let top = (PAIR << 32) - 1;
        for v in [
            0,
            1,
            PAIR - 1,
            PAIR,
            PAIR + 1,
            top,
            top - 1,
            top / 2,
            0xDEAD_BEEF_F00D,
            1 << 55,
        ] {
            assert_eq!(divmod_pair(v), (v / PAIR, v % PAIR));
        }
        for k in [
            1u64,
            2,
            3,
            1000,
            65_537,
            (1 << 31) + 1,
            u32::MAX as u64 - 1,
            u32::MAX as u64,
        ] {
            for d in [0u64, 1, PAIR - 1] {
                let v = k * PAIR + d;
                assert_eq!(divmod_pair(v), (v / PAIR, v % PAIR));
            }
        }
        let mut v = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..200_000 {
            v = v
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let d = v % (PAIR << 32);
            assert_eq!(divmod_pair(d), (d / PAIR, d % PAIR));
        }
    }
}
