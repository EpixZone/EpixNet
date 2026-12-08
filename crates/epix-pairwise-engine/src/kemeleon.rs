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
//! instruction. Where the division needs a correction it is applied with a
//! mask, not with a branch. Two steps do branch on data, by design: the accept test on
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
/// The encoder handles two values per big-number pass, in base `Q * Q`.
const PAIR: u64 = Q * Q;
/// 32-bit limbs of `x` in the encoder: 375 * 32 = 12000 bits, and
/// `x < 3329^1024 < 2^11982`.
const LIMBS: usize = 375;
/// `x` is accepted when it is below `2^11981`, which is bit 13 of the top
/// limb, for 32-bit limbs (limb 374) and for 64-bit limbs (limb 187) alike.
const TOP_LIMB_BITS: u32 = 13;

/// The decoder handles five values per big-number pass, in base `Q^5`, which
/// is the largest power of `Q` below `2^64`.
const Q5: u64 = Q * Q * Q * Q * Q;
/// `Q5` is shifted up by this much so that its top bit is set, which the
/// division step needs.
const Q5_SHIFT: u32 = Q5.leading_zeros();
const Q5_NORM: u64 = Q5 << Q5_SHIFT;
/// `floor((2^128 - 1) / Q5_NORM) - 2^64`, the reciprocal of Moller and
/// Granlund, "Improved division by invariant integers" (2011).
const Q5_RECIP: u64 = (u128::MAX / Q5_NORM as u128 - (1u128 << 64)) as u64;
/// 64-bit limbs of `x` in the decoder: 188 * 64 = 12032 bits.
const WIDE_LIMBS: usize = 188;
/// Division passes that run side by side in the decoder (see `divide_group`).
const LANES: usize = 4;
/// `1024 = 5 * LANES * GROUPS + 4`: after the groups, four values are left.
const GROUPS: usize = N / (5 * LANES);

const RAND_CONTEXT: &str = "epix-channel/kemeleon-rand/v2";
const STREAM_LEN: usize = 1024;
/// Stream byte that supplies the 3 spare bits.
const SPARE_AT: usize = 128;
/// First stream byte of the zero-rule draws.
const DRAWS_AT: usize = 129;

/// `ceil(2^40 / Q)`. Exact for every `v < 2^24`: `Q_RECIP * Q - 2^40 = 3177`,
/// at most `2^(40 - 24)`.
const Q_RECIP: u64 = (1u64 << 40) / Q + 1;

/// `(v / Q, v % Q)` for `v < 2^24`, without a divide instruction and without
/// any step that depends on the value.
#[inline]
fn divmod_q(v: u64) -> (u64, u64) {
    let q = (v * Q_RECIP) >> 40;
    (q, v - q * Q)
}

/// `ceil(2^71 / Q)`. For every `v < 2^59`, `(v * Q_WIDE_RECIP) >> 71` is
/// exactly `v / Q`: `Q_WIDE_RECIP * Q - 2^71` is below `Q`, so at most
/// `2^(71 - 59)`, the condition for an exact quotient (Granlund and
/// Montgomery, "Division by invariant integers using multiplication").
const Q_WIDE_RECIP: u64 = ((1u128 << 71) / Q as u128 + 1) as u64;

/// `(v / Q, v % Q)` for `v < 2^59`, without a divide instruction and without
/// any step that depends on the value.
#[inline]
fn divmod_q_wide(v: u64) -> (u64, u64) {
    let q = ((v as u128 * Q_WIDE_RECIP as u128) >> 71) as u64;
    (q, v - q * Q)
}

/// One step of dividing a big number by `Q5`, from the top limb down. `rem`
/// is the running remainder shifted up by `Q5_SHIFT` (so it is below
/// `Q5_NORM`), `limb` is the next 64 bits. Returns the quotient limb and the
/// new remainder, shifted the same way.
///
/// This is algorithm 4 of Moller and Granlund: an estimate from the
/// reciprocal, then a correction when the estimate is one too high. The
/// correction is applied with a mask made by subtraction, so there is no
/// divide instruction, no branch and no comparison that depends on the values.
/// The algorithm's second correction is left out (see the assertion below).
#[inline(always)]
fn div_q5(rem: u64, limb: u64) -> (u64, u64) {
    let u1 = rem | limb >> (64 - Q5_SHIFT);
    let u0 = limb << Q5_SHIFT;
    // Cannot overflow: u1 < Q5_NORM, and (Q5_RECIP + 2^64) * Q5_NORM < 2^128.
    let t = Q5_RECIP as u128 * u1 as u128 + ((u1 as u128) << 64 | u0 as u128);
    let q0 = t as u64;
    let mut q1 = ((t >> 64) as u64).wrapping_add(1);
    let mut r = u0.wrapping_sub(q1.wrapping_mul(Q5_NORM));
    // All ones when r > q0: the estimate was one too high.
    let high = ((q0 as u128).wrapping_sub(r as u128) >> 64) as u64;
    q1 = q1.wrapping_add(high);
    r = r.wrapping_add(Q5_NORM & high);
    (q1, r)
}

/// The estimate in `div_q5` is never too low, so the algorithm's second
/// correction can be left out. With `d = Q5_NORM` and
/// `k = 2^128 - (Q5_RECIP + 2^64) * d`, the true quotient is above
/// `t / 2^64` by `u0 * (2^64 - d) / (d * 2^64) + k * u1 / (d * 2^64)`, which
/// is below `(2^64 - d) / d + k / 2^64` because `u0 < 2^64` and `u1 < d`.
/// When that bound is at most 1, the quotient is `t >> 64` or one more, and
/// `div_q5` tries exactly those two. Multiplied out, the bound reads
/// `k * d <= 2^64 * (2 * d - 2^64)`; for this divisor it is about 0.90.
///
/// The same bound shows that the one correction that is left never fires
/// wrongly. It starts from `(t >> 64) + 1` and steps down when `r > q0`. If
/// that candidate was already the quotient, stepping down would need
/// `u1 * k + (u0 - q0) * (2^64 - d) > d * 2^64`, but the left side is below
/// `k * d + 2^64 * (2^64 - d)`, which the bound puts at or below `d * 2^64`.
const _: () = {
    let d = Q5_NORM as u128;
    let k = (((1u128 << 64) + Q5_RECIP as u128) * d).wrapping_neg();
    assert!(Q5_NORM >> 63 == 1);
    assert!(k * d <= (2 * d - (1u128 << 64)) << 64);
};

/// Divide the number in `x[..active]` by `Q5` once per lane, in place, and
/// return each lane's remainder (shifted up by `Q5_SHIFT`). Lane 0 gives the
/// remainder of the first division, lane 1 of the second, and so on.
///
/// A division pass is one long chain: each limb needs the remainder of the
/// limb above it. Here lane `j` runs one limb behind lane `j - 1` and divides
/// the quotient that lane has just left, so the processor works on `LANES`
/// chains at once (measured: about twice as fast as one lane). Which limb a
/// lane touches depends only on the counters.
#[inline]
fn divide_group(x: &mut [u64; WIDE_LIMBS], active: usize) -> [u64; LANES] {
    let mut rem = [0u64; LANES];
    for step in 0..active + LANES - 1 {
        for (lane, rem) in rem.iter_mut().enumerate() {
            // Below zero (wrapped) before the lane has started, `active` or
            // more after it has finished.
            let at = (active - 1 + lane).wrapping_sub(step);
            if at < active {
                (x[at], *rem) = div_q5(*rem, x[at]);
            }
        }
    }
    rem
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
    let mut x = [0u64; WIDE_LIMBS];
    for (limb, chunk) in x.iter_mut().zip(cell[..X_LEN].chunks(8)) {
        let mut b = [0u8; 8];
        b[..chunk.len()].copy_from_slice(chunk);
        *limb = u64::from_le_bytes(b);
    }
    // Drop the 3 spare bits: byte 1497 is the second byte of the top limb.
    x[WIDE_LIMBS - 1] &= (1 << TOP_LIMB_BITS) - 1;

    let mut ct = [0u8; CT_LEN];
    let (mut acc, mut nbits, mut out) = (0u32, 0u32, 0usize);
    let mut push = |u: u64| {
        acc |= compress11(u as u32) << nbits;
        nbits += 11;
        while nbits >= 8 {
            ct[out] = acc as u8;
            out += 1;
            acc >>= 8;
            nbits -= 8;
        }
    };
    for group in 0..GROUPS {
        // Q5 is above 2^58, so before this group the number is below
        // 2^(11981 - 58 * LANES * group).
        let active = (11981 - 58 * LANES * group).div_ceil(64);
        for rem in divide_group(&mut x, active) {
            // The remainder of one division holds five values, lowest first.
            let mut v = rem >> Q5_SHIFT;
            for _ in 0..4 {
                let (rest, u) = divmod_q_wide(v);
                push(u);
                v = rest;
            }
            push(v);
        }
    }
    // What is left is below Q^4, because x < 2^11981 < Q^1024: four values.
    let mut v = x[0];
    for _ in 0..3 {
        let (rest, u) = divmod_q_wide(v);
        push(u);
        v = rest;
    }
    push(v);
    debug_assert_eq!((out, nbits), (C1_LEN, 0));
    debug_assert!(x[1..].iter().all(|&limb| limb == 0));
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
        // divmod_q: every input compress11 can feed in.
        for v in 0..(1u64 << 24) {
            assert_eq!(divmod_q(v), (v / Q, v % Q));
        }
        // divmod_q_wide: the extremes of its range, the values around
        // multiples of Q (where a reciprocal that is too small or too large
        // first gives a wrong quotient), and a spread of others.
        let top = (1u64 << 59) - 1;
        for v in [0, 1, Q - 1, Q, Q + 1, Q5 - 1, top, top - 1, top / 2] {
            assert_eq!(divmod_q_wide(v), (v / Q, v % Q));
        }
        for k in [1u64, 2, 1000, 65_537, top / Q - 1, top / Q] {
            for d in [0u64, 1, Q - 1] {
                let v = k * Q + d;
                assert_eq!(divmod_q_wide(v), (v / Q, v % Q), "{v}");
            }
        }
        let mut v = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..200_000 {
            v = v
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let d = v >> 5;
            assert_eq!(divmod_q_wide(d), (d / Q, d % Q));
        }
    }

    /// `div_q5` against 128-bit integer division, for a running remainder
    /// `rem` (below `Q5`) and the next limb.
    fn check_div_q5(rem: u64, limb: u64) {
        assert!(rem < Q5);
        let wide = (rem as u128) << 64 | limb as u128;
        let (q, r) = div_q5(rem << Q5_SHIFT, limb);
        assert_eq!(
            (q as u128, (r >> Q5_SHIFT) as u128),
            (wide / Q5 as u128, wide % Q5 as u128),
            "rem {rem} limb {limb}"
        );
        assert_eq!(r & ((1 << Q5_SHIFT) - 1), 0, "the remainder stays shifted");
    }

    #[test]
    fn div_q5_matches_wide_division() {
        // The corners: a wrong estimate or a wrong correction would show
        // where the remainder or the limb is extreme, or the dividend is just
        // below, at or just above a multiple of Q5.
        let rems = [0, 1, 2, Q5 / 2, Q5 - 2, Q5 - 1];
        let limbs = [
            0,
            1,
            Q5 - 1,
            Q5,
            Q5 + 1,
            (1 << 59) - 1,
            1 << 59,
            1 << 63,
            u64::MAX - 1,
            u64::MAX,
        ];
        for rem in rems {
            for limb in limbs {
                check_div_q5(rem, limb);
            }
        }
        // Dividends k * Q5 + d, for d just inside and just outside a multiple.
        // The quotient k is one limb, so it goes up to 2^64 - 1.
        for k in [1u128, 2, 3, 1 << 20, 1 << 63, (1 << 64) - 2, (1 << 64) - 1] {
            for d in [0u128, 1, Q5 as u128 - 1] {
                let wide = k * Q5 as u128 + d;
                check_div_q5((wide >> 64) as u64, wide as u64);
            }
        }
        let mut v = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            v = v
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            v ^ v >> 29
        };
        for _ in 0..2_000_000 {
            check_div_q5(next() % Q5, next());
        }
    }

    /// The lanes of one group must give what the same number gives when it is
    /// divided by `Q5` one pass after another.
    #[test]
    fn a_group_of_lanes_equals_passes_in_turn() {
        let mut v = 0x0123_4567_89AB_CDEFu64;
        for active in [1usize, 2, 3, 4, 5, 6, 7, 64, WIDE_LIMBS] {
            let mut x = [0u64; WIDE_LIMBS];
            for limb in x.iter_mut().take(active) {
                v = v
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *limb = v ^ v >> 31;
            }
            let mut one_by_one = x;
            let mut want = [0u64; LANES];
            for rem in want.iter_mut() {
                for limb in one_by_one[..active].iter_mut().rev() {
                    (*limb, *rem) = div_q5(*rem, *limb);
                }
            }
            let got = divide_group(&mut x, active);
            assert_eq!(got, want, "remainders with {active} limbs");
            assert_eq!(x, one_by_one, "quotient with {active} limbs");
        }
    }
}
