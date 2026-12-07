//! Kemeleon against its independent reference (`tests/kemeleon_oracle`), a
//! round trip over a million ciphertexts, and a distribution test that uses the
//! measures an attacker who has removed the X25519 mask would use.
//!
//! The three `#[ignore]` tests gate the release. Run each in a release build:
//!   cargo test --release -p epix-pairwise-engine --test kemeleon_props -- --ignored <name> --nocapture

mod kemeleon_oracle;

use epix_pairwise_engine::kemeleon::{decode, encode, CELL_LEN};
use epix_pairwise_engine::{crypto, pq};
use kemeleon_oracle::{oracle_decode, oracle_digits, oracle_encode, oracle_encode_with, Knobs};
use sha2::{Digest, Sha256};

fn h(label: &str, i: u32) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(label.as_bytes());
    d.update(i.to_le_bytes());
    d.finalize().into()
}

fn pk() -> [u8; 1568] {
    pq::PqSecret::from_seed(&[7u8; 64]).public()
}

/// Real ciphertext number `i` for the fixed test key.
fn real_ct(pk: &[u8; 1568], i: u32) -> [u8; 1568] {
    pq::encaps(pk, &h("prop-m", i)).unwrap().0
}

/// `N` pseudorandom bytes for index `i`.
fn noise<const N: usize>(label: &str, i: u32) -> [u8; N] {
    let mut out = [0u8; N];
    crypto::kdf(label, &[], &i.to_le_bytes(), &mut out);
    out
}

/// Run `f` over `0..count` on all cores and return the results in order.
fn par_map<T: Send>(count: u32, f: impl Fn(u32) -> T + Sync) -> Vec<T> {
    let threads =
        std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get) as u32;
    let per = count.div_ceil(threads).max(1);
    let f = &f;
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                s.spawn(move || {
                    let (lo, hi) = ((t * per).min(count), ((t + 1) * per).min(count));
                    (lo..hi).map(f).collect::<Vec<T>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    })
}

/// Encoder and decoder must agree with the reference byte for byte, on real
/// ciphertexts, on arbitrary byte strings (the encoder is defined for all of
/// them), on ciphertexts whose `c2` is all zero (the heaviest zero-rule path),
/// and on arbitrary cells.
fn differential(count: u32) {
    let pk = pk();
    let outcomes = par_map(count, |i| {
        let seed = h("prop-seed", i);
        let ct = real_ct(&pk, i);
        let got = encode(&ct, &seed);
        assert_eq!(got, oracle_encode(&ct, &seed), "real ciphertext {i}");

        let any: [u8; 1568] = noise("test/prop-ct", i);
        assert_eq!(
            encode(&any, &seed),
            oracle_encode(&any, &seed),
            "arbitrary bytes {i}"
        );

        let mut zeros = ct;
        zeros[1408..].fill(0);
        assert_eq!(
            encode(&zeros, &seed),
            oracle_encode(&zeros, &seed),
            "all-zero c2 {i}"
        );

        let cell: [u8; CELL_LEN] = noise("test/prop-cell", i);
        assert_eq!(decode(&cell), oracle_decode(&cell), "arbitrary cell {i}");
        got.is_some()
    });
    let accepted = outcomes.iter().filter(|&&a| a).count();
    println!("differential: {count} cases, {accepted} real ciphertexts accepted");
    assert!(
        accepted > 0 && accepted < count as usize,
        "both outcomes are covered"
    );
    for edge in [[0u8; 1568], [0xFF; 1568]] {
        for i in 0..8 {
            let seed = h("prop-edge", i);
            assert_eq!(encode(&edge, &seed), oracle_encode(&edge, &seed));
        }
    }
    // The smallest and the largest number a cell can hold, and cells whose
    // number is all ones up to a limb boundary of the decoder.
    let mut cells = vec![[0u8; CELL_LEN], [0xFF; CELL_LEN]];
    for ones in [8usize, 16, 64, 736, 744, 1488, 1496, 1497] {
        let mut cell = [0u8; CELL_LEN];
        cell[..ones].fill(0xFF);
        cells.push(cell);
        let mut cell = [0xFFu8; CELL_LEN];
        cell[..ones].fill(0);
        cells.push(cell);
    }
    for (i, cell) in cells.iter().enumerate() {
        assert_eq!(decode(cell), oracle_decode(cell), "edge cell {i}");
    }
}

#[test]
fn differential_quick() {
    differential(400);
}

#[test]
#[ignore = "release gate: run with --release -- --ignored"]
fn differential_full() {
    differential(100_000);
}

#[test]
#[ignore = "release gate: run with --release -- --ignored"]
fn round_trip_million() {
    let pk = pk();
    let total = 1_000_000u32;
    let accepted: usize = par_map(total, |i| {
        let ct = real_ct(&pk, i);
        match encode(&ct, &h("prop-seed", i)) {
            Some(cell) => {
                assert_eq!(decode(&cell), ct, "round trip {i}");
                1usize
            }
            None => 0,
        }
    })
    .into_iter()
    .sum();
    let rate = accepted as f64 / total as f64;
    println!("round_trip_million: accepted {accepted} of {total} = {rate:.5}");
    assert!((0.570..=0.574).contains(&rate), "acceptance rate {rate}");
}

// --- distribution ------------------------------------------------------------

/// Chi-square statistic of `counts` against the uniform distribution.
fn chi2(counts: &[u64]) -> f64 {
    let total: u64 = counts.iter().sum();
    let expected = total as f64 / counts.len() as f64;
    assert!(expected >= 5.0, "too few samples per bucket: {expected}");
    counts
        .iter()
        .map(|&c| (c as f64 - expected).powi(2) / expected)
        .sum()
}

/// Critical value for `k` degrees of freedom at one in a million (one-sided),
/// by the Wilson-Hilferty approximation; 4.753 is the normal quantile.
fn crit(k: usize) -> f64 {
    let k = k as f64;
    k * (1.0 - 2.0 / (9.0 * k) + 4.753 * (2.0 / (9.0 * k)).sqrt()).powi(3)
}

/// What an attacker can count in a set of cells.
struct Measures {
    /// The low 1023 base-3329 values of `x`, pooled.
    digits: Vec<u64>,
    /// The top 13 bits of `x`, just below the spare bits.
    top13: Vec<u64>,
    /// The 3 spare bits.
    spare: Vec<u64>,
    /// The 256 five-bit values of `c2`, pooled.
    c2: Vec<u64>,
}

impl Measures {
    fn of(cells: &[[u8; CELL_LEN]], with_digits: bool) -> Self {
        let mut m = Measures {
            digits: vec![0; 3329],
            top13: vec![0; 8192],
            spare: vec![0; 8],
            c2: vec![0; 32],
        };
        if with_digits {
            let all = par_map(cells.len() as u32, |i| oracle_digits(&cells[i as usize]));
            for digits in &all {
                for &d in &digits[..1023] {
                    m.digits[d as usize] += 1;
                }
            }
        }
        for cell in cells {
            let top = cell[1496] as usize | ((cell[1497] & 0x1F) as usize) << 8;
            m.top13[top] += 1;
            m.spare[(cell[1497] >> 5) as usize] += 1;
            for j in 0..256 {
                let bit = j * 5;
                let lo = cell[1498 + bit / 8] as u32;
                let hi = cell.get(1498 + bit / 8 + 1).copied().unwrap_or(0) as u32;
                m.c2[(((lo | hi << 8) >> (bit % 8)) & 31) as usize] += 1;
            }
        }
        m
    }

    /// Statistic `which` (0 to 3) with its name and critical value. Each is
    /// computed only when asked for, because a small control set does not
    /// have enough samples for every measure.
    fn stat(&self, which: usize) -> (&'static str, f64, f64) {
        match which {
            0 => ("values of x", chi2(&self.digits), crit(3328)),
            1 => ("top 13 bits of x", chi2(&self.top13), crit(8191)),
            2 => ("spare bits", chi2(&self.spare), crit(7)),
            _ => ("values of c2", chi2(&self.c2), crit(31)),
        }
    }
}

/// The first `want` cells that `make` yields over `0..`, in index order.
fn collect_cells(
    want: usize,
    make: impl Fn(u32) -> Option<[u8; CELL_LEN]> + Sync,
) -> Vec<[u8; CELL_LEN]> {
    let mut cells = Vec::with_capacity(want);
    let mut next = 0u32;
    while cells.len() < want {
        let batch = ((want - cells.len()) * 2).max(1024) as u32;
        cells.extend(par_map(batch, |i| make(next + i)).into_iter().flatten());
        next += batch;
    }
    cells.truncate(want);
    cells
}

#[test]
#[ignore = "release gate: run with --release -- --ignored"]
fn distribution() {
    let pk = pk();
    let n = 200_000usize;

    // Real cells must pass every measure.
    let real = collect_cells(n, |i| encode(&real_ct(&pk, i), &h("prop-seed", i)));
    let measures = Measures::of(&real, true);
    for (name, stat, limit) in (0..4).map(|w| measures.stat(w)) {
        println!("real cells, {name}: {stat:.1} (limit {limit:.1})");
        assert!(stat < limit, "real cells are distinguishable by {name}");
    }

    // Random strings, read the way a decoder reads them, must pass too. This
    // shows the measures are calibrated, not just lenient.
    // (The measures read a cell as the decoder does: x is the low 11981 bits.)
    let random = par_map(n as u32, |i| noise::<CELL_LEN>("test/dist-random", i));
    let measures = Measures::of(&random, true);
    for (name, stat, limit) in (0..4).map(|w| measures.stat(w)) {
        println!("random strings, {name}: {stat:.1} (limit {limit:.1})");
        assert!(
            stat < limit,
            "random strings fail {name}: the measure is miscalibrated"
        );
    }

    // Controls: an encoder with one deliberate defect must be caught by the
    // matching measure, or the test above proves nothing.
    let first = Knobs {
        always_first_preimage: true,
        ..Knobs::default()
    };
    let cells = collect_cells(20_000, |i| {
        oracle_encode_with(&real_ct(&pk, i), &h("prop-seed", i), first)
    });
    let (name, stat, limit) = Measures::of(&cells, true).stat(0);
    println!("control, always the first preimage, {name}: {stat:.1} (limit {limit:.1})");
    assert!(
        stat > limit,
        "the {name} measure missed a fixed preimage choice"
    );

    let clear = Knobs {
        clear_spare_bits: true,
        ..Knobs::default()
    };
    let cells = collect_cells(2_000, |i| {
        oracle_encode_with(&real_ct(&pk, i), &h("prop-seed", i), clear)
    });
    let (name, stat, limit) = Measures::of(&cells, false).stat(2);
    println!("control, spare bits cleared, {name}: {stat:.1} (limit {limit:.1})");
    assert!(stat > limit, "the {name} measure missed cleared spare bits");

    let no_zero = Knobs {
        no_zero_rule: true,
        ..Knobs::default()
    };
    let cells = collect_cells(n, |i| {
        oracle_encode_with(&real_ct(&pk, i), &h("prop-seed", i), no_zero)
    });
    let (name, stat, limit) = Measures::of(&cells, false).stat(3);
    println!("control, no zero rule, {name}: {stat:.1} (limit {limit:.1})");
    assert!(
        stat > limit,
        "the {name} measure missed a missing zero rule"
    );
}
