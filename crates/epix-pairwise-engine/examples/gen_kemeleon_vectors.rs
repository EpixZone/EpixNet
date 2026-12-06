//! Generate the frozen Kemeleon test vectors from the independent reference in
//! `tests/kemeleon_oracle/mod.rs` and write them to
//! `tests/data/kemeleon_vectors.json`. The production implementation must match
//! this file byte for byte. The run is deterministic: every input is derived
//! from fixed constants, so running it twice gives an identical file.
//!
//!   cargo run -q -p epix-pairwise-engine --example gen_kemeleon_vectors

#[path = "../tests/kemeleon_oracle/mod.rs"]
mod kemeleon_oracle;

use epix_pairwise_engine::pq::{self, PqSecret};
use kemeleon_oracle::{
    compress11, oracle_decode, oracle_encode, oracle_reject_reason, preimage_table, read_values,
    write_values,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Number of k values used for the acceptance-rate measurement.
const RATE_SAMPLES: u32 = 2000;

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

/// `SHA-256(label | k as u32 little-endian)`.
fn labelled_hash(label: &[u8], k: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(label);
    hasher.update(k.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// `seed_k = SHA-256("kemeleon-seed" | k)`.
fn seed_for(k: u32) -> [u8; 32] {
    labelled_hash(b"kemeleon-seed", k)
}

/// `ct_k = encaps(pk, m_k).0` with `m_k = SHA-256("kemeleon-m" | k)`.
fn ct_for(pk: &[u8; 1568], k: u32) -> [u8; 1568] {
    let m = labelled_hash(b"kemeleon-m", k);
    pq::encaps(pk, &m).expect("the fixed public key is valid").0
}

/// One `(ct_k, seed_k)` pair with the reference's verdict on it.
struct Case {
    ct: [u8; 1568],
    seed: [u8; 32],
    /// 0 accepted, 1 x too large, 2 zero rule.
    reason: u8,
    /// The encoding, when accepted.
    cell: Option<[u8; 1658]>,
}

/// The cases for k = 0, 1, 2, ..., computed on demand and remembered, so that
/// "walk k upward" searches never recompute a case.
struct Cases {
    pk: [u8; 1568],
    done: Vec<Case>,
}

impl Cases {
    fn get(&mut self, k: u32) -> &Case {
        while self.done.len() <= k as usize {
            let next = self.done.len() as u32;
            let ct = ct_for(&self.pk, next);
            let seed = seed_for(next);
            let reason = oracle_reject_reason(&ct, &seed);
            let cell = oracle_encode(&ct, &seed);
            assert_eq!(
                reason == 0,
                cell.is_some(),
                "reject reason and encode disagree at k = {next}"
            );
            self.done.push(Case {
                ct,
                seed,
                reason,
                cell,
            });
        }
        &self.done[k as usize]
    }

    /// The smallest k whose case satisfies `wanted`.
    fn first(&mut self, wanted: impl Fn(&Case) -> bool) -> u32 {
        let mut k = 0u32;
        loop {
            if wanted(self.get(k)) {
                return k;
            }
            k += 1;
        }
    }
}

#[derive(Serialize)]
struct Accepted {
    k: u32,
    ct: String,
    seed: String,
    cell: String,
}

#[derive(Serialize)]
struct RejectedLarge {
    k: u32,
    ct: String,
    seed: String,
}

#[derive(Serialize)]
struct ZeroRule {
    k: u32,
    ct: String,
    seed_reject: String,
    seed_accept: String,
    cell: String,
}

#[derive(Serialize)]
struct SpareBits {
    cells: Vec<String>,
    ct: String,
}

#[derive(Serialize)]
struct Reversed {
    cell: String,
    ct: String,
}

#[derive(Serialize)]
struct Edge {
    name: String,
    cell: String,
    ct: String,
}

#[derive(Serialize)]
struct Vectors {
    pk_seed: String,
    accepted: Vec<Accepted>,
    rejected_large: RejectedLarge,
    zero_rule: ZeroRule,
    spare_bits: SpareBits,
    reversed: Reversed,
    edges: Vec<Edge>,
}

/// Plain-assert checks of the reference's building blocks.
fn self_check() {
    // Every P(y) has 1 or 2 members, ascending, and the sizes sum to 3329.
    let table = preimage_table();
    assert_eq!(table.len(), 2048);
    let mut total = 0usize;
    for (y, members) in table.iter().enumerate() {
        assert!(
            members.len() == 1 || members.len() == 2,
            "P({y}) has {} members",
            members.len()
        );
        if members.len() == 2 {
            assert!(members[0] < members[1], "P({y}) is not ascending");
        }
        for &x in members {
            assert_eq!(compress11(x) as usize, y);
        }
        total += members.len();
    }
    assert_eq!(total, 3329);

    // Bit packing, width 5. Worked by hand:
    //   values 1,2,3,4,5,6,7,8 at bit offsets 0,5,10,15,20,25,30,35
    //   byte 0 = 1 | (2 & 7) << 5              = 0x41
    //   byte 1 = 2 >> 3 | 3 << 2 | (4 & 1) << 7 = 0x0C
    //   byte 2 = 4 >> 1 | (5 & 15) << 4         = 0x52
    //   byte 3 = 5 >> 4 | 6 << 1 | (7 & 3) << 6 = 0xCC
    //   byte 4 = 7 >> 2 | 8 << 3                = 0x41
    let values5: [u16; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    let packed5 = write_values(&values5, 5);
    assert_eq!(packed5, [0x41, 0x0C, 0x52, 0xCC, 0x41]);
    assert_eq!(read_values(&packed5, 5, 8), values5);

    // Bit packing, width 11. Worked by hand:
    //   value 0 = 0x001 at bits 0..11:   bit 0                    -> byte 0 = 0x01
    //   value 1 = 0x7FF at bits 11..22:  bits 11..=15 and 16..=21 -> byte 1 = 0xF8, byte 2 = 0x3F
    //   value 3 = 0x400 at bits 33..44:  bit 43                   -> byte 5 |= 0x08
    //   value 4 = 0x555 at bits 44..55:  bits 44,46 and 48,50,52,54 -> byte 5 |= 0x50, byte 6 = 0x55
    //   value 7 = 0x001 at bits 77..88:  bit 77                   -> byte 9 = 0x20
    let values11: [u16; 8] = [0x001, 0x7FF, 0x000, 0x400, 0x555, 0x000, 0x000, 0x001];
    let packed11 = write_values(&values11, 11);
    assert_eq!(
        packed11,
        [0x01, 0xF8, 0x3F, 0x00, 0x00, 0x58, 0x55, 0x00, 0x00, 0x20, 0x00]
    );
    assert_eq!(read_values(&packed11, 11, 8), values11);
}

fn main() {
    self_check();

    let pk_seed = [7u8; 64];
    let pk = PqSecret::from_seed(&pk_seed).public();
    let mut cases = Cases {
        pk,
        done: Vec::new(),
    };

    // Acceptance rate of oracle_encode(ct_k, seed_k) over k in 0..2000.
    let mut counts = [0u32; 3];
    for k in 0..RATE_SAMPLES {
        counts[cases.get(k).reason as usize] += 1;
    }
    let total = RATE_SAMPLES as f64;
    let rate = counts[0] as f64 / total;
    println!(
        "k in 0..{RATE_SAMPLES}: accepted {} ({:.4}), reject reason 1 (x too large) {} ({:.4}), \
         reject reason 2 (zero rule) {} ({:.4})",
        counts[0],
        rate,
        counts[1],
        counts[1] as f64 / total,
        counts[2],
        counts[2] as f64 / total,
    );
    println!(
        "zero rule pass rate among cases that passed step 2: {:.4}",
        counts[0] as f64 / (counts[0] + counts[2]) as f64
    );
    assert!(
        (0.54..=0.60).contains(&rate),
        "acceptance rate {rate} is outside 0.54..0.60"
    );

    // accepted: the first 3 k whose (ct_k, seed_k) encodes.
    let mut accepted = Vec::new();
    let mut accepted_raw: Vec<([u8; 1568], [u8; 1658])> = Vec::new();
    let mut k = 0u32;
    while accepted.len() < 3 {
        let case = cases.get(k);
        if let Some(cell) = case.cell {
            assert_eq!(
                oracle_decode(&cell),
                case.ct,
                "accepted k = {k} does not round-trip"
            );
            accepted.push(Accepted {
                k,
                ct: h(&case.ct),
                seed: h(&case.seed),
                cell: h(&cell),
            });
            accepted_raw.push((case.ct, cell));
        }
        k += 1;
    }
    let (first_ct, first_cell) = accepted_raw[0];

    // rejected_large: the first k with reject reason 1.
    let k_large = cases.first(|c| c.reason == 1);
    let rejected_large = {
        let case = cases.get(k_large);
        RejectedLarge {
            k: k_large,
            ct: h(&case.ct),
            seed: h(&case.seed),
        }
    };

    // zero_rule: the first k with reject reason 2 under seed_k, plus the first
    // other seed_j under which the same ciphertext encodes.
    let k_zero = cases.first(|c| c.reason == 2);
    let (zero_ct, zero_seed_reject) = {
        let case = cases.get(k_zero);
        (case.ct, case.seed)
    };
    let mut j = 0u32;
    let (j_accept, zero_seed_accept, zero_cell) = loop {
        if j != k_zero {
            let seed_j = seed_for(j);
            if let Some(cell) = oracle_encode(&zero_ct, &seed_j) {
                break (j, seed_j, cell);
            }
        }
        j += 1;
    };
    assert_eq!(oracle_reject_reason(&zero_ct, &zero_seed_reject), 2);
    assert_eq!(
        oracle_decode(&zero_cell),
        zero_ct,
        "zero_rule cell does not round-trip"
    );
    let zero_rule = ZeroRule {
        k: k_zero,
        ct: h(&zero_ct),
        seed_reject: h(&zero_seed_reject),
        seed_accept: h(&zero_seed_accept),
        cell: h(&zero_cell),
    };

    // spare_bits: accepted[0].cell with every value of the 3 spare bits.
    let mut spare_cells = Vec::new();
    for s in 0u8..8 {
        let mut cell = first_cell;
        cell[1497] = (cell[1497] & 0x1F) | (s << 5);
        assert_eq!(
            oracle_decode(&cell),
            first_ct,
            "spare bits value {s} changes the decoding"
        );
        spare_cells.push(h(&cell));
    }
    let spare_bits = SpareBits {
        cells: spare_cells,
        ct: h(&first_ct),
    };

    // reversed: accepted[0].cell with bytes 0..1498 in reverse order.
    let mut reversed_cell = first_cell;
    reversed_cell[0..1498].reverse();
    let reversed_ct = oracle_decode(&reversed_cell);
    assert_ne!(
        reversed_ct, first_ct,
        "the reversed cell decodes to the original ciphertext"
    );
    let reversed = Reversed {
        cell: h(&reversed_cell),
        ct: h(&reversed_ct),
    };

    // edges: decode is total, so pin it on three extreme cells.
    let zero_edge = [0x00u8; 1658];
    let ones_edge = [0xFFu8; 1658];
    let mut max_x_edge = [0x00u8; 1658];
    max_x_edge[0..1497].fill(0xFF);
    max_x_edge[1497] = 0x1F;
    let edges: Vec<Edge> = [
        ("zero", zero_edge),
        ("ones", ones_edge),
        ("max_x", max_x_edge),
    ]
    .iter()
    .map(|(name, cell)| Edge {
        name: name.to_string(),
        cell: h(cell),
        ct: h(&oracle_decode(cell)),
    })
    .collect();

    let vectors = Vectors {
        pk_seed: h(&pk_seed),
        accepted,
        rejected_large,
        zero_rule,
        spare_bits,
        reversed,
        edges,
    };

    let mut json = serde_json::to_string_pretty(&vectors).expect("vectors serialize");
    json.push('\n');
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/kemeleon_vectors.json");
    std::fs::write(&path, &json).expect("write tests/data/kemeleon_vectors.json");

    println!(
        "accepted k = {:?}, rejected_large k = {k_large}, zero_rule k = {k_zero} (seed_accept j = {j_accept})",
        vectors.accepted.iter().map(|a| a.k).collect::<Vec<_>>()
    );
    println!("wrote {} ({} bytes)", path.display(), json.len());
}
