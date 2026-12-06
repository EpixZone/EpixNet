//! Cost of the post-quantum pieces, for the scan budget (v0.7 gate G1).
//!
//!   cargo run --release -q -p epix-pairwise-engine --example bench_pq
//!
//! Prints the median time of each operation in microseconds, then the added
//! scan cost per record and identity: 8 slots, each one Kemeleon decode plus
//! one decapsulation per live prekey generation.

use epix_pairwise_engine::{kemeleon, pq};
use sha2::{Digest, Sha256};
use std::hint::black_box;
use std::time::Instant;

const RUNS: usize = 2000;

fn h(label: &str, i: u32) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(label.as_bytes());
    d.update(i.to_le_bytes());
    d.finalize().into()
}

/// Median time of `f` over `RUNS` calls, in microseconds.
fn median_us(mut f: impl FnMut(usize)) -> f64 {
    let mut times: Vec<f64> = (0..RUNS)
        .map(|i| {
            let start = Instant::now();
            f(i);
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    times.sort_by(f64::total_cmp);
    times[RUNS / 2]
}

fn main() {
    let seed = [7u8; 64];
    let sk = pq::PqSecret::from_seed(&seed);
    let pk = sk.public();

    // Accepted (ciphertext, seed, cell) triples, prepared outside the timers.
    let mut accepted = Vec::with_capacity(RUNS);
    let mut k = 0u32;
    while accepted.len() < RUNS {
        let ct = pq::encaps(&pk, &h("bench-m", k)).unwrap().0;
        let enc_seed = h("bench-seed", k);
        if let Some(cell) = kemeleon::encode(&ct, &enc_seed) {
            accepted.push((ct, enc_seed, cell));
        }
        k += 1;
    }

    let keygen = median_us(|_| {
        black_box(pq::PqSecret::from_seed(black_box(&seed)));
    });
    let encaps = median_us(|i| {
        black_box(pq::encaps(black_box(&pk), &h("bench-e", i as u32)));
    });
    let decaps = median_us(|i| {
        black_box(sk.decaps(black_box(&accepted[i].0)));
    });
    let encode = median_us(|i| {
        black_box(kemeleon::encode(black_box(&accepted[i].0), &accepted[i].1));
    });
    let decode = median_us(|i| {
        black_box(kemeleon::decode(black_box(&accepted[i].2)));
    });
    let mut attempts = 0usize;
    let sender = median_us(|i| {
        let mut n = 0u32;
        loop {
            attempts += 1;
            let m = h("bench-s", (i as u32) << 8 | n);
            let (ct, _ss) = pq::encaps(&pk, &m).unwrap();
            if let Some(cell) = kemeleon::encode(&ct, &h("bench-t", (i as u32) << 8 | n)) {
                black_box(cell);
                break;
            }
            n += 1;
        }
    });

    println!("median over {RUNS} runs, microseconds");
    println!("  PqSecret::from_seed     {keygen:8.1}");
    println!("  encaps                  {encaps:8.1}");
    println!("  decaps                  {decaps:8.1}");
    println!("  kemeleon::encode        {encode:8.1}");
    println!("  kemeleon::decode        {decode:8.1}");
    println!(
        "  sender loop (until ok)  {sender:8.1}   ({:.2} attempts on average)",
        attempts as f64 / RUNS as f64
    );
    for generations in [1, 2, 3] {
        let per_record = 8.0 * (decode + generations as f64 * decaps);
        println!(
            "added scan cost per record and identity, {generations} live generation(s): {:.0} us  ({:.1} min per 100,000 records)",
            per_record,
            per_record * 100_000.0 / 60e6
        );
    }
}
