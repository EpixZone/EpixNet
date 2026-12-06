//! Frozen Kemeleon vectors. `tests/data/kemeleon_vectors.json` is produced by
//! the reference implementation in `tests/kemeleon_oracle` (run
//! `cargo run -q -p epix-pairwise-engine --example gen_kemeleon_vectors`), which
//! was written independently of `src/kemeleon.rs`. The production code must
//! reproduce every byte. These vectors pin the byte order, the spare bits and
//! both rejection rules; an encoder and decoder written by one hand round-trip
//! in either byte order, so only fixed vectors tell the two apart.

use epix_pairwise_engine::kemeleon::{decode, encode, CELL_LEN};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("data/kemeleon_vectors.json")).expect("vector file parses")
}

fn bytes<const N: usize>(v: &Value) -> [u8; N] {
    let b = hex::decode(v.as_str().expect("hex string")).expect("valid hex");
    b.try_into().expect("expected length")
}

#[test]
fn accepted_vectors() {
    let v = vectors();
    let cases = v["accepted"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for c in cases {
        let (ct, seed, cell) = (
            bytes::<1568>(&c["ct"]),
            bytes::<32>(&c["seed"]),
            bytes::<CELL_LEN>(&c["cell"]),
        );
        assert_eq!(encode(&ct, &seed), Some(cell), "encode, k = {}", c["k"]);
        assert_eq!(decode(&cell), ct, "decode, k = {}", c["k"]);
    }
}

#[test]
fn rejected_large_vector() {
    let v = vectors();
    let c = &v["rejected_large"];
    assert_eq!(
        encode(&bytes::<1568>(&c["ct"]), &bytes::<32>(&c["seed"])),
        None
    );
}

#[test]
fn zero_rule_vector() {
    let v = vectors();
    let c = &v["zero_rule"];
    let ct = bytes::<1568>(&c["ct"]);
    let cell = bytes::<CELL_LEN>(&c["cell"]);
    assert_eq!(encode(&ct, &bytes::<32>(&c["seed_reject"])), None);
    assert_eq!(encode(&ct, &bytes::<32>(&c["seed_accept"])), Some(cell));
    assert_eq!(decode(&cell), ct);
}

#[test]
fn spare_bits_vectors() {
    let v = vectors();
    let c = &v["spare_bits"];
    let ct = bytes::<1568>(&c["ct"]);
    let cells = c["cells"].as_array().unwrap();
    assert_eq!(cells.len(), 8);
    let mut seen = [false; 8];
    for cell in cells {
        let cell = bytes::<CELL_LEN>(cell);
        seen[(cell[1497] >> 5) as usize] = true;
        assert_eq!(decode(&cell), ct);
    }
    assert_eq!(
        seen, [true; 8],
        "all 8 values of the spare bits are covered"
    );
}

#[test]
fn reversed_vector() {
    let v = vectors();
    let c = &v["reversed"];
    let ct = bytes::<1568>(&c["ct"]);
    assert_eq!(decode(&bytes::<CELL_LEN>(&c["cell"])), ct);
    assert_ne!(ct, bytes::<1568>(&v["accepted"][0]["ct"]));
}

#[test]
fn edge_vectors() {
    let v = vectors();
    let cases = v["edges"].as_array().unwrap();
    let names: Vec<&str> = cases.iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["zero", "ones", "max_x"]);
    for c in cases {
        assert_eq!(
            decode(&bytes::<CELL_LEN>(&c["cell"])),
            bytes::<1568>(&c["ct"]),
            "{}",
            c["name"]
        );
    }
}
