//! Known answers and cross-checks for `pq.rs` (ML-KEM-1024).
//!
//! `tests/data/mlkem1024_acvp.json` holds NIST ACVP cases (its `source` field
//! names the repository and commit). The cross-check runs the same inputs
//! through three independent implementations: libcrux (ours, behind `pq`),
//! RustCrypto `ml-kem` and `fips203`.

use epix_pairwise_engine::pq::{self, PqSecret};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use ml_kem::{Decapsulate, KeyExport};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    let raw = include_str!("data/mlkem1024_acvp.json");
    serde_json::from_str(raw).expect("vector file parses")
}

fn bytes<const N: usize>(v: &Value) -> [u8; N] {
    let b = hex::decode(v.as_str().expect("hex string")).expect("valid hex");
    b.try_into().expect("expected length")
}

fn h(label: &str, i: u32) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(label.as_bytes());
    d.update(i.to_le_bytes());
    d.finalize().into()
}

#[test]
fn nist_keygen_vectors() {
    let v = vectors();
    let cases = v["keygen"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    for c in cases {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&bytes::<32>(&c["d"]));
        seed[32..].copy_from_slice(&bytes::<32>(&c["z"]));
        assert_eq!(PqSecret::from_seed(&seed).public(), bytes::<1568>(&c["ek"]));
    }
}

#[test]
fn nist_encaps_vectors() {
    let v = vectors();
    let cases = v["encaps"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    for c in cases {
        let (ct, ss) = pq::encaps(&bytes::<1568>(&c["ek"]), &bytes::<32>(&c["m"])).unwrap();
        assert_eq!(ct, bytes::<1568>(&c["c"]));
        assert_eq!(ss, bytes::<32>(&c["k"]));
    }
}

#[test]
fn nist_encapsulation_key_checks() {
    let v = vectors();
    let cases = v["ek_check"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    let mut seen = [0usize; 2];
    for c in cases {
        let ek = bytes::<1568>(&c["ek"]);
        let valid = c["valid"].as_bool().unwrap();
        seen[valid as usize] += 1;
        assert_eq!(pq::pk_valid(&ek), valid, "{}", c["reason"]);
        assert_eq!(pq::encaps(&ek, &[1u8; 32]).is_some(), valid);
    }
    assert!(
        seen[0] > 0 && seen[1] > 0,
        "both valid and invalid keys are covered"
    );
}

#[test]
fn three_implementations_agree() {
    for i in 0..200u32 {
        let (d, z, m) = (h("pq-x", i), h("pq-y", i), h("pq-m", i));
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&d);
        seed[32..].copy_from_slice(&z);

        // Ours.
        let sk = PqSecret::from_seed(&seed);
        let pk = sk.public();
        let (ct, ss) = pq::encaps(&pk, &m).unwrap();
        assert_eq!(sk.decaps(&ct), ss);

        // RustCrypto ml-kem.
        let rc_dk = ml_kem::ml_kem_1024::DecapsulationKey::from_seed(seed.into());
        let rc_ek = rc_dk.encapsulation_key();
        assert_eq!(
            rc_ek.to_bytes().as_slice(),
            &pk[..],
            "ml-kem public key, case {i}"
        );
        let (rc_ct, rc_ss) = rc_ek.encapsulate_deterministic(&m.into());
        assert_eq!(rc_ct.as_slice(), &ct[..], "ml-kem ciphertext, case {i}");
        assert_eq!(rc_ss.as_slice(), &ss[..], "ml-kem secret, case {i}");

        // fips203.
        let (f_ek, f_dk) = ml_kem_1024::KG::keygen_from_seed(d, z);
        assert_eq!(
            f_ek.clone().into_bytes(),
            pk,
            "fips203 public key, case {i}"
        );
        let (f_ss, f_ct) = f_ek.encaps_from_seed(&m);
        assert_eq!(
            f_ct.clone().into_bytes(),
            ct,
            "fips203 ciphertext, case {i}"
        );
        assert_eq!(f_ss.into_bytes(), ss, "fips203 secret, case {i}");

        // A ciphertext altered in one byte: all three must return the same
        // (pseudorandom) secret, and it must differ from the real one.
        let mut bad = ct;
        bad[(i as usize * 7) % 1568] ^= 1 << (i % 8);
        let ours = sk.decaps(&bad);
        assert_ne!(ours, ss);
        let rc_bad = ml_kem::ml_kem_1024::Ciphertext::try_from(&bad[..]).unwrap();
        assert_eq!(
            rc_dk.decapsulate(&rc_bad).as_slice(),
            &ours[..],
            "ml-kem rejection, case {i}"
        );
        let f_bad = ml_kem_1024::CipherText::try_from_bytes(bad).unwrap();
        assert_eq!(
            f_dk.try_decaps(&f_bad).unwrap().into_bytes(),
            ours,
            "fips203 rejection, case {i}"
        );

        // An arbitrary 1568-byte string. This is the usual input in production:
        // the receiver decapsulates what it decoded from every slot of every
        // record, and most slots are not for it.
        let mut any = [0u8; 1568];
        for (j, chunk) in any.chunks_mut(32).enumerate() {
            chunk.copy_from_slice(&h("pq-any", i << 8 | j as u32));
        }
        let ours = sk.decaps(&any);
        let rc_any = ml_kem::ml_kem_1024::Ciphertext::try_from(&any[..]).unwrap();
        assert_eq!(
            rc_dk.decapsulate(&rc_any).as_slice(),
            &ours[..],
            "ml-kem arbitrary, case {i}"
        );
        let f_any = ml_kem_1024::CipherText::try_from_bytes(any).unwrap();
        assert_eq!(
            f_dk.try_decaps(&f_any).unwrap().into_bytes(),
            ours,
            "fips203 arbitrary, case {i}"
        );
    }
}
