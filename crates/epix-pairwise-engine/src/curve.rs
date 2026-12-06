//! X25519 Diffie-Hellman and Elligator2 representative encoding, both over the
//! `curve25519-elligator2` fork so there is exactly one Montgomery point type.
//!
//! `dh`/`public_key` are ordinary x25519 (clamped-scalar mult). `elligator_*`
//! turn a fresh keypair's public key into a uniform 32-byte representative (used
//! as a first-contact detection tag) and back, so an observer cannot tell a
//! first-contact record's tag from the pseudorandom HMAC tags of established
//! records.

use curve25519_elligator2::{MapToPointVariant, MontgomeryPoint, Randomized};

/// The x25519 public key for a 32-byte secret scalar.
pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*secret).to_bytes()
}

/// x25519 Diffie-Hellman: `clamp(secret) · peer_public`.
pub fn dh(secret: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint(*peer_public).mul_clamped(*secret).to_bytes()
}

/// [`dh`] that refuses a non-contributory result. The clamped scalar is a
/// multiple of the cofactor, so the output is all zero exactly when
/// `peer_public` is a small-order point (for example u = 0, which the
/// all-zero Elligator representative decodes to). An honest peer never sends
/// one, and accepting it turns every key derived from this DH into a public
/// constant. Returns `None` then.
pub fn dh_checked(secret: &[u8; 32], peer_public: &[u8; 32]) -> Option<[u8; 32]> {
    let out = dh(secret, peer_public);
    (out.iter().fold(0u8, |acc, b| acc | b) != 0).then_some(out)
}

/// Whether `public` can serve as a peer key: not a small-order point.
pub fn is_contributory(public: &[u8; 32]) -> bool {
    dh_checked(&[0x5a; 32], public).is_some()
}

/// Try to encode the public key of `secret` as a uniform Elligator2
/// representative. `tweak` randomizes the unused high bits; returns `None` when
/// this key is not representable (~50% — the caller retries with a fresh key).
pub fn elligator_encode(secret: &[u8; 32], tweak: u8) -> Option<[u8; 32]> {
    Randomized::to_representative(secret, tweak).into()
}

/// Decode an Elligator2 representative back to the Montgomery public key it
/// encodes (for the recipient's detection DH). Always succeeds for a well-formed
/// representative produced by [`elligator_encode`].
pub fn elligator_decode(representative: &[u8; 32]) -> Option<[u8; 32]> {
    MontgomeryPoint::from_representative::<Randomized>(representative).map(|p| p.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand32() -> [u8; 32] {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).unwrap();
        b
    }

    #[test]
    fn dh_is_symmetric() {
        let a = rand32();
        let b = rand32();
        let ab = dh(&a, &public_key(&b));
        let ba = dh(&b, &public_key(&a));
        assert_eq!(ab, ba, "x25519 DH agrees from both sides");
    }

    #[test]
    fn elligator_roundtrip_preserves_dh() {
        // Find a representable ephemeral key.
        let (eph, repr) = loop {
            let e = rand32();
            if let Some(r) = elligator_encode(&e, rand32()[0]) {
                break (e, r);
            }
        };
        // The recipient decodes the representative to the ephemeral public key,
        // and DH against it must match the sender's DH against the recipient key.
        let recipient = rand32();
        let decoded = elligator_decode(&repr).expect("decode a valid representative");
        let sender_side = dh(&eph, &public_key(&recipient));
        let recipient_side = dh(&recipient, &decoded);
        assert_eq!(
            sender_side, recipient_side,
            "elligator-decoded ephemeral yields the same DH secret"
        );
    }

    #[test]
    fn representatives_look_uniform_ish() {
        // The top bit of a representative should not be pinned (unlike a raw
        // x25519 u-coordinate, which is always < 2^255): it must come up both
        // set and clear. Only about half of random keys encode at all, and
        // each encodable representative has its high bit set with
        // probability 1/2, so 16 samples failed roughly one CI run in two
        // hundred. 512 samples put a false failure below 2^-200.
        let mut encoded = 0;
        let mut high_set = 0;
        let mut high_clear = 0;
        for _ in 0..512 {
            let e = rand32();
            if let Some(r) = elligator_encode(&e, rand32()[0]) {
                encoded += 1;
                if r[31] & 0x80 != 0 {
                    high_set += 1;
                } else {
                    high_clear += 1;
                }
            }
        }
        // Not a statistical proof, just a smoke test that the high bit varies.
        assert!(encoded > 0, "some random keys encode");
        assert!(high_set > 0, "representative high bit is sometimes set");
        assert!(high_clear > 0, "representative high bit is sometimes clear");
    }
}
