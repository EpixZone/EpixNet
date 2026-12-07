//! X25519 Diffie-Hellman and Elligator2 representative encoding, both over the
//! `curve25519-elligator2` fork so there is exactly one Montgomery point type.
//!
//! `dh`/`public_key` are ordinary x25519 (clamped-scalar mult). `elligator_*`
//! turn a fresh keypair's public key into a uniform 32-byte representative (used
//! as a first-contact detection tag) and back, so an observer cannot tell a
//! first-contact record's tag from the pseudorandom HMAC tags of established
//! records.
//!
//! `DhSecret` (feature `kept-dh`, off by default) is the one exception to the
//! single library: a private key kept ready for the many exchanges of a pool
//! scan, which runs the X25519 of AWS-LC. It computes the same function as
//! [`dh`], and the tests hold the two to each other. Where AWS-LC has an
//! assembly X25519 (x86_64 and aarch64 on Linux, Apple and BSD systems) an
//! exchange takes less than half the time of [`dh`]; elsewhere, Windows
//! included, it has not been measured and may be slower. The browser and
//! mobile builds already link AWS-LC for TLS. The desktop node does not, so
//! turning the feature on for it adds that library to the node.

#[cfg(feature = "kept-dh")]
use aws_lc_rs::agreement::{agree, PrivateKey, UnparsedPublicKey, X25519};
use curve25519_elligator2::{MapToPointVariant, MontgomeryPoint, Randomized};

/// The x25519 public key for a 32-byte secret scalar.
pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*secret).to_bytes()
}

/// x25519 Diffie-Hellman: `clamp(secret) · peer_public`.
pub fn dh(secret: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint(*peer_public)
        .mul_clamped(*secret)
        .to_bytes()
}

/// An X25519 private key kept ready for many exchanges with different peers.
///
/// A pool scan does several exchanges for every slot of every record, with a
/// handful of private keys, and they are most of its cost. AWS-LC holds one
/// copy of the key and wipes it when this value is dropped; a second copy is
/// kept here for the fallback in [`DhSecret::dh`] and wiped the same way.
#[cfg(feature = "kept-dh")]
pub struct DhSecret {
    key: PrivateKey,
    secret: zeroize::Zeroizing<[u8; 32]>,
}

#[cfg(feature = "kept-dh")]
impl DhSecret {
    /// Keep `secret` (clamped when used, as in [`dh`]) ready for exchanges.
    /// Panics only when the library cannot allocate the key.
    pub fn new(secret: &[u8; 32]) -> Self {
        DhSecret {
            key: PrivateKey::from_private_key(&X25519, secret)
                .expect("every 32-byte string is an X25519 private key"),
            secret: zeroize::Zeroizing::new(*secret),
        }
    }

    /// x25519 Diffie-Hellman with `peer_public`. Equal to [`dh`] for every
    /// input, by construction: the library reports an error for a point of
    /// small order (where [`dh`] returns the all-zero secret) and when it
    /// cannot allocate, and on any error this computes the answer with
    /// [`dh`] itself. A caller sees one behaviour, and a failure inside the
    /// library can never pass as a shared secret.
    pub fn dh(&self, peer_public: &[u8; 32]) -> [u8; 32] {
        let peer = UnparsedPublicKey::new(&X25519, peer_public);
        agree(&self.key, &peer, (), |shared| {
            let mut out = [0u8; 32];
            out.copy_from_slice(shared);
            Ok(out)
        })
        .unwrap_or_else(|()| dh(&self.secret, peer_public))
    }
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

    /// `DhSecret` runs another X25519 implementation than `dh`. They must
    /// never differ: one side of a handshake may use either.
    #[cfg(feature = "kept-dh")]
    #[test]
    fn kept_secret_agrees_with_dh() {
        for _ in 0..300 {
            let secret = rand32();
            let kept = DhSecret::new(&secret);
            // A real public key, a key decoded from a representative, and an
            // arbitrary 32-byte string (which may be on the twist or have its
            // top bit set).
            let honest = public_key(&rand32());
            let decoded = elligator_decode(&rand32()).expect("every string decodes");
            let arbitrary = rand32();
            for peer in [honest, decoded, arbitrary] {
                assert_eq!(kept.dh(&peer), dh(&secret, &peer), "peer {peer:02x?}");
            }
            assert_eq!(kept.dh(&honest), kept.dh(&honest));
        }
    }

    /// A public key may be written as a number at or above the field prime
    /// `p = 2^255 - 19`; both implementations must reduce it. `p + 9` is the
    /// base point, so the answer there is the public key of the secret.
    #[cfg(feature = "kept-dh")]
    #[test]
    fn kept_secret_agrees_with_dh_on_numbers_above_the_prime() {
        for secret in [rand32(), rand32(), [0x42; 32]] {
            let kept = DhSecret::new(&secret);
            // p + k for k = 2..=18: the low byte runs from 0xEF to 0xFF.
            for k in 2u8..=18 {
                let mut peer = [0xFFu8; 32];
                peer[0] = 0xED + k;
                peer[31] = 0x7F;
                let mut reduced = [0u8; 32];
                reduced[0] = k;
                assert_eq!(dh(&secret, &peer), dh(&secret, &reduced), "p + {k}");
                assert_eq!(kept.dh(&peer), dh(&secret, &peer), "p + {k}");
                peer[31] = 0xFF;
                assert_eq!(
                    kept.dh(&peer),
                    dh(&secret, &peer),
                    "p + {k} with the top bit"
                );
                if k == 9 {
                    assert_eq!(kept.dh(&peer), public_key(&secret));
                }
            }
        }
    }

    /// The points of small order, where the shared secret is all zeros
    /// whatever the secret is. `dh` returns the zeros, and so must `DhSecret`,
    /// although its library reports them as an error.
    #[cfg(feature = "kept-dh")]
    #[test]
    fn kept_secret_agrees_with_dh_on_points_of_small_order() {
        fn from_hex(hex: &str) -> [u8; 32] {
            let mut out = [0u8; 32];
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
            }
            out
        }
        let small_order = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];
        for secret in [rand32(), [0u8; 32], [0xFF; 32]] {
            let kept = DhSecret::new(&secret);
            for hex in small_order {
                let mut point = from_hex(hex);
                assert_eq!(dh(&secret, &point), [0u8; 32], "{hex}");
                assert_eq!(kept.dh(&point), [0u8; 32], "{hex}");
                // The top bit of a public key is ignored (RFC 7748).
                point[31] |= 0x80;
                assert_eq!(
                    kept.dh(&point),
                    dh(&secret, &point),
                    "{hex} with the top bit"
                );
            }
        }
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
