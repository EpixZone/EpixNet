//! ML-KEM-1024 (FIPS 203), the post-quantum half of the hybrid handshake.
//!
//! This is the only file that names the ML-KEM crate, so the implementation can
//! be swapped here without touching the handshake. Callers store the 64-byte
//! seed (`d | z`), never the expanded private key.

use libcrux_ml_kem::mlkem1024::portable::unpacked::{self, MlKem1024KeyPairUnpacked};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024PublicKey};

/// Encapsulation (public) key length.
pub const PK_LEN: usize = 1568;
/// Ciphertext length.
pub const CT_LEN: usize = 1568;
/// Key seed length: `d | z`, as in FIPS 203 `ML-KEM.KeyGen_internal(d, z)`.
pub const SEED_LEN: usize = 64;
/// Shared secret length.
pub const SS_LEN: usize = 32;

/// Seed of the fixed, public filler key that [`PqSecret::scrub`] expands over
/// a private key to destroy it.
const SCRUB_SEED: [u8; SEED_LEN] = [0u8; SEED_LEN];

/// An expanded ML-KEM-1024 private key. It is never serialised: callers keep
/// the seed and expand it again with [`PqSecret::from_seed`].
///
/// The key is expanded straight into one heap allocation and used there, so
/// this module never holds a copy of it on the stack. On drop that allocation
/// is overwritten (see [`PqSecret::scrub`]).
///
/// Limits: the ML-KEM crate does not wipe its own working memory, and the seed
/// and the shared secret pass through function calls by value, so traces of
/// them can stay in dead stack memory until it is reused. The expanded form is
/// the library's portable backend; a SIMD backend would need its own type here.
pub struct PqSecret {
    key: Box<MlKem1024KeyPairUnpacked>,
}

impl PqSecret {
    /// Expand a key pair from its 64-byte seed `d | z`.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let mut key = Box::new(unpacked::init_key_pair());
        unpacked::generate_key_pair_mut(*seed, &mut key);
        PqSecret { key }
    }

    /// The public key that belongs to this private key.
    pub fn public(&self) -> [u8; PK_LEN] {
        let mut pk = MlKem1024PublicKey::from([0u8; PK_LEN]);
        unpacked::key_pair_serialized_public_key_mut(&self.key, &mut pk);
        pk.into()
    }

    /// Recover the shared secret. Never fails: for a ciphertext that was not
    /// made for this key it returns a pseudorandom value (implicit rejection),
    /// so the caller only learns of a mismatch when a later AEAD fails.
    pub fn decaps(&self, ct: &[u8; CT_LEN]) -> [u8; SS_LEN] {
        unpacked::decapsulate(&self.key, &MlKem1024Ciphertext::from(ct))
    }

    /// Destroy the private key in place by expanding a fixed, public key over
    /// it. The library's key type has no wipe of its own and its fields are
    /// private, so this is the way to replace every part of it (the secret
    /// vector, the implicit-rejection value and the cached public parts)
    /// without unsafe code.
    fn scrub(&mut self) {
        unpacked::generate_key_pair_mut(SCRUB_SEED, &mut self.key);
    }
}

impl Drop for PqSecret {
    fn drop(&mut self) {
        self.scrub();
    }
}

/// The FIPS 203 encapsulation-key check: every coefficient is below 3329.
pub fn pk_valid(pk: &[u8; PK_LEN]) -> bool {
    mlkem1024::validate_public_key(&MlKem1024PublicKey::from(pk))
}

/// Encapsulate to `pk` with 32 bytes of fresh randomness `m`. Returns the
/// ciphertext and the shared secret, or `None` when `pk` fails [`pk_valid`].
///
/// `m` must come fresh from the operating system for every call and must never
/// be used for two public keys: the shared secret depends only on `m` and the
/// public key, so a recipient who learns `m` can compute the secret of any
/// other recipient it was used for. The caller wipes `m` and the returned
/// secret when done.
pub fn encaps(pk: &[u8; PK_LEN], m: &[u8; 32]) -> Option<([u8; CT_LEN], [u8; SS_LEN])> {
    let key = MlKem1024PublicKey::from(pk);
    if !mlkem1024::validate_public_key(&key) {
        return None;
    }
    let (ct, ss) = mlkem1024::encapsulate(&key, *m);
    Some((ct.into(), ss))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_determinism() {
        let sk = PqSecret::from_seed(&[7u8; 64]);
        let pk = sk.public();
        assert_eq!(pk, PqSecret::from_seed(&[7u8; 64]).public());
        let (ct, ss) = encaps(&pk, &[9u8; 32]).unwrap();
        assert_eq!((ct, ss), encaps(&pk, &[9u8; 32]).unwrap());
        assert_eq!(sk.decaps(&ct), ss);
        assert_ne!(encaps(&pk, &[10u8; 32]).unwrap().0, ct);
    }

    #[test]
    fn altered_ciphertext_gives_another_secret_without_panic() {
        let sk = PqSecret::from_seed(&[7u8; 64]);
        let (mut ct, ss) = encaps(&sk.public(), &[9u8; 32]).unwrap();
        ct[0] ^= 1;
        assert_ne!(sk.decaps(&ct), ss);
        assert_eq!(sk.decaps(&ct), sk.decaps(&ct));
    }

    #[test]
    fn scrub_replaces_every_part_of_the_private_key() {
        let mut sk = PqSecret::from_seed(&[7u8; 64]);
        let (ct, ss) = encaps(&sk.public(), &[9u8; 32]).unwrap();
        let mut garbage = ct;
        garbage[5] ^= 0x40;
        let rejected = sk.decaps(&garbage);
        assert_eq!(sk.decaps(&ct), ss);

        sk.scrub();

        // The secret vector is gone: the real ciphertext no longer opens.
        assert_ne!(sk.decaps(&ct), ss);
        // The implicit-rejection value is gone: garbage maps somewhere else.
        assert_ne!(sk.decaps(&garbage), rejected);
        // What is left is exactly the fixed public filler key.
        let filler = PqSecret::from_seed(&SCRUB_SEED);
        assert_eq!(sk.decaps(&ct), filler.decaps(&ct));
        assert_eq!(sk.decaps(&garbage), filler.decaps(&garbage));
        let (ct2, ss2) = encaps(&filler.public(), &[3u8; 32]).unwrap();
        assert_eq!(sk.decaps(&ct2), ss2);
    }

    #[test]
    fn invalid_public_key_is_refused() {
        // First coefficient set to 0xFFF = 4095, which is not below 3329.
        let mut pk = PqSecret::from_seed(&[7u8; 64]).public();
        pk[0] = 0xFF;
        pk[1] |= 0x0F;
        assert!(!pk_valid(&pk));
        assert!(encaps(&pk, &[9u8; 32]).is_none());
        assert!(pk_valid(&PqSecret::from_seed(&[7u8; 64]).public()));
    }
}
