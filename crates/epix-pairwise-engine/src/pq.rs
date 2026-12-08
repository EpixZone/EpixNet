//! ML-KEM-1024 (FIPS 203), the post-quantum half of the hybrid handshake.
//!
//! This is the only file that names the ML-KEM crate, so the implementation can
//! be swapped here without touching the handshake. Callers store the 64-byte
//! seed (`d | z`), never the expanded private key.

// The library builds its AVX2 backend on every x86_64 target (its build script
// turns it on, unless LIBCRUX_DISABLE_SIMD256 is set in the environment, which
// this file does not support), and leaves the decision to use it to the caller.
// On aarch64 it builds its Neon backend the same way (LIBCRUX_DISABLE_SIMD128
// turns that off and is not supported here either).
#[cfg(target_arch = "x86_64")]
use libcrux_ml_kem::mlkem1024::avx2::unpacked as avx2;
#[cfg(target_arch = "aarch64")]
use libcrux_ml_kem::mlkem1024::neon::unpacked as neon;
use libcrux_ml_kem::mlkem1024::portable::unpacked as portable;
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

/// The implementation of the library a key is expanded for. Every backend
/// computes the same function; they differ in speed only. Decapsulation with
/// AVX2 takes about half the time of the portable code, and a pool scan is
/// mostly decapsulations of ciphertexts that are not for this key. The Neon
/// backend has not been timed yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backend {
    Portable,
    #[cfg(target_arch = "x86_64")]
    Avx2,
    #[cfg(target_arch = "aarch64")]
    Neon,
}

impl Backend {
    /// The backends the processor this is running on has the instructions
    /// for, slowest first. AVX2 is decided at run time, not by the build.
    /// Neon is part of every aarch64 processor, so there is nothing to check.
    fn runnable() -> Vec<Backend> {
        let mut all = vec![Backend::Portable];
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            all.push(Backend::Avx2);
        }
        #[cfg(target_arch = "aarch64")]
        all.push(Backend::Neon);
        all
    }

    fn best() -> Backend {
        *Backend::runnable()
            .last()
            .expect("portable is always there")
    }

    fn name(self) -> &'static str {
        match self {
            Backend::Portable => "portable",
            #[cfg(target_arch = "x86_64")]
            Backend::Avx2 => "avx2",
            #[cfg(target_arch = "aarch64")]
            Backend::Neon => "neon",
        }
    }
}

/// The ML-KEM implementation a new key uses on this machine: `"avx2"`,
/// `"neon"` or `"portable"`.
pub fn backend_name() -> &'static str {
    Backend::best().name()
}

/// An expanded key, in the form of one backend.
enum Key {
    Portable(Box<portable::MlKem1024KeyPairUnpacked>),
    #[cfg(target_arch = "x86_64")]
    Avx2(Box<avx2::MlKem1024KeyPairUnpacked>),
    #[cfg(target_arch = "aarch64")]
    Neon(Box<neon::MlKem1024KeyPairUnpacked>),
}

impl Key {
    /// Expand `seed` over this key, replacing every part of it.
    fn expand(&mut self, seed: &[u8; SEED_LEN]) {
        match self {
            Key::Portable(key) => portable::generate_key_pair_mut(*seed, key),
            #[cfg(target_arch = "x86_64")]
            Key::Avx2(key) => avx2::generate_key_pair_mut(*seed, key),
            #[cfg(target_arch = "aarch64")]
            Key::Neon(key) => neon::generate_key_pair_mut(*seed, key),
        }
    }
}

/// An expanded ML-KEM-1024 private key. It is never serialised: callers keep
/// the seed and expand it again with [`PqSecret::from_seed`].
///
/// The key is expanded straight into one heap allocation and used there, so
/// this module never holds a copy of it on the stack. On drop that allocation
/// is overwritten (see [`PqSecret::scrub`]).
///
/// Limits: the ML-KEM crate does not wipe its own working memory, and the seed
/// and the shared secret pass through function calls by value, so traces of
/// them can stay in dead stack memory until it is reused.
pub struct PqSecret {
    key: Key,
}

impl PqSecret {
    /// Expand a key pair from its 64-byte seed `d | z`, for the fastest
    /// backend this processor can run.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self::from_seed_on(seed, Backend::best())
    }

    /// Expand a key pair for one backend. Panics when this processor cannot
    /// run it: an AVX2 key must never exist on a processor without AVX2,
    /// because using it would execute instructions the processor lacks.
    fn from_seed_on(seed: &[u8; SEED_LEN], backend: Backend) -> Self {
        assert!(Backend::runnable().contains(&backend), "{backend:?}");
        let mut key = match backend {
            Backend::Portable => Key::Portable(Box::new(portable::init_key_pair())),
            #[cfg(target_arch = "x86_64")]
            Backend::Avx2 => Key::Avx2(Box::new(avx2::init_key_pair())),
            #[cfg(target_arch = "aarch64")]
            Backend::Neon => Key::Neon(Box::new(neon::init_key_pair())),
        };
        key.expand(seed);
        PqSecret { key }
    }

    #[cfg(test)]
    fn backend(&self) -> Backend {
        match self.key {
            Key::Portable(_) => Backend::Portable,
            #[cfg(target_arch = "x86_64")]
            Key::Avx2(_) => Backend::Avx2,
            #[cfg(target_arch = "aarch64")]
            Key::Neon(_) => Backend::Neon,
        }
    }

    /// The public key that belongs to this private key.
    pub fn public(&self) -> [u8; PK_LEN] {
        let mut pk = MlKem1024PublicKey::from([0u8; PK_LEN]);
        match &self.key {
            Key::Portable(key) => portable::key_pair_serialized_public_key_mut(key, &mut pk),
            #[cfg(target_arch = "x86_64")]
            Key::Avx2(key) => avx2::key_pair_serialized_public_key_mut(key, &mut pk),
            #[cfg(target_arch = "aarch64")]
            Key::Neon(key) => neon::key_pair_serialized_public_key_mut(key, &mut pk),
        }
        pk.into()
    }

    /// Recover the shared secret. Never fails: for a ciphertext that was not
    /// made for this key it returns a pseudorandom value (implicit rejection),
    /// so the caller only learns of a mismatch when a later AEAD fails.
    pub fn decaps(&self, ct: &[u8; CT_LEN]) -> [u8; SS_LEN] {
        let ct = MlKem1024Ciphertext::from(ct);
        match &self.key {
            Key::Portable(key) => portable::decapsulate(key, &ct),
            #[cfg(target_arch = "x86_64")]
            Key::Avx2(key) => avx2::decapsulate(key, &ct),
            #[cfg(target_arch = "aarch64")]
            Key::Neon(key) => neon::decapsulate(key, &ct),
        }
    }

    /// Destroy the private key in place by expanding a fixed, public key over
    /// it. The library's key type has no wipe of its own and its fields are
    /// private, so this is the way to replace every part of it (the secret
    /// vector, the implicit-rejection value and the cached public parts)
    /// without unsafe code.
    fn scrub(&mut self) {
        self.key.expand(&SCRUB_SEED);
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

    /// Run `f` once for every backend this machine can run.
    fn on_each_backend(f: impl Fn(Backend)) {
        let all = Backend::runnable();
        assert!(all.contains(&Backend::Portable));
        for backend in all {
            f(backend);
        }
    }

    #[test]
    fn round_trip_and_determinism() {
        on_each_backend(|backend| {
            let sk = PqSecret::from_seed_on(&[7u8; 64], backend);
            let pk = sk.public();
            assert_eq!(pk, PqSecret::from_seed_on(&[7u8; 64], backend).public());
            let (ct, ss) = encaps(&pk, &[9u8; 32]).unwrap();
            assert_eq!((ct, ss), encaps(&pk, &[9u8; 32]).unwrap());
            assert_eq!(sk.decaps(&ct), ss, "{backend:?}");
            assert_ne!(encaps(&pk, &[10u8; 32]).unwrap().0, ct);
        });
    }

    #[test]
    fn altered_ciphertext_gives_another_secret_without_panic() {
        on_each_backend(|backend| {
            let sk = PqSecret::from_seed_on(&[7u8; 64], backend);
            let (mut ct, ss) = encaps(&sk.public(), &[9u8; 32]).unwrap();
            ct[0] ^= 1;
            assert_ne!(sk.decaps(&ct), ss);
            assert_eq!(sk.decaps(&ct), sk.decaps(&ct));
        });
    }

    /// A key gives the same public key and the same secret for every
    /// ciphertext, whichever backend expanded it. That includes ciphertexts
    /// that were not made for the key, which is what a pool scan feeds in.
    #[test]
    fn every_backend_gives_the_same_answers() {
        let reference = PqSecret::from_seed_on(&[7u8; 64], Backend::Portable);
        let (ct, ss) = encaps(&reference.public(), &[9u8; 32]).unwrap();
        on_each_backend(|backend| {
            let sk = PqSecret::from_seed_on(&[7u8; 64], backend);
            assert_eq!(sk.public(), reference.public(), "{backend:?}");
            assert_eq!(sk.decaps(&ct), ss, "{backend:?}");
            let mut noise = [0u8; CT_LEN];
            for round in 0..64u8 {
                for (i, b) in noise.iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(round.wrapping_mul(2) | 1) ^ round.rotate_left(3);
                }
                assert_eq!(
                    sk.decaps(&noise),
                    reference.decaps(&noise),
                    "{backend:?} {round}"
                );
                let mut near = ct;
                near[round as usize * 24] ^= 1 << (round % 8);
                assert_eq!(
                    sk.decaps(&near),
                    reference.decaps(&near),
                    "{backend:?} {round}"
                );
            }
        });
    }

    #[test]
    fn a_new_key_uses_the_fastest_backend_of_this_machine() {
        let sk = PqSecret::from_seed(&[7u8; 64]);
        // What `backend_name` reports is what a new key really uses.
        assert_eq!(backend_name(), sk.backend().name());
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            assert_eq!(sk.backend(), Backend::Avx2);
            assert_eq!(backend_name(), "avx2");
            return;
        }
        #[cfg(target_arch = "aarch64")]
        {
            assert_eq!(sk.backend(), Backend::Neon);
            assert_eq!(backend_name(), "neon");
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            assert_eq!(sk.backend(), Backend::Portable);
            assert_eq!(backend_name(), "portable");
        }
    }

    #[test]
    fn scrub_replaces_every_part_of_the_private_key() {
        on_each_backend(|backend| {
            let mut sk = PqSecret::from_seed_on(&[7u8; 64], backend);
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
            let filler = PqSecret::from_seed_on(&SCRUB_SEED, backend);
            assert_eq!(sk.decaps(&ct), filler.decaps(&ct));
            assert_eq!(sk.decaps(&garbage), filler.decaps(&garbage));
            let (ct2, ss2) = encaps(&filler.public(), &[3u8; 32]).unwrap();
            assert_eq!(sk.decaps(&ct2), ss2);
            assert_eq!(sk.backend(), backend);
        });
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
