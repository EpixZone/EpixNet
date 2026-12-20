//! The classical primitives behind the Noise handshake.
//!
//! snow is built without its own primitives and this module supplies the ones
//! [`PATTERN`](crate::noise::PATTERN) names: X25519, ChaCha20-Poly1305, BLAKE2s
//! and the operating system's random source. It was written when snow's
//! built-in resolver needed `curve25519-dalek` 4: RUSTSEC-2026-0620 covers
//! every 4.x release and only 5.1.0 fixes it.
//!
//! Each one follows the `resolvers/default.rs` of snow 0.10.0 and uses the
//! crate snow used there. X25519 is the exception. It comes from
//! `x25519-dalek` 3, which runs the same clamped Montgomery multiplication on
//! `curve25519-dalek` 5. The bytes on the wire do not change:
//! `noise::tests::handshake_matches_the_published_noise_vector` replays a
//! published test vector through this resolver.
//!
//! snow 0.10.1 and later require `curve25519-dalek` 5.1, so the advisory no
//! longer forces this module. It is kept on purpose (decided 2026-12-06): it
//! is small and pinned by the published vector, and going back to snow's
//! resolver would make snow compile its own `blake2` 0.11, `chacha20poly1305`
//! 0.11 and `getrandom` 0.4 for no security gain. Whoever goes back later has
//! to pass the published vector test with snow's resolver.

use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use snow::params::{CipherChoice, DHChoice, HashChoice};
use snow::resolvers::CryptoResolver;
use snow::types::{Cipher, Dh, Hash, Random};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

/// Length of an X25519 key and of a ChaCha20-Poly1305 key.
const KEY_LEN: usize = 32;
/// Length of a Poly1305 tag.
const TAG_LEN: usize = 16;

/// EDX uses the same resolver for both hybrid handshake patterns.
pub(crate) struct Resolver;

impl CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(OsRandom))
    }

    fn resolve_kem(&self, _: &snow::params::KemChoice) -> Option<Box<dyn snow::types::Kem>> {
        crate::noise_kem::fresh()
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        match choice {
            DHChoice::Curve25519 => Some(Box::<X25519>::default()),
            _ => None,
        }
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        match choice {
            HashChoice::Blake2s => Some(Box::<Blake2s>::default()),
            _ => None,
        }
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        match choice {
            CipherChoice::ChaChaPoly => Some(Box::<ChaChaPoly>::default()),
            _ => None,
        }
    }
}

struct OsRandom;

impl Random for OsRandom {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
        getrandom::fill(dest).map_err(|_| snow::Error::Rng)
    }
}

#[derive(Default)]
struct X25519 {
    secret: [u8; KEY_LEN],
    public: [u8; KEY_LEN],
}

impl X25519 {
    fn derive_public(&mut self) {
        self.public = x25519(self.secret, X25519_BASEPOINT_BYTES);
    }
}

impl Dh for X25519 {
    fn name(&self) -> &'static str {
        "25519"
    }

    fn pub_len(&self) -> usize {
        KEY_LEN
    }

    fn priv_len(&self) -> usize {
        KEY_LEN
    }

    fn set(&mut self, privkey: &[u8]) {
        let mut secret = [0u8; KEY_LEN];
        secret[..privkey.len()].copy_from_slice(privkey);
        self.secret = secret;
        self.derive_public();
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        let mut secret = [0u8; KEY_LEN];
        rng.try_fill_bytes(&mut secret)?;
        self.secret = secret;
        self.derive_public();
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        &self.public
    }

    fn privkey(&self) -> &[u8] {
        &self.secret
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        let mut theirs = [0u8; KEY_LEN];
        theirs.copy_from_slice(&pubkey[..KEY_LEN]);
        let shared = x25519(self.secret, theirs);
        // A low-order public key yields a shared secret known to everyone.
        if shared == [0; KEY_LEN] {
            return Err(snow::Error::Dh);
        }
        out[..KEY_LEN].copy_from_slice(&shared);
        Ok(())
    }
}

#[derive(Default)]
struct ChaChaPoly {
    key: [u8; KEY_LEN],
}

impl ChaChaPoly {
    /// Noise's ChaChaPoly nonce: four zero bytes, then the counter in
    /// little-endian order.
    fn nonce(counter: u64) -> chacha20poly1305::Nonce {
        let mut nonce = chacha20poly1305::Nonce::default();
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        nonce
    }
}

impl Cipher for ChaChaPoly {
    fn name(&self) -> &'static str {
        "ChaChaPoly"
    }

    fn set(&mut self, key: &[u8; KEY_LEN]) {
        self.key = *key;
    }

    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let (body, rest) = out.split_at_mut(plaintext.len());
        body.copy_from_slice(plaintext);
        let tag = ChaCha20Poly1305::new(&self.key.into())
            .encrypt_in_place_detached(&Self::nonce(nonce), authtext, body)
            .expect("a Noise message is far below the ChaCha20-Poly1305 length limit");
        rest[..TAG_LEN].copy_from_slice(&tag);
        plaintext.len() + TAG_LEN
    }

    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        let len = ciphertext.len().checked_sub(TAG_LEN).ok_or(snow::Error::Decrypt)?;
        let (body, tag) = ciphertext.split_at(len);
        out[..len].copy_from_slice(body);
        ChaCha20Poly1305::new(&self.key.into())
            .decrypt_in_place_detached(&Self::nonce(nonce), authtext, &mut out[..len], tag.into())
            .map_err(|_| snow::Error::Decrypt)?;
        Ok(len)
    }
}

#[derive(Default)]
struct Blake2s {
    hasher: Blake2s256,
}

impl Hash for Blake2s {
    fn name(&self) -> &'static str {
        "BLAKE2s"
    }

    fn block_len(&self) -> usize {
        64
    }

    fn hash_len(&self) -> usize {
        32
    }

    fn reset(&mut self) {
        self.hasher = Blake2s256::default();
    }

    fn input(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    fn result(&mut self, out: &mut [u8]) {
        let hash = self.hasher.finalize_reset();
        out[..hash.len()].copy_from_slice(&hash);
    }
}
