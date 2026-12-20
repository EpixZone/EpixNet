//! ML-KEM-1024 adapter for snow's hybrid forward secrecy (HFS) extension.
//! snow implements the entire handshake including transcript hashing,
//! encryption of the encapsulation and mixing both shared secrets.

use ml_kem::ml_kem_1024::{DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, Encapsulate, KeyExport, Seed, TryKeyInit};
use snow::params::{BaseChoice, CipherChoice, DHChoice, HashChoice, KemChoice, NoiseParams};
use snow::types::{Kem, Random};
use snow::Error;
use zeroize::Zeroizing;

pub(crate) const KEM_LEN: usize = 1568;
pub(crate) const FIRST: usize = 32 + KEM_LEN; // e + e1
pub(crate) const NN_REPLY: usize = 32 + KEM_LEN + 16 + 16; // e + encrypted ekem1 + tag

/// snow 0.10 has just one KEM dispatch slot (named Kyber1024). Use its
/// custom resolver API to supply FIPS 203 ML-KEM-1024. The *protocol name*
/// snow hashes is always the MLKEM1024 suite. Never parse or advertise a
/// Kyber suite: draft Kyber and standardized ML-KEM do not interoperate.
pub(crate) fn builder<'a>(pattern: &str, name: &str) -> snow::Builder<'a> {
    let params = NoiseParams::new(
        name.to_owned(),
        BaseChoice::Noise,
        pattern.parse().expect("static HFS pattern"),
        DHChoice::Curve25519,
        Some(KemChoice::Kyber1024),
        CipherChoice::ChaChaPoly,
        HashChoice::Blake2s,
    );
    snow::Builder::with_resolver(params, Box::new(crate::noise_crypto::Resolver))
}

/// snow's Kem::generate is infallible. Sample the seed while constructing
/// the one-use resolver result so entropy failure aborts the handshake.
pub(crate) fn fresh() -> Option<Box<dyn Kem>> {
    let mut seed = Zeroizing::new(Seed::default());
    getrandom::fill(&mut seed).ok()?;
    Some(Box::new(Hfs {
        seed,
        private: None,
        public: Vec::new(),
    }))
}

struct Hfs {
    seed: Zeroizing<Seed>,
    private: Option<DecapsulationKey>,
    public: Vec<u8>,
}

impl Kem for Hfs {
    fn name(&self) -> &'static str {
        "MLKEM1024"
    }

    fn pub_len(&self) -> usize {
        KEM_LEN
    }

    fn ciphertext_len(&self) -> usize {
        KEM_LEN
    }

    fn shared_secret_len(&self) -> usize {
        32
    }

    fn generate(&mut self, _: &mut dyn Random) {
        let key = DecapsulationKey::from_seed(*self.seed);
        self.public = key.encapsulation_key().to_bytes().to_vec();
        self.private = Some(key);
    }

    fn pubkey(&self) -> &[u8] {
        &self.public
    }

    fn encapsulate(
        &self,
        pk: &[u8],
        secret: &mut [u8],
        ct: &mut [u8],
    ) -> Result<(usize, usize), Error> {
        let public = EncapsulationKey::new_from_slice(pk).map_err(|_| Error::Kem)?;
        let (ciphertext, ss) = public.encapsulate();
        let shared = Zeroizing::new(ss);
        secret
            .get_mut(..shared.len())
            .ok_or(Error::Kem)?
            .copy_from_slice(&shared);
        ct.get_mut(..ciphertext.len())
            .ok_or(Error::Kem)?
            .copy_from_slice(&ciphertext);
        Ok((shared.len(), ciphertext.len()))
    }

    fn decapsulate(&self, ct: &[u8], secret: &mut [u8]) -> Result<usize, Error> {
        let key = self.private.as_ref().ok_or(Error::Kem)?;
        let shared = Zeroizing::new(key.decapsulate_slice(ct).map_err(|_| Error::Kem)?);
        secret
            .get_mut(..shared.len())
            .ok_or(Error::Kem)?
            .copy_from_slice(&shared);
        Ok(shared.len())
    }
}
