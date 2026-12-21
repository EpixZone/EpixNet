//! Independent ML-DSA-65 credentials. Each protocol must authenticate the
//! public key, require both signatures, and retain any established pin.
//! The seed must come from a separate secret, never the classical scalar.

use base64::{engine::general_purpose::STANDARD, Engine};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};

/// Expand the seed once for a proof which includes its own public key.
/// Keep this key local to the signing operation.
pub struct SigningKey(ml_dsa::SigningKey<MlDsa65>);

impl SigningKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ml_dsa::SigningKey::from_seed(seed.into()))
    }

    pub fn public_key(&self) -> String {
        STANDARD.encode(self.0.as_ref().encode())
    }

    /// An explicit FIPS 204 context separates the different protocols.
    pub fn sign_detached(&self, domain: &str, message: &[u8]) -> Result<String, String> {
        if domain.is_empty() {
            return Err("Missing ML-DSA context".into());
        }
        self.0
            .expanded_key()
            .sign_deterministic(message, domain.as_bytes())
            .map(|sig| STANDARD.encode(sig.encode()))
            .map_err(|_| "ML-DSA signing failed".to_owned())
    }
}

pub fn public_key(seed: &[u8; 32]) -> String {
    SigningKey::from_seed(seed).public_key()
}

pub fn sign_detached(seed: &[u8; 32], domain: &str, message: &[u8]) -> Result<String, String> {
    SigningKey::from_seed(seed).sign_detached(domain, message)
}

fn decode(input: &str, dest: &mut [u8]) -> bool {
    base64::encoded_len(dest.len(), true) == Some(input.len())
        && STANDARD.decode_slice(input, dest).ok() == Some(dest.len())
}

pub fn verify_detached(public_key: &str, domain: &str, message: &[u8], signature: &str) -> bool {
    let mut key = EncodedVerifyingKey::<MlDsa65>::default();
    let mut bytes = EncodedSignature::<MlDsa65>::default();
    if domain.is_empty()
        || domain.len() > 255
        || !decode(public_key, &mut key)
        || !decode(signature, &mut bytes)
    {
        return false;
    }
    Signature::<MlDsa65>::decode(&bytes).is_some_and(|sig| {
        VerifyingKey::<MlDsa65>::decode(&key).verify_with_context(message, domain.as_bytes(), &sig)
    })
}

/// Check the classical half of a dual approval. Native Xites commit to
/// the exact recovered public key and the ML-DSA key, including on first
/// contact. The caller also has to verify the ML-DSA signature.
pub fn verify_xite_keccak(message: &str, address: &str, signature: &str, public: &str) -> bool {
    if !crate::is_canonical_recoverable_signature(signature) {
        return false;
    }
    if crate::is_pq_xite(address) {
        crate::recover_compressed_keccak(message, signature)
            .and_then(|key| crate::pq_xite_address(&key, public))
            .is_ok_and(|derived| derived == address)
    } else {
        crate::verify_keccak(message, address, signature)
    }
}

/// A portable application or ownership proof. Verifiers must supply the
/// expected authority, origin and SHA-256 key fingerprint from trusted state.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    v: u8,
    pub signer: String,
    pub xite: String,
    pub role: String,
    pub purpose: String,
    pub ml_dsa_65: String,
    pub secp256k1: String,
    pub signature: String,
}

pub fn fingerprint(public: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let mut bytes = EncodedVerifyingKey::<MlDsa65>::default();
    decode(public, &mut bytes).then(|| hex::encode(Sha256::digest(bytes)))
}

const MESSAGE_DOMAIN: &str = "EpixNet-Xite-Message-v1";

impl Proof {
    fn valid_signer(&self) -> bool {
        if self.role == "publisher" {
            self.signer == self.xite
        } else {
            crate::is_valid_address(&self.signer)
        }
    }

    fn transcript(&self, message: &str) -> Result<String, String> {
        if self.v != 1
            || !matches!(self.role.as_str(), "identity" | "publisher" | "recipient")
            || !crate::is_xite_address(&self.xite)
            || !self.valid_signer()
            || !(1..=64).contains(&self.purpose.len())
            || !self
                .purpose
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-/".contains(&b))
            || message.len() > 64 * 1024
        {
            return Err("Invalid hybrid message scope".into());
        }
        let data = serde_json::to_string(&(
            self.v,
            &self.role,
            &self.xite,
            &self.signer,
            &self.purpose,
            &self.ml_dsa_65,
            message,
        ))
        .map_err(|e| e.to_string())?;
        Ok(format!("{MESSAGE_DOMAIN}\n{data}"))
    }

    pub fn sign(
        private: &str,
        seed: &[u8; 32],
        xite: &str,
        role: &str,
        purpose: &str,
        message: &str,
    ) -> Result<Self, String> {
        let signing_key = SigningKey::from_seed(seed);
        let ml_dsa_65 = signing_key.public_key();
        let signer = if role == "publisher" {
            if !crate::xite_key_matches(xite, private, &ml_dsa_65) {
                return Err("Publisher keys do not match the Xite address".into());
            }
            xite.to_owned()
        } else {
            crate::privatekey_to_address(private)?
        };
        let mut proof = Self {
            v: 1,
            signer,
            xite: xite.to_owned(),
            role: role.to_owned(),
            purpose: purpose.to_owned(),
            ml_dsa_65,
            secp256k1: String::new(),
            signature: String::new(),
        };
        let transcript = proof.transcript(message)?;
        proof.secp256k1 = crate::sign_keccak(&transcript, private)?;
        proof.signature = signing_key.sign_detached(MESSAGE_DOMAIN, transcript.as_bytes())?;
        Ok(proof)
    }

    pub fn verify(
        &self,
        xite: &str,
        signer: &str,
        role: &str,
        purpose: &str,
        message: &str,
        pin: &str,
    ) -> bool {
        fingerprint(&self.ml_dsa_65).as_deref() == Some(pin)
            && self.verify_scope(xite, signer, role, purpose, message)
    }

    /// A native address commits to both publisher keys. Unlike an identity
    /// or a legacy Xite, it needs no separately established fingerprint.
    pub fn verify_native_publisher(&self, address: &str, purpose: &str, message: &str) -> bool {
        crate::is_pq_xite(address)
            && self.verify_scope(address, address, "publisher", purpose, message)
    }

    fn verify_scope(
        &self,
        xite: &str,
        signer: &str,
        role: &str,
        purpose: &str,
        message: &str,
    ) -> bool {
        if self.xite != xite
            || self.signer != signer
            || self.role != role
            || self.purpose != purpose
        {
            return false;
        }
        self.transcript(message).is_ok_and(|data| {
            verify_xite_keccak(&data, signer, &self.secp256k1, &self.ml_dsa_65)
                && verify_detached(
                    &self.ml_dsa_65,
                    MESSAGE_DOMAIN,
                    data.as_bytes(),
                    &self.signature,
                )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{fingerprint, public_key, sign_detached, verify_detached, Proof};

    #[test]
    fn native_publisher_message_checks_both_keys_even_with_a_matching_pin() {
        let owner = crate::new_private_key();
        let public = public_key(&[4; 32]);
        let address = crate::pq_xite_address(
            &crate::private_to_compressed_pubkey(&owner).unwrap(),
            &public,
        )
        .unwrap();
        let sign = |key: &str, seed: &[u8; 32]| {
            Proof::sign(key, seed, &address, "publisher", "listing", "nonce")
        };
        let verify = |proof: &Proof| {
            let pin = fingerprint(&proof.ml_dsa_65).unwrap();
            proof.verify(&address, &address, "publisher", "listing", "nonce", &pin)
        };
        let mut proof = sign(&owner, &[4; 32]).unwrap();
        assert!(verify(&proof));
        assert!(proof.verify_native_publisher(&address, "listing", "nonce"));
        assert!(sign(&owner, &[5; 32]).is_err());
        assert!(sign(&crate::new_private_key(), &[4; 32]).is_err());

        // A correctly dual-signed transcript for an unrelated pair must
        // fail even if its ML-DSA fingerprint is supplied by the caller.
        proof.ml_dsa_65 = public_key(&[5; 32]);
        let body = proof.transcript("nonce").unwrap();
        proof.secp256k1 = crate::sign_keccak(&body, &owner).unwrap();
        proof.signature = sign_detached(&[5; 32], super::MESSAGE_DOMAIN, body.as_bytes()).unwrap();
        assert!(!verify(&proof));
        assert!(!proof.verify_native_publisher(&address, "listing", "nonce"));
        proof.role = "identity".into();
        assert!(proof.transcript("nonce").is_err());
    }

    #[test]
    fn signatures_are_bound_to_roles_origins_messages_and_enrolled_keys() {
        let owner = crate::new_private_key();
        let address = crate::privatekey_to_address(&owner).unwrap();
        let other = crate::privatekey_to_address(&crate::new_private_key()).unwrap();
        let proof = Proof::sign(
            &owner,
            &[4; 32],
            &address,
            "publisher",
            "challenge",
            "nonce",
        )
        .unwrap();
        let pin = fingerprint(&proof.ml_dsa_65).unwrap();
        let verify =
            |item: &Proof| item.verify(&address, &address, "publisher", "challenge", "nonce", &pin);
        assert!(verify(&proof));
        assert!(!proof.verify(&other, &address, "publisher", "challenge", "nonce", &pin));
        assert!(!proof.verify(&address, &address, "identity", "challenge", "nonce", &pin));
        assert!(!proof.verify(&address, &address, "publisher", "challenge", "other", &pin));
        assert!(!verify(
            &Proof::sign(
                &owner,
                &[5; 32],
                &address,
                "publisher",
                "challenge",
                "nonce"
            )
            .unwrap()
        ));
        let mut modified = proof.clone();
        modified.signature = sign_detached(&[4; 32], "other", b"nonce").unwrap();
        assert!(!verify(&modified));
        assert!(!verify_detached(
            &public_key(&[4; 32]),
            "challenge",
            b"nonce",
            &modified.signature
        ));
        modified = proof;
        modified.secp256k1.clear();
        assert!(!verify(&modified));
    }
}
