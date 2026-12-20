//! EDX2 possession proofs. Both signatures cover the same role-specific
//! challenge, classical address and ML-DSA-65 key. Lengths are fixed by the
//! canonical padded Base64 encodings. No fields are optional.

use epix_crypt::hybrid;

const CLASSICAL: usize = 88;
const PUBLIC: usize = 2604;
pub const LEN: usize = CLASSICAL + PUBLIC + 4412;
const DOMAIN: &str = "epix/edx/possession/v2";

fn payload(challenge: &str, address: &str, public: &str) -> String {
    format!("{DOMAIN}\n{address}\n{public}\n{challenge}")
}

pub fn sign(challenge: &str, key: &str, seed: &[u8; 32]) -> Result<Vec<u8>, String> {
    let address = epix_crypt::privatekey_to_address(key).map_err(|e| e.to_string())?;
    let signing_key = hybrid::SigningKey::from_seed(seed);
    let public = signing_key.public_key();
    let body = payload(challenge, &address, &public);
    let classic = epix_crypt::sign(&body, key).map_err(|e| e.to_string())?;
    let dsa = signing_key.sign_detached(DOMAIN, body.as_bytes())?;
    Ok([classic.as_bytes(), public.as_bytes(), dsa.as_bytes()].concat())
}

/// Return the authenticated ML-DSA credential. A known publisher key must
/// match exactly. For a new address the classical signature anchors first use.
pub fn verify<'a>(
    challenge: &str,
    address: &str,
    bytes: &'a [u8],
    expected: Option<&str>,
) -> Option<&'a str> {
    if bytes.len() != LEN || !bytes.is_ascii() {
        return None;
    }
    let (classic, rest) = std::str::from_utf8(bytes).ok()?.split_at(CLASSICAL);
    let (public, dsa) = rest.split_at(PUBLIC);
    if expected.is_some_and(|key| key != public)
        || !epix_crypt::is_canonical_recoverable_signature(classic)
    {
        return None;
    }
    let body = payload(challenge, address, public);
    (epix_crypt::verify(&body, address, classic)
        && hybrid::verify_detached(public, DOMAIN, body.as_bytes(), dsa))
    .then_some(public)
}

#[cfg(test)]
mod tests {
    use super::{sign, verify, CLASSICAL, LEN, PUBLIC};

    #[test]
    fn possession_requires_both_signatures_and_the_expected_key() {
        let key = epix_crypt::new_seed();
        let owner = epix_crypt::privatekey_to_address(&key).unwrap();
        let sig = sign("role1", &key, &[7; 32]).unwrap();
        let other = sign("role1", &key, &[9; 32]).unwrap();
        let pin = verify("role1", &owner, &sig, None).unwrap();
        assert_eq!(sig.len(), LEN);
        assert!(verify("role1", &owner, &sig, Some(pin)).is_some());
        assert!(verify("role1", &owner, &other, Some(pin)).is_none());
        assert!(verify("role2", &owner, &sig, None).is_none());
        assert!(verify("role1", &owner, &sig[..CLASSICAL], None).is_none());
        for range in [
            0..CLASSICAL,
            CLASSICAL..CLASSICAL + PUBLIC,
            CLASSICAL + PUBLIC..LEN,
        ] {
            let mut mixed = sig.clone();
            mixed[range.clone()].copy_from_slice(&other[range]);
            assert!(verify("role1", &owner, &mixed, None).is_none());
        }
    }
}
