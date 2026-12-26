//! EDX2 possession proofs. Both signatures cover the same role-specific
//! challenge, address and ML-DSA-65 key. Lengths are fixed by the
//! canonical padded Base64 encodings. No fields are optional.

use epix_crypt::hybrid;

pub(crate) mod binary_hello;

const CLASSICAL: usize = 88;
const PUBLIC: usize = 2604;
pub const LEN: usize = CLASSICAL + PUBLIC + 4412;
const DOMAIN: &str = "epix/edx/possession/v2";

fn payload(challenge: &str, address: &str, public: &str) -> String {
    format!("{DOMAIN}\n{address}\n{public}\n{challenge}")
}

pub fn sign(challenge: &str, key: &str, seed: &[u8; 32]) -> Result<Vec<u8>, String> {
    let address = epix_crypt::privatekey_to_address(key).map_err(|e| e.to_string())?;
    sign_xite(challenge, &address, key, seed)
}

/// A native publisher uses its two-key address on the signed transcript.
/// Node Hello proofs and legacy publisher proofs retain their original format.
pub fn sign_xite(
    challenge: &str,
    address: &str,
    key: &str,
    seed: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let signing_key = hybrid::SigningKey::from_seed(seed);
    let public = signing_key.public_key();
    let body = payload(challenge, address, &public);
    let classic = if epix_crypt::is_pq_xite(address) {
        if !epix_crypt::xite_key_matches(address, key, &public) {
            return Err("EVX signing keys do not match the publisher".into());
        }
        epix_crypt::sign_keccak(&body, key)?
    } else {
        epix_crypt::sign(&body, key)?
    };
    let dsa = signing_key.sign_detached(DOMAIN, body.as_bytes())?;
    Ok([classic.as_bytes(), public.as_bytes(), dsa.as_bytes()].concat())
}

/// EDX node identity remains a classical account address.
pub fn verify<'a>(
    challenge: &str,
    address: &str,
    bytes: &'a [u8],
    expected: Option<&str>,
) -> Option<&'a str> {
    if !epix_crypt::is_valid_address(address) {
        return None;
    }
    verify_xite(challenge, address, bytes, expected)
}

/// A native address authenticates both keys before any root is installed.
/// A previously enrolled publisher key must also match exactly.
pub fn verify_xite<'a>(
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
    if expected.is_some_and(|key| key != public) {
        return None;
    }
    let body = payload(challenge, address, public);
    let valid = if epix_crypt::is_pq_xite(address) {
        hybrid::verify_xite_keccak(&body, address, classic, public)
    } else {
        epix_crypt::is_canonical_recoverable_signature(classic)
            && epix_crypt::verify(&body, address, classic)
    };
    (valid && hybrid::verify_detached(public, DOMAIN, body.as_bytes(), dsa)).then_some(public)
}

#[cfg(test)]
mod tests {
    use super::{sign, verify, CLASSICAL, LEN, PUBLIC};

    #[test]
    fn first_contact_checks_native_pair_without_treating_it_as_a_node_identity() {
        let key = epix_crypt::new_seed();
        let seed = [5; 32];
        let public = super::hybrid::public_key(&seed);
        let address = epix_crypt::pq_xite_address(
            &epix_crypt::private_to_compressed_pubkey(&key).unwrap(),
            &public,
        )
        .unwrap();
        let challenge = "native target";
        let sig = super::sign_xite(challenge, &address, &key, &seed).unwrap();
        let check = |bytes: &[u8], expected: Option<&str>| {
            super::verify_xite(challenge, &address, bytes, expected).is_some()
        };
        assert!(check(&sig, None));
        assert!(check(&sig, Some(&public)));
        assert!(!check(&sig, Some(&super::hybrid::public_key(&[6; 32]))));
        assert!(verify(challenge, &address, &sig, None).is_none());
        assert!(super::sign_xite(challenge, &address, &key, &[6; 32]).is_err());
        let mut corrupted = sig;
        corrupted[CLASSICAL + PUBLIC + 1] ^= 1;
        assert!(!check(&corrupted, None));

        // Dual signatures under the correct classical key and a different
        // ML-DSA key cannot authorize the original address on first use.
        let fake_key = super::hybrid::SigningKey::from_seed(&[6; 32]);
        let fake = fake_key.public_key();
        let body = super::payload(challenge, &address, &fake);
        let classic = epix_crypt::sign_keccak(&body, &key).unwrap();
        let signature = fake_key
            .sign_detached(super::DOMAIN, body.as_bytes())
            .unwrap();
        assert!(!check(
            format!("{classic}{fake}{signature}").as_bytes(),
            None
        ));
    }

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
