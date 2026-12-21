//! Self-certifying publisher addresses. Keep these separate from the
//! 20-byte account addresses used by wallets, the chain and linked devices.

use super::{hybrid, private_to_compressed_pubkey, privatekey_to_address, EPIX_HRP};
use base64::{engine::general_purpose::STANDARD, Engine};
use bech32::{primitives::decode::CheckedHrpstring, Bech32m};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Four HRP characters, separator, 52 data words, six checksum words.
pub const PQ_XITE_LEN: usize = 63;
const ADDRESS_DOMAIN: &[u8] = b"EpixNet/Xite/secp256k1+ML-DSA-65/v2\0";
const SEED_DOMAIN: &[u8] = b"EpixNet/Xite/ML-DSA-65/publisher-seed/v2";

/// The payload width and Bech32m checksum identify the native format.
/// Re-encoding rejects noncanonical trailing bits and alternate spellings.
pub fn is_pq_xite(address: &str) -> bool {
    if address.len() != PQ_XITE_LEN || !address.starts_with("epix1") {
        return false;
    }
    let Ok(decoded) = CheckedHrpstring::new::<Bech32m>(address) else {
        return false;
    };
    let payload: Vec<u8> = decoded.byte_iter().collect();
    payload.len() == 32 && bech32::encode::<Bech32m>(EPIX_HRP, &payload).as_deref() == Ok(address)
}

pub fn is_xite_address(address: &str) -> bool {
    is_pq_xite(address) || (address.len() == 43 && super::is_valid_address(address))
}

/// Bind the complete public keys in their canonical, fixed-width encodings.
/// The address itself carries no authorization to sign as a chain account.
pub fn pq_xite_address(compressed_secp: &[u8], ml_dsa_65: &str) -> Result<String, String> {
    if compressed_secp.len() != 33 || k256::PublicKey::from_sec1_bytes(compressed_secp).is_err() {
        return Err("Invalid compressed publisher key".into());
    }
    let mut ml = [0u8; 1952];
    if Some(ml_dsa_65.len()) != base64::encoded_len(ml.len(), true)
        || STANDARD.decode_slice(ml_dsa_65, &mut ml).ok() != Some(ml.len())
    {
        return Err("Invalid ML-DSA-65 publisher key".into());
    }
    let digest = Sha256::new()
        .chain_update(ADDRESS_DOMAIN)
        .chain_update(compressed_secp)
        .chain_update(ml)
        .finalize();
    bech32::encode::<Bech32m>(EPIX_HRP, &digest).map_err(|e| e.to_string())
}

/// Scope the independent signing seed by the classical component so the
/// owner can reconstruct both keys before the final Xite address exists.
pub fn pq_publisher_seed(master_seed: &str, classical_address: &str) -> Zeroizing<[u8; 32]> {
    let material = Zeroizing::new(
        hex::decode(master_seed).unwrap_or_else(|_| master_seed.as_bytes().to_vec()),
    );
    let mut out = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(SEED_DOMAIN), &material)
        .expand(classical_address.as_bytes(), out.as_mut())
        .expect("one SHA-256 block");
    out
}

pub fn new_xite_address(master_seed: &str, privatekey: &str) -> Result<String, String> {
    let owner = privatekey_to_address(privatekey)?;
    let seed = pq_publisher_seed(master_seed, &owner);
    pq_xite_address(
        &private_to_compressed_pubkey(privatekey)?,
        &hybrid::public_key(&seed),
    )
}

pub fn xite_key_matches(address: &str, privatekey: &str, ml_dsa_65: &str) -> bool {
    if is_pq_xite(address) {
        private_to_compressed_pubkey(privatekey)
            .and_then(|key| pq_xite_address(&key, ml_dsa_65))
            .as_deref()
            == Ok(address)
    } else {
        privatekey_to_address(privatekey).as_deref() == Ok(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_address_is_xite_only_and_commits_to_both_keys() {
        let key = "01".repeat(32);
        let second = "02".repeat(32);
        let public = hybrid::public_key(&[3; 32]);
        let secp = private_to_compressed_pubkey(&key).unwrap();
        let address = pq_xite_address(&secp, &public).unwrap();
        assert_eq!(
            address,
            "epix18c9p9yndy6yrnjweq98t7yv7629xvauesc08vg9uykh7eye4adzssg3m5n"
        );
        assert_eq!(address.len(), PQ_XITE_LEN);
        assert!(is_xite_address(&address));
        assert!(is_pq_xite(&address));
        assert!(!super::super::is_valid_address(&address));
        assert!(!is_xite_address(&address.to_uppercase()));
        assert!(xite_key_matches(&address, &key, &public));
        assert!(!xite_key_matches(&address, &second, &public));
        assert!(!xite_key_matches(
            &address,
            &key,
            &hybrid::public_key(&[4; 32])
        ));
        assert!(!is_xite_address(
            &bech32::encode::<bech32::Bech32>(EPIX_HRP, &[1; 32]).unwrap()
        ));
        assert!(!is_xite_address(
            &bech32::encode::<Bech32m>(EPIX_HRP, &[1; 20]).unwrap()
        ));
        assert!(pq_xite_address(&secp[..32], &public).is_err());
        assert!(pq_xite_address(&secp, "missing").is_err());
        let legacy = privatekey_to_address(&key).unwrap();
        assert!(is_xite_address(&legacy));
        assert!(!is_pq_xite(&legacy));
        assert!(xite_key_matches(&legacy, &key, ""));
        assert_ne!(
            new_xite_address(&key, &second).unwrap(),
            new_xite_address(&second, &second).unwrap()
        );
    }
}
