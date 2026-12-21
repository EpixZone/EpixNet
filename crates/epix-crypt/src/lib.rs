//! EpixNet cryptography, reimplemented in Rust to be **bit-for-bit compatible**
//! with the Python `CryptEpix.py` + `sslcrypto` + `Electrum.py` reference.
//!
//! Scheme summary (see EpixNet/src/Crypt/CryptEpix.py):
//! - Address: Keccak256(64-byte uncompressed pubkey X‖Y) → last 20 bytes →
//!   bech32 with HRP `epix` (`epix1…`).
//! - WIF: base58check(`0x80` ‖ priv32) - no compression flag byte.
//! - Signing: recoverable ECDSA. `dbl` path hashes with the Bitcoin
//!   "Signed Message" magic then double-SHA256; `keccak` path is bare Keccak256.
//!   Serialized as `[27+recid] ‖ r(32) ‖ s(32)`, base64.
//! - HD derivation (`derive_child`): a custom single-level, BIP32-flavored step.

use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{FieldBytes, ProjectivePoint, Scalar, U256};
use sha2::{Digest, Sha256, Sha512};
use sha3::Keccak256;

pub mod ecies;
pub mod hybrid;
pub mod sealed;
mod xite_address;
pub use xite_address::{is_pq_xite, is_xite_address, new_xite_address, pq_publisher_seed, pq_xite_address, xite_key_matches, PQ_XITE_LEN};

type HmacSha512 = Hmac<Sha512>;

/// Human-readable part of epix addresses ("epix" is statically valid).
const EPIX_HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("epix");

/// Compressed SEC1 pubkey (33 bytes) for a private key - EpixNet's `eccPrivToPub`.
pub fn private_to_compressed_pubkey(privatekey: &str) -> Result<Vec<u8>, String> {
    Ok(compressed_pubkey(&priv_to_scalar(privatekey)?))
}

/// The epix1 address for a SEC1 pubkey (compressed or uncompressed) -
/// EpixNet's `eccPubToAddr`.
pub fn pubkey_to_address(pubkey: &[u8]) -> Result<String, String> {
    let pk = k256::PublicKey::from_sec1_bytes(pubkey).map_err(|e| e.to_string())?;
    public_key_to_address(pk.to_sec1_point(false).as_bytes())
}

/// An EVM account and its Epix address encode the same 20 bytes.
pub fn signer_address(account: &str) -> Result<String, String> {
    const INVALID: &str = "Expected a nonzero 20-byte 0x wallet account";
    let hex = account.strip_prefix("0x").ok_or(INVALID)?;
    let mut address = [0u8; 20];
    hex::decode_to_slice(hex, &mut address).map_err(|_| INVALID)?;
    if address == [0; 20] {
        return Err(INVALID.into());
    }
    bech32::encode::<bech32::Bech32>(EPIX_HRP, &address).map_err(|e| format!("bech32: {e}"))
}

/// Reduce 32 big-endian bytes into a secp256k1 scalar (mod curve order n),
/// matching Python's `BN(bytes) % order`.
fn scalar_from_be_reduced(bytes: &[u8]) -> Scalar {
    <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(bytes))
}

/// secp256k1 base-point multiply: returns the affine public key for `scalar`.
fn pubkey_point(scalar: &Scalar) -> k256::AffinePoint {
    (ProjectivePoint::GENERATOR * scalar).to_affine()
}

/// Compressed SEC1 pubkey (33 bytes: `0x02|0x03 ‖ X`) for a private scalar.
fn compressed_pubkey(scalar: &Scalar) -> Vec<u8> {
    pubkey_point(scalar).to_sec1_point(true).as_bytes().to_vec()
}

/// Uncompressed SEC1 pubkey (65 bytes: `0x04 ‖ X ‖ Y`) for a private scalar.
fn uncompressed_pubkey(scalar: &Scalar) -> Vec<u8> {
    pubkey_point(scalar).to_sec1_point(false).as_bytes().to_vec()
}

/// `derive_child(seed, child)` - exact port of sslcrypto's openssl backend.
///
/// ```text
/// h     = HMAC-SHA512("Bitcoin seed", seed)
/// priv1 = h[:32];  chain = h[32:]
/// pub1  = compressed_pubkey(priv1)
/// h2    = HMAC-SHA512(chain, pub1 ‖ child_be32)
/// priv2 = h2[:32]
/// out   = (priv1 + priv2) mod n          (32-byte big-endian)
/// ```
pub fn derive_child(seed: &[u8], child: u32) -> [u8; 32] {
    // Public BIP32/sslcrypto domain label, not a secret encryption key. Entropy
    // comes from `seed`; changing this label would change existing identities.
    // https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#master-key-generation
    let mut mac = HmacSha512::new_from_slice(b"Bitcoin seed").unwrap();
    mac.update(seed);
    let h = mac.finalize().into_bytes();
    let s1 = scalar_from_be_reduced(&h[..32]);
    let pub1 = compressed_pubkey(&s1);
    let chain = &h[32..];

    // Round 2
    let mut mac2 = HmacSha512::new_from_slice(chain).unwrap();
    mac2.update(&pub1);
    mac2.update(&child.to_be_bytes());
    let h2 = mac2.finalize().into_bytes();
    let s2 = scalar_from_be_reduced(&h2[..32]);

    let out = s1 + s2;
    let fb: FieldBytes = out.to_bytes();
    let mut res = [0u8; 32];
    res.copy_from_slice(&fb);
    res
}

/// WIF encode a 32-byte private key: base58check(`0x80` ‖ priv).
pub fn private_to_wif(priv32: &[u8; 32]) -> String {
    let mut payload = Vec::with_capacity(33);
    payload.push(0x80);
    payload.extend_from_slice(priv32);
    bs58::encode(payload).with_check().into_string()
}

/// WIF decode to a 32-byte private key.
pub fn wif_to_private(wif: &str) -> Result<[u8; 32], String> {
    let dec = bs58::decode(wif)
        .with_check(None)
        .into_vec()
        .map_err(|e| format!("base58check: {e}"))?;
    if dec.first() != Some(&0x80) {
        return Err("Invalid network (expected mainnet 0x80)".into());
    }
    if dec.len() != 33 {
        return Err(format!("unexpected wif payload len {}", dec.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&dec[1..33]);
    Ok(out)
}

/// `hdPrivatekey(seed_hex, child)` → WIF string.
pub fn hd_privatekey(seed_hex: &str, child: u64) -> Result<String, String> {
    let seed = hex::decode(seed_hex).map_err(|e| format!("seed hex: {e}"))?;
    let priv32 = derive_child(&seed, (child % 100_000_000) as u32);
    Ok(private_to_wif(&priv32))
}

/// Keccak256(last-20-of) → bech32 `epix` address from a 64- or 65-byte pubkey.
pub fn public_key_to_address(public_key: &[u8]) -> Result<String, String> {
    let xy: &[u8] = match public_key.len() {
        65 if public_key[0] == 0x04 => &public_key[1..],
        64 => public_key,
        n => return Err(format!("invalid public key length {n}")),
    };
    let mut k = Keccak256::new();
    k.update(xy);
    let full = k.finalize();
    let addr20 = &full[full.len() - 20..];
    bech32::encode::<bech32::Bech32>(EPIX_HRP, addr20).map_err(|e| format!("bech32: {e}"))
}

/// Parse a private key given as 64-hex chars or WIF into a scalar.
fn priv_to_scalar(privatekey: &str) -> Result<Scalar, String> {
    let bytes = if privatekey.len() == 64 {
        hex::decode(privatekey).map_err(|e| format!("priv hex: {e}"))?
    } else {
        wif_to_private(privatekey)?.to_vec()
    };
    Ok(scalar_from_be_reduced(&bytes))
}

/// `privatekeyToAddress` - accepts 64-hex or WIF.
pub fn privatekey_to_address(privatekey: &str) -> Result<String, String> {
    let s = priv_to_scalar(privatekey)?;
    let pubkey = uncompressed_pubkey(&s);
    public_key_to_address(&pubkey)
}

// ---- hashing for the two signing paths ----

fn bitcoin_varint(n: usize) -> Vec<u8> {
    if n < 253 {
        vec![n as u8]
    } else if n < 65536 {
        let mut v = vec![253u8];
        v.extend_from_slice(&(n as u16).to_le_bytes());
        v
    } else if n < 4294967296 {
        let mut v = vec![254u8];
        v.extend_from_slice(&(n as u32).to_le_bytes());
        v
    } else {
        let mut v = vec![255u8];
        v.extend_from_slice(&(n as u64).to_le_bytes());
        v
    }
}

/// `dbl_format`: SHA256(SHA256("\x18Bitcoin Signed Message:\n" ‖ varint(len) ‖ msg)).
fn digest_dbl(data: &[u8]) -> [u8; 32] {
    let mut magic = Vec::new();
    magic.extend_from_slice(b"\x18Bitcoin Signed Message:\n");
    magic.extend_from_slice(&bitcoin_varint(data.len()));
    magic.extend_from_slice(data);
    let once = Sha256::digest(&magic);
    let twice = Sha256::digest(once);
    twice.into()
}

/// `keccak_format`: bare Keccak256(msg).
fn digest_keccak(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak256::new();
    k.update(data);
    k.finalize().into()
}

fn sign_digest(digest: &[u8; 32], privatekey: &str) -> Result<String, String> {
    let bytes = if privatekey.len() == 64 {
        hex::decode(privatekey).map_err(|e| format!("priv hex: {e}"))?
    } else {
        wif_to_private(privatekey)?.to_vec()
    };
    let sk = SigningKey::from_slice(&bytes).map_err(|e| format!("signingkey: {e}"))?;
    let (sig, recid) = sk.sign_prehash_recoverable(digest);
    let mut out = Vec::with_capacity(65);
    out.push(27 + recid.to_byte()); // uncompressed recid byte, matches sslcrypto
    out.extend_from_slice(&sig.to_bytes()); // r ‖ s, 64 bytes
    Ok(base64::engine::general_purpose::STANDARD.encode(out))
}

pub fn sign(data: &str, privatekey: &str) -> Result<String, String> {
    sign_digest(&digest_dbl(data.as_bytes()), privatekey)
}

pub fn sign_keccak(data: &str, privatekey: &str) -> Result<String, String> {
    sign_digest(&digest_keccak(data.as_bytes()), privatekey)
}

/// Whether a base64 compact signature uses the one canonical recovery header
/// emitted by this crate. Headers 31..=34 only toggle Bitcoin's legacy
/// compressed-public-key flag. Epix addresses always recover from the same
/// uncompressed SEC1 key, so accepting both forms creates an unauthenticated
/// alternate encoding of an otherwise identical signed record.
pub fn is_canonical_recoverable_signature(sig_b64: &str) -> bool {
    base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .is_ok_and(|raw| {
            raw.len() == 65
                && (27..=30).contains(&raw[0])
                && Signature::from_slice(&raw[1..])
                    .is_ok_and(|signature| signature.normalize_s() == signature)
        })
}

/// Convert personal_sign's 0x-prefixed r || s || v into Epix's compact
/// base64 signature. The caller must still verify the message and account.
pub fn normalize_wallet_signature(signature: &str) -> Result<String, String> {
    const INVALID: &str = "Invalid wallet message signature";
    let hex = signature.strip_prefix("0x").ok_or(INVALID)?;
    let mut raw = [0u8; 65];
    hex::decode_to_slice(hex, &mut raw).map_err(|_| INVALID)?;
    raw.rotate_right(1);
    raw[0] = match raw[0] {
        0 | 1 => raw[0] + 27,
        27 | 28 => raw[0],
        _ => return Err(INVALID.into()),
    };
    let signature = base64::engine::general_purpose::STANDARD.encode(raw);
    if !is_canonical_recoverable_signature(&signature) {
        return Err(INVALID.into());
    }
    Ok(signature)
}

fn recover_public(digest: &[u8; 32], sig_b64: &str) -> Result<VerifyingKey, String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .map_err(|e| format!("b64: {e}"))?;
    if raw.len() != 65 {
        return Err(format!("expected 65-byte recoverable sig, got {}", raw.len()));
    }
    let mut recid = raw[0].wrapping_sub(27);
    if recid >= 4 {
        recid -= 4; // strip the compressed-key flag
    }
    let recovery_id = RecoveryId::from_byte(recid).ok_or("bad recovery id")?;
    let signature =
        Signature::from_slice(&raw[1..65]).map_err(|e| format!("sig parse: {e}"))?;
    VerifyingKey::recover_from_prehash(digest, &signature, recovery_id)
        .map_err(|e| format!("recover: {e}"))
}

pub fn recover_compressed_keccak(data: &str, sig_b64: &str) -> Result<Vec<u8>, String> {
    let key = recover_public(&digest_keccak(data.as_bytes()), sig_b64)?;
    Ok(key.to_sec1_point(true).as_bytes().to_vec())
}

pub fn verify_keccak_pubkey(data: &str, compressed_secp: &[u8], sig_b64: &str) -> bool {
    recover_compressed_keccak(data, sig_b64).as_deref() == Ok(compressed_secp)
}

fn recover_address(digest: &[u8; 32], sig_b64: &str) -> Result<String, String> {
    let pubkey = recover_public(digest, sig_b64)?.to_sec1_point(false);
    public_key_to_address(pubkey.as_bytes())
}

pub fn get_sign_address_64(data: &str, sig_b64: &str) -> Result<String, String> {
    recover_address(&digest_dbl(data.as_bytes()), sig_b64)
}

pub fn get_sign_address_keccak(data: &str, sig_b64: &str) -> Result<String, String> {
    recover_address(&digest_keccak(data.as_bytes()), sig_b64)
}

/// Verify a `dbl`-format signature: does it recover to `address`?
pub fn verify(data: &str, address: &str, sig_b64: &str) -> bool {
    get_sign_address_64(data, sig_b64).map(|a| a == address).unwrap_or(false)
}

/// Verify a `keccak`-format signature against `address`.
pub fn verify_keccak(data: &str, address: &str, sig_b64: &str) -> bool {
    get_sign_address_keccak(data, sig_b64).map(|a| a == address).unwrap_or(false)
}

/// The text an identity key signs so the chain lets an xID owner link it
/// (EpixChain v0.7.6, `types.IdentityLinkStatement`). Every field is in the
/// form the chain stores: `name` and `tld` lowercase, `owner` the bech32
/// account that sends the link. Naming the chain and the owner keeps the
/// proof from being reused on another chain or by the name's next owner.
pub fn xid_link_statement(
    chain_id: &str,
    name: &str,
    tld: &str,
    owner: &str,
    identity: &str,
) -> String {
    format!(
        "EpixChain xID identity link\nchain: {chain_id}\nname: {name}.{tld}\nowner: {owner}\nidentity: {identity}"
    )
}

/// Sign the xID link statement with `privatekey`, which must be the key of
/// `identity`. Returns the base64 signature the chain's `linkIdentity` takes
/// (after base64 decoding): the same format as [`sign`].
pub fn sign_xid_link(
    chain_id: &str,
    name: &str,
    tld: &str,
    owner: &str,
    identity: &str,
    privatekey: &str,
) -> Result<String, String> {
    if privatekey_to_address(privatekey)? != identity {
        return Err("the private key is not the key of this identity".into());
    }
    sign(&xid_link_statement(chain_id, name, tld, owner, identity), privatekey)
}

/// True if `addr` is a well-formed `epix1…` bech32 address (20-byte payload).
pub fn is_valid_address(addr: &str) -> bool {
    address_to_hash160(addr).is_ok()
}

/// Decode an `epix1…` address to its 20-byte hash160 payload.
/// Requires the classic Bech32 checksum (not Bech32m).
pub fn address_to_hash160(addr: &str) -> Result<[u8; 20], String> {
    use bech32::primitives::decode::CheckedHrpstring;
    let checked =
        CheckedHrpstring::new::<bech32::Bech32>(addr).map_err(|e| format!("bech32: {e}"))?;
    if checked.hrp() != EPIX_HRP {
        return Err("not an epix bech32 address".into());
    }
    let bytes: Vec<u8> = checked.byte_iter().collect();
    bytes.try_into().map_err(|_| "address payload not 20 bytes".to_string())
}

/// Fresh 64-hex-char master seed (32 random bytes).
pub fn new_seed() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("os rng");
    hex::encode(b)
}

/// Fresh random private key, WIF-encoded (reduced into the curve order).
pub fn new_private_key() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("os rng");
    let fb: FieldBytes = scalar_from_be_reduced(&b).to_bytes();
    let mut p = [0u8; 32];
    p.copy_from_slice(&fb);
    private_to_wif(&p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_validation() {
        let addr = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        assert!(is_valid_address(addr));
        assert_eq!(address_to_hash160(addr).unwrap().len(), 20);
        assert!(!is_valid_address("epix1notavalidaddress"));
        assert!(!is_valid_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
        assert!(!is_valid_address(""));
    }

    #[test]
    fn keygen_roundtrips_to_valid_address() {
        let priv_wif = new_private_key();
        let addr = privatekey_to_address(&priv_wif).unwrap();
        assert!(is_valid_address(&addr), "generated addr invalid: {addr}");
        // A derived HD key from a fresh seed also yields a valid address.
        let seed = new_seed();
        assert_eq!(seed.len(), 64);
        let child = hd_privatekey(&seed, 0).unwrap();
        assert!(is_valid_address(&privatekey_to_address(&child).unwrap()));
    }

    /// The same key, statement and signature are asserted on the chain side
    /// (EpixChain x/xid/types/link_proof_test.go), so a change of either
    /// side's signing or statement format fails a test.
    #[test]
    fn xid_link_proof_matches_the_chain_vector() {
        let priv_hex = "11b913374fe145476b2798a4f6b88753c6228d8ea950f905723bcdbb343df0e7";
        let identity = "epix10n4u87k4fs8dwnd36ll5kwycr5lhwte8srtkj3";
        let owner = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        assert_eq!(privatekey_to_address(priv_hex).unwrap(), identity);
        assert_eq!(
            xid_link_statement("epix_1916-1", "alice", "epix", owner, identity),
            format!("EpixChain xID identity link\nchain: epix_1916-1\nname: alice.epix\nowner: {owner}\nidentity: {identity}")
        );
        let sig = sign_xid_link("epix_1916-1", "alice", "epix", owner, identity, priv_hex).unwrap();
        assert_eq!(
            sig,
            "HGlPZMMYIp50Hax6QM7Cac73ulb8wRdVjKPleavVHkRsUvwib898GFahjpqKgln1osTlwf/vqITVdIlihsngOrg="
        );
        // Another identity's address is refused before anything is signed.
        let other = privatekey_to_address(&new_private_key()).unwrap();
        assert!(sign_xid_link("epix_1916-1", "alice", "epix", owner, &other, priv_hex).is_err());
    }

    #[test]
    fn sign_verify_roundtrip() {
        let priv_hex = "11b913374fe145476b2798a4f6b88753c6228d8ea950f905723bcdbb343df0e7";
        let addr = privatekey_to_address(priv_hex).unwrap();
        let data = "hello epix";
        let sig = sign(data, priv_hex).unwrap();
        assert!(verify(data, &addr, &sig));
        assert!(!verify("tampered", &addr, &sig));
        let sigk = sign_keccak(data, priv_hex).unwrap();
        assert!(verify_keccak(data, &addr, &sigk));
        assert!(!verify_keccak(data, &addr, &sig)); // wrong hash format
    }

    #[test]
    fn compressed_header_variant_is_not_canonical() {
        let pk = new_seed();
        let sig = sign("canonical-header", &pk).unwrap();
        assert!(is_canonical_recoverable_signature(&sig));
        let mut raw = base64::engine::general_purpose::STANDARD
            .decode(&sig)
            .unwrap();
        raw[0] += 4;
        let alternate = base64::engine::general_purpose::STANDARD.encode(raw);
        assert!(!is_canonical_recoverable_signature(&alternate));
    }

    #[test]
    fn wallet_account_and_signature_match_ethers() {
        let account = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
        let address = "epix10e0525sfrf53yh2aljmm3sn9jq5njk7l3tzn82";
        assert_eq!(signer_address(account).unwrap(), address);
        assert_eq!(signer_address(&account.to_lowercase()).unwrap(), address);
        let sig = "0x11f2f6321a60c5e2d3be75b3c28fd15d6fe73c6edb496ea5a313bee71e50a2fb2e71c7718a7603dbc5a74266950da812ef218ad83734e0cd811afc2bba37c3a81c";
        let canonical = "HBHy9jIaYMXi0751s8KP0V1v5zxu20lupaMTvuceUKL7LnHHcYp2A9vFp0JmlQ2oEu8hitg3NODNgRr8K7o3w6g=";
        assert_eq!(normalize_wallet_signature(sig).unwrap(), canonical);
        let rs = &sig[..130];
        assert_eq!(normalize_wallet_signature(&format!("{rs}01")).unwrap(), canonical);
        assert_eq!(
            normalize_wallet_signature(&format!("{rs}00")).unwrap(),
            normalize_wallet_signature(&format!("{rs}1b")).unwrap(),
        );
        for v in ["02", "1a", "1d", "1f", "23", "ff", "gg", ""] {
            assert!(normalize_wallet_signature(&format!("{rs}{v}")).is_err());
        }
        assert!(normalize_wallet_signature(&sig[2..]).is_err());
        assert!(normalize_wallet_signature(canonical).is_err());
        assert!(normalize_wallet_signature(&format!("0x{}", "00".repeat(65))).is_err());
    }

    #[test]
    fn wallet_account_requires_nonzero_prefixed_hex() {
        assert!(signer_address(&"01".repeat(20)).is_err());
        for invalid in ["00".repeat(20), "zz".repeat(20), "01".repeat(19), "01".repeat(21)] {
            assert!(signer_address(&format!("0x{invalid}")).is_err());
        }
    }

    /// Record verification now requires the canonical
    /// encoding, which is safe only if every signer in the tree emits it.
    /// Both digest schemes go through `sign_digest`; check many random keys.
    #[test]
    fn signers_always_emit_canonical_signatures() {
        for i in 0..2000 {
            let private_key = if i % 2 == 0 { new_seed() } else { new_private_key() };
            let data = format!("record payload {i}");
            assert!(is_canonical_recoverable_signature(&sign(&data, &private_key).unwrap()));
            assert!(is_canonical_recoverable_signature(&sign_keccak(&data, &private_key).unwrap()));
        }
    }

    #[test]
    fn high_s_recovery_variant_is_valid_but_not_canonical() {
        let private_key = new_seed();
        let address = privatekey_to_address(&private_key).unwrap();
        let data = "canonical-low-s";
        let signature = sign(data, &private_key).unwrap();
        let mut raw = base64::engine::general_purpose::STANDARD
            .decode(signature)
            .unwrap();

        // secp256k1 signatures are malleable: (r, s, recid) and
        // (r, n-s, recid^1) recover the same key. Construct the latter.
        let order = hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
            .unwrap();
        let low_s = raw[33..65].to_vec();
        let mut high_s = [0u8; 32];
        let mut borrow = 0i16;
        for index in (0..32).rev() {
            let value = order[index] as i16 - low_s[index] as i16 - borrow;
            if value < 0 {
                high_s[index] = (value + 256) as u8;
                borrow = 1;
            } else {
                high_s[index] = value as u8;
                borrow = 0;
            }
        }
        assert_eq!(borrow, 0);
        raw[33..65].copy_from_slice(&high_s);
        raw[0] = 27 + ((raw[0] - 27) ^ 1);
        let alternate = base64::engine::general_purpose::STANDARD.encode(&raw);
        raw.rotate_left(1);
        assert!(normalize_wallet_signature(&format!("0x{}", hex::encode(raw))).is_err());

        assert!(verify(data, &address, &alternate));
        assert!(!is_canonical_recoverable_signature(&alternate));
    }
}
