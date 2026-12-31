//! The published key bundle, version 6, and the prekey generation behind it.
//!
//! A device publishes its permanent keys (`ik` and `dsa_pk`) and one
//! prekey generation, which is an X25519 prekey `spk` together with an
//! ML-KEM-1024 key `pqk`. A generation is made from fresh randomness, stored by
//! the node and deleted when it is no longer needed. Only the permanent
//! keys can be recovered from the device seed. The linked auth key and the
//! device's ML-DSA-65 key both sign the entire bundle.
//!
//! ```json
//! {"v":6,"xid":"...","ik":"...","spk":"...","pqk":"<1568 bytes, base64>",
//!  "pk_idx":7,"exp":2986,"inst":"<16 bytes, base64>","auth":"...","auth_sig":"...",
//!  "dsa_pk":"<1952 bytes, base64>","dsa_sig":"<3309 bytes, base64>"}
//! ```
//!
//! - `pk_idx` counts the generations of one device.
//! - `exp` is the last week in which a sender may start a thread with this
//!   bundle.
//! - `inst` is 16 random bytes that stay the same across generations and change
//!   only when the device lost its sessions.

pub mod recipient;

use crate::crypto::kdf;
use crate::{curve, pq};
use base64::Engine as _;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, Signer, SigningKey, Verifier,
    VerifyingKey,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The only bundle version this build reads or writes.
/// Version 6 requires both signatures. There is no classical-only fallback.
pub const BUNDLE_V: i64 = 6;

/// The exact field set of a signed bundle.
const FIELDS: &[&str] = &[
    "auth", "auth_sig", "dsa_pk", "dsa_sig", "exp", "ik", "inst", "pk_idx", "pqk", "spk", "v",
    "xid",
];

/// A sender refuses a bundle whose `exp` is more than this many weeks after
/// the week of the record that would carry the opener.
pub const MAX_EXP_AHEAD_WEEKS: i64 = 17;

const PREKEY_INFO: &str = "epix-channel/prekey/v2";
const AUTH_PREFIX: &str = "epix-channel/bundle-auth/v4";
const DSA_INFO: &str = "epix-channel/bundle-signing/ml-dsa-65/v1";
const INST_PREFIX: &[u8] = b"epix-channel/inst/v2";

pub(crate) fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn decode_exact(s: &str, out: &mut [u8]) -> Option<()> {
    if s.len() != base64::encoded_len(out.len(), true)? {
        return None;
    }
    let n = base64::engine::general_purpose::STANDARD
        .decode_slice(s, out)
        .ok()?;
    (n == out.len()).then_some(())
}

fn b64d<const N: usize>(s: &str) -> Option<[u8; N]> {
    let mut bytes = [0u8; N];
    decode_exact(s, &mut bytes)?;
    Some(bytes)
}

/// The permanent identity private key of a device.
pub fn ik_priv(seed: &[u8; 32]) -> [u8; 32] {
    crate::crypto::kdf32("epix-channel/ik/v1", &[], seed)
}

/// Independent of the linked signing key and of all prekey generations.
fn signing_key(seed: &[u8; 32]) -> SigningKey<MlDsa65> {
    let mut secret = Zeroizing::new(ml_dsa::Seed::default());
    kdf(DSA_INFO, &[], seed, secret.as_mut_slice());
    SigningKey::from_seed(&secret)
}

fn signing_public_key(key: &SigningKey<MlDsa65>) -> String {
    b64(&key.as_ref().encode())
}

fn read_signing_key(bundle: &Value) -> Option<EncodedVerifyingKey<MlDsa65>> {
    let mut pk = EncodedVerifyingKey::<MlDsa65>::default();
    decode_exact(bundle.get("dsa_pk")?.as_str()?, &mut pk)?;
    Some(pk)
}

/// The private half of one prekey generation.
#[derive(Clone, zeroize::ZeroizeOnDrop)]
pub struct PrekeySecret {
    /// The X25519 prekey.
    pub spk_priv: [u8; 32],
    /// The ML-KEM-1024 key seed `d | z`.
    pub pq_seed: [u8; pq::SEED_LEN],
}

impl PrekeySecret {
    /// Make a generation from 32 fresh random bytes. The device seed is mixed
    /// in only to hedge a weak random source: without `random` nothing can be
    /// computed again.
    pub fn generate(seed: &[u8; 32], random: &[u8; 32], pk_idx: u32) -> Self {
        let mut ikm = [0u8; 36];
        ikm[..32].copy_from_slice(random);
        ikm[32..].copy_from_slice(&pk_idx.to_le_bytes());
        let mut out = [0u8; 96];
        kdf(PREKEY_INFO, seed, &ikm, &mut out);
        let mut secret = PrekeySecret {
            spk_priv: [0u8; 32],
            pq_seed: [0u8; pq::SEED_LEN],
        };
        secret.spk_priv.copy_from_slice(&out[..32]);
        secret.pq_seed.copy_from_slice(&out[32..]);
        use zeroize::Zeroize;
        ikm.zeroize();
        out.zeroize();
        secret
    }

    /// The X25519 prekey to publish.
    pub fn spk(&self) -> [u8; 32] {
        curve::public_key(&self.spk_priv)
    }

    /// The ML-KEM-1024 key to publish.
    pub fn pqk(&self) -> [u8; pq::PK_LEN] {
        pq::PqSecret::from_seed(&self.pq_seed).public()
    }
}

/// The unsigned bundle of a device for one generation.
pub fn build_bundle(
    seed: &[u8; 32],
    xid: &str,
    prekey: &PrekeySecret,
    pk_idx: u32,
    exp: i64,
    inst: &[u8; 16],
) -> Value {
    json!({
        "v": BUNDLE_V,
        "xid": xid,
        "ik": b64(&curve::public_key(&ik_priv(seed))),
        "dsa_pk": signing_public_key(&signing_key(seed)),
        "spk": b64(&prekey.spk()),
        "pqk": b64(&prekey.pqk()),
        "pk_idx": pk_idx,
        "exp": exp,
        "inst": b64(inst),
    })
}

/// The payload both keys sign: a fixed prefix, then every field of
/// the bundle except the two signatures, rebuilt field by field in sorted order, so
/// that neither the order of the JSON nor an unknown field can change what was
/// signed.
pub fn bundle_auth_payload(bundle: &Value) -> Option<String> {
    if bundle.get("v")?.as_i64()? != BUNDLE_V {
        return None;
    }
    let payload = json!({
        "auth": bundle.get("auth")?.as_str()?,
        "dsa_pk": bundle.get("dsa_pk")?.as_str()?,
        "exp": bundle.get("exp")?.as_i64()?,
        "ik": bundle.get("ik")?.as_str()?,
        "inst": bundle.get("inst")?.as_str()?,
        "pk_idx": bundle.get("pk_idx")?.as_u64()?,
        "pqk": bundle.get("pqk")?.as_str()?,
        "spk": bundle.get("spk")?.as_str()?,
        "v": BUNDLE_V,
        "xid": bundle.get("xid")?.as_str()?,
    });
    Some(format!(
        "{AUTH_PREFIX}\n{}",
        serde_json::to_string(&payload).ok()?
    ))
}

/// Stage the two signatures together. The ML-DSA signer is deterministic so
/// republishing an unchanged generation yields the same file.
pub(crate) fn sign_bundle(
    seed: &[u8; 32],
    bundle: &mut Value,
    auth_privatekey: &str,
) -> Option<()> {
    let key = signing_key(seed);
    if bundle.get("dsa_pk")?.as_str()? != signing_public_key(&key)
        || bundle.get("ik")?.as_str()? != b64(&curve::public_key(&ik_priv(seed)))
        || !bundle
            .as_object()?
            .keys()
            .all(|field| FIELDS.contains(&field.as_str()))
    {
        return None;
    }
    let mut candidate = bundle.clone();
    let auth = epix_crypt::privatekey_to_address(auth_privatekey).ok()?;
    candidate["auth"] = json!(auth);
    let payload = bundle_auth_payload(&candidate)?;
    let classical = epix_crypt::sign_keccak(&payload, auth_privatekey).ok()?;
    let dsa = key.try_sign(payload.as_bytes()).ok()?;
    candidate["auth_sig"] = json!(classical);
    candidate["dsa_sig"] = json!(b64(&dsa.encode()));
    *bundle = candidate;
    Some(())
}

/// SHA-256 of the signed payload. It names the bundle, and so the generation,
/// in the handshake: a first contact opens only under the bundle it was sealed
/// to.
pub fn bundle_hash(bundle: &Value) -> Option<[u8; 32]> {
    Some(Sha256::digest(bundle_auth_payload(bundle)?.as_bytes()).into())
}

/// What a sender reads from a peer's bundle.
#[derive(Clone)]
pub struct BundleKeys {
    pub ik: [u8; 32],
    /// SHA-256 of the device's ML-DSA verification key.
    pub signing_key_hash: [u8; 32],
    pub spk: [u8; 32],
    pub pqk: Box<[u8; pq::PK_LEN]>,
    pub pk_idx: u32,
    pub exp: i64,
    pub inst: [u8; 16],
    /// [`bundle_hash`] of the bundle.
    pub hash: [u8; 32],
}

/// Read the keys of a version 6 bundle. `None` when a field is missing or
/// malformed, when `ik` or `spk` is a point of small order (every exchange
/// with such a key gives a public constant), or when `pqk` is not a valid
/// ML-KEM-1024 key. Both signatures are checked by [`verify_bundle`].
pub fn bundle_keys(bundle: &Value) -> Option<BundleKeys> {
    read_keys(
        bundle,
        &read_signing_key(bundle)?,
        &bundle_auth_payload(bundle)?,
    )
}

fn read_keys(
    bundle: &Value,
    signing_key: &EncodedVerifyingKey<MlDsa65>,
    payload: &str,
) -> Option<BundleKeys> {
    let field = |name: &str| bundle.get(name).and_then(Value::as_str);
    let ik: [u8; 32] = b64d(field("ik")?)?;
    let spk: [u8; 32] = b64d(field("spk")?)?;
    if !curve::is_contributory(&ik) || !curve::is_contributory(&spk) {
        return None;
    }
    let pqk: Box<[u8; pq::PK_LEN]> = Box::new(b64d(field("pqk")?)?);
    if !pq::pk_valid(&pqk) {
        return None;
    }
    let pk_idx = u32::try_from(bundle.get("pk_idx")?.as_u64()?).ok()?;
    let exp = bundle.get("exp")?.as_i64()?;
    let inst: [u8; 16] = b64d(field("inst")?)?;
    Some(BundleKeys {
        ik,
        signing_key_hash: Sha256::digest(signing_key).into(),
        spk,
        pqk,
        pk_idx,
        exp,
        inst,
        hash: Sha256::digest(payload.as_bytes()).into(),
    })
}

/// Validate a signed version 6 bundle: exactly the twelve fields, usable keys,
/// and both signatures over [`bundle_auth_payload`]. The
/// loader separately binds the signed xID and auth address to the directory
/// entry the bundle came from.
pub fn verify_bundle(bundle: &Value) -> bool {
    verified_keys(bundle).is_some()
}

/// Authenticate the exact payload before using a peer's keys for a new session.
pub(crate) fn verified_keys(bundle: &Value) -> Option<BundleKeys> {
    let object = bundle.as_object()?;
    if object.len() != FIELDS.len() || !FIELDS.iter().all(|field| object.contains_key(*field)) {
        return None;
    }
    let auth = bundle.get("auth")?.as_str()?;
    let auth_sig = bundle.get("auth_sig")?.as_str()?;
    if !epix_crypt::is_canonical_recoverable_signature(auth_sig) {
        return None;
    }
    let pk = read_signing_key(bundle)?;
    let mut sig = EncodedSignature::<MlDsa65>::default();
    decode_exact(bundle.get("dsa_sig")?.as_str()?, &mut sig)?;
    let payload = bundle_auth_payload(bundle)?;
    let keys = read_keys(bundle, &pk, &payload)?;
    if !epix_crypt::verify_keccak(&payload, auth, auth_sig) {
        return None;
    }
    let signature = Signature::<MlDsa65>::decode(&sig)?;
    VerifyingKey::<MlDsa65>::decode(&pk)
        .verify(payload.as_bytes(), &signature)
        .ok()?;
    Some(keys)
}

/// Whether a sender may start a thread with a bundle of expiry `exp` in a
/// record stamped with `record_week`: not after `exp`, and not with an `exp`
/// further ahead than a device ever publishes.
pub fn may_open_in_week(exp: i64, record_week: i64) -> bool {
    exp.checked_sub(record_week)
        .is_some_and(|ahead| (0..=MAX_EXP_AHEAD_WEEKS).contains(&ahead))
}

/// The 8-byte incarnation tag of a device: a hash of its `inst`. A first
/// contact carries the sender's tag, and a session remembers the peer's.
pub fn incarnation_tag(inst: &[u8; 16]) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(INST_PREFIX);
    hasher.update(inst);
    let digest = hasher.finalize();
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&digest[..8]);
    tag
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn rand32() -> [u8; 32] {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).unwrap();
        b
    }

    /// A signed bundle for `seed`, with the prekey that belongs to it.
    pub(crate) fn signed_bundle(
        seed: &[u8; 32],
        xid: &str,
        pk_idx: u32,
        exp: i64,
        inst: &[u8; 16],
    ) -> (Value, PrekeySecret) {
        let prekey = PrekeySecret::generate(seed, &rand32(), pk_idx);
        let mut bundle = build_bundle(seed, xid, &prekey, pk_idx, exp, inst);
        sign_bundle(seed, &mut bundle, &epix_crypt::new_seed()).unwrap();
        (bundle, prekey)
    }

    #[test]
    fn a_signed_bundle_verifies_and_gives_its_keys() {
        let seed = rand32();
        let inst = [7u8; 16];
        let (bundle, prekey) = signed_bundle(&seed, "bob.epix", 3, 2990, &inst);
        assert!(verify_bundle(&bundle));
        assert_eq!(bundle.as_object().unwrap().len(), 12);
        assert_eq!(bundle["v"], 6);
        assert!(bundle_auth_payload(&bundle)
            .unwrap()
            .starts_with("epix-channel/bundle-auth/v4\n"));
        let keys = bundle_keys(&bundle).unwrap();
        assert_eq!(keys.ik, curve::public_key(&ik_priv(&seed)));
        assert_eq!(keys.spk, prekey.spk());
        assert_eq!(*keys.pqk, prekey.pqk());
        assert_eq!((keys.pk_idx, keys.exp, keys.inst), (3, 2990, inst));
        assert_eq!(Some(keys.hash), bundle_hash(&bundle));
        let pk = b64d::<1952>(bundle["dsa_pk"].as_str().unwrap()).unwrap();
        let fingerprint: [u8; 32] = Sha256::digest(pk).into();
        assert_eq!(keys.signing_key_hash, fingerprint);
        assert!(b64d::<3309>(bundle["dsa_sig"].as_str().unwrap()).is_some());
    }

    #[test]
    fn a_signed_v5_bundle_cannot_be_relabelled_or_used_for_v6() {
        let seed = rand32();
        let key = epix_crypt::new_seed();
        let mut current = signed_bundle(&seed, "bob.epix", 2, 2990, &[7; 16]).0;
        sign_bundle(&seed, &mut current, &key).unwrap();
        let mut bundle = current.clone();
        for field in ["auth_sig", "dsa_pk", "dsa_sig"] {
            bundle.as_object_mut().unwrap().remove(field);
        }
        bundle["v"] = json!(5);
        bundle.as_object_mut().unwrap().sort_keys();
        let payload = format!("epix-channel/bundle-auth/v3\n{bundle}");
        let signature = epix_crypt::sign_keccak(&payload, &key).unwrap();
        assert!(epix_crypt::verify_keccak(
            &payload,
            bundle["auth"].as_str().unwrap(),
            &signature
        ));
        bundle["auth_sig"] = json!(signature);
        assert!(bundle_auth_payload(&bundle).is_none());
        assert!(bundle_hash(&bundle).is_none());
        assert!(bundle_keys(&bundle).is_none());
        assert!(!verify_bundle(&bundle));

        bundle["v"] = json!(6);
        assert!(!verify_bundle(&bundle));
        bundle["dsa_sig"] = current["dsa_sig"].clone();
        bundle["dsa_pk"] = current["dsa_pk"].clone();
        assert!(!verify_bundle(&bundle));

        // Even a signature over all v6 fields in the retired domain must fail.
        let payload = bundle_auth_payload(&current).unwrap().replacen(
            AUTH_PREFIX,
            "epix-channel/bundle-auth/v3",
            1,
        );
        current["auth_sig"] = json!(epix_crypt::sign_keccak(&payload, &key).unwrap());
        assert!(!verify_bundle(&current));
    }

    #[test]
    fn each_signature_must_cover_the_same_generation() {
        let seed = rand32();
        let auth = epix_crypt::new_seed();
        let signed = |idx, inst| {
            let secret = PrekeySecret::generate(&seed, &rand32(), idx);
            let mut b = build_bundle(&seed, "bob.epix", &secret, idx, 2990, &inst);
            sign_bundle(&seed, &mut b, &auth).unwrap();
            assert!(verify_bundle(&b));
            b
        };
        let first = signed(1, [1; 16]);
        let next = signed(2, [2; 16]);
        assert_eq!(first["dsa_pk"], next["dsa_pk"]);
        assert_ne!(first["pqk"], next["pqk"]);
        for field in ["auth_sig", "dsa_sig"] {
            let mut mixed = next.clone();
            mixed[field] = first[field].clone();
            assert!(!verify_bundle(&mixed), "{field}");
        }
        let mut repeated = next.clone();
        sign_bundle(&seed, &mut repeated, &auth).unwrap();
        assert_eq!(repeated, next);
    }

    #[test]
    fn signing_is_atomic_and_requires_the_matching_device() {
        let seed = rand32();
        let (original, _) = signed_bundle(&seed, "bob.epix", 2, 2990, &[7; 16]);
        let mut b = original.clone();
        assert!(sign_bundle(&seed, &mut b, "invalid").is_none());
        assert_eq!(b, original);
        assert!(sign_bundle(&rand32(), &mut b, &epix_crypt::new_seed()).is_none());
        assert_eq!(b, original);
        assert!(sign_bundle(&seed, &mut Value::Null, &epix_crypt::new_seed()).is_none());
    }

    #[test]
    fn a_generation_cannot_be_made_again_without_its_randomness() {
        let seed = rand32();
        let random = rand32();
        let a = PrekeySecret::generate(&seed, &random, 1);
        assert_eq!(
            a.spk_priv,
            PrekeySecret::generate(&seed, &random, 1).spk_priv
        );
        // Another draw, another index or another seed: another generation.
        for other in [
            PrekeySecret::generate(&seed, &rand32(), 1),
            PrekeySecret::generate(&seed, &random, 2),
            PrekeySecret::generate(&rand32(), &random, 1),
        ] {
            assert_ne!(a.spk_priv, other.spk_priv);
            assert_ne!(a.pq_seed, other.pq_seed);
        }
    }

    #[test]
    fn every_signed_field_is_covered_by_the_signature() {
        let (bundle, _) = signed_bundle(&rand32(), "bob.epix", 3, 2990, &[7u8; 16]);
        let (other, _) = signed_bundle(&rand32(), "eve.epix", 4, 2991, &[8u8; 16]);
        for field in [
            "xid", "ik", "spk", "pqk", "pk_idx", "exp", "inst", "auth", "dsa_pk",
        ] {
            let mut changed = bundle.clone();
            changed[field] = other[field].clone();
            assert!(!verify_bundle(&changed), "{field}");
            assert_ne!(bundle_hash(&changed), bundle_hash(&bundle), "{field}");
        }
    }

    #[test]
    fn a_bundle_with_a_missing_extra_or_unusable_field_is_refused() {
        let seed = rand32();
        let dsa_key = signing_key(&seed);
        let (bundle, _) = signed_bundle(&seed, "bob.epix", 3, 2990, &[7u8; 16]);
        // Re-sign after a change, so that only the rule under test can fail.
        let resign = |mut b: Value| {
            let key = epix_crypt::new_seed();
            b["auth"] = json!(epix_crypt::privatekey_to_address(&key).unwrap());
            if let Some(payload) = bundle_auth_payload(&b) {
                b["auth_sig"] = json!(epix_crypt::sign_keccak(&payload, &key).unwrap());
                b["dsa_sig"] = json!(b64(&dsa_key.try_sign(payload.as_bytes()).unwrap().encode()));
            }
            b
        };
        assert!(verify_bundle(&resign(bundle.clone())));

        let mut extra = bundle.clone();
        extra["note"] = json!("x");
        assert!(!verify_bundle(&resign(extra)));

        for field in FIELDS {
            let mut missing = bundle.clone();
            missing.as_object_mut().unwrap().remove(*field);
            assert!(!verify_bundle(&missing), "{field}");
        }

        let mut old = bundle.clone();
        old["v"] = json!(3);
        assert!(!verify_bundle(&resign(old)));

        // A small-order identity key or prekey.
        for field in ["ik", "spk"] {
            let mut weak = bundle.clone();
            weak[field] = json!(b64(&[0u8; 32]));
            assert!(!verify_bundle(&resign(weak)), "{field}");
        }

        // An ML-KEM key with a coefficient that is not below 3329.
        let mut raw: Vec<u8> = base64::engine::general_purpose::STANDARD
            .decode(bundle["pqk"].as_str().unwrap())
            .unwrap();
        raw[0] = 0xFF;
        raw[1] |= 0x0F;
        let mut bad_pqk = bundle.clone();
        bad_pqk["pqk"] = json!(b64(&raw));
        assert!(!verify_bundle(&resign(bad_pqk)));

        // A key or an inst of the wrong length.
        let mut short = bundle.clone();
        short["inst"] = json!(b64(&[1u8; 15]));
        assert!(!verify_bundle(&resign(short)));
        let mut short = bundle.clone();
        short["pqk"] = json!(b64(&[1u8; 1567]));
        assert!(!verify_bundle(&resign(short)));

        // A signature by a key other than `auth`.
        let mut forged = bundle.clone();
        forged["auth"] = json!(epix_crypt::privatekey_to_address(&epix_crypt::new_seed()).unwrap());
        assert!(!verify_bundle(&forged));
    }

    #[test]
    fn malformed_dsa_encodings_are_refused() {
        let (bundle, _) = signed_bundle(&rand32(), "bob.epix", 3, 2990, &[7; 16]);
        for field in ["dsa_pk", "dsa_sig"] {
            let mut changed = bundle.clone();
            let original = changed[field].as_str().unwrap().to_owned();
            for invalid in [
                original[1..].to_string(),
                format!("{original}="),
                "!".repeat(original.len()),
            ] {
                changed[field] = json!(invalid);
                assert!(!verify_bundle(&changed), "{field}");
            }
        }
        let mut bad = bundle.clone();
        bad["dsa_sig"] = json!(b64(&[255u8; 3309]));
        assert!(!verify_bundle(&bad));
        // Noncanonical padding bits in the last base64 quartet.
        let mut pk = b64(&[0u8; 1952]);
        pk.replace_range(pk.len() - 2..pk.len() - 1, "B");
        bad["dsa_pk"] = json!(pk);
        assert!(bundle_keys(&bad).is_none());
    }

    #[test]
    fn a_thread_opens_only_inside_the_weeks_a_bundle_allows() {
        assert!(may_open_in_week(3000, 3000));
        assert!(may_open_in_week(3000, 2983));
        assert!(!may_open_in_week(3000, 3001), "after exp");
        assert!(!may_open_in_week(i64::MAX, -1));
        assert!(!may_open_in_week(i64::MIN, 1));
        assert!(
            !may_open_in_week(3000, 2982),
            "exp more than 17 weeks ahead"
        );
    }

    #[test]
    fn the_incarnation_tag_follows_inst() {
        assert_eq!(incarnation_tag(&[1u8; 16]), incarnation_tag(&[1u8; 16]));
        assert_ne!(incarnation_tag(&[1u8; 16]), incarnation_tag(&[2u8; 16]));
    }
}
