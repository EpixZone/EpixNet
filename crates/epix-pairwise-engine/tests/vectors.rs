//! Frozen known-answer vectors: a regression lock on the primitives and on
//! the derivations that are public functions. A change to a primitive, to a
//! domain-separation label or to a derivation formula changes them and fails
//! here on purpose. The handshake as a whole is pinned by the digest of a
//! first contact made with fixed randomness, in `src/session.rs`.

use epix_pairwise_engine::bundle::{self, PrekeySecret};
use epix_pairwise_engine::{crypto, curve};

const KDF_KAT: &str = "2c27864d5c97576d648101cd57fb39880156de46e0f189768fa71dd19dc8683f";
const MAC_KAT: &str = "21bbc9a314d4aaecde6711d51bdda95e5f04eb117f43e59777d3c11e539f5203";
// The identity key derivation is the one released nodes use: an identity keeps
// its key across the upgrade.
const IK_A_PRIV: &str = "3294f5ebba45946bf7f5dae14b86b21e3b2805a4971e68b9a7caf98bc750ae1e";
const IK_A_PUB: &str = "109e614bb2a8dbf604ce13504b7dfef24d201e7dd166966dd1e2330512414639";
const IK_B_PUB: &str = "08f8207dcb10ec89541293ea0af588c40e7569a090b7ffb0da45c84fd5d76717";
const TAG: &str = "443b8c114d23b314a1e171ef56891b6f4cba1ae5efbf8dc62ea4a0c8b8516318";
const HK: &str = "af6889c4cb14f23e0bb5bb54887250e6b9862e023abec846cfbbaa9412f6a865";
const NEXT_TCK: &str = "8e2a9e5c9b40eff739ff677473ccdc4c35892a2c36f1259395fbfd11f0d66c0d";
const MK: &str = "57c022b2dc9141e2cc4962c09115683cefac9120b7368aee1477e057fbaf5e94";
const CK_NEXT: &str = "f825f92c80e12abbaee8eebfae2e1772fe07e4751fe89fc36b2d3136e4239bc3";
const PREKEY_SPK_PRIV: &str = "af4d602b38a401ee0d8eac6a2f36958cf4c09a54d7a131d025d04f7c1ad76ba2";
const PREKEY_PQ_SEED: &str = "6297c0eb534632ad30cc723fc0415bf0a25c459266b7f2ff99033dba4aa9743b\
                              aa97f5a78a8d423ce0c4996340e150e05eccf2afe1664a517302d7e78d718441";
const INCARNATION: &str = "d1b8a51f8f862b50";
const DSA_PK_HASH: &str = "c3d74735fce6b68b01b7e7e1ce2096c708bed1171e0bb4d6f6a2be78e991b3d3";
const BUNDLE_HASH: &str = "8486e272e2d0c83aff9d4f01a88930762a8c1cb942f1f7aeee4eedd1d33926c2";
const DSA_SIG_HASH: &str = "edfb17ef480cda31106915e3be6bd6cc0f8f42f5d909c715168e93811934688b";

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

#[test]
fn frozen_vectors_match() {
    let seed_a = [1u8; 32];
    let seed_b = [2u8; 32];

    // Primitives: HKDF-SHA256 and HMAC-SHA256.
    assert_eq!(
        h(&crypto::kdf32("epix-channel/test/v1", b"salt", b"ikm")),
        KDF_KAT
    );
    assert_eq!(h(&crypto::mac(&[7u8; 32], b"data")), MAC_KAT);

    // The identity key.
    let ik_a = bundle::ik_priv(&seed_a);
    assert_eq!(h(&ik_a), IK_A_PRIV);
    assert_eq!(h(&curve::public_key(&ik_a)), IK_A_PUB);
    assert_eq!(h(&curve::public_key(&bundle::ik_priv(&seed_b))), IK_B_PUB);

    // The tag chain: tag, header key and next chain key are MAC(tck, label).
    let tck = [5u8; 32];
    assert_eq!(h(&crypto::mac(&tck, b"tag")), TAG);
    assert_eq!(h(&crypto::mac(&tck, b"hdr")), HK);
    assert_eq!(h(&crypto::mac(&tck, b"chain")), NEXT_TCK);

    // The chain KDF: mk = MAC(ck, 0x01), ck' = MAC(ck, 0x02).
    let ck = [6u8; 32];
    assert_eq!(h(&crypto::mac(&ck, &[1u8])), MK);
    assert_eq!(h(&crypto::mac(&ck, &[2u8])), CK_NEXT);

    // A prekey generation:
    // HKDF(salt=seed, ikm=random | pk_idx, info="epix-channel/prekey/v2", 96).
    let prekey = PrekeySecret::generate(&seed_b, &[3u8; 32], 7);
    assert_eq!(h(&prekey.spk_priv), PREKEY_SPK_PRIV);
    assert_eq!(h(&prekey.pq_seed), PREKEY_PQ_SEED);

    // The incarnation tag: SHA-256("epix-channel/inst/v2" | inst)[0..8].
    assert_eq!(h(&bundle::incarnation_tag(&[4u8; 16])), INCARNATION);
}

#[test]
fn frozen_device_signature() {
    use base64::Engine as _;
    use epix_envelope::{Engine, IdentitySecret};
    use epix_pairwise_engine::PairwiseEngine;
    use sha2::{Digest, Sha256};

    let engine = PairwiseEngine;
    let id = IdentitySecret::new([2; 32]);
    let generation = engine.new_prekey(&id, &[3; 32], 7);
    let mut bundle = engine.build_bundle(&id, "bob.epix", &generation, 7, 2990, &[4; 16]);
    engine.sign_bundle(&id, &mut bundle, &hex::encode([5; 32])).unwrap();
    assert!(engine.verify_bundle(&bundle));
    let info = engine.bundle_info(&bundle).unwrap();
    // The deterministic ML-DSA-65 signature was also verified with OpenSSL
    // 3.6.5 using a separate serialization of the ten signed fields.
    let signature = base64::engine::general_purpose::STANDARD
        .decode(bundle["dsa_sig"].as_str().unwrap())
        .unwrap();
    assert_eq!(h(&info.hash), BUNDLE_HASH);
    assert_eq!(h(&info.signing_key_hash), DSA_PK_HASH);
    assert_eq!(h(&Sha256::digest(&signature)), DSA_SIG_HASH);
}
