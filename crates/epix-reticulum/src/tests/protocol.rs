use super::*;
use rand_core::OsRng;
use reticulum::destination::{DestinationName, SingleInputDestination, SingleOutputDestination};
use reticulum::identity::{Identity, PrivateIdentity};

fn descriptor(identity: &PrivateIdentity, version: &str) -> DestinationDesc {
    SingleInputDestination::new(identity.clone(), DestinationName::new("epix", version)).desc
}

#[test]
fn legacy_upgrade_requires_both_identity_keys_and_known_signed_protocol() {
    let owner = PrivateIdentity::new_from_rand(OsRng);
    let stranger = PrivateIdentity::new_from_rand(OsRng);
    let legacy = descriptor(&owner, "node");
    let reliable = descriptor(&owner, "node.v2");
    let wrong_owner = descriptor(&stranger, "node.v2");
    let wrong_version = descriptor(&owner, "node.v3");
    let mixed_key = Identity::new(
        owner.as_identity().public_key,
        stranger.as_identity().verifying_key,
    );
    let mixed =
        SingleOutputDestination::new(mixed_key, DestinationName::new("epix", "node.v2")).desc;
    let mixed_other_key = Identity::new(
        stranger.as_identity().public_key,
        owner.as_identity().verifying_key,
    );
    let mixed_other =
        SingleOutputDestination::new(mixed_other_key, DestinationName::new("epix", "node.v2")).desc;
    let mut known = HashMap::new();
    for candidate in [wrong_owner, wrong_version, mixed, mixed_other] {
        known.insert(candidate.address_hash, candidate);
    }
    assert_eq!(
        preferred_descriptor(legacy, known.values()).address_hash,
        legacy.address_hash
    );
    known.insert(reliable.address_hash, reliable);
    assert_eq!(
        preferred_descriptor(legacy, known.values()).address_hash,
        reliable.address_hash
    );
    known.clear();
    known.insert(legacy.address_hash, legacy);
    assert_eq!(
        preferred_descriptor(reliable, known.values()).address_hash,
        reliable.address_hash,
        "explicit v2 never falls back"
    );
    assert!(stream_protocol(&wrong_version.name).is_err());
}

#[test]
fn announcement_descriptor_cache_is_bounded_and_replaces_oldest() {
    let owner = PrivateIdentity::new_from_rand(OsRng);
    let mut desc = descriptor(&owner, "node.v2");
    let now = Instant::now();
    let mut known = HashMap::new();
    for index in 0..257u16 {
        let mut hash = [0; 16];
        hash[..2].copy_from_slice(&index.to_le_bytes());
        desc.address_hash = AddressHash::new(hash);
        remember_announce(
            &mut known,
            desc,
            now + Duration::from_millis(u64::from(index)),
        );
    }
    assert_eq!(known.len(), 256);
    assert!(!known.contains_key(&AddressHash::new([0; 16])));
    assert!(known.contains_key(&desc.address_hash));
}

fn discovery_transport() -> ReticulumTransport {
    let identity = PrivateIdentity::new_from_rand(OsRng);
    let inner = Arc::new(Mutex::new(RnsTransport::new(
        reticulum::transport::TransportConfig::new("candidate-test", &identity, false),
    )));
    ReticulumTransport::new(inner)
}

fn peer(desc: DestinationDesc) -> PeerAddr {
    PeerAddr::Rns(desc.address_hash.as_slice().try_into().unwrap())
}

#[tokio::test]
async fn departed_nodes_stop_being_automatic_candidates() {
    let identity = PrivateIdentity::new_from_rand(OsRng);
    let transport = discovery_transport();
    let desc = descriptor(&identity, "node.v2");
    remember_announce(
        &mut *transport.known.lock().await,
        desc,
        Instant::now() - Duration::from_secs(121),
    );
    assert!(transport.candidates().await.is_empty());
    remember_announce(&mut *transport.known.lock().await, desc, Instant::now());
    assert_eq!(transport.candidates().await.len(), 1);
}

#[tokio::test]
async fn candidates_upgrade_legacy_only_for_a_fresh_supported_descriptor() {
    let transport = discovery_transport();
    let owner = PrivateIdentity::new_from_rand(OsRng);
    let legacy = descriptor(&owner, "node");
    let reliable = descriptor(&owner, "node.v2");
    let now = Instant::now();
    let stale = now - Duration::from_secs(121);
    {
        let mut known = transport.known.lock().await;
        remember_announce(&mut known, legacy, stale);
        remember_announce(&mut known, reliable, stale);
        remember_announce(&mut known, descriptor(&owner, "node.v3"), now);
    }
    assert!(transport.candidates().await.is_empty());
    remember_announce(&mut *transport.known.lock().await, legacy, now);
    assert_eq!(transport.candidates().await, vec![peer(legacy)]);
    let dial = transport.await_desc(&legacy.address_hash).await.unwrap();
    assert_eq!(dial.address_hash, legacy.address_hash);
    remember_announce(&mut *transport.known.lock().await, reliable, now);
    assert_eq!(transport.candidates().await, vec![peer(reliable)]);
    let dial = transport.await_desc(&legacy.address_hash).await.unwrap();
    assert_eq!(dial.address_hash, reliable.address_hash);
}

#[tokio::test]
async fn legacy_peers_do_not_crowd_out_reliable_candidates() {
    let transport = discovery_transport();
    let owner = PrivateIdentity::new_from_rand(OsRng);
    let reliable = descriptor(&owner, "node.v2");
    let legacy = descriptor(&owner, "node");
    let now = Instant::now();
    {
        let mut known = transport.known.lock().await;
        remember_announce(&mut known, reliable, now);
        remember_announce(&mut known, legacy, now);
        for _ in 0..33 {
            let other = PrivateIdentity::new_from_rand(OsRng);
            remember_announce(&mut known, descriptor(&other, "node"), now);
        }
    }
    let candidates = transport.candidates().await;
    assert_eq!(candidates.len(), 32);
    assert_eq!(candidates[0], peer(reliable));
    assert!(!candidates.contains(&peer(legacy)));
    assert_eq!(transport.candidates().await, candidates);
}

/// RFC 7748 section 6.1 (X25519) and RFC 8032 section 7.1 test 2 (Ed25519).
/// Reticulum identities must keep producing these bytes, or peers on other
/// builds and on the Python stack stop understanding ours. This guards the
/// curve library under the vendored crate. See vendor/reticulum/EPIXNET_PATCH.md.
#[test]
fn identity_keys_match_the_rfc_known_answers() {
    fn unhex<const N: usize>(text: &str) -> [u8; N] {
        std::array::from_fn(|at| u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).unwrap())
    }
    const ALICE_SECRET: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    const ALICE_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    const BOB_SECRET: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    const SIGN_SECRET: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
    const SIGN_PUBLIC: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    const SIGNATURE: &str = concat!(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );

    let alice =
        PrivateIdentity::new_from_hex_string(&format!("{ALICE_SECRET}{SIGN_SECRET}")).unwrap();
    let bob = PrivateIdentity::new_from_hex_string(&format!("{BOB_SECRET}{SIGN_SECRET}")).unwrap();
    assert_eq!(alice.as_identity().public_key_bytes(), &unhex::<32>(ALICE_PUBLIC));
    assert_eq!(bob.as_identity().public_key_bytes(), &unhex::<32>(BOB_PUBLIC));
    assert_eq!(alice.as_identity().verifying_key_bytes(), &unhex::<32>(SIGN_PUBLIC));

    let shared = unhex::<32>(SHARED);
    assert_eq!(alice.exchange(&bob.as_identity().public_key).as_bytes(), &shared);
    assert_eq!(bob.exchange(&alice.as_identity().public_key).as_bytes(), &shared);

    let signature = alice.sign(&[0x72]);
    assert_eq!(signature.to_bytes(), unhex::<64>(SIGNATURE));
    let public = Identity::new_from_hex_string(&format!("{ALICE_PUBLIC}{SIGN_PUBLIC}")).unwrap();
    assert!(public.verify(&[0x72], &signature).is_ok());
    assert!(public.verify(&[0x73], &signature).is_err());
}
