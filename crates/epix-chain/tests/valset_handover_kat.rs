//! Real-chain vectors for following the validator set from signed vote
//! extensions ([`epix_chain::valset_attest`]).
//!
//! `data/valset_handover_devnet.json` was captured from a local devnet running
//! the chain binary that signs `next_validators_hash`: every validator set
//! change of that run (stake added twice, a second validator joining, that
//! validator leaving) plus one hop without a change. Each hop holds block
//! `signed_height + 1`'s tx[0], the set of `signed_height` and the set of
//! `signed_height + 1`, exactly as the CometBFT RPC served them.
//!
//! `data/valset_mainnet_6875689.json` is the mainnet validator set (21
//! validators) with the `validators_hash` of its block header.

use std::collections::HashMap;

use epix_chain::beacon_attest::parse_extended_commit;
use epix_chain::valset_attest::{
    check_next_set, validator_set_hash, verify_next_set_attestation, NextSetAttestation, NextSetError,
    SetMember,
};
use epix_chain::{PinnedSet, PinnedValidator, DEFAULT_MIN_POWER_BPS};
use serde_json::Value;

const WS: i64 = 14 * 24 * 3600;

fn members(set: &Value) -> Vec<SetMember> {
    set.as_array()
        .unwrap()
        .iter()
        .map(|m| SetMember {
            pubkey: hex::decode(m["pubkey"].as_str().unwrap()).unwrap().try_into().unwrap(),
            voting_power: m["power"].as_u64().unwrap(),
        })
        .collect()
}

fn pinned(set: &[SetMember], chain_id: &str, at_unix: i64, at_height: u64) -> PinnedSet {
    let validators: HashMap<String, PinnedValidator> = set
        .iter()
        .map(|m| {
            (hex::encode(m.pubkey), PinnedValidator { pubkey: m.pubkey, voting_power: m.voting_power })
        })
        .collect();
    PinnedSet::new(validators, chain_id, at_unix, at_height).unwrap()
}

fn hash_hex(set: &[SetMember]) -> String {
    hex::encode_upper(validator_set_hash(set).unwrap())
}

#[test]
fn the_set_hash_is_cometbfts_for_the_mainnet_validator_set() {
    let doc: Value = serde_json::from_str(include_str!("data/valset_mainnet_6875689.json")).unwrap();
    let set = members(&doc["set"]);
    assert_eq!(set.len(), 21);
    assert_eq!(hash_hex(&set), doc["validators_hash"].as_str().unwrap());
    // The order an endpoint serves the set in does not matter.
    let mut reversed = set.clone();
    reversed.reverse();
    assert_eq!(hash_hex(&reversed), doc["validators_hash"].as_str().unwrap());
}

#[test]
fn a_node_follows_every_devnet_set_change_from_signed_extensions() {
    let doc: Value = serde_json::from_str(include_str!("data/valset_handover_devnet.json")).unwrap();
    let chain_id = doc["chain_id"].as_str().unwrap();
    let hops = doc["hops"].as_array().unwrap();
    assert_eq!(hops.len(), 5);

    // The node starts out trusting the set of the first hop's height.
    let first = &hops[0];
    let mut trusted = pinned(
        &members(&first["set"]),
        chain_id,
        first["block_time_unix"].as_i64().unwrap(),
        first["signed_height"].as_u64().unwrap(),
    );
    let mut sizes = Vec::new();
    for hop in hops {
        let signed_height = hop["signed_height"].as_u64().unwrap();
        let now = hop["block_time_unix"].as_i64().unwrap() + 5;
        let commit = parse_extended_commit(&hex::decode(hop["tx0"].as_str().unwrap()).unwrap()).unwrap();
        // The trusted set is the set that signed at this height.
        assert_eq!(hash_hex(&members(&hop["set"])), hop["validators_hash"].as_str().unwrap());

        let attested =
            match verify_next_set_attestation(&commit, signed_height, &trusted, now, WS, 60, DEFAULT_MIN_POWER_BPS)
                .unwrap()
            {
                NextSetAttestation::Attested(a) => a,
                other => panic!("hop {signed_height}: {other:?}"),
            };
        assert_eq!(
            hex::encode_upper(attested.next_validators_hash),
            hop["next_validators_hash"].as_str().unwrap(),
            "hop {signed_height}: the signed hash is the header's"
        );

        let next = members(&hop["next_set"]);
        check_next_set(&attested, &next).unwrap();
        // An endpoint that shifts one unit of power, or adds itself, is caught.
        let mut shifted = next.clone();
        shifted[0].voting_power += 1;
        assert_eq!(check_next_set(&attested, &shifted), Err(NextSetError::SetMismatch));
        let mut padded = next.clone();
        padded.push(SetMember { pubkey: [9u8; 32], voting_power: 1 });
        assert_eq!(check_next_set(&attested, &padded), Err(NextSetError::SetMismatch));

        sizes.push(next.len());
        trusted = pinned(&next, chain_id, attested.signed_block_time, signed_height + 1);
    }
    // Stake added, stake added, a validator joins, it leaves, no change.
    assert_eq!(sizes, [1, 1, 2, 1, 1]);
}

#[test]
fn devnet_extensions_prove_nothing_to_a_node_that_trusts_other_keys() {
    let doc: Value = serde_json::from_str(include_str!("data/valset_handover_devnet.json")).unwrap();
    let chain_id = doc["chain_id"].as_str().unwrap();
    let hop = &doc["hops"][2];
    let signed_height = hop["signed_height"].as_u64().unwrap();
    let now = hop["block_time_unix"].as_i64().unwrap() + 5;
    let commit = parse_extended_commit(&hex::decode(hop["tx0"].as_str().unwrap()).unwrap()).unwrap();
    let real = members(&hop["set"]);

    // Other keys with the same power.
    let strangers: Vec<SetMember> =
        real.iter().map(|m| SetMember { pubkey: [7u8; 32], voting_power: m.voting_power }).collect();
    let trusted = pinned(&strangers, chain_id, now - 5, signed_height);
    assert!(matches!(
        verify_next_set_attestation(&commit, signed_height, &trusted, now, WS, 60, DEFAULT_MIN_POWER_BPS),
        Err(NextSetError::InsufficientPower { got: 0, .. })
    ));

    // The right keys, but the extensions are offered for another height or chain.
    let trusted = pinned(&real, chain_id, now - 5, signed_height);
    assert!(matches!(
        verify_next_set_attestation(&commit, signed_height + 1, &trusted, now, WS, 60, DEFAULT_MIN_POWER_BPS),
        Err(NextSetError::InsufficientPower { got: 0, .. })
    ));
    let other_chain = pinned(&real, "epix_1916-1", now - 5, signed_height);
    assert!(matches!(
        verify_next_set_attestation(&commit, signed_height, &other_chain, now, WS, 60, DEFAULT_MIN_POWER_BPS),
        Err(NextSetError::InsufficientPower { got: 0, .. })
    ));
}
