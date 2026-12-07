//! Prove a VRF beacon from the vote extensions a block carries.
//!
//! Since the chain upgrade that added `vrf_beacon`/`vrf_beacon_height` to
//! `AttestationVoteExtension`, every validator's vote extension at height
//! `h + 1` carries the beacon the chain produced at height `h`. CometBFT signs
//! each extension with the validator's consensus key, and the proposer of block
//! `h + 2` injects all of them as tx[0] (`abci.ExtendedCommitInfo`).
//!
//! So a node can prove beacon `h` without trusting any endpoint: fetch block
//! `h + 2`, decode tx[0], verify each extension signature against the pinned
//! consensus validator set (the same set and the same supermajority rule
//! [`crate::finality`] uses for the xID digest), and require more than 2/3 of
//! the pinned voting power to have signed one beacon value for height `h`.
//! The endpoint that served the block cannot forge or alter a signed
//! extension; the signed bytes bind the height, the round and the chain id.
//!
//! A height the chain attested before the upgrade has signed extensions without
//! a beacon. When more than 2/3 of the pinned power signed extensions without
//! one, the result is [`BeaconAttestation::NotCarried`]: the caller may still
//! serve the endpoint's value, marked unverified. An endpoint cannot fake that
//! case after the upgrade, because it would need 2/3 of the power to have
//! signed beacon-less extensions at that height.

use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::finality::{canonical_vote_ext_bytes, PinnedSet};

/// One vote of an `abci.ExtendedCommitInfo`.
#[derive(Clone, Debug, Default)]
pub struct ExtendedVote {
    /// The validator's 20-byte consensus address.
    pub validator_address: Vec<u8>,
    pub vote_extension: Vec<u8>,
    pub extension_signature: Vec<u8>,
}

/// The `abci.ExtendedCommitInfo` a proposer injects as tx[0].
#[derive(Clone, Debug, Default)]
pub struct ExtendedCommit {
    pub round: i64,
    pub votes: Vec<ExtendedVote>,
}

/// A beacon proven by the validators' signed vote extensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedBeacon {
    pub height: u64,
    pub beacon: String,
    /// The signed block time of the height the extensions were made at
    /// (`height + 1`), unix seconds.
    pub signed_block_time: i64,
    pub signed_power: u64,
    pub total_power: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BeaconAttestation {
    Attested(AttestedBeacon),
    /// More than 2/3 of the pinned power signed extensions without a beacon:
    /// the chain did not attest beacons at this height (before the upgrade).
    NotCarried { signed_block_time: i64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BeaconAttestError {
    PinExpired,
    Malformed(String),
    InsufficientPower { got: u64, total: u64 },
}

impl std::fmt::Display for BeaconAttestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PinExpired => f.write_str("the pinned validator set is outside its trust window"),
            Self::Malformed(why) => write!(f, "malformed vote extensions: {why}"),
            Self::InsufficientPower { got, total } => write!(
                f,
                "validators holding more than 2/3 of the voting power did not sign one beacon ({got} of {total})"
            ),
        }
    }
}

// --- minimal protobuf reader -------------------------------------------------

pub(crate) fn read_uvarint(b: &[u8]) -> Option<(u64, usize)> {
    let mut x = 0u64;
    let mut s = 0u32;
    for (i, &byte) in b.iter().enumerate().take(10) {
        if byte < 0x80 {
            return Some((x | ((byte as u64) << s), i + 1));
        }
        x |= ((byte & 0x7f) as u64) << s;
        s += 7;
    }
    None
}

/// One protobuf field: its number and either a varint or length-delimited bytes.
pub(crate) enum Field<'a> {
    Varint(u32, u64),
    Bytes(u32, &'a [u8]),
    Other,
}

/// Iterate the top-level fields of a protobuf message. `None` on a malformed
/// buffer (a length running past the end, an unknown wire type).
pub(crate) fn fields(buf: &[u8]) -> Option<Vec<Field<'_>>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < buf.len() {
        let (tag, n) = read_uvarint(&buf[i..])?;
        i += n;
        let number = u32::try_from(tag >> 3).ok()?;
        match tag & 0x7 {
            0 => {
                let (v, n) = read_uvarint(&buf[i..])?;
                i += n;
                out.push(Field::Varint(number, v));
            }
            1 => {
                i = i.checked_add(8).filter(|&end| end <= buf.len())?;
                out.push(Field::Other);
            }
            2 => {
                let (len, n) = read_uvarint(&buf[i..])?;
                i += n;
                let end = i.checked_add(usize::try_from(len).ok()?).filter(|&end| end <= buf.len())?;
                out.push(Field::Bytes(number, &buf[i..end]));
                i = end;
            }
            5 => {
                i = i.checked_add(4).filter(|&end| end <= buf.len())?;
                out.push(Field::Other);
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Decode `abci.ExtendedCommitInfo { int32 round = 1; repeated ExtendedVoteInfo
/// votes = 2; }` with `ExtendedVoteInfo { Validator validator = 1; bytes
/// vote_extension = 3; bytes extension_signature = 4; }` and `Validator { bytes
/// address = 1; }`.
pub fn parse_extended_commit(bytes: &[u8]) -> Option<ExtendedCommit> {
    let mut commit = ExtendedCommit::default();
    for field in fields(bytes)? {
        match field {
            // int32 is sign-extended to 64 bits on the wire.
            Field::Varint(1, v) => commit.round = v as i64,
            Field::Bytes(2, vote) => {
                let mut ev = ExtendedVote::default();
                for f in fields(vote)? {
                    match f {
                        Field::Bytes(1, validator) => {
                            for vf in fields(validator)? {
                                if let Field::Bytes(1, address) = vf {
                                    ev.validator_address = address.to_vec();
                                }
                            }
                        }
                        Field::Bytes(3, ext) => ev.vote_extension = ext.to_vec(),
                        Field::Bytes(4, sig) => ev.extension_signature = sig.to_vec(),
                        _ => {}
                    }
                }
                commit.votes.push(ev);
            }
            _ => {}
        }
    }
    Some(commit)
}

/// The fields of `AttestationVoteExtension` a beacon proof needs.
#[derive(Debug, Default, PartialEq, Eq)]
struct BeaconExtension {
    height: u64,
    block_time: i64,
    vrf_beacon: String,
    vrf_beacon_height: u64,
}

fn parse_beacon_extension(ext: &[u8]) -> Option<BeaconExtension> {
    let mut out = BeaconExtension::default();
    for field in fields(ext)? {
        match field {
            Field::Varint(1, v) => out.height = v,
            Field::Varint(2, v) => out.block_time = v as i64,
            Field::Bytes(7, s) => out.vrf_beacon = String::from_utf8(s.to_vec()).ok()?,
            Field::Varint(8, v) => out.vrf_beacon_height = v,
            _ => {}
        }
    }
    Some(out)
}

/// The CometBFT consensus address of an ed25519 key: the first 20 bytes of its
/// SHA-256.
pub(crate) fn consensus_address(pubkey: &[u8; 32]) -> [u8; 20] {
    let digest = Sha256::digest(pubkey);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    out
}

pub(crate) fn supermajority(power: u64, total: u64, min_power_bps: u32) -> bool {
    total > 0
        && (power as u128) * 3 > (total as u128) * 2
        && (power as u128) * 10_000 >= (total as u128) * (min_power_bps as u128)
}

/// Verify that `commit` (block `beacon_height + 2`'s tx[0]) proves the beacon
/// of `beacon_height`. Signatures are checked against `pinned`; only
/// extensions made at `beacon_height + 1` count, each validator once.
pub fn verify_beacon_attestation(
    commit: &ExtendedCommit,
    beacon_height: u64,
    pinned: &PinnedSet,
    now_unix: i64,
    ws_period_secs: i64,
    skew_secs: i64,
    min_power_bps: u32,
) -> Result<BeaconAttestation, BeaconAttestError> {
    if !crate::pin_within_weak_subjectivity(pinned.pinned_at_unix, now_unix, ws_period_secs, skew_secs) {
        return Err(BeaconAttestError::PinExpired);
    }
    let signing_height = beacon_height
        .checked_add(1)
        .ok_or_else(|| BeaconAttestError::Malformed("height overflow".into()))?;
    let by_address: HashMap<[u8; 20], (&[u8; 32], u64)> = pinned
        .validators
        .values()
        .map(|v| (consensus_address(&v.pubkey), (&v.pubkey, v.voting_power)))
        .collect();

    // Power is counted per (beacon, signed block time): callers use the time
    // for freshness, so it has to be agreed by the same supermajority as the
    // beacon. One validator cannot choose it.
    let mut counted: HashSet<[u8; 20]> = HashSet::new();
    let mut power_by_beacon: HashMap<(String, i64), u64> = HashMap::new();
    let mut power_without: HashMap<i64, u64> = HashMap::new();
    for vote in &commit.votes {
        let Ok(address) = <[u8; 20]>::try_from(vote.validator_address.as_slice()) else {
            continue;
        };
        let Some(&(pubkey, power)) = by_address.get(&address) else { continue };
        if counted.contains(&address) || vote.vote_extension.is_empty() {
            continue;
        }
        let Some(ext) = parse_beacon_extension(&vote.vote_extension) else { continue };
        if ext.height != signing_height {
            continue;
        }
        let Ok(vk) = VerifyingKey::from_bytes(pubkey) else { continue };
        let Ok(sig) = <[u8; 64]>::try_from(vote.extension_signature.as_slice()) else {
            continue;
        };
        let msg = canonical_vote_ext_bytes(
            &vote.vote_extension,
            signing_height as i64,
            commit.round,
            &pinned.chain_id,
        );
        if vk.verify_strict(&msg, &Signature::from_bytes(&sig)).is_err() {
            continue;
        }
        counted.insert(address);
        if ext.vrf_beacon.is_empty() && ext.vrf_beacon_height == 0 {
            let entry = power_without.entry(ext.block_time).or_insert(0);
            *entry = entry.saturating_add(power);
        } else if ext.vrf_beacon_height == beacon_height {
            let entry = power_by_beacon.entry((ext.vrf_beacon, ext.block_time)).or_insert(0);
            *entry = entry.saturating_add(power);
        }
    }

    let total = pinned.total_power;
    if let Some(((beacon, block_time), power)) = power_by_beacon.iter().max_by_key(|(_, power)| **power) {
        if supermajority(*power, total, min_power_bps) {
            if beacon.len() != 64 || !beacon.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(BeaconAttestError::Malformed(
                    "the signed beacon is not a 32-byte hex digest".into(),
                ));
            }
            return Ok(BeaconAttestation::Attested(AttestedBeacon {
                height: beacon_height,
                beacon: beacon.clone(),
                signed_block_time: *block_time,
                signed_power: *power,
                total_power: total,
            }));
        }
    }
    let without = power_without.iter().max_by_key(|(_, power)| **power);
    if let Some((block_time, power)) = without {
        if supermajority(*power, total, min_power_bps) {
            return Ok(BeaconAttestation::NotCarried { signed_block_time: *block_time });
        }
    }
    let got = power_by_beacon.values().copied().max().unwrap_or(0).max(without.map(|(_, p)| *p).unwrap_or(0));
    Err(BeaconAttestError::InsufficientPower { got, total })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finality::PinnedValidator;
    use ed25519_dalek::{Signer, SigningKey};

    const CHAIN: &str = "epix_1916-1";
    const NOW: i64 = 1_800_000_000;
    const BEACON: &str = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";

    fn put_uvarint(mut n: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (n & 0x7f) as u8;
            n >>= 7;
            if n != 0 {
                b |= 0x80;
            }
            out.push(b);
            if n == 0 {
                break;
            }
        }
    }

    fn put_bytes(field: u8, bytes: &[u8], out: &mut Vec<u8>) {
        out.push((field << 3) | 2);
        put_uvarint(bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    }

    fn put_varint(field: u8, v: u64, out: &mut Vec<u8>) {
        out.push(field << 3);
        put_uvarint(v, out);
    }

    /// An `AttestationVoteExtension` as the chain marshals it.
    fn extension(height: u64, beacon: &str, beacon_height: u64) -> Vec<u8> {
        extension_at(height, beacon, beacon_height, NOW)
    }

    fn extension_at(height: u64, beacon: &str, beacon_height: u64, block_time: i64) -> Vec<u8> {
        let mut out = Vec::new();
        put_varint(1, height, &mut out);
        put_varint(2, block_time as u64, &mut out);
        put_bytes(3, "ab".repeat(32).as_bytes(), &mut out);
        if !beacon.is_empty() {
            put_bytes(7, beacon.as_bytes(), &mut out);
        }
        if beacon_height != 0 {
            put_varint(8, beacon_height, &mut out);
        }
        out
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn pinned(keys: &[(SigningKey, u64)]) -> PinnedSet {
        let validators = keys
            .iter()
            .enumerate()
            .map(|(i, (k, power))| {
                (
                    format!("val{i}"),
                    PinnedValidator { pubkey: k.verifying_key().to_bytes(), voting_power: *power },
                )
            })
            .collect();
        PinnedSet::new(validators, CHAIN, NOW - 60, 1).unwrap()
    }

    fn vote(k: &SigningKey, ext: Vec<u8>, height: u64, round: i64) -> ExtendedVote {
        let msg = canonical_vote_ext_bytes(&ext, height as i64, round, CHAIN);
        ExtendedVote {
            validator_address: consensus_address(&k.verifying_key().to_bytes()).to_vec(),
            extension_signature: k.sign(&msg).to_bytes().to_vec(),
            vote_extension: ext,
        }
    }

    /// Encode the commit the way the chain's proposer injects it, then decode
    /// it again, so the test covers the wire format as well.
    fn roundtrip(commit: &ExtendedCommit) -> ExtendedCommit {
        let mut out = Vec::new();
        if commit.round != 0 {
            put_varint(1, commit.round as u64, &mut out);
        }
        for v in &commit.votes {
            let mut validator = Vec::new();
            put_bytes(1, &v.validator_address, &mut validator);
            put_varint(3, 10, &mut validator);
            let mut ev = Vec::new();
            put_bytes(1, &validator, &mut ev);
            put_bytes(3, &v.vote_extension, &mut ev);
            put_bytes(4, &v.extension_signature, &mut ev);
            put_varint(5, 2, &mut ev);
            put_bytes(2, &ev, &mut out);
        }
        parse_extended_commit(&out).unwrap()
    }

    fn verify(commit: &ExtendedCommit, pin: &PinnedSet, beacon_height: u64) -> Result<BeaconAttestation, BeaconAttestError> {
        verify_beacon_attestation(&roundtrip(commit), beacon_height, pin, NOW, 7 * 86_400, 120, 6667)
    }

    // The signed time decides how fresh a beacon looks, so one validator must
    // not be able to choose it, wherever an endpoint lists its vote.
    #[test]
    fn one_validator_cannot_choose_the_signed_time() {
        let keys: Vec<_> = (1..=4).map(|i| (key(i), 10)).collect();
        let pin = pinned(&keys);
        let odd = vote(&keys[3].0, extension_at(101, BEACON, 100, NOW + 3600), 101, 0);
        let honest: Vec<_> =
            keys.iter().take(3).map(|(k, _)| vote(k, extension(101, BEACON, 100), 101, 0)).collect();
        for votes in [
            std::iter::once(odd.clone()).chain(honest.clone()).collect::<Vec<_>>(),
            honest.iter().cloned().chain(std::iter::once(odd.clone())).collect(),
        ] {
            match verify(&ExtendedCommit { round: 0, votes }, &pin, 100).unwrap() {
                BeaconAttestation::Attested(b) => {
                    assert_eq!(b.signed_block_time, NOW);
                    assert_eq!(b.signed_power, 30, "the odd vote is not counted with the others");
                }
                other => panic!("{other:?}"),
            }
        }
        // Without agreement on the time there is no supermajority.
        let split: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, (k, _))| vote(k, extension_at(101, BEACON, 100, NOW - i as i64), 101, 0))
            .collect();
        assert_eq!(
            verify(&ExtendedCommit { round: 0, votes: split }, &pin, 100),
            Err(BeaconAttestError::InsufficientPower { got: 10, total: 40 })
        );
    }

    #[test]
    fn a_supermajority_proves_the_beacon() {
        let keys: Vec<_> = (1..=4).map(|i| (key(i), 10)).collect();
        let pin = pinned(&keys);
        let commit = ExtendedCommit {
            round: 0,
            votes: keys.iter().take(3).map(|(k, _)| vote(k, extension(101, BEACON, 100), 101, 0)).collect(),
        };
        match verify(&commit, &pin, 100).unwrap() {
            BeaconAttestation::Attested(b) => {
                assert_eq!(b.beacon, BEACON);
                assert_eq!(b.height, 100);
                assert_eq!((b.signed_power, b.total_power), (30, 40));
                assert_eq!(b.signed_block_time, NOW);
            }
            other => panic!("expected an attested beacon, got {other:?}"),
        }
    }

    #[test]
    fn two_thirds_is_not_enough_and_forged_signatures_do_not_count() {
        let keys: Vec<_> = (1..=3).map(|i| (key(i), 10)).collect();
        let pin = pinned(&keys);
        let mut votes: Vec<_> =
            keys.iter().take(2).map(|(k, _)| vote(k, extension(101, BEACON, 100), 101, 0)).collect();
        // The third validator's slot, signed by a key outside the pinned set.
        let mut forged = vote(&key(9), extension(101, BEACON, 100), 101, 0);
        forged.validator_address = consensus_address(&keys[2].0.verifying_key().to_bytes()).to_vec();
        votes.push(forged);
        let err = verify(&ExtendedCommit { round: 0, votes }, &pin, 100).unwrap_err();
        assert_eq!(err, BeaconAttestError::InsufficientPower { got: 20, total: 30 });
    }

    #[test]
    fn an_endpoint_cannot_move_signed_extensions_to_another_height_or_round() {
        let keys: Vec<_> = (1..=3).map(|i| (key(i), 10)).collect();
        let pin = pinned(&keys);
        let votes: Vec<_> = keys.iter().map(|(k, _)| vote(k, extension(101, BEACON, 100), 101, 0)).collect();
        // Claimed for beacon 101 (extensions signed at 101 carry beacon 100).
        assert!(matches!(
            verify(&ExtendedCommit { round: 0, votes: votes.clone() }, &pin, 101),
            Err(BeaconAttestError::InsufficientPower { got: 0, .. })
        ));
        // The round is part of the signed bytes.
        assert!(matches!(
            verify(&ExtendedCommit { round: 1, votes }, &pin, 100),
            Err(BeaconAttestError::InsufficientPower { got: 0, .. })
        ));
    }

    #[test]
    fn duplicated_votes_count_once_and_split_beacons_do_not_add_up() {
        let keys: Vec<_> = (1..=3).map(|i| (key(i), 10)).collect();
        let pin = pinned(&keys);
        let other = "11".repeat(32);
        let votes = vec![
            vote(&keys[0].0, extension(101, BEACON, 100), 101, 0),
            vote(&keys[0].0, extension(101, BEACON, 100), 101, 0),
            vote(&keys[1].0, extension(101, BEACON, 100), 101, 0),
            vote(&keys[2].0, extension(101, &other, 100), 101, 0),
        ];
        assert_eq!(
            verify(&ExtendedCommit { round: 0, votes }, &pin, 100).unwrap_err(),
            BeaconAttestError::InsufficientPower { got: 20, total: 30 }
        );
    }

    #[test]
    fn heights_before_the_upgrade_report_not_carried() {
        let keys: Vec<_> = (1..=3).map(|i| (key(i), 10)).collect();
        let pin = pinned(&keys);
        let votes: Vec<_> = keys.iter().map(|(k, _)| vote(k, extension(101, "", 0), 101, 0)).collect();
        assert_eq!(
            verify(&ExtendedCommit { round: 0, votes }, &pin, 100).unwrap(),
            BeaconAttestation::NotCarried { signed_block_time: NOW }
        );
    }

    #[test]
    fn an_expired_pin_fails_closed() {
        let keys: Vec<_> = (1..=3).map(|i| (key(i), 10)).collect();
        let pin = pinned(&keys);
        let votes: Vec<_> = keys.iter().map(|(k, _)| vote(k, extension(101, BEACON, 100), 101, 0)).collect();
        let err = verify_beacon_attestation(
            &ExtendedCommit { round: 0, votes },
            100,
            &pin,
            NOW + 8 * 86_400,
            7 * 86_400,
            120,
            6667,
        )
        .unwrap_err();
        assert_eq!(err, BeaconAttestError::PinExpired);
    }

    #[test]
    fn malformed_buffers_are_refused() {
        assert!(parse_extended_commit(&[0x12, 0x05, 0x01]).is_none());
        assert!(parse_extended_commit(&[0x0f]).is_none());
        assert!(parse_extended_commit(&[]).is_some_and(|c| c.votes.is_empty()));
    }
}
