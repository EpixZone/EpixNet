//! Follow the validator set from the vote extensions a block carries.
//!
//! Since the chain upgrade that added `next_validators_hash` to
//! `AttestationVoteExtension`, every validator's vote extension at height `h`
//! carries the hash of the validator set of height `h + 1`, exactly as the
//! header of block `h` commits to it. CometBFT signs each extension with the
//! validator's consensus key, and the proposer of block `h + 1` injects all of
//! them as tx[0] (`abci.ExtendedCommitInfo`).
//!
//! So a node that trusts the validator set of one height can move that trust
//! forward without verifying a block header: fetch block `h + 1`, decode tx[0],
//! verify each extension signature against the TRUSTED set, require more than
//! 2/3 of the trusted voting power to have signed one hash, then fetch the
//! validator set of height `h + 1` from any endpoint and require it to hash to
//! that value ([`validator_set_hash`], CometBFT's own `ValidatorSet.Hash`).
//! That set is the next trusted set. The endpoint cannot forge or alter a
//! signed extension; the signed bytes bind the height, the round and the chain
//! id.
//!
//! Every correct validator that votes at height `h` signs the same hash,
//! whichever block of that height is decided: CometBFT rejects a block whose
//! header carries another `NextValidatorsHash`. A wrong value from a faulty
//! validator is therefore outvoted, and forging a set takes more than 2/3 of
//! the trusted voting power, the same bound as forging the xID digest
//! ([`crate::finality`]).
//!
//! When the set changed so much that 2/3 of the trusted power no longer signs
//! at `h`, the result is [`NextSetError::InsufficientPower`] and the caller
//! tries a height closer to the one it trusts. A height the chain attested
//! before the upgrade has signed extensions without a hash:
//! [`NextSetAttestation::NotCarried`].

use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::beacon_attest::{consensus_address, fields, supermajority, ExtendedCommit, Field};
use crate::finality::{canonical_vote_ext_bytes, PinnedSet};

/// A validator set hash proven by the trusted validators' signed vote
/// extensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedNextSet {
    /// The height the extensions were made at. The hash is the validator set
    /// of `signed_height + 1`.
    pub signed_height: u64,
    pub next_validators_hash: [u8; 32],
    /// The signed block time of `signed_height`, unix seconds.
    pub signed_block_time: i64,
    pub signed_power: u64,
    pub total_power: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NextSetAttestation {
    Attested(AttestedNextSet),
    /// More than 2/3 of the trusted power signed extensions without a hash:
    /// the chain did not attest the validator set at this height (before the
    /// upgrade).
    NotCarried { signed_block_time: i64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NextSetError {
    PinExpired,
    /// The supermajority signed a block time ahead of this node's clock, by
    /// more than the allowed skew: accepting it would stretch the trust
    /// window. On a live chain it means this machine's clock is behind.
    TimeAhead { signed_block_time: i64 },
    Malformed(String),
    InsufficientPower { got: u64, total: u64 },
    /// The validator set an endpoint served does not hash to the signed value.
    SetMismatch,
}

impl std::fmt::Display for NextSetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PinExpired => f.write_str("the trusted validator set is outside its trust window"),
            Self::TimeAhead { signed_block_time } => write!(
                f,
                "the signed block time (unix {signed_block_time}) is ahead of this node's clock"
            ),
            Self::Malformed(why) => write!(f, "malformed validator set data: {why}"),
            Self::InsufficientPower { got, total } => write!(
                f,
                "validators holding more than 2/3 of the trusted voting power did not sign one validator set ({got} of {total})"
            ),
            Self::SetMismatch => {
                f.write_str("the validator set does not hash to the value the validators signed")
            }
        }
    }
}

/// The fields of `AttestationVoteExtension` a validator set proof needs.
#[derive(Debug, Default, PartialEq, Eq)]
struct NextSetExtension {
    height: u64,
    block_time: i64,
    next_validators_hash: Vec<u8>,
}

fn parse_next_set_extension(ext: &[u8]) -> Option<NextSetExtension> {
    let mut out = NextSetExtension::default();
    for field in fields(ext)? {
        match field {
            Field::Varint(1, v) => out.height = v,
            Field::Varint(2, v) => out.block_time = v as i64,
            Field::Bytes(9, hash) => out.next_validators_hash = hash.to_vec(),
            _ => {}
        }
    }
    Some(out)
}

/// Verify that `commit` (block `signed_height + 1`'s tx[0]) proves the hash of
/// the validator set of `signed_height + 1`. Signatures are checked against
/// `trusted`; only extensions made at `signed_height` count, each validator
/// once.
pub fn verify_next_set_attestation(
    commit: &ExtendedCommit,
    signed_height: u64,
    trusted: &PinnedSet,
    now_unix: i64,
    ws_period_secs: i64,
    skew_secs: i64,
    min_power_bps: u32,
) -> Result<NextSetAttestation, NextSetError> {
    if !crate::pin_within_weak_subjectivity(trusted.pinned_at_unix, now_unix, ws_period_secs, skew_secs) {
        return Err(NextSetError::PinExpired);
    }
    let signed_height_i64 =
        i64::try_from(signed_height).map_err(|_| NextSetError::Malformed("height overflow".into()))?;
    let by_address: HashMap<[u8; 20], (&[u8; 32], u64)> = trusted
        .validators
        .values()
        .map(|v| (consensus_address(&v.pubkey), (&v.pubkey, v.voting_power)))
        .collect();

    // Power is counted per (hash, signed block time): the time becomes the
    // start of the next set's trust window, so it has to be agreed by the same
    // supermajority as the hash. One validator cannot choose it.
    let mut counted: HashSet<[u8; 20]> = HashSet::new();
    let mut power_by_hash: HashMap<([u8; 32], i64), u64> = HashMap::new();
    let mut power_without: HashMap<i64, u64> = HashMap::new();
    for vote in &commit.votes {
        let Ok(address) = <[u8; 20]>::try_from(vote.validator_address.as_slice()) else {
            continue;
        };
        let Some(&(pubkey, power)) = by_address.get(&address) else { continue };
        if counted.contains(&address) || vote.vote_extension.is_empty() {
            continue;
        }
        let Some(ext) = parse_next_set_extension(&vote.vote_extension) else { continue };
        if ext.height != signed_height {
            continue;
        }
        let Ok(vk) = VerifyingKey::from_bytes(pubkey) else { continue };
        let Ok(sig) = <[u8; 64]>::try_from(vote.extension_signature.as_slice()) else {
            continue;
        };
        let msg =
            canonical_vote_ext_bytes(&vote.vote_extension, signed_height_i64, commit.round, &trusted.chain_id);
        if vk.verify_strict(&msg, &Signature::from_bytes(&sig)).is_err() {
            continue;
        }
        counted.insert(address);
        if ext.next_validators_hash.is_empty() {
            let entry = power_without.entry(ext.block_time).or_insert(0);
            *entry = entry.saturating_add(power);
        } else if let Ok(hash) = <[u8; 32]>::try_from(ext.next_validators_hash.as_slice()) {
            let entry = power_by_hash.entry((hash, ext.block_time)).or_insert(0);
            *entry = entry.saturating_add(power);
        }
    }

    let total = trusted.total_power;
    // A signed time ahead of this node's clock would stretch the trust window.
    let not_ahead = |block_time: i64| -> Result<(), NextSetError> {
        if block_time > now_unix.saturating_add(skew_secs) {
            return Err(NextSetError::TimeAhead { signed_block_time: block_time });
        }
        Ok(())
    };
    if let Some(((hash, block_time), power)) = power_by_hash.iter().max_by_key(|(_, power)| **power) {
        if supermajority(*power, total, min_power_bps) {
            not_ahead(*block_time)?;
            return Ok(NextSetAttestation::Attested(AttestedNextSet {
                signed_height,
                next_validators_hash: *hash,
                signed_block_time: *block_time,
                signed_power: *power,
                total_power: total,
            }));
        }
    }
    let without = power_without.iter().max_by_key(|(_, power)| **power);
    if let Some((block_time, power)) = without {
        if supermajority(*power, total, min_power_bps) {
            not_ahead(*block_time)?;
            return Ok(NextSetAttestation::NotCarried { signed_block_time: *block_time });
        }
    }
    let got = power_by_hash.values().copied().max().unwrap_or(0).max(without.map(|(_, p)| *p).unwrap_or(0));
    Err(NextSetError::InsufficientPower { got, total })
}

/// One member of a validator set: its ed25519 consensus key and voting power.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetMember {
    pub pubkey: [u8; 32],
    pub voting_power: u64,
}

pub(crate) fn put_uvarint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// CometBFT's `SimpleValidator{ PublicKey pub_key = 1; int64 voting_power = 2 }`
/// with `PublicKey{ bytes ed25519 = 1 }`, protobuf-encoded: the Merkle leaf of
/// one validator.
fn simple_validator_bytes(member: &SetMember) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(&[0x0a, 34, 0x0a, 32]);
    out.extend_from_slice(&member.pubkey);
    out.push(0x10);
    put_uvarint(member.voting_power, &mut out);
    out
}

/// The RFC 6962 Merkle root CometBFT uses (`crypto/merkle.HashFromByteSlices`):
/// a leaf is `SHA256(0x00 ‖ item)`, an inner node `SHA256(0x01 ‖ left ‖
/// right)`, and a list splits at the largest power of two below its length.
fn merkle_root(items: &[Vec<u8>]) -> [u8; 32] {
    match items.len() {
        0 => Sha256::digest([]).into(),
        1 => {
            let mut h = Sha256::new();
            h.update([0x00]);
            h.update(&items[0]);
            h.finalize().into()
        }
        n => {
            let split = n.next_power_of_two() / 2;
            let mut h = Sha256::new();
            h.update([0x01]);
            h.update(merkle_root(&items[..split]));
            h.update(merkle_root(&items[split..]));
            h.finalize().into()
        }
    }
}

/// CometBFT's `ValidatorSet.Hash`: the Merkle root over the validators in the
/// set's own order (voting power descending, then consensus address
/// ascending). `None` for a set CometBFT cannot hold: empty, a member without
/// power, a power above `i64::MAX`, or the same key twice.
pub fn validator_set_hash(members: &[SetMember]) -> Option<[u8; 32]> {
    if members.is_empty() {
        return None;
    }
    let mut seen = HashSet::new();
    let mut ordered: Vec<([u8; 20], &SetMember)> = Vec::with_capacity(members.len());
    for member in members {
        if member.voting_power == 0 || i64::try_from(member.voting_power).is_err() {
            return None;
        }
        if !seen.insert(member.pubkey) {
            return None;
        }
        ordered.push((consensus_address(&member.pubkey), member));
    }
    ordered.sort_by(|a, b| b.1.voting_power.cmp(&a.1.voting_power).then_with(|| a.0.cmp(&b.0)));
    let leaves: Vec<Vec<u8>> = ordered.iter().map(|(_, m)| simple_validator_bytes(m)).collect();
    Some(merkle_root(&leaves))
}

/// Require `members` (the validator set an endpoint served for
/// `attested.signed_height + 1`) to be the set the validators signed.
pub fn check_next_set(attested: &AttestedNextSet, members: &[SetMember]) -> Result<(), NextSetError> {
    let hash = validator_set_hash(members)
        .ok_or_else(|| NextSetError::Malformed("not a usable validator set".into()))?;
    if hash != attested.next_validators_hash {
        return Err(NextSetError::SetMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon_attest::ExtendedVote;
    use crate::finality::PinnedValidator;
    use ed25519_dalek::{Signer, SigningKey};

    const CHAIN: &str = "epix_1916-1";
    const NOW: i64 = 1_800_000_000;
    const WS: i64 = 14 * 24 * 3600;
    const HEIGHT: u64 = 7_000_000;
    const BPS: u32 = crate::DEFAULT_MIN_POWER_BPS;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn trusted(members: &[(u8, u64)]) -> PinnedSet {
        let validators = members
            .iter()
            .map(|&(seed, power)| {
                (
                    format!("epixvalcons{seed}"),
                    PinnedValidator { pubkey: key(seed).verifying_key().to_bytes(), voting_power: power },
                )
            })
            .collect();
        PinnedSet::new(validators, CHAIN, NOW - 60, HEIGHT - 10).unwrap()
    }

    /// `AttestationVoteExtension{ height = 1, block_time = 2, digest = 3,
    /// next_validators_hash = 9 }` as the chain encodes it.
    fn extension(height: u64, hash: &[u8]) -> Vec<u8> {
        extension_at(height, hash, NOW - 5)
    }

    fn extension_at(height: u64, hash: &[u8], block_time: i64) -> Vec<u8> {
        let mut out = vec![0x08];
        put_uvarint(height, &mut out);
        out.push(0x10);
        put_uvarint(block_time as u64, &mut out);
        out.extend_from_slice(&[0x1a, 1, b'd']);
        if !hash.is_empty() {
            out.push(0x4a);
            put_uvarint(hash.len() as u64, &mut out);
            out.extend_from_slice(hash);
        }
        out
    }

    fn vote_at(seed: u8, ext: Vec<u8>, height: u64, round: i64, chain: &str) -> ExtendedVote {
        let signing = key(seed);
        let msg = canonical_vote_ext_bytes(&ext, height as i64, round, chain);
        ExtendedVote {
            validator_address: consensus_address(&signing.verifying_key().to_bytes()).to_vec(),
            extension_signature: signing.sign(&msg).to_bytes().to_vec(),
            vote_extension: ext,
        }
    }

    fn vote(seed: u8, hash: &[u8]) -> ExtendedVote {
        vote_at(seed, extension(HEIGHT, hash), HEIGHT, 0, CHAIN)
    }

    fn verify(votes: Vec<ExtendedVote>, set: &PinnedSet) -> Result<NextSetAttestation, NextSetError> {
        verify_next_set_attestation(&ExtendedCommit { round: 0, votes }, HEIGHT, set, NOW, WS, 60, BPS)
    }

    const NEXT: [u8; 32] = [0x5a; 32];
    const FORGED: [u8; 32] = [0xee; 32];

    #[test]
    fn more_than_two_thirds_of_the_trusted_power_proves_the_next_set() {
        let set = trusted(&[(1, 40), (2, 30), (3, 30)]);
        let got = verify(vec![vote(1, &NEXT), vote(2, &NEXT)], &set).unwrap();
        assert_eq!(
            got,
            NextSetAttestation::Attested(AttestedNextSet {
                signed_height: HEIGHT,
                next_validators_hash: NEXT,
                signed_block_time: NOW - 5,
                signed_power: 70,
                total_power: 100,
            })
        );
    }

    #[test]
    fn exactly_two_thirds_is_not_enough() {
        let set = trusted(&[(1, 2), (2, 1)]);
        assert_eq!(
            verify(vec![vote(1, &NEXT)], &set),
            Err(NextSetError::InsufficientPower { got: 2, total: 3 })
        );
    }

    #[test]
    fn a_faulty_minority_is_outvoted_and_cannot_block() {
        let set = trusted(&[(1, 40), (2, 30), (3, 30)]);
        let got = verify(vec![vote(3, &FORGED), vote(1, &NEXT), vote(2, &NEXT)], &set).unwrap();
        assert!(matches!(got, NextSetAttestation::Attested(a) if a.next_validators_hash == NEXT));
        // The forged value alone has a third of the power: never enough.
        assert_eq!(
            verify(vec![vote(3, &FORGED)], &set),
            Err(NextSetError::InsufficientPower { got: 30, total: 100 })
        );
    }

    #[test]
    fn keys_outside_the_trusted_set_prove_nothing() {
        let set = trusted(&[(1, 40), (2, 30), (3, 30)]);
        // Three well-formed, correctly signed votes from keys the node does not trust.
        let votes = vec![vote(7, &FORGED), vote(8, &FORGED), vote(9, &FORGED)];
        assert_eq!(verify(votes, &set), Err(NextSetError::InsufficientPower { got: 0, total: 100 }));
        // A trusted validator's address on a vote signed by another key.
        let mut stolen = vote(7, &FORGED);
        stolen.validator_address = consensus_address(&key(1).verifying_key().to_bytes()).to_vec();
        let mut also = vote(8, &FORGED);
        also.validator_address = consensus_address(&key(2).verifying_key().to_bytes()).to_vec();
        assert_eq!(
            verify(vec![stolen, also], &set),
            Err(NextSetError::InsufficientPower { got: 0, total: 100 })
        );
    }

    #[test]
    fn signed_extensions_of_another_height_round_or_chain_do_not_count() {
        let set = trusted(&[(1, 40), (2, 30), (3, 30)]);
        let none = Err(NextSetError::InsufficientPower { got: 0, total: 100 });
        // Genuine signatures made at the previous height, replayed here.
        let replayed = vec![
            vote_at(1, extension(HEIGHT - 1, &FORGED), HEIGHT - 1, 0, CHAIN),
            vote_at(2, extension(HEIGHT - 1, &FORGED), HEIGHT - 1, 0, CHAIN),
        ];
        assert_eq!(verify(replayed, &set), none);
        // The extension names this height but was signed for another one.
        let relabelled = vec![
            vote_at(1, extension(HEIGHT, &FORGED), HEIGHT - 1, 0, CHAIN),
            vote_at(2, extension(HEIGHT, &FORGED), HEIGHT - 1, 0, CHAIN),
        ];
        assert_eq!(verify(relabelled, &set), none);
        let other_round = vec![
            vote_at(1, extension(HEIGHT, &NEXT), HEIGHT, 1, CHAIN),
            vote_at(2, extension(HEIGHT, &NEXT), HEIGHT, 1, CHAIN),
        ];
        assert_eq!(verify(other_round, &set), none);
        let other_chain = vec![
            vote_at(1, extension(HEIGHT, &NEXT), HEIGHT, 0, "test_262144-1"),
            vote_at(2, extension(HEIGHT, &NEXT), HEIGHT, 0, "test_262144-1"),
        ];
        assert_eq!(verify(other_chain, &set), none);
    }

    #[test]
    fn a_validator_counts_once() {
        let set = trusted(&[(1, 40), (2, 30), (3, 30)]);
        assert_eq!(
            verify(vec![vote(1, &NEXT), vote(1, &NEXT), vote(1, &NEXT)], &set),
            Err(NextSetError::InsufficientPower { got: 40, total: 100 })
        );
    }

    #[test]
    fn split_values_and_malformed_hashes_have_no_supermajority() {
        let set = trusted(&[(1, 40), (2, 30), (3, 30)]);
        assert_eq!(
            verify(vec![vote(1, &NEXT), vote(2, &FORGED), vote(3, &[0x11; 32])], &set),
            Err(NextSetError::InsufficientPower { got: 40, total: 100 })
        );
        // A hash of the wrong length is no vote for anything.
        assert_eq!(
            verify(vec![vote(1, &NEXT[..31]), vote(2, &NEXT[..31]), vote(3, &NEXT[..31])], &set),
            Err(NextSetError::InsufficientPower { got: 0, total: 100 })
        );
    }

    #[test]
    fn extensions_without_a_hash_are_reported_as_not_carried() {
        let set = trusted(&[(1, 40), (2, 30), (3, 30)]);
        assert_eq!(
            verify(vec![vote(1, &[]), vote(2, &[]), vote(3, &[])], &set),
            Ok(NextSetAttestation::NotCarried { signed_block_time: NOW - 5 })
        );
        // A third of the power cannot make a signed hash look absent.
        let got = verify(vec![vote(3, &[]), vote(1, &NEXT), vote(2, &NEXT)], &set).unwrap();
        assert!(matches!(got, NextSetAttestation::Attested(_)));
    }

    #[test]
    fn a_trusted_set_outside_its_window_is_refused() {
        let set = trusted(&[(1, 40), (2, 30), (3, 30)]);
        let commit = ExtendedCommit { round: 0, votes: vec![vote(1, &NEXT), vote(2, &NEXT)] };
        assert_eq!(
            verify_next_set_attestation(&commit, HEIGHT, &set, NOW + WS + 1, WS, 60, BPS),
            Err(NextSetError::PinExpired)
        );
    }

    fn vote_timed(seed: u8, hash: &[u8], block_time: i64) -> ExtendedVote {
        vote_at(seed, extension_at(HEIGHT, hash, block_time), HEIGHT, 0, CHAIN)
    }

    #[test]
    fn one_validator_cannot_choose_the_signed_time() {
        let set = trusted(&[(1, 40), (2, 30), (3, 30)]);
        // Validator 3 signs the right hash with a time of its choosing, and an
        // endpoint lists its vote first or last.
        for late in [NOW + 50, NOW - 30 * 86_400] {
            for votes in [
                vec![vote_timed(3, &NEXT, late), vote(1, &NEXT), vote(2, &NEXT)],
                vec![vote(1, &NEXT), vote(2, &NEXT), vote_timed(3, &NEXT, late)],
            ] {
                match verify(votes, &set).unwrap() {
                    NextSetAttestation::Attested(a) => {
                        assert_eq!(a.signed_block_time, NOW - 5);
                        assert_eq!(a.signed_power, 70, "the odd vote is not counted with the others");
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
        // The same for extensions without a hash.
        let votes = vec![vote_timed(3, &[], NOW + 50), vote(1, &[]), vote(2, &[])];
        assert_eq!(verify(votes, &set), Ok(NextSetAttestation::NotCarried { signed_block_time: NOW - 5 }));
    }

    #[test]
    fn the_supermajority_has_to_agree_on_the_time_too() {
        let set = trusted(&[(1, 40), (2, 30), (3, 30)]);
        let votes = vec![vote(1, &NEXT), vote_timed(2, &NEXT, NOW - 6), vote_timed(3, &NEXT, NOW - 7)];
        assert_eq!(verify(votes, &set), Err(NextSetError::InsufficientPower { got: 40, total: 100 }));
    }

    #[test]
    fn a_signed_time_ahead_of_the_clock_is_refused() {
        let set = trusted(&[(1, 40), (2, 30), (3, 30)]);
        // Skew is 60 seconds in these tests.
        let ahead = NOW + 61;
        let votes = vec![vote_timed(1, &NEXT, ahead), vote_timed(2, &NEXT, ahead), vote_timed(3, &NEXT, ahead)];
        assert_eq!(verify(votes, &set), Err(NextSetError::TimeAhead { signed_block_time: ahead }));
        let within = NOW + 60;
        let votes = vec![vote_timed(1, &NEXT, within), vote_timed(2, &NEXT, within)];
        assert!(matches!(verify(votes, &set), Ok(NextSetAttestation::Attested(_))));
    }

    fn member(seed: u8, power: u64) -> SetMember {
        SetMember { pubkey: key(seed).verifying_key().to_bytes(), voting_power: power }
    }

    #[test]
    fn the_set_hash_does_not_depend_on_the_order_served() {
        let a = [member(1, 40), member(2, 30), member(3, 30), member(4, 5), member(5, 5)];
        let mut b = a.to_vec();
        b.reverse();
        assert_eq!(validator_set_hash(&a), validator_set_hash(&b));
        assert!(validator_set_hash(&a).is_some());
    }

    #[test]
    fn the_set_hash_commits_to_every_key_and_power() {
        let base = [member(1, 40), member(2, 30), member(3, 30)];
        let hash = validator_set_hash(&base).unwrap();
        assert_ne!(Some(hash), validator_set_hash(&[member(1, 41), member(2, 30), member(3, 30)]));
        assert_ne!(Some(hash), validator_set_hash(&[member(1, 40), member(2, 30), member(9, 30)]));
        assert_ne!(Some(hash), validator_set_hash(&[member(1, 40), member(2, 30)]));
        assert_ne!(
            Some(hash),
            validator_set_hash(&[member(1, 40), member(2, 30), member(3, 30), member(4, 1)])
        );
    }

    #[test]
    fn sets_cometbft_cannot_hold_have_no_hash() {
        assert_eq!(validator_set_hash(&[]), None);
        assert_eq!(validator_set_hash(&[member(1, 0)]), None);
        assert_eq!(validator_set_hash(&[member(1, u64::MAX)]), None);
        assert_eq!(validator_set_hash(&[member(1, 5), member(1, 6)]), None);
    }

    #[test]
    fn a_served_set_must_be_the_signed_one() {
        let next = [member(1, 40), member(2, 30), member(4, 30)];
        let attested = AttestedNextSet {
            signed_height: HEIGHT,
            next_validators_hash: validator_set_hash(&next).unwrap(),
            signed_block_time: NOW - 5,
            signed_power: 70,
            total_power: 100,
        };
        assert_eq!(check_next_set(&attested, &next), Ok(()));
        // An endpoint swaps one key for its own, or shifts power to itself.
        assert_eq!(
            check_next_set(&attested, &[member(1, 40), member(2, 30), member(9, 30)]),
            Err(NextSetError::SetMismatch)
        );
        assert_eq!(
            check_next_set(&attested, &[member(1, 40), member(2, 29), member(4, 31)]),
            Err(NextSetError::SetMismatch)
        );
        assert!(matches!(check_next_set(&attested, &[]), Err(NextSetError::Malformed(_))));
    }
}
