//! Client-side finality verification for the xID state digest.
//!
//! Validators attest the digest with **ZERO extra setup** — CometBFT signs each
//! validator's vote-extension payload with its **consensus key** as part of the
//! precommit (the `ExtensionSignature`). So validators only upgrade; there is no
//! separate attest key and no on-chain registration. This module verifies those
//! signatures against a **config-pinned CONSENSUS validator set**, so a resolved
//! `name → digest` is proven finalized by a supermajority of voting power WITHOUT
//! a CometBFT light client (no ics23/tendermint-rs — just N ed25519 verifies + a
//! small protobuf reconstruction).
//!
//! For each attestation the client reproduces exactly what CometBFT signed —
//! `MarshalDelimited(CanonicalVoteExtension{extension, height, round, chain_id})` —
//! and verifies it against the pinned consensus pubkey (mirrors
//! `baseapp.ValidateVoteExtensions`). The `extension` bytes carry the signed
//! `(height, block_time, digest)`; the client binds `digest` to the resolved name's
//! `proof_root` and enforces freshness.
//!
//! Trust model (see `docs/xid-lightclient-finality.md`): weak subjectivity — the
//! caller pins `{valcons → (consensus pubkey, voting_power)}` + `chain_id` from a
//! signed app release, and this module fails closed when the pin is older than
//! `ws_period`. Because each attestation IS a consensus precommit, equivocation is
//! covered by CometBFT double-sign slashing. Security rules (each has a test):
//! verify against the PINNED pubkey; dedup by valcons within one consensus round;
//! strict `sum*3 > total*2` + a `min_power_bps` buffer; freshness + monotonic
//! height; WS pin-expiry.

use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signature, VerifyingKey};

/// Default power floor in basis points, set just over 2/3 to match the strict
/// `power*3 > total*2` supermajority check. The light client ([`crate::lightclient`])
/// keeps the pinned set tracking the LIVE set, so there is no stale-pin drift for
/// a larger buffer to absorb — and a larger buffer costs real liveness: at 80%,
/// two mid-sized validators in maintenance at once (~21% of stake on mainnet)
/// stranded xID resolution while the chain kept finalizing. >2/3 makes xID
/// finality available exactly whenever the chain itself is live.
pub const DEFAULT_MIN_POWER_BPS: u32 = 6667;

/// One pinned validator: its **consensus** ed25519 pubkey and voting power.
#[derive(Clone, Debug)]
pub struct PinnedValidator {
    pub pubkey: [u8; 32],
    pub voting_power: u64,
}

/// The pinned CONSENSUS validator set — the client's root of trust, shipped in
/// signed config and re-pinned within the weak-subjectivity window.
#[derive(Clone, Debug)]
pub struct PinnedSet {
    /// `valcons` → pinned validator.
    pub validators: HashMap<String, PinnedValidator>,
    /// Sum of `voting_power` (the finality denominator).
    pub total_power: u64,
    /// The chain id (bound into every CanonicalVoteExtension).
    pub chain_id: String,
    /// Unix seconds this pin was captured (weak-subjectivity clock).
    pub pinned_at_unix: i64,
    /// Chain height the pin was captured at; bundles older than this are rejected.
    pub pinned_at_height: u64,
}

impl PinnedSet {
    pub fn new(
        validators: HashMap<String, PinnedValidator>,
        chain_id: impl Into<String>,
        pinned_at_unix: i64,
        pinned_at_height: u64,
    ) -> Result<Self, String> {
        let chain_id = chain_id.into();
        if chain_id.trim().is_empty() || chain_id.trim() != chain_id {
            return Err("pin: chain_id must be non-empty and canonical".into());
        }
        if pinned_at_unix <= 0 {
            return Err("pin: pinned_at_unix must be positive".into());
        }
        if pinned_at_height == 0 {
            return Err("pin: pinned_at_height must be positive".into());
        }
        if validators.is_empty() {
            return Err("pin: no validators".into());
        }

        let mut pubkeys = HashSet::new();
        let mut total_power = 0u64;
        for (valcons, validator) in &validators {
            if valcons.trim().is_empty() || valcons.trim() != valcons {
                return Err("pin: valcons must be non-empty and canonical".into());
            }
            if validator.voting_power == 0 {
                return Err(format!("pin: validator {valcons} has zero voting power"));
            }
            if !pubkeys.insert(validator.pubkey) {
                return Err("pin: duplicate consensus pubkey".into());
            }
            total_power = total_power
                .checked_add(validator.voting_power)
                .ok_or_else(|| "pin: total voting power overflows u64".to_string())?;
        }
        Ok(Self {
            validators,
            total_power,
            chain_id,
            pinned_at_unix,
            pinned_at_height,
        })
    }
}

/// One validator's attestation from the RPC: its `valcons`, CometBFT's
/// `ExtensionSignature` (64 bytes), and the raw vote-extension payload bytes that
/// were signed.
#[derive(Clone, Debug)]
pub struct AttestationEntry {
    pub valcons: String,
    pub signature: Vec<u8>,
    pub vote_extension: Vec<u8>,
    /// The consensus round THIS extension was signed at. A commit has one round.
    /// Verification groups attestations by this field and requires quorum in one
    /// group, so an RPC cannot manufacture a quorum from votes across rounds.
    pub round: u64,
}

/// The finality bundle the client fetches for a digest. `height`/`round` are the
/// consensus height/round the extensions were signed at (shared across the commit);
/// `block_time_unix` is the canonical (≥2/3-agreed) signed time.
#[derive(Clone, Debug)]
pub struct FinalityBundle {
    pub digest_hex: String,
    pub height: u64,
    pub round: u64,
    pub block_time_unix: i64,
    pub attestations: Vec<AttestationEntry>,
}

#[derive(Clone, Copy, Debug)]
pub struct VerifyParams {
    pub now_unix: i64,
    pub skew_secs: i64,
    pub ws_period_secs: i64,
    pub min_power_bps: u32,
    pub max_height_seen: u64,
}

/// Why a bundle was rejected. All fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalityError {
    PinExpired,
    HeightBeforePin,
    Stale,
    HeightRollback,
    BadDigest,
    InsufficientPower { got: u64, total: u64, need_bps: u32 },
}

// --- protobuf wire helpers (just enough for CanonicalVoteExtension + the payload) ---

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

fn read_uvarint(b: &[u8]) -> Option<(u64, usize)> {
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

/// Reproduce exactly what CometBFT signs for a vote extension:
/// `MarshalDelimited(CanonicalVoteExtension{ bytes extension=1; sfixed64 height=2;
/// sfixed64 round=3; string chain_id=4 })` — proto3, so a zero `height`/`round`
/// field is OMITTED (must match the Go side, which is why round 0 drops the field).
pub fn canonical_vote_ext_bytes(extension: &[u8], height: i64, round: i64, chain_id: &str) -> Vec<u8> {
    let mut inner = Vec::new();
    if !extension.is_empty() {
        inner.push(0x0a); // field 1, wire type 2 (len-delimited)
        put_uvarint(extension.len() as u64, &mut inner);
        inner.extend_from_slice(extension);
    }
    if height != 0 {
        inner.push(0x11); // field 2, wire type 1 (64-bit)
        inner.extend_from_slice(&height.to_le_bytes());
    }
    if round != 0 {
        inner.push(0x19); // field 3, wire type 1 (64-bit)
        inner.extend_from_slice(&round.to_le_bytes());
    }
    if !chain_id.is_empty() {
        inner.push(0x22); // field 4, wire type 2 (len-delimited)
        put_uvarint(chain_id.len() as u64, &mut inner);
        inner.extend_from_slice(chain_id.as_bytes());
    }
    // MarshalDelimited = uvarint(len) ‖ message.
    let mut out = Vec::with_capacity(inner.len() + 2);
    put_uvarint(inner.len() as u64, &mut out);
    out.extend_from_slice(&inner);
    out
}

/// Parse the AttestationVoteExtension payload (`uint64 height=1; int64 block_time=2;
/// string digest=3`) → `(height, block_time, digest)`. Unknown fields are skipped.
fn parse_vote_extension(ext: &[u8]) -> Option<(u64, i64, String)> {
    let mut i = 0;
    let (mut height, mut block_time, mut digest) = (0u64, 0i64, String::new());
    while i < ext.len() {
        let tag = ext[i];
        i += 1;
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 0) => {
                let (v, n) = read_uvarint(&ext[i..])?;
                height = v;
                i += n;
            }
            (2, 0) => {
                let (v, n) = read_uvarint(&ext[i..])?;
                block_time = v as i64;
                i += n;
            }
            (3, 2) => {
                let (len, n) = read_uvarint(&ext[i..])?;
                i += n;
                let end = i.checked_add(len as usize)?;
                digest = String::from_utf8(ext.get(i..end)?.to_vec()).ok()?;
                i = end;
            }
            // skip unknown fields by wire type
            (_, 0) => {
                let (_, n) = read_uvarint(&ext[i..])?;
                i += n;
            }
            (_, 2) => {
                let (len, n) = read_uvarint(&ext[i..])?;
                // A malicious RPC controls `len`; add with overflow checks and
                // reject a field that claims to run past the buffer, so the cursor
                // can never wrap and re-read the same bytes (an infinite loop).
                i = i.checked_add(n)?.checked_add(len as usize)?;
                if i > ext.len() {
                    return None;
                }
            }
            (_, 1) => i += 8,
            (_, 5) => i += 4,
            _ => return None,
        }
    }
    Some((height, block_time, digest))
}

/// Verify a finality bundle against the pinned consensus set. On success returns
/// the bundle height (the caller advances `max_height_seen`). Fails closed.
pub fn verify_finality(
    bundle: &FinalityBundle,
    pinned: &PinnedSet,
    params: &VerifyParams,
) -> Result<u64, FinalityError> {
    if !crate::pin_within_weak_subjectivity(
        pinned.pinned_at_unix,
        params.now_unix,
        params.ws_period_secs,
        params.skew_secs,
    ) {
        return Err(FinalityError::PinExpired);
    }
    if bundle.height < pinned.pinned_at_height {
        return Err(FinalityError::HeightBeforePin);
    }
    // `block_time_unix` is attacker-controlled (from the RPC); a raw subtract +
    // `.abs()` overflows on i64::MIN (panics under overflow-checks, and in release
    // wraps to a small value that would silently PASS this staleness gate). Use
    // saturating arithmetic and compare magnitudes without ever calling `.abs()`.
    if params.now_unix.saturating_sub(bundle.block_time_unix).saturating_abs() > params.skew_secs {
        return Err(FinalityError::Stale);
    }
    if bundle.height < params.max_height_seen {
        return Err(FinalityError::HeightRollback);
    }
    // The digest must be valid 32-byte hex (it is what a name's Merkle proof roots at).
    match hex::decode(&bundle.digest_hex) {
        Ok(d) if d.len() == 32 => {}
        _ => return Err(FinalityError::BadDigest),
    }

    let mut counted_by_round: HashMap<u64, HashSet<&str>> = HashMap::new();
    let mut power_by_round: HashMap<u64, u64> = HashMap::new();
    for att in &bundle.attestations {
        // The payload must be for THIS bundle's height, digest, and canonical
        // block time. All three are controlled by the RPC until a signature
        // binds them, so none may be ignored here.
        let Some((ext_height, ext_bt, ext_digest)) = parse_vote_extension(&att.vote_extension)
        else {
            continue;
        };
        if ext_height != bundle.height
            || ext_digest != bundle.digest_hex
            || ext_bt != bundle.block_time_unix
        {
            continue;
        }
        let Some(v) = pinned.validators.get(&att.valcons) else {
            continue;
        };
        let counted = counted_by_round.entry(att.round).or_default();
        if counted.contains(att.valcons.as_str()) {
            continue;
        }
        let Ok(vk) = VerifyingKey::from_bytes(&v.pubkey) else { continue };
        let Some(sig) = sig_from_bytes(&att.signature) else { continue };
        // The exact bytes CometBFT signed, reproduced from the pinned chain_id.
        let msg = canonical_vote_ext_bytes(
            &att.vote_extension,
            bundle.height as i64,
            att.round as i64,
            &pinned.chain_id,
        );
        if vk.verify_strict(&msg, &sig).is_ok() {
            counted.insert(att.valcons.as_str());
            let power = power_by_round.entry(att.round).or_default();
            *power = power.saturating_add(v.voting_power);
        }
    }

    let total = pinned.total_power;
    // A CometBFT commit has one consensus round. Select the strongest single
    // round only. Summing power across rounds would allow a hostile RPC to join
    // several valid, sub-quorum vote sets into a commit that never existed.
    let power = power_by_round.values().copied().max().unwrap_or(0);
    let strict_supermajority = (power as u128) * 3 > (total as u128) * 2;
    let meets_buffer = (power as u128) * 10_000 >= (total as u128) * (params.min_power_bps as u128);
    if total == 0 || !strict_supermajority || !meets_buffer {
        return Err(FinalityError::InsufficientPower {
            got: power,
            total,
            need_bps: params.min_power_bps,
        });
    }
    Ok(bundle.height)
}

fn sig_from_bytes(bytes: &[u8]) -> Option<Signature> {
    let arr: [u8; 64] = bytes.try_into().ok()?;
    Some(Signature::from_bytes(&arr))
}

fn num_u64(v: Option<&serde_json::Value>) -> Option<u64> {
    let v = v?;
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

fn num_i64(v: Option<&serde_json::Value>) -> Option<i64> {
    let v = v?;
    v.as_i64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

fn b64_or_hex(s: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .ok()
        .or_else(|| hex::decode(s.trim()).ok())
}

/// Parse the `/xid/v1/attestations` response into a [`FinalityBundle`] for
/// `digest_hex`. `signature` is hex; `vote_extension` is base64 (proto `bytes` via
/// the gateway); `round` is read per-attestation. Verification still requires
/// one round to carry quorum.
/// Legacy `auto:consensus` entries (non-hex signature / empty extension) are dropped.
pub fn parse_bundle(digest_hex: &str, v: &serde_json::Value) -> Option<FinalityBundle> {
    let height = num_u64(v.get("height"))?;
    let block_time_unix = num_i64(v.get("block_time"))?;
    let atts = v.get("attestations")?.as_array()?;
    let response_round = num_u64(v.get("round"));
    let mut round = response_round.unwrap_or(0);
    let mut saw_round = response_round.is_some();
    let mut attestations = Vec::with_capacity(atts.len());
    for a in atts {
        let valcons = match a.get("validator_cons_addr").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => continue,
        };
        let Some(sig_hex) = a.get("signature").and_then(|x| x.as_str()) else { continue };
        let Ok(signature) = hex::decode(sig_hex.trim()) else { continue }; // drops "auto:consensus"
        let Some(vote_extension) =
            a.get("vote_extension").and_then(|x| x.as_str()).and_then(b64_or_hex)
        else {
            continue;
        };
        // Prefer the entry's signed round. If the API uses a shared top-level
        // round, apply it to entries that omit the field. Do not inherit a
        // previous entry's round because entries are independent.
        let att_round = num_u64(a.get("round")).or(response_round).unwrap_or(0);
        if !saw_round {
        round = att_round;
            saw_round = true;
        }
        attestations.push(AttestationEntry {
            valcons,
            signature,
            vote_extension,
            round: att_round,
        });
    }
    // The height and time the validators signed are inside every extension.
    // The top-level `height` is what the endpoint read from ONE stored entry,
    // and a validator that stopped signing (offline, jailed, unbonded) leaves
    // its last entry behind: read from that one, the height is old and the
    // current signatures of everyone else would not count. Take the newest
    // signed point among the entries for this digest instead. The signatures
    // still decide whether enough power stands behind it.
    let (height, block_time_unix) = attestations
        .iter()
        .filter_map(|att| parse_vote_extension(&att.vote_extension))
        .filter(|(_, _, digest)| digest == digest_hex)
        .map(|(height, block_time, _)| (height, block_time))
        .max()
        .unwrap_or((height, block_time_unix));
    Some(FinalityBundle { digest_hex: digest_hex.to_string(), height, round, block_time_unix, attestations })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    const DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const CHAIN: &str = "epix_1916-1";
    const HEIGHT: u64 = 200;
    const ROUND: u64 = 0;
    const BT: i64 = 1_000_090;

    /// Encode an AttestationVoteExtension payload (height=1, block_time=2, digest=3).
    fn vote_ext(height: u64, block_time: i64, digest_hex: &str) -> Vec<u8> {
        let mut b = Vec::new();
        b.push(0x08);
        put_uvarint(height, &mut b);
        b.push(0x10);
        put_uvarint(block_time as u64, &mut b);
        b.push(0x1a);
        put_uvarint(digest_hex.len() as u64, &mut b);
        b.extend_from_slice(digest_hex.as_bytes());
        b
    }

    /// A pinned set of `n` validators with the given powers + the signing keys.
    fn setup(powers: &[u64]) -> (PinnedSet, Vec<(String, SigningKey)>) {
        let mut validators = HashMap::new();
        let mut keys = Vec::new();
        for (i, &p) in powers.iter().enumerate() {
            let sk = key(i as u8 + 1);
            let valcons = format!("epixvalcons{i}");
            validators.insert(
                valcons.clone(),
                PinnedValidator { pubkey: sk.verifying_key().to_bytes(), voting_power: p },
            );
            keys.push((valcons, sk));
        }
        (
            PinnedSet::new(validators, CHAIN, 1_000_000, 100).unwrap(),
            keys,
        )
    }

    fn params() -> VerifyParams {
        VerifyParams {
            now_unix: 1_000_100,
            skew_secs: 120,
            ws_period_secs: 100_000,
            min_power_bps: DEFAULT_MIN_POWER_BPS,
            max_height_seen: 0,
        }
    }

    /// Build a bundle where `signers` (indices) sign the CanonicalVoteExtension.
    fn bundle(
        set: &PinnedSet,
        keys: &[(String, SigningKey)],
        signers: &[usize],
        height: u64,
        round: u64,
        block_time: i64,
        digest_hex: &str,
    ) -> FinalityBundle {
        let ext = vote_ext(height, block_time, digest_hex);
        let msg = canonical_vote_ext_bytes(&ext, height as i64, round as i64, &set.chain_id);
        let attestations = signers
            .iter()
            .map(|&i| {
                let (valcons, sk) = &keys[i];
                AttestationEntry {
                    valcons: valcons.clone(),
                    signature: sk.sign(&msg).to_bytes().to_vec(),
                    vote_extension: ext.clone(),
                    round,
                }
            })
            .collect();
        FinalityBundle { digest_hex: digest_hex.into(), height, round, block_time_unix: block_time, attestations }
    }

    #[test]
    fn all_validators_sign_verifies() {
        let (set, keys) = setup(&[1, 1, 1]);
        let b = bundle(&set, &keys, &[0, 1, 2], HEIGHT, ROUND, BT, DIGEST);
        assert_eq!(verify_finality(&b, &set, &params()), Ok(HEIGHT));
    }

    #[test]
    fn four_of_five_passes() {
        let (set, keys) = setup(&[1, 1, 1, 1, 1]);
        let b = bundle(&set, &keys, &[0, 1, 2, 3], HEIGHT, ROUND, BT, DIGEST);
        assert_eq!(verify_finality(&b, &set, &params()), Ok(HEIGHT));
    }

    #[test]
    fn exactly_two_thirds_is_rejected() {
        let (set, keys) = setup(&[1, 1, 1]);
        let b = bundle(&set, &keys, &[0, 1], HEIGHT, ROUND, BT, DIGEST);
        assert!(matches!(
            verify_finality(&b, &set, &params()),
            Err(FinalityError::InsufficientPower { .. })
        ));
    }

    #[test]
    fn just_over_two_thirds_passes_at_default_floor() {
        // The mainnet maintenance scenario the default floor must survive:
        // ~21% of stake offline (two mid-sized validators at once) while the
        // chain keeps finalizing. 700/1000 = 70% clears the strict 2/3 AND the
        // default 6667-bps floor — resolution stays live.
        let (set, keys) = setup(&[100, 100, 100, 100, 600]);
        let b = bundle(&set, &keys, &[4, 0], HEIGHT, ROUND, BT, DIGEST); // 700/1000 = 70%
        assert_eq!(verify_finality(&b, &set, &params()), Ok(HEIGHT));
    }

    #[test]
    fn power_buffer_still_enforced_when_raised() {
        // An operator can still demand a larger buffer: at 8000 bps the same
        // 70% bundle is rejected. Locks in that min_power_bps stays honored.
        let (set, keys) = setup(&[100, 100, 100, 100, 600]);
        let b = bundle(&set, &keys, &[4, 0], HEIGHT, ROUND, BT, DIGEST); // 700/1000 = 70%
        let mut p = params();
        p.min_power_bps = 8000;
        assert!(matches!(
            verify_finality(&b, &set, &p),
            Err(FinalityError::InsufficientPower { got: 700, total: 1000, need_bps: 8000 })
        ));
    }

    #[test]
    fn wrong_pinned_pubkey_not_credited() {
        let (mut set, keys) = setup(&[1, 1, 1]);
        // Repin validator 0 with an attacker key -> its signature won't verify.
        set.validators.get_mut(&keys[0].0).unwrap().pubkey = [9u8; 32];
        let b = bundle(&set, &keys, &[0, 1, 2], HEIGHT, ROUND, BT, DIGEST);
        assert!(matches!(
            verify_finality(&b, &set, &params()),
            Err(FinalityError::InsufficientPower { got: 2, .. })
        ));
    }

    #[test]
    fn duplicate_valcons_counts_once() {
        let (set, keys) = setup(&[1, 1, 1]);
        let mut b = bundle(&set, &keys, &[0], HEIGHT, ROUND, BT, DIGEST);
        let dup = b.attestations[0].clone();
        b.attestations.push(dup.clone());
        b.attestations.push(dup);
        assert!(matches!(
            verify_finality(&b, &set, &params()),
            Err(FinalityError::InsufficientPower { got: 1, .. })
        ));
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let (set, keys) = setup(&[1, 1, 1]);
        let mut b = bundle(&set, &keys, &[0, 1, 2], HEIGHT, ROUND, BT, DIGEST);
        b.attestations[0].signature[10] ^= 0xff;
        assert!(matches!(
            verify_finality(&b, &set, &params()),
            Err(FinalityError::InsufficientPower { got: 2, .. })
        ));
    }

    #[test]
    fn wrong_round_breaks_signatures() {
        let (set, keys) = setup(&[1, 1, 1]);
        // Signed at round 0, but each ATTESTATION claims round 5 -> sign-bytes
        // differ -> all fail. Round is authoritative per-attestation, so the
        // bundle-level `round` field alone no longer changes verification.
        let mut b = bundle(&set, &keys, &[0, 1, 2], HEIGHT, 0, BT, DIGEST);
        for a in &mut b.attestations {
            a.round = 5;
        }
        assert!(matches!(
            verify_finality(&b, &set, &params()),
            Err(FinalityError::InsufficientPower { got: 0, .. })
        ));
    }

    #[test]
    fn mixed_round_attestations_cannot_manufacture_quorum() {
        // Each signature is valid on its own, but no consensus round has more
        // than one third of the power. Aggregating them would accept a commit
        // that never existed.
        let (set, keys) = setup(&[1, 1, 1]);
        let a0 = bundle(&set, &keys, &[0], HEIGHT, 0, BT, DIGEST).attestations.remove(0);
        let a1 = bundle(&set, &keys, &[1], HEIGHT, 7, BT, DIGEST).attestations.remove(0);
        let a2 = bundle(&set, &keys, &[2], HEIGHT, 3, BT, DIGEST).attestations.remove(0);
        let b = FinalityBundle {
            digest_hex: DIGEST.into(),
            height: HEIGHT,
            round: 0,
            block_time_unix: BT,
            attestations: vec![a0, a1, a2],
        };
        assert!(matches!(
            verify_finality(&b, &set, &params()),
            Err(FinalityError::InsufficientPower {
                got: 1,
                total: 3,
                ..
            })
        ));
    }

    #[test]
    fn one_round_quorum_survives_mixed_round_noise() {
        let (set, keys) = setup(&[1, 1, 1, 1, 1]);
        let mut b = bundle(&set, &keys, &[0, 1, 2, 3], HEIGHT, 7, BT, DIGEST);
        let noise = bundle(&set, &keys, &[4], HEIGHT, 2, BT, DIGEST)
            .attestations
            .remove(0);
        b.attestations.push(noise);
        assert_eq!(verify_finality(&b, &set, &params()), Ok(HEIGHT));
    }

    #[test]
    fn digest_not_matching_bundle_is_skipped() {
        let (set, keys) = setup(&[1, 1, 1]);
        // The signed extension is for a DIFFERENT digest than the bundle claims.
        let other = "2222222222222222222222222222222222222222222222222222222222222222";
        let mut b = bundle(&set, &keys, &[0, 1, 2], HEIGHT, ROUND, BT, other);
        b.digest_hex = DIGEST.into();
        assert!(matches!(
            verify_finality(&b, &set, &params()),
            Err(FinalityError::InsufficientPower { got: 0, .. })
        ));
    }

    #[test]
    fn extension_height_must_match_bundle_height() {
        let (set, keys) = setup(&[1, 1, 1]);
        let mut b = bundle(&set, &keys, &[0, 1, 2], HEIGHT, ROUND, BT, DIGEST);
        let bad_ext = vote_ext(HEIGHT + 1, BT, DIGEST);
        let msg = canonical_vote_ext_bytes(&bad_ext, HEIGHT as i64, ROUND as i64, CHAIN);
        for (att, (_, key)) in b.attestations.iter_mut().zip(keys.iter()) {
            att.vote_extension = bad_ext.clone();
            att.signature = key.sign(&msg).to_bytes().to_vec();
        }
        assert!(matches!(
            verify_finality(&b, &set, &params()),
            Err(FinalityError::InsufficientPower { got: 0, .. })
        ));
    }

    #[test]
    fn stale_and_future_block_time_rejected() {
        let (set, keys) = setup(&[1, 1, 1]);
        let old = bundle(&set, &keys, &[0, 1, 2], HEIGHT, ROUND, 1_000_100 - 500, DIGEST);
        assert_eq!(verify_finality(&old, &set, &params()), Err(FinalityError::Stale));
        let fut = bundle(&set, &keys, &[0, 1, 2], HEIGHT, ROUND, 1_000_100 + 500, DIGEST);
        assert_eq!(verify_finality(&fut, &set, &params()), Err(FinalityError::Stale));
    }

    #[test]
    fn non_monotonic_height_rejected() {
        let (set, keys) = setup(&[1, 1, 1]);
        let mut p = params();
        p.max_height_seen = 300;
        let b = bundle(&set, &keys, &[0, 1, 2], 200, ROUND, BT, DIGEST);
        assert_eq!(verify_finality(&b, &set, &p), Err(FinalityError::HeightRollback));
    }

    #[test]
    fn expired_pin_fails_closed() {
        let (set, keys) = setup(&[1, 1, 1]);
        let mut p = params();
        p.now_unix = set.pinned_at_unix + p.ws_period_secs + 1;
        let b = bundle(&set, &keys, &[0, 1, 2], HEIGHT, ROUND, p.now_unix, DIGEST);
        assert_eq!(verify_finality(&b, &set, &p), Err(FinalityError::PinExpired));
    }

    #[test]
    fn future_pin_respects_clock_skew_boundary() {
        let (mut set, keys) = setup(&[1, 1, 1]);
        let p = params();
        let b = bundle(&set, &keys, &[0, 1, 2], HEIGHT, ROUND, BT, DIGEST);

        set.pinned_at_unix = p.now_unix + p.skew_secs;
        assert_eq!(verify_finality(&b, &set, &p), Ok(HEIGHT));

        set.pinned_at_unix += 1;
        assert_eq!(
            verify_finality(&b, &set, &p),
            Err(FinalityError::PinExpired)
        );
    }

    #[test]
    fn height_before_pin_rejected() {
        let (set, keys) = setup(&[1, 1, 1]);
        let b = bundle(&set, &keys, &[0, 1, 2], 50, ROUND, BT, DIGEST); // pin at 100
        assert_eq!(verify_finality(&b, &set, &params()), Err(FinalityError::HeightBeforePin));
    }

    #[test]
    fn round_zero_is_omitted_from_canonical_bytes() {
        // proto3: a zero sfixed64 field is omitted. round 0 vs round 1 must differ,
        // and round 0's encoding must NOT contain the round tag (0x19).
        let ext = vote_ext(HEIGHT, BT, DIGEST);
        let r0 = canonical_vote_ext_bytes(&ext, HEIGHT as i64, 0, CHAIN);
        let r1 = canonical_vote_ext_bytes(&ext, HEIGHT as i64, 1, CHAIN);
        assert_ne!(r0, r1);
        assert!(!r0.contains(&0x19), "round 0 must be omitted");
    }

    #[test]
    fn parse_bundle_round_trips() {
        use base64::Engine as _;
        let (set, keys) = setup(&[1, 1, 1]);
        let b = bundle(&set, &keys, &[0, 1, 2], HEIGHT, ROUND, BT, DIGEST);
        let atts: Vec<serde_json::Value> = b
            .attestations
            .iter()
            .map(|a| {
                serde_json::json!({
                    "validator_cons_addr": a.valcons,
                    "signature": hex::encode(&a.signature),
                    "vote_extension": base64::engine::general_purpose::STANDARD.encode(&a.vote_extension),
                    "round": ROUND.to_string(),
                })
            })
            .collect();
        let json = serde_json::json!({
            "height": HEIGHT.to_string(),
            "block_time": BT.to_string(),
            "attestations": atts,
        });
        let parsed = parse_bundle(DIGEST, &json).expect("parses");
        assert_eq!(parsed.attestations.len(), 3);
        assert_eq!(verify_finality(&parsed, &set, &params()), Ok(HEIGHT));
    }

    /// What the chain answers after a validator that signed this digest left
    /// the set: its last entry stays stored, listed first, and the top-level
    /// height is read from it. The current signatures of the others still
    /// prove the digest.
    #[test]
    fn a_stale_entry_listed_first_does_not_hide_the_current_signatures() {
        use base64::Engine as _;
        let (set, keys) = setup(&[1, 1, 1, 1]);
        let stale_height = HEIGHT - 50;
        let stale = bundle(&set, &keys, &[0], stale_height, ROUND, BT - 60, DIGEST);
        let current = bundle(&set, &keys, &[1, 2, 3], HEIGHT, ROUND, BT, DIGEST);
        let atts: Vec<serde_json::Value> = stale
            .attestations
            .iter()
            .chain(&current.attestations)
            .map(|a| {
                serde_json::json!({
                    "validator_cons_addr": a.valcons,
                    "signature": hex::encode(&a.signature),
                    "vote_extension": base64::engine::general_purpose::STANDARD.encode(&a.vote_extension),
                    "round": ROUND.to_string(),
                })
            })
            .collect();
        let json = serde_json::json!({
            "height": stale_height.to_string(),
            "block_time": BT.to_string(),
            "attestations": atts,
        });
        let parsed = parse_bundle(DIGEST, &json).expect("parses");
        assert_eq!(parsed.height, HEIGHT);
        assert_eq!(parsed.block_time_unix, BT);
        assert_eq!(verify_finality(&parsed, &set, &params()), Ok(HEIGHT));
        // The stale signer alone proves nothing, whatever height is claimed.
        let json = serde_json::json!({
            "height": HEIGHT.to_string(),
            "block_time": BT.to_string(),
            "attestations": [atts[0].clone()],
        });
        let parsed = parse_bundle(DIGEST, &json).expect("parses");
        assert!(verify_finality(&parsed, &set, &params()).is_err());
    }

    #[test]
    fn parse_bundle_drops_auto_consensus() {
        let json = serde_json::json!({
            "height": "5", "block_time": "1",
            "attestations": [{ "validator_cons_addr": "", "signature": "auto:consensus", "vote_extension": "" }],
        });
        let parsed = parse_bundle("d", &json).unwrap();
        assert!(parsed.attestations.is_empty());
    }
}
