//! Lossless wire representation for Hello only. Restore the exact padded
//! fields before the ordinary verifier sees them. EVX always uses text.

use super::{CLASSICAL, LEN, PUBLIC};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::io;

// (padded Base64 characters, raw bytes), in possession proof order.
const FIELDS: [(usize, usize); 3] = [
    (CLASSICAL, 65),
    (PUBLIC, 1952),
    (LEN - CLASSICAL - PUBLIC, 3309),
];
pub(crate) const WIRE_LEN: usize = FIELDS[0].1 + FIELDS[1].1 + FIELDS[2].1;
pub(crate) type ResponderKey = [u8; FIELDS[1].1];
pub(crate) type KeyTag = [u8; 32];
pub(crate) const TAGGED_LEN: usize = WIRE_LEN + 32;
const SHORT_ACK_LEN: usize = WIRE_LEN - FIELDS[1].1;
const KEY_RANGE: std::ops::Range<usize> = FIELDS[0].1..FIELDS[0].1 + FIELDS[1].1;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid binary Hello proof")
}

pub(crate) fn pack(mut proof: &[u8]) -> io::Result<Vec<u8>> {
    if proof.len() != LEN {
        return Err(invalid());
    }
    let mut raw = vec![0; WIRE_LEN];
    let mut output = raw.as_mut_slice();
    for (chars, bytes) in FIELDS {
        let (field, remaining) = proof.split_at(chars);
        let (dest, rest) = output.split_at_mut(bytes);
        if STANDARD.decode_slice(field, dest).ok() != Some(bytes) {
            return Err(invalid());
        }
        proof = remaining;
        output = rest;
    }
    Ok(raw)
}

pub(crate) fn unpack(mut raw: &[u8]) -> io::Result<Vec<u8>> {
    if raw.len() != WIRE_LEN {
        return Err(invalid());
    }
    let mut proof = String::with_capacity(LEN);
    for (_, bytes) in FIELDS {
        let (field, rest) = raw.split_at(bytes);
        STANDARD.encode_string(field, &mut proof);
        raw = rest;
    }
    Ok(proof.into_bytes())
}

/// A different tag on each Noise link keeps the cache hint local to that
/// handshake. The tag selects a wire format and grants no authority.
pub(crate) fn key_tag(hash: &[u8; 32], key: &ResponderKey) -> KeyTag {
    let mut hasher = blake3::Hasher::new_derive_key("EpixNet EDX2 HelloAck key hint v1");
    hasher.update(hash);
    hasher.update(key);
    *hasher.finalize().as_bytes()
}

pub(crate) fn unpack_hello(raw: &[u8], compact: bool) -> io::Result<(Vec<u8>, Option<KeyTag>)> {
    if compact && raw.len() == TAGGED_LEN {
        let (proof, tag) = raw.split_at(WIRE_LEN);
        return Ok((unpack(proof)?, Some(tag.try_into().map_err(|_| invalid())?)));
    }
    Ok((unpack(raw)?, None))
}

fn responder_key(raw: &[u8]) -> io::Result<&ResponderKey> {
    raw.get(KEY_RANGE)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(invalid)
}

/// Read the public key from the fresh proof itself. A rotated key or
/// an ephemeral responder automatically sends the complete proof.
pub(crate) fn pack_ack(proof: &[u8], hint: Option<(&[u8; 32], KeyTag)>) -> io::Result<Vec<u8>> {
    let mut raw = pack(proof)?;
    if let Some((hash, tag)) = hint {
        if tag == key_tag(hash, responder_key(&raw)?) {
            raw.drain(KEY_RANGE);
        }
    }
    Ok(raw)
}

/// Restore the complete proof for the normal verifier. A shortened Ack
/// is legal only if the dialer requested it with this exact cached key.
pub(crate) fn unpack_ack(
    raw: &[u8],
    requested: Option<&ResponderKey>,
) -> io::Result<(Vec<u8>, Box<ResponderKey>)> {
    let full;
    let raw = match raw.len() {
        WIRE_LEN => raw,
        SHORT_ACK_LEN => {
            let key = requested.ok_or_else(invalid)?;
            let (classic, dsa) = raw.split_at(KEY_RANGE.start);
            full = [classic, key.as_slice(), dsa].concat();
            &full
        }
        _ => return Err(invalid()),
    };
    Ok((unpack(raw)?, Box::new(*responder_key(raw)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{msg::caps, noise};

    #[test]
    fn compact_ack_restores_both_signatures_and_rechecks_the_new_binding() {
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let flags = caps::BINARY_HELLO | caps::COMPACT_HELLO;
        let role = noise::Role::Responder;
        let first = noise::sign_binding(&[1; 32], &key, &[6; 32], role, flags, "1").unwrap();
        let full = pack_ack(&first, None).unwrap();
        let (restored, public) = unpack_ack(&full, None).unwrap();
        assert_eq!(first, restored);

        let hash = [2; 32];
        let tag = key_tag(&hash, &public);
        assert_ne!(tag, key_tag(&[1; 32], &public));
        let fresh = noise::sign_binding(&hash, &key, &[6; 32], role, flags, "1").unwrap();
        let short = pack_ack(&fresh, Some((&hash, tag))).unwrap();
        assert_eq!(short.len(), 3374);
        assert!(unpack_ack(&short, None).is_err());
        assert!(unpack_ack(&short[1..], Some(&public)).is_err());
        let (restored, next) = unpack_ack(&short, Some(&public)).unwrap();
        assert_eq!(restored, fresh);
        assert_eq!(next, public);
        let valid = |proof: &[u8], hash, flags| {
            noise::verify_binding(&hash, &address, proof, role, flags, "1").is_some()
        };
        assert!(valid(&restored, hash, flags));
        assert!(!valid(&restored, [1; 32], flags));
        assert!(!valid(&restored, hash, flags ^ caps::COMPACT_HELLO));
        for offset in [1, FIELDS[0].1] {
            let mut changed = short.clone();
            changed[offset] ^= 1;
            let (proof, _) = unpack_ack(&changed, Some(&public)).unwrap();
            assert!(!valid(&proof, hash, flags));
        }

        let rotated = noise::sign_binding(&hash, &key, &[7; 32], role, flags, "1").unwrap();
        let full = pack_ack(&rotated, Some((&hash, tag))).unwrap();
        assert_eq!(full.len(), WIRE_LEN);
        let (proof, new_key) = unpack_ack(&full, Some(&public)).unwrap();
        assert_ne!(new_key, public);
        assert_eq!(proof, rotated);
        assert!(valid(&proof, hash, flags));
        let (wrong, _) = unpack_ack(&short, Some(&new_key)).unwrap();
        assert!(!valid(&wrong, hash, flags));
    }

    #[test]
    fn hello_key_tag_requires_opt_in_and_exact_framing() {
        let mut hello = vec![0; WIRE_LEN];
        let proof = unpack(&hello).unwrap();
        assert_eq!(unpack_hello(&hello, true).unwrap(), (proof.clone(), None));
        hello.extend_from_slice(&[3; 32]);
        assert_eq!(hello.len(), 5358);
        assert!(unpack_hello(&hello, false).is_err());
        assert_eq!(unpack_hello(&hello, true).unwrap(), (proof, Some([3; 32])));
        assert!(unpack_hello(&hello[1..], true).is_err());
        hello.push(0);
        assert!(unpack_hello(&hello, true).is_err());
    }

    #[test]
    fn binary_round_trip_restores_the_full_signed_proof() {
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let caps = caps::BINARY_HELLO | caps::MESH;
        for role in [noise::Role::Initiator, noise::Role::Responder] {
            let proof = noise::sign_binding(&[4; 32], &key, &[6; 32], role, caps, "1").unwrap();
            let raw = pack(&proof).unwrap();
            assert_eq!(raw.len(), 5326);
            assert_eq!(unpack(&raw).unwrap(), proof);
            let valid = |bytes: &[u8], flags, hash| {
                let restored = unpack(bytes).unwrap();
                noise::verify_binding(&[hash; 32], &address, &restored, role, flags, "1").is_some()
            };
            assert!(valid(&raw, caps, 4));
            assert!(!valid(&raw, caps ^ caps::BINARY_HELLO, 4));
            assert!(!valid(&raw, caps, 5));
            for position in [1, 65, 2017] {
                let mut changed = raw.clone();
                changed[position] ^= 1;
                assert!(!valid(&changed, caps, 4));
            }
            assert!(unpack(&raw[..raw.len() - 1]).is_err());
            assert!(unpack(&proof).is_err());
            let mut bad = proof;
            bad[0] = b'!';
            assert!(pack(&bad).is_err());
        }
    }
}
