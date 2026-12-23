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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{msg::caps, noise};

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
