//! One request and reply between xite owners over EDX. Noise NNhfs supplies
//! fresh ephemeral keys and directional encryption. The destination signs
//! the transcript before the caller discloses its address or any guest data.
//! The caller's proof travels inside the encrypted request. A cache can
//! forward opaque packets but cannot read them or impersonate either owner.

use crate::{noise_kem, proof};
use serde::{Deserialize, Serialize};
use snow::{HandshakeState, TransportState};

pub const MAX_DATA: usize = 2800;
// A legacy source always begins with ASCII 'e'. A separate marker keeps
// native senders unambiguous even if their prefix looks like a full address.
const LEGACY_LEN: usize = 43;
const NATIVE_SOURCE: u8 = 1;
const MIN_HEADER: usize = LEGACY_LEN + proof::LEN;
const MAX_HEADER: usize = 1 + epix_crypt::PQ_XITE_LEN + proof::LEN;
const TAG: usize = 16;
const HANDSHAKE: usize = noise_kem::NN_REPLY;
const PROTOCOL: &str = "Noise_NNhfs_25519+MLKEM1024_ChaChaPoly_BLAKE2s";

/// Postcard variants are append-only, like the parent EDX request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Packet {
    Open { target: String, hello: Vec<u8> },
    Request { id: [u8; 32], ciphertext: Vec<u8> },
}

fn builder(target: &str) -> Option<snow::Builder<'_>> {
    if !epix_crypt::is_xite_address(target) {
        return None;
    }
    noise_kem::builder("NNhfs", PROTOCOL)
        .prologue(target.as_bytes())
        .ok()
}

fn binding(role: &str, hash: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut text = format!("EpixNet/EDX/EVX-CONNECT/v2/{role}\n");
    for b in hash {
        let _ = write!(text, "{b:02x}");
    }
    text
}

fn seal(mut channel: TransportState, data: &[u8]) -> Option<(TransportState, Vec<u8>)> {
    let mut record = vec![0; data.len() + TAG];
    channel.write_message(data, &mut record).ok()?;
    Some((channel, record))
}

fn decrypt(
    channel: &mut TransportState,
    record: &[u8],
    min_header: usize,
    max_header: usize,
) -> Option<Vec<u8>> {
    if !(min_header + TAG..=max_header + MAX_DATA + TAG).contains(&record.len()) {
        return None;
    }
    let mut plain = vec![0; record.len() - TAG];
    channel.read_message(record, &mut plain).ok()?;
    Some(plain)
}

/// Pending anonymous preflight. One fresh handshake per candidate.
pub struct Dial {
    handshake: HandshakeState,
    target: String,
}

impl Dial {
    pub fn start(target: &str) -> Option<(Self, Packet)> {
        let mut handshake = builder(target)?.build_initiator().ok()?;
        let mut hello = vec![0; noise_kem::FIRST];
        if handshake.write_message(&[], &mut hello).ok()? != hello.len() {
            return None;
        }
        let target = target.to_owned();
        let packet = Packet::Open {
            target: target.clone(),
            hello,
        };
        Some((Self { handshake, target }, packet))
    }

    /// Return a usable channel only if the requested owner signed the
    /// transcript of this particular handshake.
    pub fn verify(mut self, reply: &[u8], expected: Option<&str>) -> Option<Outbound> {
        if reply.len() != HANDSHAKE + proof::LEN {
            return None;
        }
        let (message, sig) = reply.split_at(HANDSHAKE);
        self.handshake.read_message(message, &mut []).ok()?;
        let id = self.handshake.get_handshake_hash().try_into().ok()?;
        let public = proof::verify_xite(&binding("target", &id), &self.target, sig, expected)?;
        Some(Outbound {
            target_key: public.to_owned(),
            id,
            channel: self.handshake.into_transport_mode().ok()?,
        })
    }
}

pub struct Outbound {
    target_key: String,
    id: [u8; 32],
    channel: TransportState,
}

impl Outbound {
    pub fn target_key(&self) -> &str {
        &self.target_key
    }

    pub fn request(
        self,
        source: &str,
        key: &str,
        seed: &[u8; 32],
        data: &[u8],
    ) -> Option<(PendingReply, Packet)> {
        if data.len() > MAX_DATA || !epix_crypt::is_xite_address(source) {
            return None;
        }
        let marker: &[u8] = if epix_crypt::is_pq_xite(source) {
            &[NATIVE_SOURCE]
        } else {
            &[]
        };
        let signature = proof::sign_xite(&binding("source", &self.id), source, key, seed).ok()?;
        let plain = [marker, source.as_bytes(), signature.as_slice(), data].concat();
        let (channel, ciphertext) = seal(self.channel, &plain)?;
        Some((
            PendingReply(channel),
            Packet::Request {
                id: self.id,
                ciphertext,
            },
        ))
    }
}

pub struct PendingReply(TransportState);

impl PendingReply {
    pub fn read(mut self, record: &[u8]) -> Option<Vec<u8>> {
        decrypt(&mut self.0, record, 0, 0)
    }
}

pub struct Inbound {
    id: [u8; 32],
    channel: TransportState,
}

impl Inbound {
    pub fn open(target: &str, key: &str, seed: &[u8; 32], hello: &[u8]) -> Option<(Self, Vec<u8>)> {
        if hello.len() != noise_kem::FIRST {
            return None;
        }
        let mut handshake = builder(target)?.build_responder().ok()?;
        handshake.read_message(hello, &mut []).ok()?;
        let mut response = vec![0; HANDSHAKE];
        if handshake.write_message(&[], &mut response).ok()? != response.len() {
            return None;
        }
        let id = handshake.get_handshake_hash().try_into().ok()?;
        let signature = proof::sign_xite(&binding("target", &id), target, key, seed).ok()?;
        response.extend_from_slice(signature.as_slice());
        Some((
            Self {
                id,
                channel: handshake.into_transport_mode().ok()?,
            },
            response,
        ))
    }

    pub fn id(&self) -> [u8; 32] {
        self.id
    }

    /// Consume the channel even on failure. The owner removes it from
    /// the pending table before inspecting any peer-controlled bytes.
    pub fn read(mut self, record: &[u8]) -> Option<(Reply, String, Vec<u8>)> {
        let plain = decrypt(&mut self.channel, record, MIN_HEADER, MAX_HEADER)?;
        let (address, rest) = match plain.as_slice() {
            [NATIVE_SOURCE, body @ ..] => body.split_at_checked(epix_crypt::PQ_XITE_LEN)?,
            [b'e', ..] => plain.split_at_checked(LEGACY_LEN)?,
            _ => return None,
        };
        let source = std::str::from_utf8(address).ok()?;
        let (signature, data) = rest.split_at_checked(proof::LEN)?;
        if data.len() > MAX_DATA {
            return None;
        }
        let source_key = proof::verify_xite(&binding("source", &self.id), source, signature, None)?;
        Some((
            Reply {
                channel: self.channel,
                source_key: source_key.to_owned(),
            },
            source.to_string(),
            data.to_vec(),
        ))
    }
}

pub struct Reply {
    channel: TransportState,
    source_key: String,
}

impl Reply {
    pub fn source_key(&self) -> &str {
        &self.source_key
    }

    pub fn send(self, data: &[u8]) -> Option<Vec<u8>> {
        if data.len() > MAX_DATA {
            return None;
        }
        Some(seal(self.channel, data)?.1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> (String, String) {
        let key = epix_crypt::new_seed();
        (epix_crypt::privatekey_to_address(&key).unwrap(), key)
    }

    #[test]
    fn evx_connect_rejects_a_cache_wrong_owner_and_replayed_hello() {
        let (to, key) = keys();
        let (_, other) = keys();
        let (dial, Packet::Open { hello, .. }) = Dial::start(&to).unwrap() else {
            unreachable!()
        };
        let (_, bad) = Inbound::open(&to, &other, &[1; 32], &hello).unwrap();
        assert!(dial.verify(&bad, None).is_none());
        let (_, proof) = Inbound::open(&to, &key, &[1; 32], &hello).unwrap();
        assert!(Dial::start(&to).unwrap().0.verify(&proof, None).is_none());
        assert!(Inbound::open(&to, &key, &[1; 32], &[0; 32]).is_none());
        let (dial, Packet::Open { hello, .. }) = Dial::start(&to).unwrap() else {
            unreachable!()
        };
        let (_, reply) = Inbound::open(&to, &key, &[1; 32], &hello).unwrap();
        let pin = epix_crypt::hybrid::public_key(&[2; 32]);
        assert!(dial.verify(&reply, Some(&pin)).is_none());
    }

    #[test]
    fn evx_connect_accepts_native_and_legacy_owners_in_both_directions() {
        let (legacy, key) = keys();
        let seed = [9; 32];
        let native = epix_crypt::pq_xite_address(
            &epix_crypt::private_to_compressed_pubkey(&key).unwrap(),
            &epix_crypt::hybrid::public_key(&seed),
        )
        .unwrap();
        for (from, to) in [(&legacy, &native), (&native, &legacy)] {
            let (dial, Packet::Open { hello, .. }) = Dial::start(to).unwrap() else {
                unreachable!()
            };
            let (listener, proof) = Inbound::open(to, &key, &seed, &hello).unwrap();
            let caller = dial.verify(&proof, None).unwrap();
            let (reply, Packet::Request { ciphertext, .. }) =
                caller.request(from, &key, &seed, &[8; MAX_DATA]).unwrap()
            else {
                unreachable!()
            };
            let (response, source, request) = listener.read(&ciphertext).unwrap();
            assert_eq!(&source, from);
            assert_eq!(request, vec![8; MAX_DATA]);
            assert_eq!(reply.read(&response.send(b"yes").unwrap()).unwrap(), b"yes");
        }
    }

    #[test]
    fn evx_connect_authenticates_both_ends_and_binds_each_record() {
        let (from, source_key) = keys();
        let (to, key) = keys();
        let round = || {
            let (dial, Packet::Open { hello, .. }) = Dial::start(&to).unwrap() else {
                unreachable!()
            };
            let (server, proof) = Inbound::open(&to, &key, &[1; 32], &hello).unwrap();
            (dial.verify(&proof, None).unwrap(), server)
        };
        let (client, server) = round();
        assert_eq!(
            client.target_key(),
            epix_crypt::hybrid::public_key(&[1; 32])
        );
        let (reply, Packet::Request { ciphertext, .. }) = client
            .request(&from, &source_key, &[2; 32], &[42; MAX_DATA])
            .unwrap()
        else {
            unreachable!()
        };
        assert!(!ciphertext.windows(from.len()).any(|w| w == from.as_bytes()));
        assert!(!ciphertext.windows(32).any(|w| w == [42; 32]));
        assert!(round().1.read(&ciphertext).is_none());
        let (answer, source, data) = server.read(&ciphertext).unwrap();
        assert_eq!(source, from);
        assert_eq!(
            answer.source_key(),
            epix_crypt::hybrid::public_key(&[2; 32])
        );
        assert_eq!(data, vec![42; MAX_DATA]);
        let mut bytes = answer.send(&[7; MAX_DATA]).unwrap();
        bytes[0] ^= 1;
        assert!(reply.read(&bytes).is_none());
        let (client, server) = round();
        let (_, Packet::Request { ciphertext, .. }) =
            client.request(&from, &key, &[2; 32], b"hello").unwrap()
        else {
            unreachable!()
        };
        assert!(server.read(&ciphertext).is_none());
        assert!(round()
            .0
            .request(&from, &source_key, &[2; 32], &[0; MAX_DATA + 1])
            .is_none());
    }
}
