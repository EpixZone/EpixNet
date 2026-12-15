//! One request and reply between xite owners over EDX. Noise NN supplies
//! fresh ephemeral keys and directional encryption. The destination signs
//! the transcript before the caller discloses its address or any guest data.
//! The caller's proof travels inside the encrypted request. A cache can
//! forward opaque packets but cannot read them or impersonate either owner.

use serde::{Deserialize, Serialize};
use snow::{HandshakeState, TransportState};

pub const MAX_DATA: usize = 2800;
const ADDRESS_LEN: usize = 43;
const SIGNATURE_LEN: usize = 88; // Base64 of 65 bytes.
const HEADER: usize = ADDRESS_LEN + SIGNATURE_LEN;
const TAG: usize = 16;
const HANDSHAKE: usize = 32 + TAG;
const PROTOCOL: &str = "Noise_NN_25519_ChaChaPoly_BLAKE2s";

/// Postcard variants are append-only, like the parent EDX request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Packet {
    Open { target: String, hello: [u8; 32] },
    Request { id: [u8; 32], ciphertext: Vec<u8> },
}

fn builder(target: &str) -> Option<snow::Builder<'_>> {
    if target.len() != ADDRESS_LEN || !epix_crypt::is_valid_address(target) {
        return None;
    }
    snow::Builder::with_resolver(
        PROTOCOL.parse().ok()?,
        Box::new(crate::noise_crypto::Resolver),
    )
    .prologue(target.as_bytes())
    .ok()
}

fn binding(role: &str, hash: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut text = format!("EpixNet/EDX/EVX-CONNECT/v1/{role}\n");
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

fn decrypt(channel: &mut TransportState, record: &[u8], header: usize) -> Option<Vec<u8>> {
    if !(header + TAG..=header + MAX_DATA + TAG).contains(&record.len()) {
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
        let mut hello = [0; 32];
        handshake.write_message(&[], &mut hello).ok()?;
        let target = target.to_owned();
        let packet = Packet::Open {
            target: target.clone(),
            hello,
        };
        Some((Self { handshake, target }, packet))
    }

    /// Return a usable channel only if the requested owner signed the
    /// transcript of this particular handshake.
    pub fn verify(mut self, reply: &[u8]) -> Option<Outbound> {
        if reply.len() != HANDSHAKE + SIGNATURE_LEN {
            return None;
        }
        let (message, sig) = reply.split_at(HANDSHAKE);
        self.handshake.read_message(message, &mut []).ok()?;
        let id = self.handshake.get_handshake_hash().try_into().ok()?;
        if !epix_crypt::verify(
            &binding("target", &id),
            &self.target,
            std::str::from_utf8(sig).ok()?,
        ) {
            return None;
        }
        Some(Outbound {
            id,
            channel: self.handshake.into_transport_mode().ok()?,
        })
    }
}

pub struct Outbound {
    id: [u8; 32],
    channel: TransportState,
}

impl Outbound {
    pub fn request(self, source: &str, key: &str, data: &[u8]) -> Option<(PendingReply, Packet)> {
        if data.len() > MAX_DATA || source.len() != ADDRESS_LEN {
            return None;
        }
        let signature = epix_crypt::sign(&binding("source", &self.id), key).ok()?;
        let plain = [source.as_bytes(), signature.as_bytes(), data].concat();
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
        decrypt(&mut self.0, record, 0)
    }
}

pub struct Inbound {
    id: [u8; 32],
    channel: TransportState,
}

impl Inbound {
    pub fn open(target: &str, key: &str, hello: &[u8; 32]) -> Option<(Self, Vec<u8>)> {
        let mut handshake = builder(target)?.build_responder().ok()?;
        handshake.read_message(hello, &mut []).ok()?;
        let mut response = vec![0; HANDSHAKE];
        handshake.write_message(&[], &mut response).ok()?;
        let id = handshake.get_handshake_hash().try_into().ok()?;
        let signature = epix_crypt::sign(&binding("target", &id), key).ok()?;
        response.extend_from_slice(signature.as_bytes());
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
        let plain = decrypt(&mut self.channel, record, HEADER)?;
        let source = std::str::from_utf8(&plain[..ADDRESS_LEN]).ok()?;
        let sig = std::str::from_utf8(&plain[ADDRESS_LEN..HEADER]).ok()?;
        if !epix_crypt::verify(&binding("source", &self.id), source, sig) {
            return None;
        }
        Some((
            Reply(self.channel),
            source.to_string(),
            plain[HEADER..].to_vec(),
        ))
    }
}

pub struct Reply(TransportState);

impl Reply {
    pub fn send(self, data: &[u8]) -> Option<Vec<u8>> {
        if data.len() > MAX_DATA {
            return None;
        }
        Some(seal(self.0, data)?.1)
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
        let (_, bad) = Inbound::open(&to, &other, &hello).unwrap();
        assert!(dial.verify(&bad).is_none());
        let (_, proof) = Inbound::open(&to, &key, &hello).unwrap();
        assert!(Dial::start(&to).unwrap().0.verify(&proof).is_none());
        assert!(Inbound::open(&to, &key, &[0; 32]).is_none());
    }

    #[test]
    fn evx_connect_authenticates_both_ends_and_binds_each_record() {
        let (from, source_key) = keys();
        let (to, key) = keys();
        let round = || {
            let (dial, Packet::Open { hello, .. }) = Dial::start(&to).unwrap() else {
                unreachable!()
            };
            let (server, proof) = Inbound::open(&to, &key, &hello).unwrap();
            (dial.verify(&proof).unwrap(), server)
        };
        let (client, server) = round();
        let (reply, Packet::Request { ciphertext, .. }) =
            client.request(&from, &source_key, &[42; MAX_DATA]).unwrap()
        else {
            unreachable!()
        };
        assert!(!ciphertext.windows(from.len()).any(|w| w == from.as_bytes()));
        assert!(!ciphertext.windows(32).any(|w| w == [42; 32]));
        assert!(round().1.read(&ciphertext).is_none());
        let (answer, source, data) = server.read(&ciphertext).unwrap();
        assert_eq!(source, from);
        assert_eq!(data, vec![42; MAX_DATA]);
        let mut bytes = answer.send(&[7; MAX_DATA]).unwrap();
        bytes[0] ^= 1;
        assert!(reply.read(&bytes).is_none());
        let (client, server) = round();
        let (_, Packet::Request { ciphertext, .. }) =
            client.request(&from, &key, b"hello").unwrap()
        else {
            unreachable!()
        };
        assert!(server.read(&ciphertext).is_none());
        assert!(round()
            .0
            .request(&from, &source_key, &[0; MAX_DATA + 1])
            .is_none());
    }
}
