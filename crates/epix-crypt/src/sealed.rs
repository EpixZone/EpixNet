//! Bounded one-recipient hybrid boxes. X-Wing draft 06 supplies the hybrid
//! shared secret. Each encryption has its own encapsulation and nonce. The
//! caller authenticates the recipient key and provides the expected context.
//! These static recipient keys do not provide forward secrecy.
use base64::{engine::general_purpose::STANDARD, Engine};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit, Nonce,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x_wing::{
    Ciphertext, DecapsulationKeyRejectNonContrib, Decapsulator, Encapsulate, EncapsulationKey,
    KeyExport, TryDecapsulate, CIPHERTEXT_SIZE, ENCAPSULATION_KEY_SIZE,
};
use zeroize::Zeroizing;

const HEADER: &[u8] = b"EPXW\x01";
const LABEL: &[u8] = b"EpixNet/XWing-HKDF-SHA256-ChaCha20Poly1305/v1";
pub const OVERHEAD: usize = HEADER.len() + CIPHERTEXT_SIZE + 12 + 16;
pub const MAX_PLAINTEXT: usize = 256 * 1024;
const INVALID: &str = "Invalid hybrid envelope";

/// The node derives one X-Wing recipient seed per linked signing address.
pub const XID_RECIPIENT_DOMAIN: &str = "epix/xid/recipient/x-wing/v1";

pub fn public_key(seed: &[u8; 32]) -> String {
    let secret = DecapsulationKeyRejectNonContrib::from(*seed);
    STANDARD.encode(secret.encapsulation_key().to_bytes())
}

fn recipient(input: &str) -> Option<EncapsulationKey> {
    let mut bytes = [0; ENCAPSULATION_KEY_SIZE];
    if input.len() != base64::encoded_len(bytes.len(), true)?
        || STANDARD.decode_slice(input, &mut bytes).ok()? != bytes.len()
    {
        return None;
    }
    EncapsulationKey::try_from(bytes.as_slice()).ok()
}

pub fn valid_public_key(input: &str) -> bool {
    recipient(input).is_some()
}

fn cipher(key: &EncapsulationKey, ct: &Ciphertext, secret: x_wing::SharedKey) -> ChaCha20Poly1305 {
    let shared = Zeroizing::new(secret);
    let salt = Sha256::new()
        .chain_update(LABEL)
        .chain_update(key.to_bytes())
        .chain_update(ct)
        .finalize();
    let mut output = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&salt), &shared)
        .expand(LABEL, output.as_mut())
        .expect("32-byte HKDF");
    ChaCha20Poly1305::new((&*output).into())
}

pub fn seal(public: &str, context: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    if plaintext.len() > MAX_PLAINTEXT || context.is_empty() {
        return Err(INVALID.into());
    }
    let key = recipient(public).ok_or("Invalid X-Wing recipient")?;
    let (ct, shared) = key.encapsulate();
    let mut nonce = Nonce::default();
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    let body = cipher(&key, &ct, shared)
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: context,
            },
        )
        .map_err(|_| INVALID)?;
    Ok([HEADER, ct.as_slice(), nonce.as_slice(), &body].concat())
}

pub fn open(seed: &[u8; 32], context: &[u8], bytes: &[u8]) -> Result<Vec<u8>, String> {
    if !(OVERHEAD..=OVERHEAD + MAX_PLAINTEXT).contains(&bytes.len()) || context.is_empty() {
        return Err(INVALID.into());
    }
    let packet = bytes.strip_prefix(HEADER).ok_or(INVALID)?;
    let (ct, packet) = packet.split_at(CIPHERTEXT_SIZE);
    let (nonce, body) = packet.split_at(12);
    let ct = <&Ciphertext>::try_from(ct).map_err(|_| INVALID)?;
    let nonce = <&Nonce>::try_from(nonce).map_err(|_| INVALID)?;
    let sk = DecapsulationKeyRejectNonContrib::from(*seed);
    let shared = sk.try_decapsulate(ct).map_err(|_| INVALID)?;
    cipher(sk.encapsulation_key(), ct, shared)
        .decrypt(
            nonce,
            Payload {
                msg: body,
                aad: context,
            },
        )
        .map_err(|_| INVALID.into())
}

#[cfg(test)]
mod tests {
    use super::{open, public_key, seal, MAX_PLAINTEXT, OVERHEAD};

    #[test]
    fn only_the_expected_profile_and_context_can_open_a_box() {
        let seed = [7; 32];
        let key = public_key(&seed);
        let context = b"app-one";
        let packet = seal(&key, context, b"private").unwrap();
        assert_ne!(packet, seal(&key, context, b"private").unwrap());
        assert_eq!(open(&seed, context, &packet).unwrap(), b"private");
        assert!(open(&[8; 32], context, &packet).is_err());
        assert!(open(&seed, b"app-two", &packet).is_err());
        for index in [0, 5, OVERHEAD - 28, packet.len() - 1] {
            let mut changed = packet.clone();
            changed[index] ^= 1;
            assert!(open(&seed, context, &changed).is_err());
        }
        assert!(seal(&key, context, &vec![1; MAX_PLAINTEXT + 1]).is_err());
        assert!(seal("bad", context, b"private").is_err());
        assert!(open(&seed, context, &packet[..OVERHEAD - 1]).is_err());
    }
}

/// Version 1 xID boxes use a distinct wire format and an independent recipient
/// seed. Never accept an application-scoped hybrid envelope as an xID box.
pub mod xid {
    use super::{recipient, INVALID};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use chacha20poly1305::{
        aead::{Aead, Payload},
        KeyInit, XChaCha20Poly1305, XNonce,
    };
    use x_wing::{
        Ciphertext, DecapsulationKeyRejectNonContrib, Decapsulator, Encapsulate, KeyExport,
        TryDecapsulate, CIPHERTEXT_SIZE,
    };
    use zeroize::Zeroizing;

    pub const MAX_PLAINTEXT: usize = 4096;
    pub const MAX_CONTEXT: usize = 1024;
    const NONCE: usize = 24;
    pub const OVERHEAD: usize = CIPHERTEXT_SIZE + NONCE + 16;

    fn associated_data(
        address: &str,
        signer: &str,
        public: &str,
        context: &str,
        ct: &Ciphertext,
    ) -> Vec<u8> {
        // Match JSON.stringify on a fixed array of strings, including escaping.
        serde_json::to_vec(&[
            "epixnet/xid-box/1",
            address,
            signer,
            public,
            context,
            &STANDARD.encode(ct),
        ])
        .expect("string array")
    }

    fn cipher(shared: x_wing::SharedKey) -> XChaCha20Poly1305 {
        let secret = Zeroizing::new(shared);
        XChaCha20Poly1305::new_from_slice(secret.as_slice()).expect("32-byte X-Wing shared key")
    }

    /// The sender must verify that the public key belongs to the intended signer.
    pub fn seal(
        address: &str,
        signer: &str,
        public: &str,
        context: &str,
        msg: &[u8],
    ) -> Result<Vec<u8>, String> {
        if !(1..=MAX_PLAINTEXT).contains(&msg.len()) || context.len() > MAX_CONTEXT {
            return Err(INVALID.into());
        }
        let key = recipient(public).ok_or(INVALID)?;
        let mut nonce = XNonce::default();
        getrandom::fill(&mut nonce).map_err(|_| "Random source unavailable")?;
        let (ct, shared) = key.encapsulate();
        let cipher = cipher(shared);
        let aad = associated_data(address, signer, public, context, &ct);
        let body = cipher
            .encrypt(&nonce, Payload { msg, aad: &aad })
            .map_err(|_| INVALID)?;
        Ok([ct.as_slice(), nonce.as_slice(), &body].concat())
    }

    /// One key expansion per batch. No accessors expose the seed or shared key.
    pub struct Recipient {
        secret: DecapsulationKeyRejectNonContrib,
        public: String,
    }

    impl Recipient {
        pub fn new(seed: &[u8; 32]) -> Self {
            let secret = DecapsulationKeyRejectNonContrib::from(*seed);
            let public = STANDARD.encode(secret.encapsulation_key().to_bytes());
            Self { secret, public }
        }

        pub fn open(
            &self,
            address: &str,
            signer: &str,
            context: &str,
            packet: &[u8],
        ) -> Option<Zeroizing<Vec<u8>>> {
            if !(OVERHEAD + 1..=OVERHEAD + MAX_PLAINTEXT).contains(&packet.len())
                || context.len() > MAX_CONTEXT
            {
                return None;
            }
            let (ct, rest) = packet.split_at(CIPHERTEXT_SIZE);
            let (nonce, msg) = rest.split_at(NONCE);
            let ct = <&Ciphertext>::try_from(ct).ok()?;
            let nonce = <&XNonce>::try_from(nonce).ok()?;
            let aad = associated_data(address, signer, &self.public, context, ct);
            cipher(self.secret.try_decapsulate(ct).ok()?)
                .decrypt(nonce, Payload { msg, aad: &aad })
                .ok()
                .map(Zeroizing::new)
        }
    }
}

#[cfg(test)]
mod xid_tests {
    use super::{public_key, xid};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sha2::{Digest, Sha256};

    #[test]
    fn opens_noble_xwing_xchacha20poly1305_vector() {
        // @noble/post-quantum 0.8.0 ml_kem768_x25519 + @noble/ciphers 2.5.0.
        // Use consecutive byte values 0..136 for seed, coins, nonce and message.
        let seed = std::array::from_fn(|i| i as u8);
        let public = STANDARD.decode(public_key(&seed)).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(public)),
            "c9a3565ffde4f72b51661be391ee13e46378d7f06dd5c8bf5af9d2cfb5b8336b"
        );
        let packet = STANDARD
            .decode(include_str!("../tests/xid-box-noble.b64").trim())
            .unwrap();
        let recipient = xid::Recipient::new(&seed);
        let plain = recipient
            .open("site", "signer", "café\n\"1\"", &packet)
            .unwrap();
        assert_eq!(plain.as_slice(), (120..136).collect::<Vec<u8>>());
    }

    #[test]
    fn xid_boxes_bind_site_recipient_and_context_for_binary_messages() {
        let public = public_key(&[3; 32]);
        let reader = xid::Recipient::new(&[3; 32]);
        let msg = vec![255; xid::MAX_PLAINTEXT];
        let encrypt = || xid::seal("site", "alice", &public, "file", &msg).unwrap();
        let packet = encrypt();
        assert_eq!(packet.len(), xid::OVERHEAD + msg.len());
        assert_ne!(packet, encrypt());
        let plain = reader.open("site", "alice", "file", &packet).unwrap();
        assert_eq!(*plain, msg);
        assert!(reader.open("other", "alice", "file", &packet).is_none());
        assert!(reader.open("site", "bob", "file", &packet).is_none());
        assert!(reader.open("site", "alice", "group", &packet).is_none());
        assert!(xid::Recipient::new(&[4; 32])
            .open("site", "alice", "file", &packet)
            .is_none());
    }
}
