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
