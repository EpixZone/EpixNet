//! Version 2 group payloads. Encrypt the signed message once and wrap a fresh
//! content key for each member. The public envelope contains no roster.
use super::protocol::{string, MAX_MEMBERS};
use base64::{engine::general_purpose::STANDARD, Engine};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit, Nonce,
};
use epix_crypt::sealed;
use serde_json::{json, Value};
use zeroize::Zeroizing;

const WRAP_LEN: usize = sealed::OVERHEAD + 32;
const MAX_BODY: usize = 192 * 1024;
const INVALID: &str = "Invalid private message payload";

fn context(envelope: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!([
        "epix/local-profile/content/v2",
        envelope["xite"],
        envelope["author"],
        envelope["id"],
        envelope["sent_at"]
    ]))
    .expect("JSON value")
}

fn wrap_context(envelope: &Value, ciphertext: &[u8]) -> Vec<u8> {
    let mut aad = context(envelope);
    aad.extend_from_slice(blake3::hash(ciphertext).as_bytes());
    aad
}

pub(super) fn seal(envelope: &mut Value, members: &[Value], message: &Value) -> Result<(), String> {
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = Nonce::default();
    getrandom::fill(key.as_mut()).map_err(|_| "Random source unavailable")?;
    getrandom::fill(&mut nonce).map_err(|_| "Random source unavailable")?;
    let content = Zeroizing::new(serde_json::to_vec(message).map_err(|_| INVALID)?);
    if content.len() > MAX_BODY - 28 {
        return Err("Private message exceeds the bounded format".into());
    }
    let body = ChaCha20Poly1305::new((&*key).into())
        .encrypt(
            &nonce,
            Payload {
                msg: &content,
                aad: &context(envelope),
            },
        )
        .map_err(|_| INVALID)?;
    let ciphertext = [nonce.as_slice(), &body].concat();
    let aad = wrap_context(envelope, &ciphertext);
    let mut boxes = Vec::with_capacity(members.len());
    for profile in members {
        let recipient = string(profile, "encryption_key")?;
        boxes.push(STANDARD.encode(sealed::seal(recipient, &aad, key.as_ref())?));
    }
    for i in (1..boxes.len()).rev() {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|_| "Random source unavailable")?;
        boxes.swap(i, (u64::from_le_bytes(random) % (i as u64 + 1)) as usize);
    }
    envelope["body"] = json!(STANDARD.encode(ciphertext));
    envelope["boxes"] = json!(boxes);
    Ok(())
}

fn decode(value: &Value, min: usize, max: usize) -> Result<Vec<u8>, String> {
    let text = value.as_str().ok_or(INVALID)?;
    if text.len() > max.div_ceil(3) * 4 {
        return Err(INVALID.into());
    }
    let bytes = STANDARD.decode(text).map_err(|_| INVALID)?;
    if !(min..=max).contains(&bytes.len()) {
        return Err(INVALID.into());
    }
    Ok(bytes)
}

pub(super) fn open(
    envelope: &Value,
    seed: &[u8; 32],
    budget: &mut usize,
) -> Result<Vec<u8>, String> {
    let ciphertext = decode(&envelope["body"], 28, MAX_BODY)?;
    let boxes = envelope["boxes"].as_array().ok_or(INVALID)?;
    if !(1..=MAX_MEMBERS).contains(&boxes.len()) {
        return Err(INVALID.into());
    }
    let wraps = boxes
        .iter()
        .map(|item| decode(item, WRAP_LEN, WRAP_LEN))
        .collect::<Result<Vec<_>, _>>()?;
    let aad = wrap_context(envelope, &ciphertext);
    for wrap in wraps {
        *budget = budget
            .checked_sub(1)
            .ok_or("Private read budget exhausted")?;
        let Ok(key) = sealed::open(seed, &aad, &wrap) else {
            continue;
        };
        let key = Zeroizing::new(key);
        let (nonce, content) = ciphertext.split_at(12);
        return ChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| INVALID)?
            .decrypt(
                <&Nonce>::try_from(nonce).map_err(|_| INVALID)?,
                Payload {
                    msg: content,
                    aad: &context(envelope),
                },
            )
            .map_err(|_| INVALID.into());
    }
    Err("Not a recipient".into())
}
