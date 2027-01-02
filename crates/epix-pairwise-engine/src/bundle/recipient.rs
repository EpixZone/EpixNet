//! A stable recipient credential alongside the unchanged v6 device bundle.
//! The bundle pins both signing keys. No rotating prekey is used for files.
use super::{
    b64, decode_exact, read_signing_key, signing_key, signing_public_key, EncodedSignature,
    MlDsa65, Signature, Signer, Verifier, VerifyingKey,
};
use serde_json::{json, Value};

fn statement(name: &str, address: &str, key: &str) -> String {
    json!(["epix/xid/recipient/1", name, address, key]).to_string()
}

/// Sign only a credential for this device. The caller supplies an independently
/// derived X-Wing public key, never a channel session key.
pub fn issue(
    seed: &[u8; 32],
    private: &str,
    device: &Value,
    encryption_key: &str,
) -> Option<Value> {
    let address = epix_crypt::privatekey_to_address(private).ok()?;
    let name = device.get("xid")?.as_str()?;
    let signer = signing_key(seed);
    if device.get("auth")?.as_str()? != address
        || device.get("dsa_pk")?.as_str()? != signing_public_key(&signer)
        || !epix_crypt::sealed::valid_public_key(encryption_key)
    {
        return None;
    }
    let text = statement(name, &address, encryption_key);
    let signature = epix_crypt::sign_keccak(&text, private).ok()?;
    let dsa = signer.try_sign(text.as_bytes()).ok()?;
    Some(json!({
        "v": 1, "name": name, "address": address, "encryption_key": encryption_key,
        "signature": signature, "dsa_sig": b64(&dsa.encode()),
    }))
}

/// Verify against the *already authenticated* device and its signing pin.
/// Merely being included in the same signed user folder is insufficient.
pub fn verify<'a>(device: &Value, credential: &'a Value) -> Option<&'a str> {
    let name = device.get("xid")?.as_str()?;
    let address = device.get("auth")?.as_str()?;
    if credential.as_object()?.len() != 6
        || credential.get("v")?.as_u64()? != 1
        || credential.get("name")?.as_str()? != name
        || credential.get("address")?.as_str()? != address
    {
        return None;
    }
    let key = credential.get("encryption_key")?.as_str()?;
    let signature = credential.get("signature")?.as_str()?;
    let text = statement(name, address, key);
    if !epix_crypt::sealed::valid_public_key(key)
        || !epix_crypt::is_canonical_recoverable_signature(signature)
        || !epix_crypt::verify_keccak(&text, address, signature)
    {
        return None;
    }
    let mut sig = EncodedSignature::<MlDsa65>::default();
    decode_exact(credential.get("dsa_sig")?.as_str()?, &mut sig)?;
    VerifyingKey::<MlDsa65>::decode(&read_signing_key(device)?)
        .verify(text.as_bytes(), &Signature::<MlDsa65>::decode(&sig)?)
        .ok()?;
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{build_bundle, sign_bundle, tests::rand32, PrekeySecret};

    #[test]
    fn recipient_survives_prekey_rotation_and_requires_both_device_signatures() {
        let seed = rand32();
        let private = epix_crypt::new_seed();
        let public = epix_crypt::sealed::public_key(&rand32());
        let mut instance = [0; 16];
        getrandom::fill(&mut instance).unwrap();
        let device = |seed: &[u8; 32], generation| {
            let prekey = PrekeySecret::generate(seed, &rand32(), generation);
            let mut b = build_bundle(seed, "alice.epix", &prekey, generation, 1984, &instance);
            sign_bundle(seed, &mut b, &private).unwrap();
            b
        };
        let first = device(&seed, 1);
        let next = device(&seed, 2);
        assert_ne!(first["spk"], next["spk"]);
        let cert = issue(&seed, &private, &first, &public).unwrap();
        assert_eq!(verify(&next, &cert), Some(public.as_str()));
        assert!(verify(&device(&rand32(), 1), &cert).is_none());
        for field in ["address", "name", "signature", "dsa_sig", "v", "extra"] {
            let mut bad = cert.clone();
            bad[field] = json!("invalid");
            assert!(verify(&next, &bad).is_none());
        }
        let mut swapped = cert;
        swapped["encryption_key"] = json!(epix_crypt::sealed::public_key(&rand32()));
        assert!(verify(&next, &swapped).is_none());
    }
}
