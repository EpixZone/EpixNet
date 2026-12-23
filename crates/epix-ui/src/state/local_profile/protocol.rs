//! Versioned, xite-bound local profiles. Keys never cross the command boundary.
//! Version 2 requires both signatures and hybrid recipient encryption.
//! Version 1 remains readable for local history only.
//! This format does not provide forward secrecy or conceal traffic metadata.
use base64::{engine::general_purpose::STANDARD, Engine};
use epix_crypt::{hybrid, sealed};
use serde_json::{json, Value};
use std::collections::HashSet;
use zeroize::Zeroizing;

pub(super) const LEGACY: &str = "epix-local-profile/1";
pub(super) const PROTOCOL: &str = "epix-local-profile/2";
pub(super) const DOCUMENT_DOMAIN: &str = "EpixNet-local-profile-document-v2";
const SIGN_DOMAIN: &str = "EpixNet-local-profile-v2";
pub(super) const MAX_MEMBERS: usize = 8;
pub(super) const MAX_TEXT: usize = 4096;
const LEGACY_MAX_RECORD: usize = 192 * 1024;
// Includes eight signed profiles with optional xID links, a signed group,
// message, key wraps and envelope. Documents retain their 512 KiB cap.
pub(super) const MAX_RECORD: usize = 288 * 1024;
pub(super) const MAX_BOX: usize = 16 * 1024;

#[derive(Clone)]
pub(super) struct Keys {
    pub xite: String,
    pub author: String,
    sign: String,
    encrypt: String,
    legacy_public: String,
    pub public: String,
    signing_seed: Zeroizing<[u8; 32]>,
    recipient_seed: Zeroizing<[u8; 32]>,
    pub dsa_key: String,
}

impl Keys {
    pub fn from_seed(seed: &str, xite: &str) -> Result<Self, String> {
        if !epix_crypt::is_xite_address(xite) {
            return Err("Invalid canonical xite".into());
        }
        let sign = epix_crypt::private_to_wif(&super::super::AppState::consumer_seed(
            seed,
            "epix/local-profile/sign/v1",
            xite,
        ));
        let encrypt = epix_crypt::private_to_wif(&super::super::AppState::consumer_seed(
            seed,
            "epix/local-profile/encrypt/v1",
            xite,
        ));
        let signing_seed = Zeroizing::new(super::super::AppState::consumer_seed(
            seed,
            "epix/local-profile/ml-dsa-65/v2",
            xite,
        ));
        let recipient_seed = Zeroizing::new(super::super::AppState::consumer_seed(
            seed,
            "epix/local-profile/x-wing/v2",
            xite,
        ));
        Ok(Self {
            dsa_key: hybrid::public_key(&signing_seed),
            public: sealed::public_key(&recipient_seed),
            signing_seed,
            recipient_seed,
            xite: xite.into(),
            author: epix_crypt::privatekey_to_address(&sign)?,
            legacy_public: hex::encode(epix_crypt::private_to_compressed_pubkey(&encrypt)?),
            sign,
            encrypt,
        })
    }

    pub fn manifest_sign(&self, value: &mut Value) -> Result<(), String> {
        let path = format!("data/users/{}/content.json", self.author);
        epix_content::user_proof::sign(value, &self.sign, &self.signing_seed, &self.xite, &path)
            .map_err(|error| error.to_string())
    }

    pub fn document_signature(&self, data: &[u8]) -> Result<String, String> {
        hybrid::sign_detached(&self.signing_seed, DOCUMENT_DOMAIN, data)
    }

    fn sign(&self, record: Value) -> Result<Value, String> {
        self.sign_with(record, &self.sign)
    }

    fn sign_with(&self, mut record: Value, classical_key: &str) -> Result<Value, String> {
        record["dsa_key"] = json!(self.dsa_key);
        let payload = signed_data(&record);
        record["sign"] = json!({
            "secp256k1":epix_crypt::sign(&payload, classical_key)?,
            "ml_dsa_65":hybrid::sign_detached(&self.signing_seed, SIGN_DOMAIN, payload.as_bytes())?,
        });
        Ok(record)
    }

    pub fn check_own(&self, profile: &Value) -> Result<(), String> {
        verify_profile(profile, &self.xite)?;
        let matches = if is_v2(profile) {
            profile["encryption_key"] == self.public && profile["dsa_key"] == self.dsa_key
        } else {
            profile["encryption_key"] == self.legacy_public
        };
        if profile["author"] != self.author || !matches {
            return Err("Stored local profile does not match this identity".into());
        }
        Ok(())
    }

    pub fn profile(&self, name: &str, old: Option<&Value>) -> Result<Value, String> {
        bounded_text(name, 80)?;
        if let Some(old) = old {
            self.check_own(old)?;
            if !is_v2(old) && !old["xid"].is_null() {
                return Err("Relink the xID to upgrade this local profile".into());
            }
        }
        self.new_profile(name, old)
    }

    fn new_profile(&self, name: &str, old: Option<&Value>) -> Result<Value, String> {
        self.sign(json!({"protocol":PROTOCOL,"kind":"profile","xite":self.xite,
            "author":self.author,"encryption_key":self.public,"display_name":name,
            "created_at":old.and_then(|v|v["created_at"].as_u64()).unwrap_or_else(|| epix_core::now_secs().max(0) as u64),
            "xid":old.filter(|record|is_v2(record)).and_then(|v|v.get("xid")).cloned().unwrap_or(Value::Null)}))
    }

    pub fn upgrade(&self, profile: &Value) -> Result<Value, String> {
        if is_v2(profile) {
            self.check_own(profile)?;
            Ok(profile.clone())
        } else {
            self.profile(string(profile, "display_name")?, Some(profile))
        }
    }

    pub fn link(&self, profile: &Value, identity: &epix_user::Identity) -> Result<Value, String> {
        self.check_own(profile)?;
        let link = self.sign_with(
            json!({"protocol":PROTOCOL,"kind":"xid-link","xite":self.xite,
            "author":identity.auth_address,"name":identity.xid(),"profile_author":self.author,
            "encryption_key":self.public}),
            &identity.auth_privatekey,
        )?;
        let mut profile = self.new_profile(string(profile, "display_name")?, Some(profile))?;
        profile["xid"] = link;
        self.sign(profile)
    }

    pub fn public_post(&self, profile: &Value, room: &str, text: &str) -> Result<Value, String> {
        self.check_own(profile)?;
        require_v2(profile)?;
        bounded_text(room, 80)?;
        bounded_text(text, MAX_TEXT)?;
        self.sign(json!({"protocol":PROTOCOL,"kind":"public","xite":self.xite,
            "author":self.author,"id":random_id()?,"sent_at":epix_core::now_secs(),
            "room":room,"text":text,"profile":profile}))
    }

    pub fn group(&self, title: &str, profiles: &[Value], own: &Value) -> Result<Value, String> {
        bounded_text(title, 120)?;
        self.check_own(own)?;
        require_v2(own)?;
        for member in profiles {
            require_v2(member)?;
        }
        let mut members = profiles.to_vec();
        if !members.iter().any(|p| p["author"] == self.author) {
            members.push(own.clone());
        }
        members.sort_by(|a, b| a["author"].as_str().cmp(&b["author"].as_str()));
        let group = self.sign(json!({"protocol":PROTOCOL,"kind":"group","xite":self.xite,
            "author":self.author,"nonce":random_id()?,"title":title,"members":members}))?;
        verify_group(&group, &self.xite)?;
        Ok(group)
    }

    pub fn seal(&self, group: &Value, kind: &str, text: &str) -> Result<Value, String> {
        require_v2(group)?;
        let members = verify_group(group, &self.xite)?;
        self.require_member(members, group)?;
        if kind == "message" {
            bounded_text(text, MAX_TEXT)?;
        } else if kind != "invitation" || !text.is_empty() {
            return Err("Invalid private message kind".into());
        }
        let id = random_id()?;
        let sent_at = epix_core::now_secs();
        let message = self.sign(json!({"protocol":PROTOCOL,"kind":kind,"xite":self.xite,
            "author":self.author,"id":id,"sent_at":sent_at,"text":text,
            "group_id":group_id(group),"group":group}))?;
        let mut envelope = json!({"protocol":PROTOCOL,"kind":"private","xite":self.xite,
            "author":self.author,"id":id,"sent_at":sent_at});
        super::boxes::seal(&mut envelope, members, &message)?;
        self.sign(envelope)
    }

    pub fn open(&self, envelope: &Value, budget: &mut usize) -> Result<Value, String> {
        verify_envelope(envelope, &self.xite)?;
        let bytes = Zeroizing::new(if is_v2(envelope) {
            super::boxes::open(envelope, &self.recipient_seed, budget)?
        } else {
            self.open_legacy(envelope, budget)?
        });
        let message: Value =
            serde_json::from_slice(&bytes).map_err(|_| "Invalid private message")?;
        self.verify_opened(&message, envelope)?;
        Ok(message)
    }

    fn open_legacy(&self, envelope: &Value, budget: &mut usize) -> Result<Vec<u8>, String> {
        for ciphertext in envelope["boxes"].as_array().ok_or("Missing boxes")? {
            if *budget == 0 {
                return Err("Private read budget exhausted".into());
            }
            *budget -= 1;
            let blob = STANDARD
                .decode(ciphertext.as_str().ok_or("Invalid ciphertext")?)
                .map_err(|_| "Invalid ciphertext")?;
            let Ok(plaintext) = epix_crypt::ecies::ecies_decrypt(&blob, &self.encrypt) else {
                continue;
            };
            return Ok(plaintext);
        }
        Err("Not a recipient".into())
    }
    fn require_member(&self, members: &[Value], record: &Value) -> Result<(), String> {
        let member = members
            .iter()
            .find(|p| p["author"] == self.author)
            .ok_or("Not a group member")?;
        if member["protocol"] != record["protocol"] {
            return Err("Membership protocol mismatch".into());
        }
        self.check_own(member)
    }

    fn verify_opened(&self, message: &Value, envelope: &Value) -> Result<(), String> {
        verify_signed(message, &self.xite)?;
        fields(
            message,
            &[
                "protocol", "kind", "xite", "author", "id", "sent_at", "text", "group_id", "group",
                "sign",
            ],
        )?;
        for name in ["protocol", "id", "author", "sent_at", "dsa_key"] {
            if message[name] != envelope[name] {
                return Err("Private message binding mismatch".into());
            }
        }
        let members = verify_group(&message["group"], &self.xite)?;
        if message["protocol"] != message["group"]["protocol"] {
            return Err("Private group protocol mismatch".into());
        }
        if envelope["boxes"].as_array().map(Vec::len) != Some(members.len()) {
            return Err("Private group recipient count mismatch".into());
        }
        self.require_member(members, message)?;
        if !members.iter().any(|p| same_signer(p, message)) {
            return Err("Sender is not a group member".into());
        }
        if message["group_id"] != group_id(&message["group"]) {
            return Err("Group binding mismatch".into());
        }
        match string(message, "kind")? {
            "message" => bounded_text(string(message, "text")?, MAX_TEXT)?,
            "invitation"
                if message["text"] == "" && message["author"] == message["group"]["author"] => {}
            _ => return Err("Invalid private message kind".into()),
        }
        Ok(())
    }
}

pub(super) fn is_v2(record: &Value) -> bool {
    record["protocol"] == PROTOCOL
}

fn require_v2(record: &Value) -> Result<(), String> {
    if !is_v2(record) {
        return Err("Upgrade member profiles and create a new private group before sending".into());
    }
    Ok(())
}

fn same_signer(a: &Value, b: &Value) -> bool {
    a["author"] == b["author"] && a["protocol"] == b["protocol"] && a["dsa_key"] == b["dsa_key"]
}

fn signed_data(record: &Value) -> String {
    let version = if is_v2(record) { 2 } else { 1 };
    format!(
        "epix/local-profile/record/v{version}\0{}",
        epix_content::record_signed_data(record)
    )
}

pub(super) fn group_id(group: &Value) -> String {
    blake3::hash(signed_data(group).as_bytes())
        .to_hex()
        .to_string()
}

fn verify_signed(record: &Value, xite: &str) -> Result<(), String> {
    let bytes = serde_json::to_vec(record).map_err(|e| e.to_string())?;
    let max = match record["protocol"].as_str() {
        Some(PROTOCOL) => MAX_RECORD,
        Some(LEGACY) => LEGACY_MAX_RECORD,
        _ => return Err("Unsupported local profile protocol".into()),
    };
    if bytes.len() > max || record["xite"] != xite {
        return Err("Invalid local profile scope or size".into());
    }
    let author = string(record, "author")?;
    let payload = signed_data(record);
    let signature = if is_v2(record) {
        let sig = &record["sign"];
        fields(sig, &["secp256k1", "ml_dsa_65"])?;
        if !hybrid::verify_detached(
            string(record, "dsa_key")?,
            SIGN_DOMAIN,
            payload.as_bytes(),
            string(sig, "ml_dsa_65")?,
        ) {
            return Err("Invalid local profile ML-DSA signature".into());
        }
        string(sig, "secp256k1")?
    } else {
        string(record, "sign")?
    };
    if !epix_crypt::is_valid_address(author)
        || !epix_crypt::is_canonical_recoverable_signature(signature)
        || !epix_crypt::verify(&payload, author, signature)
    {
        return Err("Invalid local profile signature".into());
    }
    Ok(())
}

pub(super) fn verify_profile(profile: &Value, xite: &str) -> Result<(), String> {
    verify_signed(profile, xite)?;
    fields(
        profile,
        &[
            "protocol",
            "kind",
            "xite",
            "author",
            "encryption_key",
            "display_name",
            "created_at",
            "xid",
            "sign",
        ],
    )?;
    if profile["kind"] != "profile" || profile["created_at"].as_u64().is_none() {
        return Err("Invalid profile".into());
    }
    bounded_text(string(profile, "display_name")?, 80)?;
    let public = string(profile, "encryption_key")?;
    if is_v2(profile) {
        if !sealed::valid_public_key(public) {
            return Err("Invalid profile X-Wing key".into());
        }
    } else {
        check_legacy_key(public)?;
    }
    if !profile["xid"].is_null() {
        verify_link(&profile["xid"], profile, xite)?;
    }
    Ok(())
}

fn check_legacy_key(public: &str) -> Result<(), String> {
    let bytes = hex::decode(public).map_err(|_| "Invalid profile encryption key")?;
    if bytes.len() != 33 || !matches!(bytes[0], 2 | 3) {
        return Err("Invalid profile encryption key".into());
    }
    // This validates the curve point too, without creating or retaining a private key.
    epix_crypt::pubkey_to_address(&bytes)?;
    Ok(())
}

fn verify_link(link: &Value, profile: &Value, xite: &str) -> Result<(), String> {
    verify_signed(link, xite)?;
    fields(
        link,
        &[
            "protocol",
            "kind",
            "xite",
            "author",
            "name",
            "profile_author",
            "encryption_key",
            "sign",
        ],
    )?;
    if link["kind"] != "xid-link"
        || link["profile_author"] != profile["author"]
        || link["protocol"] != profile["protocol"]
        || link["dsa_key"] != profile["dsa_key"]
        || link["encryption_key"] != profile["encryption_key"]
    {
        return Err("Invalid xID profile binding".into());
    }
    let name = string(link, "name")?;
    if name.len() > 128
        || !name.ends_with(".epix")
        || !name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
    {
        return Err("Invalid xID name".into());
    }
    Ok(())
}

pub(super) fn verify_public(record: &Value, xite: &str) -> Result<(), String> {
    verify_signed(record, xite)?;
    fields(
        record,
        &[
            "protocol", "kind", "xite", "author", "id", "sent_at", "room", "text", "profile",
            "sign",
        ],
    )?;
    if record["kind"] != "public" {
        return Err("Not a public message".into());
    }
    message_id(record)?;
    bounded_text(string(record, "room")?, 80)?;
    bounded_text(string(record, "text")?, MAX_TEXT)?;
    verify_profile(&record["profile"], xite)?;
    if !same_signer(&record["profile"], record) {
        return Err("Author profile mismatch".into());
    }
    Ok(())
}

pub(super) fn verify_envelope(record: &Value, xite: &str) -> Result<(), String> {
    verify_signed(record, xite)?;
    fields(
        record,
        &[
            "protocol", "kind", "xite", "author", "id", "sent_at", "boxes", "sign",
        ],
    )?;
    if record["kind"] != "private" {
        return Err("Not a private envelope".into());
    }
    message_id(record)?;
    if is_v2(record) {
        // The authenticated body and exact-length X-Wing wraps are bounded
        // and checked together immediately before decryption.
        return Ok(());
    }
    let boxes = record["boxes"].as_array().ok_or("Missing ciphertexts")?;
    if boxes.is_empty() || boxes.len() > MAX_MEMBERS {
        return Err("Invalid recipient count".into());
    }
    for ciphertext in boxes {
        let encoded = ciphertext.as_str().ok_or("Invalid ciphertext")?;
        if encoded.len() > MAX_BOX.div_ceil(3) * 4 {
            return Err("Ciphertext exceeds limit".into());
        }
        let bytes = STANDARD.decode(encoded).map_err(|_| "Invalid ciphertext")?;
        if bytes.len() > MAX_BOX || bytes.len() < 128 {
            return Err("Invalid ciphertext length".into());
        }
    }
    Ok(())
}

pub(super) fn verify_group<'a>(group: &'a Value, xite: &str) -> Result<&'a Vec<Value>, String> {
    verify_signed(group, xite)?;
    fields(
        group,
        &[
            "protocol", "kind", "xite", "author", "nonce", "title", "members", "sign",
        ],
    )?;
    if group["kind"] != "group" {
        return Err("Invalid group".into());
    }
    bounded_text(string(group, "title")?, 120)?;
    check_id(string(group, "nonce")?)?;
    let members = group["members"].as_array().ok_or("Missing members")?;
    if members.is_empty() || members.len() > MAX_MEMBERS {
        return Err("Invalid group size".into());
    }
    let mut seen = HashSet::new();
    let mut previous = "";
    for profile in members {
        verify_profile(profile, xite)?;
        if profile["protocol"] != group["protocol"] {
            return Err("Group contains mismatched profile versions".into());
        }
        let author = string(profile, "author")?;
        if !seen.insert(author) || author <= previous {
            return Err("Group members must be unique and sorted".into());
        }
        previous = author;
    }
    if !members.iter().any(|p| same_signer(p, group)) {
        return Err("Group creator is not a member".into());
    }
    Ok(members)
}

pub(super) fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key].as_str().ok_or_else(|| format!("Missing {key}"))
}
pub(super) fn bounded_text(text: &str, limit: usize) -> Result<(), String> {
    if text.trim().is_empty()
        || text.len() > limit
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        Err("Invalid text length or characters".into())
    } else {
        Ok(())
    }
}
fn fields(value: &Value, allowed: &[&str]) -> Result<(), String> {
    let object = value.as_object().ok_or("Expected object")?;
    let mut expected = allowed.to_vec();
    if is_v2(value) {
        expected.push("dsa_key");
        if value["kind"] == "private" {
            expected.push("body");
        }
    }
    if object.len() != expected.len() || expected.iter().any(|k| !object.contains_key(*k)) {
        Err("Invalid record fields".into())
    } else {
        Ok(())
    }
}
fn check_id(id: &str) -> Result<(), String> {
    if id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err("Invalid message ID".into())
    }
}
fn message_id(record: &Value) -> Result<(), String> {
    check_id(string(record, "id")?)?;
    record["sent_at"].as_u64().ok_or("Invalid timestamp")?;
    Ok(())
}
fn random_id() -> Result<String, String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| "Random source unavailable")?;
    Ok(hex::encode(bytes))
}
