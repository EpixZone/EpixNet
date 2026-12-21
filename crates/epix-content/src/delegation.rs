//! The hybrid owner grants one ML-DSA-65 key permission to sign one direct,
//! static include. Grants are authenticated by the current root, never by
//! the child. A fresh grant ID prevents a revoked proof reviving on regrant.
use crate::{publisher, verify, VerifyContext};
use epix_crypt::hybrid;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const POLICY: &str = "ml_dsa_delegates";
const DOMAIN: &str = "EpixNet-directory-publisher-v1";
const PREFIX: &str = "ml-dsa-65-v1:";

/// A scope names a canonical manifest, never a prefix, URL or glob.
pub fn validate_path(path: &str) -> Result<(), String> {
    let dir = path
        .strip_suffix("/content.json")
        .ok_or("Expected a directory/content.json path")?;
    if !verify::is_child_manifest_path(path)
        || !dir
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
        || !static_path(dir)
    {
        return Err("Invalid delegated directory path".into());
    }
    Ok(())
}

fn static_path(path: &str) -> bool {
    verify::is_valid_relative_path(path)
        && !verify::is_vcs_control_path(path)
        && !path.contains(['%', '#', '~'])
        && path.split('/').all(|part| {
            let name = verify::folded_component(part);
            !matches!(name.as_ref(), "" | "." | "..")
                && !verify::is_dothg_component(part)
                && ![
                    "content.json",
                    "content.json-new",
                    "content.json-old",
                    ".sign-cache.json",
                ]
                .iter()
                .any(|reserved| name.eq_ignore_ascii_case(reserved))
        })
}

// The trailing separator distinguishes "web/" from "website/". Fold each
// component the same way as the portable filesystem guard, including names
// containing code points ignored by HFS+.
fn scope_key(path: &str) -> String {
    let mut key = String::with_capacity(path.len() + 1);
    for part in path.split('/') {
        key.push_str(&verify::folded_component(part).to_ascii_uppercase());
        key.push('/');
    }
    key
}

#[derive(Default)]
struct Scopes(BTreeSet<String>);

impl Scopes {
    fn disjoint(&self, key: &str) -> Result<(), String> {
        // The set itself is prefix-free, so only the two adjacent entries
        // could contain this path or lie below it.
        if self
            .0
            .range(..=key.to_owned())
            .next_back()
            .is_some_and(|k| key.starts_with(k))
            || self
                .0
                .range(key.to_owned()..)
                .next()
                .is_some_and(|k| k.starts_with(key))
        {
            return Err("Overlapping delegated directory or file".into());
        }
        Ok(())
    }

    fn collect(root: &Value) -> Result<Self, String> {
        let mut scopes = Self::default();
        let mut includes = delegated(root).peekable();
        if includes.peek().is_none() {
            return Ok(scopes);
        }
        let address = root["address"].as_str().unwrap_or_default();
        if !epix_crypt::is_pq_xite(address) || root["inner_path"] != "content.json" {
            return Err("Directory grants require a native Xite root".into());
        }
        let owner = publisher::public_key(root)?.ok_or("Missing native publisher")?;
        for (path, rules) in includes {
            validate_path(path)?;
            let key = scope_key(directory(path));
            scopes.disjoint(&key)?;
            scopes.0.insert(key);
            check_grants(owner, rules)?;
        }
        Ok(scopes)
    }
}

fn directory(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((dir, file))
            if verify::folded_component(file).eq_ignore_ascii_case("content.json") =>
        {
            dir
        }
        _ => path,
    }
}

fn delegated(root: &Value) -> impl Iterator<Item = (&String, &Value)> {
    root["includes"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, rule)| rule.get(POLICY).is_some())
}

fn check_grants(owner: &str, rules: &Value) -> Result<(), String> {
    if rules["hybrid_owner"] != true
        || rules
            .get("signers")
            .is_some_and(|s| !s.as_array().is_some_and(Vec::is_empty))
        || crate::signers::required(rules) != Ok(1)
    {
        return Err("Directory grants require a native hybrid owner and no other signers".into());
    }
    let grants = rules[POLICY]
        .as_object()
        .ok_or("Invalid directory grants")?;
    for (id, grant) in grants {
        let key = grant["ml_dsa_65"]
            .as_str()
            .ok_or("Missing ML-DSA-65 delegate key")?;
        if key == owner
            || hybrid::fingerprint(key).as_ref() != Some(id)
            || !verify::is_lower_hash_hex(&grant["grant"])
            || !grant.as_object().is_some_and(|fields| fields.len() == 2)
        {
            return Err("Invalid ML-DSA-65 delegate key or grant".into());
        }
    }
    Ok(())
}

pub(crate) fn check_policy(root: &Value) -> Result<(), String> {
    if root.get(POLICY).is_some() {
        return Err("Directory grants belong in direct root include rules".into());
    }
    let scopes = Scopes::collect(root)?;
    if scopes.0.is_empty() {
        return Ok(());
    }
    for (path, rule) in root["includes"].as_object().into_iter().flatten() {
        if rule.get(POLICY).is_none() {
            scopes.disjoint(&scope_key(directory(path)))?;
        }
    }
    for field in ["files", "files_optional", "files_merged", "files_shard"] {
        for (path, _) in root[field].as_object().into_iter().flatten() {
            scopes.disjoint(&scope_key(path))?;
        }
    }
    for pool in crate::pool::pool_rules_of(root) {
        scopes.disjoint(&scope_key(&pool.dir))?;
    }
    Ok(())
}

pub(crate) fn check_transition(old: &Value, new: &Value) -> Result<(), String> {
    for (path, _) in delegated(old) {
        if new["includes"].get(path).is_some() && !publisher::requires_owner(new, path) {
            return Err("A delegated directory cannot downgrade to classical signing".into());
        }
    }
    Ok(())
}

// Never let a nested include or stale user manifest take authority in a
// delegated tree. This also covers callers verifying cached children.
pub(crate) fn check_child(root: &Value, path: &str, child: &Value) -> Result<(), String> {
    if child.get(POLICY).is_some() || delegated(child).next().is_some() {
        return Err("Only direct root includes may grant directory publishing".into());
    }
    let mut scopes = delegated(root).peekable();
    if scopes.peek().is_none() {
        return Ok(());
    }
    let key = scope_key(directory(path));
    for (scope, _) in scopes {
        let other = scope_key(directory(scope));
        if path != scope && (key.starts_with(&other) || other.starts_with(&key)) {
            return Err("A delegated directory has exactly one manifest".into());
        }
    }
    Ok(())
}

fn check_static(child: &Value) -> Result<(), String> {
    const FIELDS: &[&str] = &[
        "address",
        "inner_path",
        "modified",
        "files",
        "files_optional",
        "signs",
        "title",
        "description",
        "ignore",
        "optional",
        "epixnet_version",
    ];
    let fields = child.as_object().ok_or("Missing child manifest")?;
    if !child["files"].is_object()
        || !child["modified"].is_number()
        || fields.keys().any(|k| !FIELDS.contains(&k.as_str()))
    {
        return Err("Directory delegates may publish only static files".into());
    }
    for field in ["files", "files_optional"] {
        for (path, _) in child[field].as_object().into_iter().flatten() {
            if !static_path(path) {
                return Err(format!("Invalid delegated file path: {path}"));
            }
        }
    }
    Ok(())
}

fn grant_for<'a>(root: &'a Value, child: &Value, id: &str) -> Result<&'a Value, String> {
    let address = root["address"].as_str().ok_or("Missing Xite address")?;
    let path = child["inner_path"].as_str().ok_or("Missing include path")?;
    validate_path(path)?;
    if child["address"] != address || root["includes"][path].get(POLICY).is_none() {
        return Err("No directory grant for this Xite and path".into());
    }
    let grant = root["includes"][path][POLICY]
        .get(id)
        .ok_or("Missing or revoked directory grant")?;
    // A local draft (including one awaiting a root co-signature) is not an
    // active policy. Re-check the mandatory owner approval and quorum.
    if !epix_crypt::is_pq_xite(address)
        || !crate::signers::verifies_publisher(address, root, Some(root))
    {
        return Err("Directory grants require an approved native root".into());
    }
    check_static(child)?;
    Ok(grant)
}

fn payload(child: &Value, id: &str, grant: &str) -> String {
    // Address and exact inner_path are both mandatory canonical fields.
    format!("{id}\0{grant}\0{}", crate::signed_data(child))
}

/// Sign with a developer seed. Never copy a publisher credential from an
/// earlier owner-signed edition or retain earlier approvals.
pub fn sign(root: &Value, child: &mut Value, seed: &[u8; 32]) -> Result<(), String> {
    let key = hybrid::SigningKey::from_seed(seed);
    let id = hybrid::fingerprint(&key.public_key()).ok_or("Invalid delegate key")?;
    let mut candidate = child.clone();
    let fields = candidate.as_object_mut().ok_or("Missing child manifest")?;
    fields.remove(publisher::POLICY);
    fields.remove("sign");
    fields.remove("signs");
    verify::verify_file_metadata(&candidate).map_err(|e| e.to_string())?;
    let grant = grant_for(root, &candidate, &id)?;
    let nonce = grant["grant"].as_str().ok_or("Invalid grant ID")?;
    let signature = key.sign_detached(DOMAIN, payload(&candidate, &id, nonce).as_bytes())?;
    candidate["signs"] = json!({(id): format!("{PREFIX}{nonce}:{signature}")});
    *child = candidate;
    Ok(())
}

pub(crate) fn proof(child: &Value) -> Option<(&str, &str)> {
    let signs = child["signs"].as_object()?;
    if signs.len() != 1 {
        return None;
    }
    let (id, value) = signs.iter().next()?;
    Some((id, value.as_str()?.strip_prefix(PREFIX)?))
}

pub(crate) fn verify(
    path: &str,
    child: &Value,
    ctx: &dyn VerifyContext,
    id: &str,
    proof: &str,
) -> Result<(), String> {
    validate_path(path)?;
    let root = ctx
        .loaded_content("content.json")
        .ok_or("Missing owner root")?;
    if root["address"] != ctx.xite_address()
        || child["inner_path"] != path
        || verify::governing_content_path(path, ctx).as_deref() != Some("content.json")
    {
        return Err("Directory proof outside its authorized scope".into());
    }
    let grant = grant_for(&root, child, id)?;
    let (nonce, signature) = proof.split_once(':').ok_or("Invalid directory proof")?;
    let public = grant["ml_dsa_65"].as_str().ok_or("Missing delegate key")?;
    if grant["grant"] != nonce
        || !hybrid::verify_detached(
            public,
            DOMAIN,
            payload(child, id, nonce).as_bytes(),
            signature,
        )
    {
        return Err("Invalid or revoked ML-DSA-65 directory proof".into());
    }
    Ok(())
}
