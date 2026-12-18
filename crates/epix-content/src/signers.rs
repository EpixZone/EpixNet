//! Root signer delegation. The `signers_sign` list proof
//! has no counter, so a removed key could otherwise
//! replay an old list inside a new manifest with a higher `modified` time.
use serde_json::{json, Value};

pub const POLICY: &str = "epix_signer_policy";
pub const DOMAIN: &str = "EpixNet-signers-v1";

fn address(value: &str) -> bool {
    !value.bytes().any(|c| c.is_ascii_uppercase()) && epix_crypt::is_valid_address(value)
}

/// Only simple root delegations can be edited here. Leave unfamiliar signer
/// names and threshold declarations intact instead of silently rewriting them.
pub fn delegates(owner: &str, root: &Value) -> Result<Vec<String>, String> {
    for key in ["signs_required", "signers_required"] {
        if root.get(key).is_some_and(|v| v.as_u64() != Some(1)) {
            return Err("This signer manager requires a single root signature".into());
        }
    }
    let mut list = Vec::new();
    if let Some(value) = root.get("signers") {
        let mut seen = std::collections::HashSet::new();
        for signer in value.as_array().ok_or("Unsupported signer list")? {
            let signer = signer.as_str().ok_or("Invalid signer address")?;
            if !address(signer) || !seen.insert(signer) {
                return Err("Expected distinct, lowercase epix1 signer addresses".into());
            }
            if signer != owner {
                list.push(signer.to_owned());
            } else if root.get(POLICY).is_some() {
                return Err("The owner is implicit in a versioned signer list".into());
            }
        }
    }
    Ok(list)
}

fn authorization(owner: &str, list: &[String]) -> String {
    let mut addresses = list.to_owned();
    addresses.push(owner.to_string());
    format!("1:{}", addresses.join(","))
}

fn statement(owner: &str, revision: u64, list: &[String], publish: bool) -> String {
    let scope = if publish { "\0publish" } else { "" };
    format!(
        "{DOMAIN}\0{owner}\0{revision}\0{}{scope}",
        authorization(owner, list)
    )
}

/// Only the owner key authorizes a list or policy. Existing classic proofs
/// remain valid. Wallet approvals for content are never delegation proofs.
pub(crate) fn verify_owner_proof(data: &str, owner: &str, proof: &str) -> bool {
    (proof.len() == 88
        && epix_crypt::is_canonical_recoverable_signature(proof)
        && epix_crypt::verify_keccak(data, owner, proof))
        || epix_crypt::verify(data, owner, proof)
}

/// The list proofs and the regular root signature are checked independently.
/// A node that has never seen a newer policy cannot know a key was revoked.
pub fn revision(owner: &str, root: &Value) -> Result<u64, String> {
    if root.get(POLICY).is_some()
        && root[POLICY]["publish"] != true
        && root.get("evx").is_some()
        && !crate::verify_signer(root, owner)
    {
        return Err("This delegation does not authorize EVX publishing".into());
    }
    policy_revision(owner, root)
}

fn policy_revision(owner: &str, root: &Value) -> Result<u64, String> {
    let Some(policy) = root.get(POLICY) else {
        return Ok(0);
    };
    let serial = policy["revision"]
        .as_u64()
        .filter(|v| *v > 0)
        .ok_or("Invalid signer revision")?;
    let signature = policy["signature"]
        .as_str()
        .ok_or("Missing signer policy signature")?;
    let list = delegates(owner, root)?;
    let publish = policy["publish"] == true;
    if !verify_owner_proof(&statement(owner, serial, &list, publish), owner, signature) {
        return Err("Invalid signer policy signature".into());
    }
    Ok(serial)
}

/// Check the authorization of an EVX publisher. A delegated release must be
/// the exact root admitted by this node. A detached or previously revoked
/// manifest on disk cannot stand in for the current publication.
pub fn verifies_publisher(owner: &str, root: &Value, active: Option<&Value>) -> bool {
    if root["address"] != owner {
        return false;
    }
    if crate::verify_signer(root, owner) {
        return true;
    }
    if active != Some(root) || root[POLICY]["publish"] != true || revision(owner, root).is_err() {
        return false;
    }
    let Ok(list) = delegates(owner, root) else {
        return false;
    };
    let Some(proof) = root["signers_sign"].as_str() else {
        return false;
    };
    verify_owner_proof(&authorization(owner, &list), owner, proof)
        && list.iter().any(|signer| crate::verify_signer(root, signer))
}

/// Compare to the last accepted policy at staging and again at commit time.
/// The owner signature on the revision lets peers skip intermediate roots.
pub fn check_transition(owner: &str, old: &Value, new: &Value) -> Result<(), String> {
    if old.get(POLICY).is_none() {
        return Ok(());
    }
    if old[POLICY]["publish"] != true
        && old.get("evx").is_some()
        && new.get("evx").is_none()
        && !crate::verify_signer(new, owner)
    {
        return Err("Only the owner may remove the EVX declaration".into());
    }
    // A local owner can be re-signing edits to content.json. The previous
    // policy proof remains valid independently of other edited fields.
    let previous = policy_revision(owner, old)?;
    let next = revision(owner, new)?;
    if next < previous
        || (next == previous
            && (old.get("signers") != new.get("signers")
                || old[POLICY]["publish"] != new[POLICY]["publish"]))
    {
        return Err("Refusing a stale or conflicting signer policy".into());
    }
    Ok(())
}

/// Update only the authorization fields of an already verified root. The
/// caller signs the entire resulting manifest as the owner before promotion.
pub fn change(root: &mut Value, key: &str, add: bool, signer: &str) -> Result<(), String> {
    let owner = epix_crypt::privatekey_to_address(key).map_err(|_| "Invalid owner key")?;
    if root.get("address").and_then(Value::as_str) != Some(owner.as_str()) {
        return Err("Only the xite owner may change signers".into());
    }
    if !address(signer) || signer == owner {
        return Err("Enter a lowercase epix1 address other than the owner".into());
    }
    let mut list = delegates(&owner, root)?;
    // Never silently expand older signing rights to include executable updates.
    let publish = root[POLICY]["publish"] == true || list.is_empty();
    if add && !publish {
        return Err("Remove existing legacy signers before delegating publishing access".into());
    }
    match (add, list.iter().position(|entry| entry == signer)) {
        (true, Some(_)) => return Err("That address is already a signer".into()),
        (false, None) => return Err("That address is not a signer".into()),
        (true, None) => list.push(signer.to_owned()),
        (false, Some(index)) => {
            list.remove(index);
        }
    }
    let serial = revision(&owner, root)?
        .checked_add(1)
        .ok_or("Signer revision exhausted")?;
    let signature = epix_crypt::sign_keccak(&statement(&owner, serial, &list, publish), key)?;
    root["signers_sign"] = json!(epix_crypt::sign_keccak(&authorization(&owner, &list), key)?);
    root["signers"] = json!(list);
    root[POLICY] = json!({"revision": serial, "signature": signature});
    if publish {
        root[POLICY]["publish"] = json!(true);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{verify_content_file, VerifyContext};

    struct Peer {
        owner: String,
        loaded: Option<Value>,
    }
    impl VerifyContext for Peer {
        fn xite_address(&self) -> &str {
            &self.owner
        }
        fn loaded_content(&self, _: &str) -> Option<Value> {
            self.loaded.clone()
        }
        fn size_limit_bytes(&self) -> i64 {
            i64::MAX
        }
    }

    #[test]
    fn new_grants_use_keccak_and_legacy_proofs_remain_verifiable() {
        let key = epix_crypt::new_private_key();
        let owner = epix_crypt::privatekey_to_address(&key).unwrap();
        let developer = epix_crypt::new_private_key();
        let dev = epix_crypt::privatekey_to_address(&developer).unwrap();
        let mut root = json!({"address":owner,"modified":1,"files":{}});
        change(&mut root, &key, true, &dev).unwrap();
        let list = std::slice::from_ref(&dev);
        let grant = authorization(&owner, list);
        let policy = statement(&owner, 1, list, true);
        for (data, proof) in [
            (&grant, root["signers_sign"].as_str().unwrap()),
            (&policy, root[POLICY]["signature"].as_str().unwrap()),
        ] {
            assert!(epix_crypt::verify_keccak(data, &owner, proof));
            assert!(!epix_crypt::verify(data, &owner, proof));
            let envelope = format!("\x19Ethereum Signed Message:\n{}{data}", data.len());
            let wallet = epix_crypt::sign_keccak(&envelope, &key).unwrap();
            assert!(!verify_owner_proof(data, &owner, &wallet));
        }
        root["signers_sign"] = json!(epix_crypt::sign(&grant, &key).unwrap());
        root[POLICY]["signature"] = json!(epix_crypt::sign(&policy, &key).unwrap());
        crate::sign_domain(&mut root, &developer, &owner).unwrap();
        assert!(verifies_publisher(&owner, &root, Some(&root)));
        let peer = Peer {
            owner,
            loaded: None,
        };
        assert!(verify_content_file("content.json", &root, 100, &peer).is_ok());
    }

    #[test]
    fn first_contact_requires_the_policy_for_keccak_lists_only() {
        let key = epix_crypt::new_private_key();
        let owner = epix_crypt::privatekey_to_address(&key).unwrap();
        let developer = epix_crypt::new_private_key();
        let dev = epix_crypt::privatekey_to_address(&developer).unwrap();
        let peer = Peer {
            owner: owner.clone(),
            loaded: None,
        };
        let mut root = json!({"address":owner,"modified":1,"files":{}});
        change(&mut root, &key, true, &dev).unwrap();
        crate::sign_domain(&mut root, &developer, &owner).unwrap();
        assert!(verify_content_file("content.json", &root, 100, &peer).is_ok());

        root.as_object_mut().unwrap().remove(POLICY);
        crate::sign_domain(&mut root, &developer, &owner).unwrap();
        let error = verify_content_file("content.json", &root, 100, &peer).unwrap_err();
        assert!(error.0.contains("Invalid signers_sign"));

        let legacy = authorization(&owner, std::slice::from_ref(&dev));
        root["signers_sign"] = json!(epix_crypt::sign(&legacy, &key).unwrap());
        crate::sign_domain(&mut root, &developer, &owner).unwrap();
        assert!(verify_content_file("content.json", &root, 100, &peer).is_ok());
        assert!(!verifies_publisher(&owner, &root, Some(&root)));
    }

    #[test]
    fn evx_publishing_requires_an_explicit_current_delegation() {
        let key = epix_crypt::new_private_key();
        let owner = epix_crypt::privatekey_to_address(&key).unwrap();
        let developer = epix_crypt::new_private_key();
        let dev = epix_crypt::privatekey_to_address(&developer).unwrap();
        let mut root = json!({"address":owner,"modified":1,"files":{},"evx":{}});
        change(&mut root, &key, true, &dev).unwrap();
        crate::sign_domain(&mut root, &developer, &owner).unwrap();
        assert!(verifies_publisher(&owner, &root, Some(&root)));
        assert!(!verifies_publisher(&owner, &root, None));
        assert!(!verifies_publisher(&dev, &root, Some(&root)));

        // An old permission to submit edits never suffices to run code.
        let list = std::slice::from_ref(&dev);
        let proof = epix_crypt::sign(&statement(&owner, 1, list, false), &key).unwrap();
        root[POLICY] = json!({"revision":1,"signature":proof});
        crate::sign_domain(&mut root, &developer, &owner).unwrap();
        assert!(!verifies_publisher(&owner, &root, Some(&root)));
        root[POLICY]["publish"] = json!(true);
        crate::sign_domain(&mut root, &developer, &owner).unwrap();
        assert!(!verifies_publisher(&owner, &root, Some(&root)));
        assert!(revision(&owner, &root).is_err());
    }

    #[test]
    fn peer_can_skip_policy_versions_and_reject_removed_key_with_stale_list() {
        let key = epix_crypt::new_private_key();
        let owner = epix_crypt::privatekey_to_address(&key).unwrap();
        let developer = epix_crypt::new_private_key();
        let dev = epix_crypt::privatekey_to_address(&developer).unwrap();
        let mut peer = Peer {
            owner: owner.clone(),
            loaded: None,
        };
        let mut root = json!({"address":owner,"modified":1,"files":{}});
        crate::sign(&mut root, &key).unwrap();
        peer.loaded = Some(root.clone());
        change(&mut root, &key, true, &dev).unwrap();
        root["modified"] = json!(2);
        crate::sign_domain(&mut root, &developer, &owner).unwrap();
        assert!(verify_content_file("content.json", &root, 100, &peer).is_ok());
        assert!(epix_crypt::verify_keccak(
            &format!("1:{dev},{owner}"),
            &owner,
            root["signers_sign"].as_str().unwrap()
        ));
        let mut forged = root.clone();
        peer.loaded = Some(root.clone());
        change(&mut root, &key, false, &dev).unwrap();
        root["modified"] = json!(3);
        crate::sign(&mut root, &key).unwrap();
        assert!(verify_content_file("content.json", &root, 100, &peer).is_ok());
        peer.loaded = Some(root.clone());
        forged["modified"] = json!(4);
        crate::sign_domain(&mut forged, &developer, &owner).unwrap();
        assert!(verify_content_file("content.json", &forged, 100, &peer).is_err());
        forged.as_object_mut().unwrap().remove(POLICY);
        crate::sign_domain(&mut forged, &developer, &owner).unwrap();
        assert!(verify_content_file("content.json", &forged, 100, &peer).is_err());
        assert!(change(&mut root, &developer, true, &dev).is_err());
        root["signs_required"] = json!(2);
        assert!(change(&mut root, &key, true, &dev).is_err());
    }
}
