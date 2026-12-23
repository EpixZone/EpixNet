//! Root signer delegation. The `signers_sign` list proof
//! has no counter, so a removed key could otherwise
//! replay an old list inside a new manifest with a higher `modified` time.
use serde_json::{json, Value};

pub const POLICY: &str = "epix_signer_policy";
pub const DOMAIN: &str = "EpixNet-signers-v1";

fn address(value: &str) -> bool {
    !value.bytes().any(|c| c.is_ascii_uppercase()) && epix_crypt::is_valid_address(value)
}

/// Read the root threshold. The owner is always one of the eligible signers.
/// A conflicting alias must never allow a verifier to pick the lower value.
pub fn required(root: &Value) -> Result<u64, String> {
    let canonical = root.get("signs_required");
    let alias = root.get("signers_required");
    if canonical.is_some() && alias.is_some() && canonical != alias {
        return Err("Conflicting root signature thresholds".into());
    }
    let Some(value) = canonical.or(alias) else {
        return Ok(1);
    };
    let count = value
        .as_u64()
        .ok_or("Expected a whole number of signatures")?;
    let available = root["signers"].as_array().map_or(0, Vec::len) as u64 + 1;
    if count == 0 || count > available {
        return Err(format!(
            "Choose between 1 and {available} required signatures"
        ));
    }
    Ok(count)
}

/// A versioned list contains distinct addresses and leaves the owner implicit.
pub fn delegates(owner: &str, root: &Value) -> Result<Vec<String>, String> {
    required(root)?;
    let mut list = Vec::new();
    if let Some(value) = root.get("signers") {
        let classical = epix_crypt::is_pq_xite(owner)
            .then(|| crate::publisher::classical_owner(root))
            .transpose()?;
        let mut seen = std::collections::HashSet::new();
        for signer in value.as_array().ok_or("Unsupported signer list")? {
            let signer = signer.as_str().ok_or("Invalid signer address")?;
            if classical.as_deref() == Some(signer) {
                return Err("The owner's classical account cannot also be a delegate".into());
            }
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

fn authorization(owner: &str, list: &[String], threshold: u64) -> String {
    let mut addresses = list.to_owned();
    addresses.push(owner.to_string());
    format!("{threshold}:{}", addresses.join(","))
}

fn statement(owner: &str, revision: u64, list: &[String], threshold: u64, publish: bool) -> String {
    let scope = if publish { "\0publish" } else { "" };
    format!(
        "{DOMAIN}\0{owner}\0{revision}\0{}{scope}",
        authorization(owner, list, threshold)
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
    let threshold = required(root)?;
    if epix_crypt::is_pq_xite(owner)
        && root.get(POLICY).is_none()
        && !delegates(owner, root)?.is_empty()
    {
        return Err("Native Xites require a versioned signer policy for delegates".into());
    }
    if threshold > 1 && root[POLICY]["publish"] != true {
        return Err("Multiple signatures require a versioned publishing policy".into());
    }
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
    // The list and policy are both covered by the mandatory dual-signed
    // root. Their independent proofs retain the full Xite address in scope.
    let native = epix_crypt::is_pq_xite(owner)
        .then(|| crate::publisher::native_key(root))
        .transpose()?;
    let authorizes = |data: &str, proof: &str| match &native {
        Some(public) => {
            proof.len() == 88
                && epix_crypt::is_canonical_recoverable_signature(proof)
                && epix_crypt::verify_keccak_pubkey(data, public, proof)
        }
        None => verify_owner_proof(data, owner, proof),
    };
    if !authorizes(&statement(owner, serial, &list, threshold, publish), signature) {
        return Err("Invalid signer policy signature".into());
    }
    let proof = root["signers_sign"]
        .as_str()
        .ok_or("Missing signers_sign")?;
    if !authorizes(&authorization(owner, &list, threshold), proof) {
        return Err("Invalid signers_sign!".into());
    }
    Ok(serial)
}

/// Check the independent owner proofs before asking anyone to sign a draft.
/// This does not authorize publication until the content signatures also pass.
pub fn validate_policy(owner: &str, root: &Value) -> Result<(), String> {
    crate::publisher::check_root(owner, root)?;
    if root["address"] != owner {
        return Err("Wrong xite address for signer policy".into());
    }
    if policy_revision(owner, root)? == 0 {
        let list = delegates(owner, root)?;
        if !list.is_empty() {
            let proof = root["signers_sign"]
                .as_str()
                .ok_or("Missing signers_sign")?;
            if !epix_crypt::verify(&authorization(owner, &list, 1), owner, proof) {
                return Err("Invalid signers_sign!".into());
            }
        }
    }
    Ok(())
}

/// Check the authorization of an EVX publisher. A delegated release must be
/// the exact root admitted by this node. A detached or previously revoked
/// manifest on disk cannot stand in for the current publication.
pub fn verifies_publisher(owner: &str, root: &Value, active: Option<&Value>) -> bool {
    let Ok(threshold) = required(root) else {
        return false;
    };
    if root["address"] != owner
        || crate::user_proof::has_policy(root)
        || (root.get(crate::publisher::POLICY).is_some() && root["inner_path"] != "content.json")
        || active.is_some_and(|current| {
            current != root && [current, root].iter().any(|r| r.get(crate::publisher::POLICY).is_some())
        })
        || ((root.get(POLICY).is_some() || epix_crypt::is_pq_xite(owner))
            && validate_policy(owner, root).is_err())
    {
        return false;
    }
    // An older owner-only publication must not bypass the active quorum.
    if threshold == 1 && crate::verify_signer(root, owner) {
        return active.is_none_or(|current| required(current) == Ok(1));
    }
    if active != Some(root) || root[POLICY]["publish"] != true {
        return false;
    }
    let Ok(mut list) = delegates(owner, root) else {
        return false;
    };
    list.push(owner.to_owned());
    crate::verify::count_signatures(root, owner, &list, threshold) >= threshold
}

/// Compare to the last accepted policy at staging and again at commit time.
/// The owner signature on the revision lets peers skip intermediate roots.
pub fn check_transition(owner: &str, old: &Value, new: &Value) -> Result<(), String> {
    crate::publisher::check_transition(old, new)?;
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
                || required(old)? != required(new)?
                || old[POLICY]["publish"] != new[POLICY]["publish"]))
    {
        return Err("Refusing a stale or conflicting signer policy".into());
    }
    Ok(())
}

fn owner_key(root: &Value, key: &str) -> Result<String, String> {
    let owner = root["address"].as_str().ok_or("Missing Xite owner")?;
    let owns = if epix_crypt::is_pq_xite(owner) {
        epix_crypt::private_to_compressed_pubkey(key).map_err(|_| "Invalid owner key")?
            == crate::publisher::native_key(root)?
    } else {
        epix_crypt::privatekey_to_address(key).map_err(|_| "Invalid owner key")? == owner
    };
    if !owns {
        return Err("Only the xite owner may change signers".into());
    }
    Ok(owner.to_owned())
}

/// Change the approvals required for this new root and future publications.
pub fn set_required(root: &mut Value, key: &str, threshold: u64) -> Result<(), String> {
    let owner = owner_key(root, key)?;
    let list = delegates(&owner, root)?;
    if threshold == required(root)? {
        return Err("That number of signatures is already required".into());
    }
    if root[POLICY]["publish"] != true {
        return Err("Add a delegated publishing address before changing the threshold".into());
    }
    update(root, key, &owner, &list, threshold, true)
}

/// Update only the authorization fields of an already verified root. The
/// caller must collect the new threshold of content signatures before promotion.
pub fn change(root: &mut Value, key: &str, add: bool, signer: &str) -> Result<(), String> {
    change_with_required(root, key, add, signer, required(root)?)
}

/// Add an address and raise the threshold in one policy. This lets a Xite
/// start with two required signatures without granting a single-key window.
pub fn change_with_required(
    root: &mut Value,
    key: &str,
    add: bool,
    signer: &str,
    threshold: u64,
) -> Result<(), String> {
    let current = required(root)?;
    if threshold < current || (!add && threshold != current) {
        return Err(
            "Change the threshold separately before removing a signer or lowering it".into(),
        );
    }
    let owner = owner_key(root, key)?;
    if !address(signer) || signer == crate::publisher::classical_owner(root)? {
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
    update(root, key, &owner, &list, threshold, publish)
}

fn update(
    root: &mut Value,
    key: &str,
    owner: &str,
    list: &[String],
    threshold: u64,
    publish: bool,
) -> Result<(), String> {
    if threshold == 0 || threshold > list.len() as u64 + 1 {
        return Err(
            "The required signatures must fit the remaining signers, including the owner".into(),
        );
    }
    let serial = revision(owner, root)?
        .checked_add(1)
        .ok_or("Signer revision exhausted")?;
    let signature =
        epix_crypt::sign_keccak(&statement(owner, serial, list, threshold, publish), key)?;
    let proof = epix_crypt::sign_keccak(&authorization(owner, list, threshold), key)?;
    root["signs_required"] = json!(threshold);
    if root.get("signers_required").is_some() {
        root["signers_required"] = json!(threshold);
    }
    root["signers_sign"] = json!(proof);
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

    fn keypair() -> (String, String) {
        let key = epix_crypt::new_private_key();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        (key, address)
    }

    fn approve(root: &mut Value, key: &str, wallet: bool) {
        let signer = epix_crypt::privatekey_to_address(key).unwrap();
        let domain =
            crate::domain_signed_data(root["address"].as_str().unwrap(), &crate::signed_data(root));
        let message = if wallet {
            let message = crate::wallet_root_message(&domain, &signer).unwrap();
            format!("\x19Ethereum Signed Message:\n{}{message}", message.len())
        } else {
            domain
        };
        root["signs"][signer] = json!(epix_crypt::sign_keccak(&message, key).unwrap());
    }

    #[test]
    fn two_of_three_checks_distinct_approvals_on_the_same_release_including_evx() {
        let (key, owner) = keypair();
        let (a, alice) = keypair();
        let (b, bob) = keypair();
        let mut root = json!({"address":owner, "modified":1, "inner_path":"content.json", "files":{}, "evx":{}});
        change(&mut root, &key, true, &alice).unwrap();
        change(&mut root, &key, true, &bob).unwrap();
        approve(&mut root, &key, false);
        let old = root.clone();
        let peer = Peer {
            owner: owner.clone(),
            loaded: Some(old.clone()),
        };
        let verify = |content: &Value| verify_content_file("content.json", content, 1024, &peer);
        set_required(&mut root, &key, 2).unwrap();
        root["modified"] = json!(2);
        validate_policy(&owner, &root).unwrap();
        assert_eq!(revision(&owner, &root).unwrap(), 3);
        assert!(epix_crypt::verify_keccak(
            &format!("2:{alice},{bob},{owner}"),
            &owner,
            root["signers_sign"].as_str().unwrap()
        ));
        assert!(epix_crypt::verify_keccak(
            &format!("EpixNet-signers-v1\0{owner}\x003\x002:{alice},{bob},{owner}\0publish"),
            &owner,
            root[POLICY]["signature"].as_str().unwrap()
        ));
        approve(&mut root, &key, false);
        // Neither an outsider's approval nor copying a valid signature adds a vote.
        approve(&mut root, &keypair().0, false);
        root["signs"][&alice] = root["signs"][&owner].clone();
        assert_eq!(verify(&root).unwrap_err().0, "Valid signs: 1/2");
        assert!(!verifies_publisher(&owner, &root, Some(&root)));
        assert!(!verifies_publisher(&owner, &old, Some(&root)));
        approve(&mut root, &a, true);
        verify(&root).unwrap();
        assert!(verifies_publisher(&owner, &root, Some(&root)));
        assert!(!verifies_publisher(&owner, &root, Some(&old)));
        assert!(!verifies_publisher(&owner, &root, None));

        root["signs"].as_object_mut().unwrap().remove(&owner);
        assert_eq!(verify(&root).unwrap_err().0, "Valid signs: 1/2");
        approve(&mut root, &b, false);
        verify(&root).unwrap();
        assert!(verifies_publisher(&owner, &root, Some(&root)));
        root["modified"] = json!(3);
        approve(&mut root, &b, false);
        assert_eq!(verify(&root).unwrap_err().0, "Valid signs: 1/2");
        assert!(!verifies_publisher(&owner, &root, Some(&root)));
    }

    #[test]
    fn neither_owner_proof_can_be_reused_to_lower_the_threshold() {
        let (key, owner) = keypair();
        let (_, dev) = keypair();
        let mut root = json!({"address":owner, "modified":1, "files":{}});
        change(&mut root, &key, true, &dev).unwrap();
        let one = root.clone();
        set_required(&mut root, &key, 2).unwrap();
        let peer = Peer {
            owner: owner.clone(),
            loaded: None,
        };
        let reject = |mut forged: Value| {
            approve(&mut forged, &key, false);
            assert!(validate_policy(&owner, &forged).is_err());
            assert!(verify_content_file("content.json", &forged, 1024, &peer).is_err());
        };
        for field in [POLICY, "signers_sign"] {
            let mut forged = root.clone();
            forged[field] = one[field].clone();
            reject(forged);
        }
        let mut lowered = root.clone();
        lowered["signs_required"] = json!(1);
        reject(lowered);
        let mut legacy = root.clone();
        legacy.as_object_mut().unwrap().remove(POLICY);
        legacy["signers_sign"] =
            json!(epix_crypt::sign(&format!("2:{dev},{owner}"), &key).unwrap());
        reject(legacy);

        // Even two otherwise valid owner proofs cannot conflict at the same revision.
        let mut fork = one;
        fork[POLICY]["revision"] = json!(2);
        fork[POLICY]["signature"] = json!(epix_crypt::sign_keccak(
            &statement(&owner, 2, std::slice::from_ref(&dev), 1, true),
            &key
        )
        .unwrap());
        validate_policy(&owner, &fork).unwrap();
        assert!(check_transition(&owner, &root, &fork).is_err());
        let old = root.clone();
        set_required(&mut root, &key, 1).unwrap();
        approve(&mut root, &key, false);
        check_transition(&owner, &old, &root).unwrap();
        assert!(check_transition(&owner, &root, &old).is_err());
        change(&mut root, &key, false, &dev).unwrap();
        assert_eq!(required(&root).unwrap(), 1);
    }

    #[test]
    fn invalid_threshold_or_impossible_removal_never_mutates_the_policy() {
        let (key, owner) = keypair();
        let (developer, dev) = keypair();
        assert_eq!(required(&json!({})).unwrap(), 1);
        let mut root = json!({"address":owner, "signers_required":1});
        change(&mut root, &key, true, &dev).unwrap();
        set_required(&mut root, &key, 2).unwrap();
        assert_eq!(root["signs_required"], 2);
        assert_eq!(root["signers_required"], 2);
        let before = root.clone();
        for bad in [0, 2, 3, u64::MAX] {
            assert!(set_required(&mut root, &key, bad).is_err());
        }
        assert!(set_required(&mut root, &developer, 1).is_err());
        assert!(change(&mut root, &key, false, &dev).is_err());
        assert_eq!(root, before);
        root["signers_required"] = json!(1);
        assert!(required(&root).is_err());
        root.as_object_mut().unwrap().remove("signs_required");
        for bad in [
            json!(0),
            json!(3),
            json!(-1),
            json!(1.0),
            json!("1"),
            json!(true),
            Value::Null,
        ] {
            root["signers_required"] = bad;
            assert!(required(&root).is_err());
        }
        root["signers_required"] = json!(2);
        validate_policy(&owner, &root).unwrap();
        for list in [
            json!([dev, dev]),
            json!([dev, owner]),
            json!([dev.to_uppercase()]),
        ] {
            root["signers"] = list;
            assert!(delegates(&owner, &root).is_err());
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
        let grant = authorization(&owner, list, 1);
        let policy = statement(&owner, 1, list, 1, true);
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

        let legacy = authorization(&owner, std::slice::from_ref(&dev), 1);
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
        let proof = epix_crypt::sign(&statement(&owner, 1, list, 1, false), &key).unwrap();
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
