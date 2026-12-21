//! Selective User Sync addresses a single signed child of a Xite's user
//! rules. These checks select a path, never a signer or a permission set.
use serde_json::Value;

pub const USERS: &str = "data/users/";
pub const RULES: &str = "data/users/content.json";
pub const LOOKUP_LIMIT: usize = 64;
/// Transport limit for the signed manifest. File limits come from the Xite.
pub const MANIFEST_BYTES: u64 = 512 * 1024;

/// Only consult the authenticated root. A child or a peer cannot opt in a Xite.
pub fn opted_in(root: &Value) -> bool {
    root.get("user_sync").and_then(Value::as_str) == Some("selective")
        && root
            .get("includes")
            .and_then(|includes| includes.get(RULES))
            .is_some_and(Value::is_object)
}

pub fn valid_user(user: &str) -> bool {
    crate::xid::valid_name(user)
        || (user.len() == 43
            && user.starts_with("epix1")
            && user
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && epix_crypt::is_valid_address(user))
}

pub fn manifest_user(path: &str) -> Option<&str> {
    let user = path.strip_prefix(USERS)?.strip_suffix("/content.json")?;
    valid_user(user).then_some(user)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requires_exact_root_opt_in_and_declared_user_rules() {
        let mut root = json!({"includes":{RULES:{}}});
        assert!(!opted_in(&root));
        root["user_sync"] = json!(true);
        assert!(!opted_in(&root));
        root["user_sync"] = json!("selective");
        assert!(opted_in(&root));
        root["includes"] = json!({"data/content.json":{}});
        assert!(!opted_in(&root));
    }

    #[test]
    fn user_paths_accept_canonical_names_and_addresses_only() {
        let address = "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g";
        for user in [address, "ana-2.epix"] {
            let path = format!("{USERS}{user}/content.json");
            assert_eq!(manifest_user(&path), Some(user));
        }
        for user in [
            "",
            "epix1abcd",
            "../ana.epix",
            "A.epix",
            "a.epix/other.epix",
            "epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6x",
            &address.to_uppercase(),
        ] {
            assert!(!valid_user(user));
        }
        for path in [
            RULES,
            "data/users/a.epix/info.json",
            "data/other/a.epix/content.json",
        ] {
            assert_eq!(manifest_user(path), None);
        }
    }
}
