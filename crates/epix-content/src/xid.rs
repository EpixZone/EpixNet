//! Canonical directory slots. Check names before constructing paths or
//! making network requests. Ownership still comes from chain verification.

pub const USERS: &str = "data/users/";
pub const RULES: &str = "data/users/content.json";
pub const LOOKUP_LIMIT: usize = 64;
pub const DIRECTORY_BYTES: u64 = 512 * 1024;

pub fn valid_name(name: &str) -> bool {
    let Some(label) = name.strip_suffix(".epix") else {
        return false;
    };
    (1..=64).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn manifest_name(path: &str) -> Option<&str> {
    path.ends_with("/content.json").then(|| slot_name(path))?
}

pub fn slot_name(path: &str) -> Option<&str> {
    let (name, file) = path.strip_prefix(USERS)?.split_once('/')?;
    if file != "content.json" && !bundle_filename(file) {
        return None;
    }
    valid_name(name).then_some(name)
}

pub fn bundle_filename(file: &str) -> bool {
    file == "data.json"
        || file
            .strip_prefix("data-")
            .and_then(|f| f.strip_suffix(".json"))
            .is_some_and(|id| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
}

#[cfg(test)]
mod tests {
    use super::{bundle_filename, manifest_name, valid_name};

    #[test]
    fn only_canonical_xid_slots_can_select_a_directory() {
        for name in ["a.epix", "zero-9.epix", &format!("{}.epix", "a".repeat(64))] {
            assert_eq!(
                manifest_name(&format!("data/users/{name}/content.json")),
                Some(name)
            );
        }
        for name in [
            "",
            ".epix",
            "a",
            "A.epix",
            "-a.epix",
            "a-.epix",
            "a.b.epix",
            "a.xyz",
            "../x.epix",
            r"a\x.epix",
            "a%2fx.epix",
            &format!("{}.epix", "a".repeat(65)),
        ] {
            assert!(!valid_name(name));
        }
        assert!(manifest_name("data/users/content.json").is_none());
        assert!(manifest_name("data/users/a.epix/data.json").is_none());
        assert!(bundle_filename("data.json"));
        assert!(bundle_filename("data-epix1a.json"));
        for file in [
            "data-.json",
            "data-../data.json",
            "data-A.json",
            "data-abc.json/../data.json",
        ] {
            assert!(!bundle_filename(file));
        }
    }
}
