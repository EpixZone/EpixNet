//! The one spelling of a path a page names when it writes, deletes or signs.
//!
//! The storage layer resolves a relative path by its components, and that
//! drops empty and interior `.` parts: `data//users/b/x` and
//! `data/./users/b/x` open `data/users/b/x`. A check that reads the raw text
//! (`starts_with("data/users/")`) misses those spellings, so a page acting as
//! one xID could still change another xID's folder. Each page path is
//! rebuilt here once, before any routing or check, and that string is the
//! one every check and the write itself use.

/// `inner_path` as the storage layer resolves it, with the empty and `.`
/// parts after the first one dropped. A path that is not a plain relative
/// path inside the xite is refused instead: empty, absolute, starting with
/// `.`, holding a `..` part or a backslash (a separator on Windows only), or
/// ending in `/`. The storage layer refuses most of them too, but only after
/// the checks have read them.
pub(crate) fn canonical(inner_path: &str) -> Result<String, String> {
    let refused = || Err(format!("not a plain path inside the xite: {inner_path}"));
    if inner_path.is_empty()
        || inner_path.starts_with('/')
        || inner_path.ends_with('/')
        || inner_path.contains('\\')
    {
        return refused();
    }
    let mut parts = Vec::new();
    for (index, part) in inner_path.split('/').enumerate() {
        match part {
            ".." => return refused(),
            "." if index == 0 => return refused(),
            "" | "." => {}
            _ => parts.push(part),
        }
    }
    Ok(parts.join("/"))
}

/// Code points HFS+ leaves out of a file name (the list git checks for its
/// own folder name).
fn hfs_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}'
    )
}

/// Whether the path part `component` opens the folder `name` (plain ASCII)
/// on a case-insensitive data folder (Windows, macOS by default). NTFS also
/// drops trailing dots and spaces and reads `name:stream` as `name`, and
/// HFS+ leaves some invisible code points out. Matching every one of those
/// spellings is safe here: a match only means the check runs.
pub(crate) fn same_name(component: &str, name: &str) -> bool {
    let visible: String = component.chars().filter(|c| !hfs_ignorable(*c)).collect();
    let base = visible
        .split(':')
        .next()
        .unwrap_or_default()
        .trim_end_matches([' ', '.']);
    base.chars()
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .eq(name.chars().map(|c| c.to_ascii_uppercase()))
}

/// Where a canonical path lies under `data/users/`, in any spelling a data
/// folder resolves to it: `None` outside it, `Some(None)` for `data/users`
/// itself or a file directly in it, `Some(Some(dir))` inside the user folder
/// `dir`.
pub(crate) fn user_folder(canonical: &str) -> Option<Option<&str>> {
    let mut parts = canonical.split('/');
    let (data, users) = (parts.next()?, parts.next()?);
    if !same_name(data, "data") || !same_name(users, "users") {
        return None;
    }
    Some(match (parts.next(), parts.next()) {
        (Some(directory), Some(_)) => Some(directory),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_the_storage_resolves_become_the_plain_path() {
        for (raw, plain) in [
            ("data/users/a/data.json", "data/users/a/data.json"),
            ("data//users/a/data.json", "data/users/a/data.json"),
            ("data/./users/a/data.json", "data/users/a/data.json"),
            ("data/users//a/./data.json", "data/users/a/data.json"),
            ("data/users/a/data.json/.", "data/users/a/data.json"),
            (
                "merged-GitEpix/epix1x/data//users/a/x",
                "merged-GitEpix/epix1x/data/users/a/x",
            ),
            ("index.html", "index.html"),
            ("a.b/..c/c..", "a.b/..c/c.."),
        ] {
            assert_eq!(canonical(raw).as_deref(), Ok(plain), "{raw}");
        }
    }

    #[test]
    fn paths_that_are_not_plain_are_refused() {
        for raw in [
            "",
            ".",
            "/data/users/a/x",
            "./data/users/a/x",
            "data/users/a/",
            "data/users/a//",
            "data/../data/users/a/x",
            "data/users/a/..",
            "data\\users\\a\\x",
            "data/users\\a/x",
        ] {
            let error = canonical(raw).unwrap_err();
            assert!(error.contains("not a plain path"), "{raw}: {error}");
        }
    }

    #[test]
    fn the_user_folder_is_found_in_every_spelling_a_data_folder_resolves() {
        for path in [
            "data/users/a/x",
            "Data/Users/a/x",
            "DATA/USERS/a/x",
            "data./users/a/x",
            "data/users. ./a/x",
            "data::$INDEX_ALLOCATION/users/a/x",
            "da\u{200c}ta/us\u{feff}ers/a/x",
            "data/u\u{17f}ers/a/x",
        ] {
            assert_eq!(user_folder(path), Some(Some("a")), "{path:?}");
        }
        assert_eq!(user_folder("data/users"), Some(None));
        assert_eq!(user_folder("data/users/content.json"), Some(None));
        for path in [
            "data/userss/a/x",
            "dat/users/a/x",
            "users/a/x",
            "data",
            "x/data/users/a/b",
        ] {
            assert_eq!(user_folder(path), None, "{path}");
        }
    }
}
