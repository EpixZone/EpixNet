//! Keep the embedded router's cached netDb from going stale.
//!
//! emissary loads every router info it ever saved under `netDb/` and never
//! looks at when each one was published. It only reseeds when the cache is
//! nearly empty, so a node whose cache is full of routers that left the network
//! months ago never reseeds: it keeps dialing dead routers, every tunnel build
//! fails with a dial error, and with no tunnels it can't look up live routers to
//! replace them. That is a dead end a user can't get out of without deleting
//! files by hand.
//!
//! So before the router starts we sort the cache into fresh and stale records by
//! their `published` date. Too few fresh ones means a reseed. Stale records (and
//! their peer profiles) are deleted once we know the router will have something
//! better: either enough fresh routers are left, or the reseed worked. If the
//! reseed fails we keep everything, since an old cache is still better than an
//! empty one.

use std::path::{Path, PathBuf};

/// A router info not republished for this long is treated as gone. Live
/// routers republish far more often than this, and emissary rewrites the
/// records of routers it talks to, so anything older has not been seen in a
/// week.
pub(crate) const STALE_AFTER_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Reseed when fewer fresh routers than this are cached. A reseed returns at
/// least 100, so a node that just reseeded does not trigger another one on its
/// next start.
pub(crate) const MIN_FRESH_ROUTERS: usize = 100;

/// One stale router info file and the peer profile stored next to it.
#[derive(Debug)]
pub(crate) struct StaleRecord {
    router_info: PathBuf,
    profile: PathBuf,
}

/// The result of sorting the cached netDb by age.
#[derive(Debug, Default)]
pub(crate) struct NetDbScan {
    pub fresh: usize,
    pub stale: Vec<StaleRecord>,
}

impl NetDbScan {
    pub fn total(&self) -> usize {
        self.fresh + self.stale.len()
    }

    pub fn needs_reseed(&self) -> bool {
        self.fresh < MIN_FRESH_ROUTERS
    }

    /// Delete the stale router infos and their profiles. Best effort: a file
    /// that can't be removed is just loaded again next time. Returns how many
    /// router infos were removed.
    pub fn remove_stale(self) -> usize {
        self.stale
            .into_iter()
            .filter(|record| {
                let _ = std::fs::remove_file(&record.profile);
                std::fs::remove_file(&record.router_info).is_ok()
            })
            .count()
    }
}

/// Sort the router infos under `<base>/netDb` into fresh and stale.
///
/// `published_ms` returns a record's publish time in milliseconds since the
/// epoch, or `None` if it can't be parsed. Unparsable records count as stale,
/// since emissary can't use them either.
pub(crate) fn scan(base: &Path, now_ms: u64, published_ms: impl Fn(&[u8]) -> Option<u64>) -> NetDbScan {
    let mut out = NetDbScan::default();
    let Ok(buckets) = std::fs::read_dir(base.join("netDb")) else {
        return out;
    };
    for bucket in buckets.flatten() {
        let Ok(files) = std::fs::read_dir(bucket.path()) else {
            continue;
        };
        for file in files.flatten() {
            let path = file.path();
            let Some(id) = path
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .and_then(|n| n.strip_prefix("routerInfo-"))
                .and_then(|n| n.strip_suffix(".dat"))
                .map(str::to_owned)
            else {
                continue;
            };
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let fresh = published_ms(&bytes)
                .is_some_and(|published| now_ms.saturating_sub(published) <= STALE_AFTER_MS);
            if fresh {
                out.fresh += 1;
            } else {
                out.stale.push(StaleRecord { profile: profile_path(base, &id), router_info: path });
            }
        }
    }
    out
}

/// Where emissary-util stores the peer profile for router `id`.
fn profile_path(base: &Path, id: &str) -> PathBuf {
    let bucket = id.chars().next().unwrap_or('_');
    base.join(format!("peerProfiles/p{bucket}/profile-{id}.toml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY_MS: u64 = 24 * 60 * 60 * 1000;
    const NOW_MS: u64 = 1_800_000_000_000;

    /// Test records hold their publish time as a decimal string; "bad" fails
    /// to parse, like a corrupt file.
    fn published(bytes: &[u8]) -> Option<u64> {
        std::str::from_utf8(bytes).ok()?.parse().ok()
    }

    fn write_router(base: &Path, id: &str, published_ms: Option<u64>) {
        let bucket = id.chars().next().unwrap();
        let netdb = base.join(format!("netDb/r{bucket}"));
        let profiles = base.join(format!("peerProfiles/p{bucket}"));
        std::fs::create_dir_all(&netdb).unwrap();
        std::fs::create_dir_all(&profiles).unwrap();
        let body = published_ms.map_or("bad".to_string(), |p| p.to_string());
        std::fs::write(netdb.join(format!("routerInfo-{id}.dat")), body).unwrap();
        std::fs::write(profiles.join(format!("profile-{id}.toml")), "").unwrap();
    }

    #[test]
    fn missing_netdb_is_empty_and_needs_reseed() {
        let dir = tempfile::tempdir().unwrap();
        let scan = scan(dir.path(), NOW_MS, published);
        assert_eq!(scan.total(), 0);
        assert!(scan.needs_reseed());
    }

    #[test]
    fn sorts_by_publish_age_and_treats_unparsable_as_stale() {
        let dir = tempfile::tempdir().unwrap();
        write_router(dir.path(), "Afresh", Some(NOW_MS - DAY_MS));
        write_router(dir.path(), "Bedge", Some(NOW_MS - STALE_AFTER_MS));
        write_router(dir.path(), "Cfuture", Some(NOW_MS + DAY_MS));
        write_router(dir.path(), "Dold", Some(NOW_MS - 90 * DAY_MS));
        write_router(dir.path(), "Ebad", None);

        let scan = scan(dir.path(), NOW_MS, published);
        assert_eq!(scan.fresh, 3);
        assert_eq!(scan.stale.len(), 2);
    }

    #[test]
    fn remove_stale_deletes_router_info_and_profile_only_for_stale() {
        let dir = tempfile::tempdir().unwrap();
        write_router(dir.path(), "Afresh", Some(NOW_MS));
        write_router(dir.path(), "Dold", Some(NOW_MS - 90 * DAY_MS));

        assert_eq!(scan(dir.path(), NOW_MS, published).remove_stale(), 1);
        assert!(dir.path().join("netDb/rA/routerInfo-Afresh.dat").exists());
        assert!(dir.path().join("peerProfiles/pA/profile-Afresh.toml").exists());
        assert!(!dir.path().join("netDb/rD/routerInfo-Dold.dat").exists());
        assert!(!dir.path().join("peerProfiles/pD/profile-Dold.toml").exists());

        let again = scan(dir.path(), NOW_MS, published);
        assert_eq!((again.fresh, again.stale.len()), (1, 0));
    }

    #[test]
    fn a_cache_of_mostly_dead_routers_needs_reseed() {
        // The medialib case: a big cache, almost all of it months old.
        let dir = tempfile::tempdir().unwrap();
        for i in 0..20 {
            write_router(dir.path(), &format!("F{i}"), Some(NOW_MS - DAY_MS));
        }
        for i in 0..500 {
            write_router(dir.path(), &format!("S{i}"), Some(NOW_MS - 120 * DAY_MS));
        }
        let scan = scan(dir.path(), NOW_MS, published);
        assert_eq!(scan.total(), 520);
        assert!(scan.needs_reseed());
    }

    #[test]
    fn enough_fresh_routers_skip_the_reseed() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..MIN_FRESH_ROUTERS {
            write_router(dir.path(), &format!("F{i}"), Some(NOW_MS - DAY_MS));
        }
        assert!(!scan(dir.path(), NOW_MS, published).needs_reseed());
    }
}
