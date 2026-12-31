//! The node side of the cutover from the single private file and the single
//! hub of earlier releases (the file step itself is `epix_channel::cutover`).
//!
//! On the first start with this release, with no prompt:
//!
//! 1. the old private file becomes Mail's own file and the identity file
//!    (before the plugin opens either);
//! 2. the old pool is retired: the directory's pool folder is parked under
//!    `private/`, where the node never serves it, and the node stops asking
//!    for, accepting or serving that pool;
//! 3. every identity goes back to "keys, not yet published", so the setup
//!    worker makes its first prekey generation and publishes a new bundle.
//!
//! Each step is safe to repeat and the progress value in `identity.db` moves
//! on only when a step has finished.
//!
//! Two things run on every start, cutover or not. The directory holds no pool
//! on a node of this release, so its pool is retired and a pool folder found
//! there is removed (a restored backup or a peer of an earlier release can
//! bring one back). And what the cutover kept for safety, the copy of the old
//! private file and the parked pool, is removed once it is
//! [`KEEP_OLD_DAYS`] old.

use super::{now_ms, ChannelState};
use epix_channel::{CutoverStep, IdentitySetup};
use epix_ui::state::AppState;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// Days the copy of the old private file and the parked old pool are kept
/// after the cutover. This release cannot open a record of the old pool, so
/// the two are kept for a while in case one has to be read after all: the
/// copy holds the sessions that could open it.
pub(crate) const KEEP_OLD_DAYS: i64 = 30;

/// `identity.db` meta key: when the cutover finished, in Unix milliseconds.
const DONE_MS_KEY: &str = "cutover_done_ms";

const DAY_MS: i64 = 86_400_000;

/// The seed-derived key of the private files when at-rest encryption is on.
pub(super) async fn at_rest_key(state: &Arc<AppState>) -> Option<[u8; 32]> {
    if state.config_bool("channel_encrypt_at_rest", false).await {
        Some(
            state
                .derive_consumer_seed("channel-at-rest", "channels.db")
                .await,
        )
    } else {
        None
    }
}

/// The file step. Runs before the plugin opens its files; a node that needs
/// no cutover returns at once. An error means channels must stay off: the
/// old mail is untouched in the old file or its copy, and the next start
/// tries again.
pub(super) async fn migrate_files(state: &Arc<AppState>, mail: &str) -> Result<(), String> {
    let Some(root) = state.data_root_path() else {
        return Ok(());
    };
    let key = at_rest_key(state).await;
    let private = root.join("private");
    let mail = mail.to_string();
    let report = tokio::task::spawn_blocking(move || {
        epix_channel::migrate_private_files(&private, &mail, key)
    })
    .await
    .map_err(|e| format!("the cutover task failed: {e}"))?
    .map_err(|e| e.to_string())?;
    if let Some(report) = report {
        let set_aside = if report.unclaimed_threads > 0 {
            format!(
                "; {} conversation(s) of other apps were set aside in unclaimed.db",
                report.unclaimed_threads
            )
        } else {
            String::new()
        };
        state
            .log(
                "INFO",
                format!(
                    "channels: moved {} conversation(s) with {} message(s) of {} identit{} into Epix Mail's own private file{set_aside}",
                    report.threads,
                    report.messages,
                    report.identities,
                    if report.identities == 1 { "y" } else { "ies" },
                ),
            )
            .await;
    }
    Ok(())
}

/// Keep the old pool next to the private file that holds its sessions.
async fn park_pool_dirs(private: &Path, pool_dirs: &[PathBuf]) -> Result<(), String> {
    let parked = private.join("channels").join("old-pool");
    for (i, dir) in pool_dirs.iter().enumerate() {
        // The historical pool is always first. Give any other
        // declared folders their own stable destination on retries.
        let target = if i == 0 {
            parked.join("directory")
        } else {
            use sha2::{Digest, Sha256};
            let key = Sha256::digest(dir.as_os_str().as_encoded_bytes());
            parked.join(format!("directory-{}", hex::encode(key)))
        };
        park_dir(dir.clone(), target).await?;
    }
    Ok(())
}

/// The steps after the files, and the two things every start does. Runs
/// before any worker of the plugin starts.
pub(super) async fn finish(state: &Arc<AppState>, ms: &ChannelState) -> Result<(), String> {
    let db_err = |e: epix_core::Error| e.to_string();
    if let Some(notice) = ms.db.upgrade_notice() {
        state.log("WARNING", notice).await;
    }
    // One test xite can play both roles; a pool that is in use is never
    // retired.
    let directory_has_no_pool = ms.directory != ms.xite;
    if directory_has_no_pool {
        state.retire_pool(&ms.directory).await;
    }
    let private = state.data_root_path().map(|root| root.join("private"));
    let pool_dirs = if directory_has_no_pool {
        directory_pool_dirs(state, &ms.directory).await
    } else {
        Vec::new()
    };

    let mut step = ms.identity_db.cutover_step().map_err(db_err)?;
    if step == Some(CutoverStep::Cleanup) {
        // Park the old pool once; the copy of the old private file beside it
        // holds the sessions that could still open its records.
        if let Some(private) = &private {
            park_pool_dirs(private, &pool_dirs).await?;
        }
        ms.identity_db
            .set_cutover_step(CutoverStep::Keys)
            .map_err(db_err)?;
        step = Some(CutoverStep::Keys);
        state
            .log(
                "INFO",
                "channels: the old mail pool in the xID xite is retired on this node",
            )
            .await;
    }
    // On every start: the directory holds no pool here. The pool is retired
    // and parked by now, so a folder that cannot be removed (a file another
    // program holds open) is reported and tried again on the next start. It
    // is no reason to keep channels off.
    for dir in pool_dirs {
        if let Err(error) = remove_dir(dir).await {
            state.log("WARNING", format!("channels: {error}")).await;
        }
    }
    if step == Some(CutoverStep::Keys) {
        // The old bundle names keys the new handshake does not use. Each
        // device starts again from "keys": its first prekey generation is
        // made and a new bundle is published by the setup worker.
        for row in ms.identity_db.identities().map_err(db_err)? {
            ms.identity_db
                .set_identity_bundle(row.identity_id, None)
                .map_err(db_err)?;
            let state_name = if row.enabled {
                crate::channel_setup::STATE_KEYS
            } else {
                crate::channel_setup::STATE_OFF
            };
            ms.identity_db
                .set_identity_setup(
                    row.identity_id,
                    &IdentitySetup {
                        state: state_name.to_string(),
                        ..IdentitySetup::default()
                    },
                )
                .map_err(db_err)?;
        }
        ms.identity_db
            .set_meta(DONE_MS_KEY, &now_ms().to_string())
            .map_err(db_err)?;
        ms.identity_db
            .set_cutover_step(CutoverStep::Done)
            .map_err(db_err)?;
        step = Some(CutoverStep::Done);
        state
            .log(
                "INFO",
                "channels: the move to per-xite pools and the new handshake is complete; new keys are being published",
            )
            .await;
    }
    if step == Some(CutoverStep::Done) {
        if let Some(private) = &private {
            let done_ms = ms
                .identity_db
                .meta(DONE_MS_KEY)
                .map_err(db_err)?
                .and_then(|value| value.parse::<i64>().ok());
            if kept_long_enough(done_ms, now_ms()) {
                for error in remove_kept_files(private.clone()).await {
                    state.log("WARNING", format!("channels: {error}")).await;
                }
            }
        }
    }
    Ok(())
}

/// Whether what the cutover kept may be removed: it finished at least
/// [`KEEP_OLD_DAYS`] ago. A cutover with no recorded time is never taken
/// for an old one.
fn kept_long_enough(done_ms: Option<i64>, now_ms: i64) -> bool {
    done_ms.is_some_and(|done| now_ms.saturating_sub(done) >= KEEP_OLD_DAYS * DAY_MS)
}

/// The pool folders of the directory, on disk: the one every release used,
/// and any other its root declares. The rule cache is no use here: a retired
/// pool has no rules.
async fn directory_pool_dirs(state: &Arc<AppState>, directory: &str) -> Vec<PathBuf> {
    let Some(root) = state.xite_root(directory).await else {
        return Vec::new();
    };
    // The folder every release used, whether or not the root is loaded yet
    // or still declares it.
    let mut dirs = vec![root.join("pool")];
    if let Some(content) = state.content(directory).await {
        for rule in epix_content::pool::pool_rules_of(&content) {
            if let Some(dir) = folder_inside(&root, &rule.dir) {
                if !dirs.contains(&dir) {
                    dirs.push(dir);
                }
            }
        }
    }
    dirs
}

/// `root/dir` when `dir` names a folder below `root` and nothing else: every
/// part of it is a plain name.
fn folder_inside(root: &Path, dir: &str) -> Option<PathBuf> {
    let relative = Path::new(dir);
    let plain = relative
        .components()
        .all(|part| matches!(part, Component::Normal(_)));
    (plain && relative.components().next().is_some()).then(|| root.join(relative))
}

/// Move `from` to `to`. When `to` is already there (the step ran before, or
/// a backup brought the folder back), `from` is left for the caller to
/// remove.
async fn park_dir(from: PathBuf, to: PathBuf) -> Result<(), String> {
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        if !from.is_dir() || to.exists() {
            return Ok(());
        }
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::rename(&from, &to) {
            Ok(()) => Ok(()),
            // Another filesystem: copy, then let the caller remove the source.
            Err(_) => copy_pool_into_place(&from, &to),
        }
    })
    .await
    .map_err(|e| format!("parking the old pool failed: {e}"))?
    .map_err(|e| format!("could not park the old pool: {e}"))
}

/// A retry treats the presence of `to` as proof that it can remove the
/// source. Publish the destination only after every file has been copied.
fn copy_pool_into_place(from: &Path, to: &Path) -> std::io::Result<()> {
    let parent = to.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let staging = tempfile::tempdir_in(parent)?;
    let copy = staging.path().join("pool");
    copy_dir(from, &copy)?;
    std::fs::rename(copy, to)
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else if entry.file_type()?.is_file() {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

async fn remove_dir(dir: PathBuf) -> Result<(), String> {
    tokio::task::spawn_blocking(move || match std::fs::remove_dir_all(&dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("could not remove {}: {e}", dir.display())),
    })
    .await
    .map_err(|e| format!("removing a retired pool folder failed: {e}"))?
}

/// Remove the copy of the old private file, a copy that fell behind it (see
/// `epix_channel::SUPERSEDED_COPY`), and the parked old pool. Returns what
/// could not be removed. None of it is needed by the node, so a failure is
/// reported and tried again on the next start; it never stops the others.
async fn remove_kept_files(private: PathBuf) -> Vec<String> {
    let mut failed = Vec::new();
    if let Err(error) = remove_dir(private.join("channels").join("old-pool")).await {
        failed.push(error);
    }
    let files = tokio::task::spawn_blocking(move || {
        let mut failed = Vec::new();
        for copy in ["", epix_channel::SUPERSEDED_COPY] {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let path = private.join(format!("channels.db.pre-split{copy}{suffix}"));
                match std::fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => failed.push(format!("could not remove {}: {e}", path.display())),
                }
            }
        }
        failed
    })
    .await;
    match files {
        Ok(more) => failed.extend(more),
        Err(e) => failed.push(format!("removing the copy of the old private file failed: {e}")),
    }
    failed
}

/// Remove the weeks of the channel's pool from before the first week this
/// node keeps: the pool starts there, and nothing older is asked for,
/// accepted or served. Epix Mail's folder holds such weeks from the time
/// before the hub. Runs on every start, once the rule is known; the sweep
/// repeats it.
pub(super) async fn remove_weeks_before_the_pool(state: &Arc<AppState>, ms: &ChannelState) {
    state.prune_expired_pool_shards(&ms.xite).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_copy_cannot_look_like_a_parked_pool_on_retry() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let parked = root.path().join("directory");
        // read_dir fails after the destination directory has been created.
        std::fs::write(&source, b"not a directory").unwrap();
        assert!(copy_pool_into_place(&source, &parked).is_err());
        assert!(!parked.exists());
        std::fs::remove_file(&source).unwrap();
        std::fs::create_dir_all(source.join("w1")).unwrap();
        std::fs::write(source.join("w1/00.json"), b"old shard").unwrap();
        copy_pool_into_place(&source, &parked).unwrap();
        assert_eq!(std::fs::read(parked.join("w1/00.json")).unwrap(), b"old shard");
        assert!(source.join("w1/00.json").exists());
    }

    #[test]
    fn what_the_cutover_kept_goes_after_thirty_days_and_not_before() {
        let done = 1_800_000_000_000;
        assert!(!kept_long_enough(Some(done), done));
        assert!(!kept_long_enough(
            Some(done),
            done + KEEP_OLD_DAYS * DAY_MS - 1
        ));
        assert!(kept_long_enough(Some(done), done + KEEP_OLD_DAYS * DAY_MS));
        // No recorded time, or a clock that went backwards: keep.
        assert!(!kept_long_enough(None, done));
        assert!(!kept_long_enough(Some(done), done - DAY_MS));
    }

    /// After thirty days everything the cutover kept goes: the copy of the
    /// old private file, a copy that fell behind it, and the parked pool.
    #[tokio::test]
    async fn every_kept_copy_of_the_old_private_file_is_removed() {
        let home = tempfile::tempdir().unwrap();
        let private = home.path().join("private");
        std::fs::create_dir_all(private.join("channels/old-pool/directory")).unwrap();
        let kept = [
            "channels.db.pre-split",
            "channels.db.pre-split-wal",
            "channels.db.pre-split.superseded",
        ];
        for name in kept {
            std::fs::write(private.join(name), b"old mail").unwrap();
        }
        std::fs::write(private.join("channels/identity.db"), b"stays").unwrap();

        assert!(remove_kept_files(private.clone()).await.is_empty());
        for name in kept {
            assert!(!private.join(name).exists(), "{name}");
        }
        assert!(!private.join("channels/old-pool").exists());
        assert!(private.join("channels/identity.db").exists());
    }

    /// One thing that cannot be removed (a file another program holds open,
    /// here a folder where the file should be) is reported and does not
    /// keep the rest: the mail of the node does not depend on any of it.
    #[tokio::test]
    async fn a_kept_file_that_cannot_be_removed_does_not_keep_the_others() {
        let home = tempfile::tempdir().unwrap();
        let private = home.path().join("private");
        std::fs::create_dir_all(private.join("channels/old-pool/directory")).unwrap();
        std::fs::create_dir_all(private.join("channels.db.pre-split")).unwrap();
        std::fs::write(private.join("channels.db.pre-split.superseded"), b"old").unwrap();

        let failed = remove_kept_files(private.clone()).await;
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert!(failed[0].contains("channels.db.pre-split"), "{failed:?}");
        assert!(!private.join("channels.db.pre-split.superseded").exists());
        assert!(!private.join("channels/old-pool").exists());
    }

    #[test]
    fn only_a_plain_folder_below_the_xite_is_ever_touched() {
        let root = Path::new("/data/xite");
        assert_eq!(folder_inside(root, "pool"), Some(root.join("pool")));
        assert_eq!(folder_inside(root, "a/pool"), Some(root.join("a/pool")));
        // A `.` inside a path names the same folder and is dropped.
        assert_eq!(folder_inside(root, "a/./pool"), Some(root.join("a/pool")));
        for bad in [
            "",
            "..",
            "../other",
            "a/../../other",
            "a/..",
            "/etc",
            "./pool",
        ] {
            assert_eq!(folder_inside(root, bad), None, "{bad:?}");
        }
    }
}
