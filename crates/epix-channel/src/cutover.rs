//! The cutover from the single private file of earlier releases.
//!
//! Earlier releases kept every identity's mail for every app in
//! `private/channels.db`. This module turns that file, once, into:
//!
//! - `private/channels/<Mail address>.db`, with the threads and messages of
//!   mail and nothing the new handshake cannot use (see
//!   [`ChannelDb`]'s move to schema 9: queued records and old sessions go,
//!   each unsent message keeps a mark);
//! - `private/channels/identity.db`, with the identities under the ids they
//!   already have;
//! - `private/channels/unclaimed.db`, only when the old file holds threads of
//!   another app: those threads and their messages, which no page can open.
//!
//! The trigger is what is on disk, not which version starts: the old file is
//! there and `identity.db` holds no progress value. The value names the step
//! to run next and moves on only when its step has finished, so a run that
//! was interrupted, or is repeated, is safe.
//!
//! This module does the file step (`migrate`). The steps after it need the
//! node (the old pool's folder, the setup worker) and are run by the channel
//! plugin, which reads the value this module leaves.
//!
//! The mail is never at risk of a half-written file: the old file is copied
//! to `private/channels.db.pre-split` first and every new file is built from
//! that copy beside its final name and renamed into place. The step ends by
//! counting threads and messages: what Mail's file and `unclaimed.db` hold
//! must equal what the copy holds, or the step fails and is not passed.

use crate::db::{harden_channel_db_files, prepare_channel_db_path, ChannelDb};
use crate::identity_db::{CutoverStep, IdentityDb};
use epix_core::{Error, Result};
use std::path::{Path, PathBuf};

/// The app whose threads are Mail's.
const MAIL_APP: &str = "mail";

/// What the file step did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CutoverReport {
    /// Threads and messages now in Mail's file.
    pub threads: i64,
    pub messages: i64,
    /// Threads and messages of other apps, set aside in `unclaimed.db`.
    pub unclaimed_threads: i64,
    pub unclaimed_messages: i64,
    /// Identities copied into `identity.db`.
    pub identities: usize,
}

/// The files of one node's cutover.
struct Files {
    old: PathBuf,
    copy: PathBuf,
    mail: PathBuf,
    unclaimed: PathBuf,
    identity: PathBuf,
}

impl Files {
    fn new(private_dir: &Path, mail_address: &str) -> Self {
        let dir = private_dir.join("channels");
        Files {
            old: private_dir.join("channels.db"),
            copy: private_dir.join("channels.db.pre-split"),
            mail: dir.join(format!("{mail_address}.db")),
            unclaimed: dir.join("unclaimed.db"),
            identity: dir.join("identity.db"),
        }
    }
}

fn db_err(e: rusqlite::Error) -> Error {
    Error::Db(e.to_string())
}

/// Run the file step if this node needs it. `Ok(None)` when it does not: a
/// node that never had the old file, a cutover that is already past this
/// step, or an old file that turned up beside an existing Mail file (an
/// earlier binary was started again and recreated it; it is never moved over
/// the file that is there).
///
/// On return the progress value in `identity.db` is `cleanup` when the step
/// ran or had run. An error leaves the value where it was; the caller keeps
/// channels off and the next start tries again.
pub fn migrate_private_files(
    private_dir: &Path,
    mail_address: &str,
    enc_key: Option<[u8; 32]>,
) -> Result<Option<CutoverReport>> {
    let files = Files::new(private_dir, mail_address);
    if !files.old.exists() && !files.identity.exists() {
        return Ok(None);
    }
    let identity_db = match enc_key {
        Some(key) => IdentityDb::open_encrypted(&files.identity, key),
        None => IdentityDb::open(&files.identity),
    }?;
    match identity_db.cutover_step()? {
        None => {
            if !files.old.exists() || files.mail.exists() {
                return Ok(None);
            }
            // This release has no receive path for the old pool, so the
            // cutover starts at the file step.
            identity_db.set_cutover_step(CutoverStep::Migrate)?;
        }
        Some(CutoverStep::Pass | CutoverStep::Migrate) => {}
        Some(_) => return Ok(None),
    }
    let report = migrate(&files, &identity_db, mail_address, enc_key)?;
    identity_db.set_cutover_step(CutoverStep::Cleanup)?;
    Ok(Some(report))
}

fn migrate(
    files: &Files,
    identity_db: &IdentityDb,
    mail_address: &str,
    enc_key: Option<[u8; 32]>,
) -> Result<CutoverReport> {
    prepare_channel_db_path(&files.mail)?;
    if files.old.exists() {
        checkpoint(&files.old)?;
        if files.copy.exists() && !same_bytes(&files.old, &files.copy)? {
            // The old file changed after the copy was made: an earlier
            // release ran again after a start of the cutover that did not
            // finish, and it holds mail the copy lacks. Everything is built
            // again from the old file. What an unfinished step built is
            // derived from the copy and never used. The copy that fell
            // behind is kept beside the new one, and goes with it.
            remove_database(&files.mail)?;
            remove_database(&files.unclaimed)?;
            std::fs::rename(&files.copy, sidecar(&files.copy, SUPERSEDED_COPY)).map_err(Error::Io)?;
        }
        if !files.copy.exists() {
            copy_into_place(&files.old, &files.copy)?;
        }
    }
    if !files.copy.exists() {
        return Err(Error::Db(
            "the cutover was started, but neither the old private file nor its copy exists".into(),
        ));
    }
    if !files.mail.exists() {
        copy_into_place(&files.copy, &files.mail)?;
    }
    // Every new file is built from the copy, so the original can go.
    remove_database(&files.old)?;

    let before = Counts::read(&files.copy)?;
    let mail_db = match enc_key {
        Some(key) => ChannelDb::open_encrypted(&files.mail, key),
        None => ChannelDb::open(&files.mail),
    }?;
    if before.other_threads > 0 {
        if !files.unclaimed.exists() {
            build_unclaimed(&files.copy, &files.unclaimed)?;
        }
        // Only once the other apps' threads are safe in their own file.
        mail_db.delete_threads_outside_app(MAIL_APP)?;
    }
    let identities = mail_db.identities()?;
    for row in &identities {
        identity_db.adopt_identity(row)?;
    }

    let (threads, messages) = mail_db.thread_and_message_counts()?;
    let unclaimed = if files.unclaimed.exists() {
        Counts::read(&files.unclaimed)?
    } else {
        Counts::default()
    };
    let report = CutoverReport {
        threads,
        messages,
        unclaimed_threads: unclaimed.other_threads,
        unclaimed_messages: unclaimed.other_messages,
        identities: identities.len(),
    };
    let kept = (
        threads,
        messages,
        unclaimed.other_threads,
        unclaimed.other_messages,
    );
    let expected = (
        before.mail_threads,
        before.mail_messages,
        before.other_threads,
        before.other_messages,
    );
    if kept != expected || unclaimed.mail_threads != 0 || unclaimed.mail_messages != 0 {
        return Err(Error::Db(format!(
            "the cutover's files do not hold what the old file held: \
             (mail threads, mail messages, other threads, other messages) is {kept:?}, \
             the old file has {expected:?}"
        )));
    }
    identity_db.note_channel_file(mail_address, now_ms())?;
    Ok(report)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Threads and messages of a file, split into mail and every other app.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Counts {
    mail_threads: i64,
    mail_messages: i64,
    other_threads: i64,
    other_messages: i64,
}

impl Counts {
    /// Count without opening the file as a channel file, which would move
    /// its schema.
    fn read(path: &Path) -> Result<Self> {
        let conn =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(db_err)?;
        let count = |sql: &str| -> Result<i64> {
            conn.query_row(sql, [], |row| row.get(0)).map_err(db_err)
        };
        // Files from before app names have no such column: all of it is mail.
        if !has_column(&conn, "thread", "app")? {
            return Ok(Counts {
                mail_threads: count("SELECT COUNT(*) FROM thread")?,
                mail_messages: count("SELECT COUNT(*) FROM msg")?,
                ..Counts::default()
            });
        }
        Ok(Counts {
            mail_threads: count("SELECT COUNT(*) FROM thread WHERE app='mail'")?,
            mail_messages: count(
                "SELECT COUNT(*) FROM msg WHERE thread_id IN
                 (SELECT thread_id FROM thread WHERE app='mail')",
            )?,
            other_threads: count("SELECT COUNT(*) FROM thread WHERE app<>'mail'")?,
            other_messages: count(
                "SELECT COUNT(*) FROM msg WHERE thread_id IN
                 (SELECT thread_id FROM thread WHERE app<>'mail')",
            )?,
        })
    }
}

fn has_column(conn: &rusqlite::Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(db_err)?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(db_err)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(db_err)?;
    Ok(names.iter().any(|name| name == column))
}

fn has_table(conn: &rusqlite::Connection, table: &str) -> Result<bool> {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
        [table],
        |row| row.get::<_, i64>(0),
    )
    .map(|n| n > 0)
    .map_err(db_err)
}

/// Fold the write-ahead log into the main file, so that copying the main
/// file copies everything.
fn checkpoint(path: &Path) -> Result<()> {
    let conn = rusqlite::Connection::open(path).map_err(db_err)?;
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .map_err(db_err)
}

/// The name suffix of a copy of the old private file that fell behind the
/// old file (see [`migrate`]). It is removed with the copy.
pub const SUPERSEDED_COPY: &str = ".superseded";

/// Whether two files hold the same bytes.
fn same_bytes(a: &Path, b: &Path) -> Result<bool> {
    use std::io::Read;
    let len = |path: &Path| std::fs::metadata(path).map(|meta| meta.len());
    if len(a).map_err(Error::Io)? != len(b).map_err(Error::Io)? {
        return Ok(false);
    }
    let mut a = std::io::BufReader::new(std::fs::File::open(a).map_err(Error::Io)?);
    let mut b = std::io::BufReader::new(std::fs::File::open(b).map_err(Error::Io)?);
    let (mut left, mut right) = (vec![0u8; 1 << 16], vec![0u8; 1 << 16]);
    loop {
        let n = a.read(&mut left).map_err(Error::Io)?;
        if n == 0 {
            return Ok(true);
        }
        b.read_exact(&mut right[..n]).map_err(Error::Io)?;
        if left[..n] != right[..n] {
            return Ok(false);
        }
    }
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Copy `from` to `to` so that `to` either does not exist or is complete:
/// written beside its final name, flushed, then renamed.
fn copy_into_place(from: &Path, to: &Path) -> Result<()> {
    let partial = sidecar(to, ".partial");
    let _ = std::fs::remove_file(&partial);
    std::fs::copy(from, &partial).map_err(Error::Io)?;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&partial)
        .and_then(|file| file.sync_all())
        .map_err(Error::Io)?;
    harden_channel_db_files(&partial)?;
    std::fs::rename(&partial, to).map_err(Error::Io)?;
    harden_channel_db_files(to)
}

/// Remove a database file with the files SQLite keeps beside it.
fn remove_database(path: &Path) -> Result<()> {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        match std::fs::remove_file(sidecar(path, suffix)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(())
}

/// What one app left in `unclaimed.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnclaimedApp {
    pub app: String,
    pub threads: i64,
    pub messages: i64,
}

/// The conversations the cutover set aside, counted per app. Empty when
/// nothing was set aside or the file was deleted. `private` is the node's
/// private folder.
pub fn unclaimed_apps(private: &Path) -> Result<Vec<UnclaimedApp>> {
    let path = private.join("channels").join("unclaimed.db");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let conn =
        rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(db_err)?;
    let mut stmt = conn
        .prepare(
            "SELECT app, COUNT(*),
                    (SELECT COUNT(*) FROM msg WHERE thread_id IN
                        (SELECT thread_id FROM thread AS inner_thread
                         WHERE inner_thread.app=thread.app))
             FROM thread GROUP BY app ORDER BY app",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(UnclaimedApp {
                app: row.get(0)?,
                threads: row.get(1)?,
                messages: row.get(2)?,
            })
        })
        .map_err(db_err)?;
    rows.collect::<std::result::Result<_, _>>().map_err(db_err)
}

/// Delete `unclaimed.db`. Returns whether there was one.
pub fn delete_unclaimed(private: &Path) -> Result<bool> {
    let path = private.join("channels").join("unclaimed.db");
    let existed = path.exists();
    remove_database(&path)?;
    Ok(existed)
}

/// Remove what `unclaimed.db` holds for one identity, by its linked address:
/// the node no longer has the identity, so nothing of it stays in the folder.
/// Returns whether the file held anything of it.
pub fn forget_unclaimed_identity(private: &Path, auth_address: &str) -> Result<bool> {
    let path = private.join("channels").join("unclaimed.db");
    if !path.exists() {
        return Ok(false);
    }
    let mut conn = rusqlite::Connection::open(&path).map_err(db_err)?;
    // `secure_delete` overwrites what is removed, so nothing of it is left in
    // the file's free pages.
    conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA secure_delete=ON;")
        .map_err(db_err)?;
    let tx = conn.transaction().map_err(db_err)?;
    let mut removed = 0;
    for sql in [
        "DELETE FROM msg WHERE identity_id IN
             (SELECT identity_id FROM identity WHERE auth_address=?1)",
        "DELETE FROM thread WHERE identity_id IN
             (SELECT identity_id FROM identity WHERE auth_address=?1)",
        "DELETE FROM identity WHERE auth_address=?1",
    ] {
        removed += tx.execute(sql, [auth_address]).map_err(db_err)?;
    }
    if removed > 0 && has_table(&tx, "msg_fts")? {
        // The search index keeps the words of a deleted message until it is
        // built again.
        tx.execute_batch("INSERT INTO msg_fts(msg_fts) VALUES('rebuild')")
            .map_err(db_err)?;
    }
    tx.commit().map_err(db_err)?;
    Ok(removed > 0)
}

/// Build `unclaimed.db` from the copy of the old file: the threads of every
/// app other than mail with their messages, and no session, queued record or
/// bundle. The `app` value of each thread is kept.
fn build_unclaimed(copy: &Path, unclaimed: &Path) -> Result<()> {
    let partial = sidecar(unclaimed, ".partial");
    remove_database(&partial)?;
    std::fs::copy(copy, &partial).map_err(Error::Io)?;
    harden_channel_db_files(&partial)?;
    {
        let mut conn = rusqlite::Connection::open(&partial).map_err(db_err)?;
        conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA secure_delete=ON;")
            .map_err(db_err)?;
        let tx = conn.transaction().map_err(db_err)?;
        tx.execute_batch(
            "DELETE FROM msg WHERE thread_id IN (SELECT thread_id FROM thread WHERE app='mail');
             DELETE FROM thread WHERE app='mail';
             UPDATE identity SET bundle_json=NULL;",
        )
        .map_err(db_err)?;
        for table in [
            "outbound_control",
            "outbound_dependency",
            "outbound_route_cleanup",
            "outbound",
            "expected_tag",
            "ratchet_control",
            "session",
            "pending_opener",
            "waiting",
            "unsent",
            "no_first_contact",
            "processed",
            "mail_sync_cursor",
            "mail_sync_staged",
            "mail_sync_retry_position",
        ] {
            if has_table(&tx, table)? {
                tx.execute_batch(&format!("DELETE FROM {table}"))
                    .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        // Leave nothing of the removed mail in the file's free pages.
        conn.execute_batch("VACUUM").map_err(db_err)?;
    }
    remove_database(&sidecar(&partial, "-journal"))?;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&partial)
        .and_then(|file| file.sync_all())
        .map_err(Error::Io)?;
    std::fs::rename(&partial, unclaimed).map_err(Error::Io)?;
    harden_channel_db_files(unclaimed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::fixtures::released_file;

    const MAIL: &str = "epix1mailxite";

    fn raw(path: &Path) -> rusqlite::Connection {
        rusqlite::Connection::open(path).unwrap()
    }

    /// A node as a released version leaves it: the single file, with mail.
    fn released_node() -> (tempfile::TempDir, PathBuf) {
        let home = tempfile::tempdir().unwrap();
        let private = home.path().join("private");
        std::fs::create_dir_all(&private).unwrap();
        released_file(&private.join("channels.db"));
        (home, private)
    }

    fn add_talk_thread(private: &Path) {
        raw(&private.join("channels.db"))
            .execute_batch(
                "INSERT INTO thread (thread_id, identity_id, conv_id, subject, last_ms, app)
                     VALUES (9, 1, 'talk1', 'dm', 50, 'talk');
                 INSERT INTO msg (msg_id, identity_id, thread_id, conv_id, dir, sender_xid,
                                  subject, body, sent_ms)
                     VALUES (90, 1, 9, 'talk1', 'in', 'bob.epix', 'dm', 'talk body one', 50),
                            (91, 1, 9, 'talk1', 'out', 'me.epix', 'dm', 'talk body two', 51);",
            )
            .unwrap();
    }

    #[test]
    fn removing_an_identity_takes_what_was_set_aside_for_it() {
        let (_home, private) = released_node();
        assert!(!forget_unclaimed_identity(&private, "epix1me").unwrap(), "no file");
        add_talk_thread(&private);
        raw(&private.join("channels.db"))
            .execute_batch(
                "INSERT INTO identity (identity_id, xid, auth_address, derive_index)
                     VALUES (2, 'other.epix', 'epix1other', 0);
                 INSERT INTO thread (thread_id, identity_id, conv_id, subject, last_ms, app)
                     VALUES (10, 2, 'talk2', 'dm', 60, 'talk');
                 INSERT INTO msg (msg_id, identity_id, thread_id, conv_id, dir, sender_xid,
                                  subject, body, sent_ms)
                     VALUES (92, 2, 10, 'talk2', 'in', 'bob.epix', 'dm', 'kept talk body', 60);",
            )
            .unwrap();
        migrate_private_files(&private, MAIL, None).unwrap().unwrap();
        let file = private.join("channels/unclaimed.db");
        let holds = |text: &[u8]| {
            let bytes = std::fs::read(&file).unwrap();
            bytes.windows(text.len()).any(|w| w == text)
        };
        assert!(holds(b"talk body one"));

        assert!(!forget_unclaimed_identity(&private, "epix1nobody").unwrap());
        assert!(forget_unclaimed_identity(&private, "epix1me").unwrap());
        let unclaimed = raw(&file);
        let text = |sql: &str| -> Vec<String> {
            let mut stmt = unclaimed.prepare(sql).unwrap();
            let rows = stmt.query_map([], |row| row.get(0)).unwrap();
            rows.map(|row| row.unwrap()).collect()
        };
        assert_eq!(text("SELECT conv_id FROM thread"), ["talk2"]);
        assert_eq!(text("SELECT body FROM msg"), ["kept talk body"]);
        assert_eq!(text("SELECT auth_address FROM identity"), ["epix1other"]);
        // Not in the file's free pages either, and the search index of the
        // set-aside messages has lost them too.
        assert!(!holds(b"talk body one") && !holds(b"talk body two"));
        assert!(holds(b"kept talk body"));
        assert_eq!(
            unclaimed_apps(&private).unwrap(),
            vec![UnclaimedApp {
                app: "talk".into(),
                threads: 1,
                messages: 1
            }]
        );
    }

    #[test]
    fn a_node_that_never_had_the_old_file_has_no_cutover() {
        let home = tempfile::tempdir().unwrap();
        let private = home.path().join("private");
        assert_eq!(migrate_private_files(&private, MAIL, None).unwrap(), None);
        // Nothing was created on the way.
        assert!(!private.join("channels").exists());
    }

    #[test]
    fn the_old_file_becomes_mails_file_and_the_identity_file() {
        let (_home, private) = released_node();
        let report = migrate_private_files(&private, MAIL, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            report,
            CutoverReport {
                threads: 1,
                messages: 3,
                identities: 1,
                ..Default::default()
            }
        );

        // The old file is gone; its copy stays for a later start to remove.
        assert!(!private.join("channels.db").exists());
        assert!(private.join("channels.db.pre-split").is_file());
        assert!(!private.join("channels/unclaimed.db").exists());

        // Mail's file holds the mail, at the current schema, and none of the
        // sessions or queued records of the old handshake.
        let mail = ChannelDb::open(private.join("channels").join(format!("{MAIL}.db"))).unwrap();
        let bodies: Vec<String> = mail
            .messages(1, "c1")
            .unwrap()
            .iter()
            .map(|m| m["body"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(bodies, ["older", "newer", "after the row"]);
        assert!(mail.pending_outbound(usize::MAX).unwrap().is_empty());
        assert_eq!(mail.unsent_to(2).unwrap(), vec!["bob.epix", "carol.epix"]);

        // The identity keeps its id, and the next step is recorded.
        let identity_db = IdentityDb::open(private.join("channels/identity.db")).unwrap();
        let row = identity_db.identity_by_auth("epix1me").unwrap().unwrap();
        assert_eq!((row.identity_id, row.xid.as_str()), (1, "me.epix"));
        assert_eq!(
            identity_db.cutover_step().unwrap(),
            Some(CutoverStep::Cleanup)
        );
        assert_eq!(identity_db.channel_files().unwrap(), vec![MAIL.to_string()]);

        // A second start has nothing left to do here.
        assert_eq!(migrate_private_files(&private, MAIL, None).unwrap(), None);
    }

    #[test]
    fn threads_of_other_apps_are_set_aside_where_no_page_can_open_them() {
        let (_home, private) = released_node();
        add_talk_thread(&private);
        let report = migrate_private_files(&private, MAIL, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            report,
            CutoverReport {
                threads: 1,
                messages: 3,
                unclaimed_threads: 1,
                unclaimed_messages: 2,
                identities: 1,
            }
        );

        let mail = ChannelDb::open(private.join("channels").join(format!("{MAIL}.db"))).unwrap();
        assert!(mail.messages(1, "talk1").unwrap().is_empty());
        assert_eq!(mail.thread_and_message_counts().unwrap(), (1, 3));

        // The set-aside file keeps the app name and the messages, and holds
        // no mail, no session and no queued record.
        let unclaimed = raw(&private.join("channels/unclaimed.db"));
        let text = |sql: &str| -> Vec<String> {
            let mut stmt = unclaimed.prepare(sql).unwrap();
            let rows = stmt.query_map([], |row| row.get(0)).unwrap();
            rows.map(|row| row.unwrap()).collect()
        };
        assert_eq!(text("SELECT app FROM thread"), ["talk"]);
        assert_eq!(
            text("SELECT body FROM msg ORDER BY msg_id"),
            ["talk body one", "talk body two"]
        );
        for table in ["session", "expected_tag", "outbound", "outbound_dependency"] {
            let n: i64 = unclaimed
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(n, 0, "{table}");
        }
        // The removed mail is not left in the file's free pages.
        let bytes = std::fs::read(private.join("channels/unclaimed.db")).unwrap();
        assert!(!bytes.windows(13).any(|w| w == b"after the row"));

        // What the operator is shown, and what deleting the file leaves.
        drop(unclaimed);
        assert_eq!(
            unclaimed_apps(&private).unwrap(),
            vec![UnclaimedApp {
                app: "talk".into(),
                threads: 1,
                messages: 2
            }]
        );
        assert!(delete_unclaimed(&private).unwrap());
        assert!(!private.join("channels/unclaimed.db").exists());
        assert!(unclaimed_apps(&private).unwrap().is_empty());
        assert!(!delete_unclaimed(&private).unwrap(), "nothing was there");
        // Mail's own file is not touched.
        assert_eq!(mail.thread_and_message_counts().unwrap(), (1, 3));
    }

    /// Stopped at any point, the step runs again and ends in the same state.
    #[test]
    fn an_interrupted_step_is_finished_by_the_next_start() {
        // Stopped after the copy was made and the old file removed, before
        // Mail's file existed.
        let (_home, private) = released_node();
        add_talk_thread(&private);
        let files = Files::new(&private, MAIL);
        prepare_channel_db_path(&files.mail).unwrap();
        IdentityDb::open(&files.identity)
            .unwrap()
            .set_cutover_step(CutoverStep::Migrate)
            .unwrap();
        checkpoint(&files.old).unwrap();
        copy_into_place(&files.old, &files.copy).unwrap();
        remove_database(&files.old).unwrap();
        // A half-written file from the interrupted run is never taken for
        // the real one.
        std::fs::write(sidecar(&files.mail, ".partial"), b"half").unwrap();

        let report = migrate_private_files(&private, MAIL, None)
            .unwrap()
            .unwrap();
        assert_eq!((report.threads, report.messages), (1, 3));
        assert_eq!(
            (report.unclaimed_threads, report.unclaimed_messages),
            (1, 2)
        );

        // Stopped after everything but the progress value.
        IdentityDb::open(&files.identity)
            .unwrap()
            .set_cutover_step(CutoverStep::Migrate)
            .unwrap();
        let again = migrate_private_files(&private, MAIL, None)
            .unwrap()
            .unwrap();
        assert_eq!(again, report);
    }

    /// The first start of the cutover did not finish (the copy was made and
    /// Mail's file built from it), the user went back to the earlier release,
    /// and that release received more mail into the old file. The next start
    /// builds everything from the old file: nothing it holds is lost, and the
    /// copy that fell behind is kept beside the new one.
    #[test]
    fn mail_an_earlier_release_received_after_a_failed_start_is_kept() {
        let (_home, private) = released_node();
        let files = Files::new(&private, MAIL);
        prepare_channel_db_path(&files.mail).unwrap();
        IdentityDb::open(&files.identity)
            .unwrap()
            .set_cutover_step(CutoverStep::Migrate)
            .unwrap();
        checkpoint(&files.old).unwrap();
        copy_into_place(&files.old, &files.copy).unwrap();
        copy_into_place(&files.copy, &files.mail).unwrap();
        let behind = std::fs::read(&files.copy).unwrap();
        // The earlier release runs again and takes in one more message.
        raw(&files.old)
            .execute_batch(
                "INSERT INTO msg (identity_id, thread_id, conv_id, dir, sender_xid, subject,
                                  body, sent_ms)
                     SELECT identity_id, thread_id, conv_id, 'in', 'bob.epix', 'late',
                            'arrived in between', 99
                     FROM thread WHERE conv_id='c1';",
            )
            .unwrap();

        let report = migrate_private_files(&private, MAIL, None)
            .unwrap()
            .unwrap();
        assert_eq!((report.threads, report.messages), (1, 4));
        let mail = ChannelDb::open(&files.mail).unwrap();
        let bodies: Vec<String> = mail
            .messages(1, "c1")
            .unwrap()
            .iter()
            .map(|m| m["body"].as_str().unwrap().to_string())
            .collect();
        assert!(bodies.contains(&"arrived in between".to_string()), "{bodies:?}");
        assert!(!files.old.exists());
        // The copy is the file the new ones were built from, and the one
        // that fell behind is still there.
        assert_eq!(Counts::read(&files.copy).unwrap().mail_messages, 4);
        assert_eq!(std::fs::read(sidecar(&files.copy, ".superseded")).unwrap(), behind);
    }

    /// An earlier binary that is started again recreates the old file. It is
    /// never moved over the mail that is already in the new place.
    #[test]
    fn an_old_file_that_comes_back_never_replaces_mails_file() {
        let (_home, private) = released_node();
        migrate_private_files(&private, MAIL, None)
            .unwrap()
            .unwrap();
        let files = Files::new(&private, MAIL);
        let identity_db = IdentityDb::open(&files.identity).unwrap();
        identity_db.set_cutover_step(CutoverStep::Done).unwrap();
        let mail_before = std::fs::read(&files.mail).unwrap();

        released_file(&files.old);
        assert_eq!(migrate_private_files(&private, MAIL, None).unwrap(), None);
        assert_eq!(std::fs::read(&files.mail).unwrap(), mail_before);
        assert!(files.old.exists(), "the stray file is left alone");

        // The same holds on a node whose identity file has no value at all
        // (it was never cut over, but already has a Mail file).
        raw(&files.identity)
            .execute("DELETE FROM meta", [])
            .unwrap();
        assert_eq!(migrate_private_files(&private, MAIL, None).unwrap(), None);
        assert_eq!(std::fs::read(&files.mail).unwrap(), mail_before);
    }

    /// The step is not passed when the new files do not hold what the old
    /// file held, and the old mail is still there in the copy.
    #[test]
    fn a_count_that_does_not_match_stops_the_cutover() {
        let (_home, private) = released_node();
        let files = Files::new(&private, MAIL);
        // A Mail file that lost a message on the way.
        prepare_channel_db_path(&files.mail).unwrap();
        IdentityDb::open(&files.identity)
            .unwrap()
            .set_cutover_step(CutoverStep::Migrate)
            .unwrap();
        std::fs::copy(&files.old, &files.mail).unwrap();
        raw(&files.mail)
            .execute("DELETE FROM msg WHERE msg_id=3", [])
            .unwrap();

        let error = migrate_private_files(&private, MAIL, None).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("do not hold what the old file held"),
            "{error}"
        );
        let identity_db = IdentityDb::open(&files.identity).unwrap();
        assert_eq!(
            identity_db.cutover_step().unwrap(),
            Some(CutoverStep::Migrate)
        );
        assert_eq!(Counts::read(&files.copy).unwrap().mail_messages, 3);
    }

    /// With at-rest encryption on, the same key opens the moved file.
    #[test]
    fn an_encrypted_file_is_cut_over_under_its_key() {
        let home = tempfile::tempdir().unwrap();
        let private = home.path().join("private");
        std::fs::create_dir_all(&private).unwrap();
        let key = [7u8; 32];
        {
            let old = ChannelDb::open_encrypted(private.join("channels.db"), key).unwrap();
            let id = old.upsert_identity("me.epix", "epix1me", 0, None).unwrap();
            old.insert_sent(
                id,
                "c1",
                Some("bob.epix"),
                &[],
                "me.epix",
                "s",
                "sealed body",
                10,
            )
            .unwrap();
        }
        let report = migrate_private_files(&private, MAIL, Some(key))
            .unwrap()
            .unwrap();
        assert_eq!(
            (report.threads, report.messages, report.identities),
            (1, 1, 1)
        );
        let mail =
            ChannelDb::open_encrypted(private.join("channels").join(format!("{MAIL}.db")), key)
                .unwrap();
        assert_eq!(mail.messages(1, "c1").unwrap()[0]["body"], "sealed body");
    }
}
