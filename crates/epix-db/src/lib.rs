//! `epix-db` - SQLite storage for EpixNet.
//!
//! A pooled [`Database`] (rusqlite + r2d2), per-xite schemas applied from a
//! xite's `dbschema.json` ([`schema`]), and the global [`ContentDb`].

mod cache;
pub mod content_db;
pub mod derived;
pub mod populate;
pub mod schema;

pub use content_db::ContentDb;
pub use populate::path_is_excluded;
pub use derived::{DeltaMetrics, DerivedIndex, SourceEntry, SourceVersion};
pub use schema::{DbSchema, MapSettings, TableSchema, ToTable};

use epix_core::{Error, Result};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use serde_json::Value;
use std::sync::Arc;

pub type PooledConn = r2d2::PooledConnection<ConnectionManager>;

/// Opaque pooled connection which keeps a private-cache lease until SQLite has
/// closed the underlying connection. Dereferences to `rusqlite::Connection`.
#[derive(Debug)]
pub struct ManagedConnection {
    connection: rusqlite::Connection,
    _lease: Option<Arc<cache::CacheLease>>,
}

impl std::ops::Deref for ManagedConnection {
    type Target = rusqlite::Connection;
    fn deref(&self) -> &Self::Target {
        &self.connection
    }
}

impl std::ops::DerefMut for ManagedConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.connection
    }
}

/// Pool manager retaining a private-cache lease during connection creation and
/// background pool checks, as well as in every connection it creates.
#[derive(Debug)]
pub struct ConnectionManager {
    inner: SqliteConnectionManager,
    lease: Option<Arc<cache::CacheLease>>,
}

impl r2d2::ManageConnection for ConnectionManager {
    type Connection = ManagedConnection;
    type Error = rusqlite::Error;
    fn connect(&self) -> std::result::Result<Self::Connection, Self::Error> {
        Ok(ManagedConnection {
            connection: self.inner.connect()?,
            _lease: self.lease.clone(),
        })
    }
    fn is_valid(&self, conn: &mut Self::Connection) -> std::result::Result<(), Self::Error> {
        self.inner.is_valid(&mut conn.connection)
    }
    fn has_broken(&self, conn: &mut Self::Connection) -> bool {
        self.inner.has_broken(&mut conn.connection)
    }
}

/// An atomic operation that also composes with a caller's transaction. The
/// savepoint rolls back on errors and unwinding without ending an outer transaction.
pub(crate) fn atomic<T>(
    conn: &rusqlite::Connection,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    struct Rollback<'a> {
        conn: &'a rusqlite::Connection,
        active: bool,
    }
    impl Drop for Rollback<'_> {
        fn drop(&mut self) {
            if self.active {
                let _ = self
                    .conn
                    .execute_batch("ROLLBACK TO epix_atomic; RELEASE epix_atomic;");
            }
        }
    }
    conn.execute_batch("SAVEPOINT epix_atomic;")
        .map_err(|e| Error::Db(e.to_string()))?;
    let mut rollback = Rollback { conn, active: true };
    let result = operation()?;
    conn.execute_batch("RELEASE epix_atomic;")
        .map_err(|e| Error::Db(e.to_string()))?;
    rollback.active = false;
    Ok(result)
}

/// SQLite's journal mode for the database at `path`. WAL needs shared memory
/// that a network file system cannot provide, and SQLite fails there with
/// "locking protocol". A database on a network share keeps a rollback journal
/// that each commit empties instead of deleting. Right after a delete, the
/// Windows SMB client can report the journal's name as a directory for a
/// second or more, and SQLite then refuses to create the next journal
/// ("unable to open database file", code 526).
fn journal_mode(path: &std::path::Path) -> &'static str {
    if epix_fs::is_remote_path(path) {
        "TRUNCATE"
    } else {
        "WAL"
    }
}

/// Use the network-share journal of [`Database`] for SQLite databases that
/// other libraries open in this process, such as Arti's directory cache. It
/// applies to every connection opened after the first call. Local databases
/// keep the mode their opener chose.
pub fn install_share_journal_policy() -> Result<()> {
    static INSTALLED: std::sync::OnceLock<std::result::Result<(), String>> =
        std::sync::OnceLock::new();
    INSTALLED
        .get_or_init(|| {
            // SAFETY: the extension opens and closes no database and leaves
            // the extension list alone.
            unsafe { rusqlite::auto_extension::register_auto_extension(share_journal_extension) }
                .map_err(|error| format!("network-share journal policy: {error}"))
        })
        .clone()
        .map_err(Error::Db)
}

unsafe extern "C" fn share_journal_extension(
    db: *mut rusqlite::ffi::sqlite3,
    error: *mut *mut std::ffi::c_char,
    _api: *const rusqlite::ffi::sqlite3_api_routines,
) -> std::ffi::c_int {
    // SAFETY: SQLite passes the connection it is opening and its error slot.
    unsafe { rusqlite::auto_extension::init_auto_extension(db, error, truncate_share_journal) }
}

fn truncate_share_journal(connection: rusqlite::Connection) -> rusqlite::Result<()> {
    let Some(path) = connection.path().filter(|path| !path.is_empty()) else {
        return Ok(());
    };
    if journal_mode(std::path::Path::new(path)) == "TRUNCATE" {
        // On failure SQLite keeps its default journal, which still works,
        // so the open goes ahead either way.
        let _ = connection.pragma_update(None, "journal_mode", "TRUNCATE");
    }
    Ok(())
}

/// A connection pool over a single SQLite database.
#[derive(Clone)]
pub struct Database {
    pool: Pool<ConnectionManager>,
    lease: Option<Arc<cache::CacheLease>>,
}

impl Database {
    /// Open (creating if needed) a file-backed database.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let path = path.as_ref();
        Self::from_manager(Self::file_manager(path)?, 8, None, journal_mode(path))
    }

    // Only an explicit open may create the file. A pool worker can outlive
    // its last caller and must never recreate a removed database.
    fn file_manager(path: &std::path::Path) -> Result<SqliteConnectionManager> {
        use rusqlite::OpenFlags;
        if !path.try_exists()? {
            rusqlite::Connection::open(path).map_err(|e| Error::Db(e.to_string()))?;
        }
        let flags = OpenFlags::default() & !OpenFlags::SQLITE_OPEN_CREATE;
        Ok(SqliteConnectionManager::file(path).with_flags(flags))
    }

    /// A private in-memory database (pool size 1 so the single connection - and
    /// thus the data - is shared across all `conn()` calls). For tests.
    pub fn open_in_memory() -> Result<Self> {
        Self::from_manager(SqliteConnectionManager::memory(), 1, None, "WAL")
    }

    pub(crate) fn open_derived(lease: Arc<cache::CacheLease>) -> Result<Self> {
        let journal = journal_mode(lease.path());
        Self::from_manager(
            Self::file_manager(lease.path())?,
            8,
            Some(lease),
            journal,
        )
    }

    fn from_manager(
        mgr: SqliteConnectionManager,
        max_size: u32,
        lease: Option<Arc<cache::CacheLease>>,
        journal: &'static str,
    ) -> Result<Self> {
        // The journal mode + foreign keys on every checked-out connection. A
        // busy_timeout is essential: with multiple pooled connections (and
        // background indexers writing concurrently with the WS command path)
        // SQLite serializes writers, and without a timeout the loser fails
        // instantly with "database is locked" instead of briefly waiting for
        // the writer to finish. 5s comfortably covers any single write
        // transaction here.
        let mgr = mgr.with_init(move |c| {
            c.execute_batch(&format!(
                "PRAGMA journal_mode={journal}; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;"
            ))
        });
        let mgr = ConnectionManager {
            inner: mgr,
            lease: lease.clone(),
        };
        let pool = Pool::builder()
            .max_size(max_size)
            // A positive idle minimum starts a background replacement even
            // on the first checkout. Grow only when a caller needs a handle.
            .min_idle(Some(0))
            .build(mgr)
            .map_err(|e| Error::Db(e.to_string()))?;
        // Initialize the journal and surface open errors before returning.
        drop(pool.get().map_err(|e| Error::Db(e.to_string()))?);
        Ok(Self { pool, lease })
    }

    pub(crate) fn retire_derived(&self) -> Result<()> {
        self.lease
            .as_ref()
            .ok_or_else(|| Error::Db("database is not a private derived cache".into()))?
            .retire()
    }

    /// Check out a pooled connection.
    pub fn conn(&self) -> Result<PooledConn> {
        self.pool.get().map_err(|e| Error::Db(e.to_string()))
    }

    /// Apply a per-xite `dbschema.json` (create tables + indexes + meta-tables).
    pub fn apply_schema(&self, schema: &DbSchema) -> Result<()> {
        let conn = self.conn()?;
        schema::apply(&conn, schema)
    }

    /// Populate the db from JSON data files under `db_dir`, per the schema's
    /// `maps`. Returns the number of files ingested.
    pub fn populate(
        &self,
        schema: &DbSchema,
        db_dir: impl AsRef<std::path::Path>,
    ) -> Result<usize> {
        let conn = self.conn()?;
        populate::populate(&conn, schema, db_dir.as_ref())
    }

    /// Populate, skipping data files under a directory named by `exclude`
    /// (ContentFilter mute enforcement - muted authors' files are left out;
    /// see [`path_is_excluded`]).
    pub fn populate_filtered(
        &self,
        schema: &DbSchema,
        db_dir: impl AsRef<std::path::Path>,
        exclude: &[String],
    ) -> Result<usize> {
        let conn = self.conn()?;
        populate::populate_xite_filtered(&conn, schema, db_dir.as_ref(), "", exclude, "")
    }

    /// Populate only the supplied normalized paths under `db_dir`, skipping
    /// paths matched by `exclude`. The directory is not walked.
    pub fn populate_paths_filtered(
        &self,
        schema: &DbSchema,
        db_dir: impl AsRef<std::path::Path>,
        rel_paths: &[String],
        exclude: &[String],
    ) -> Result<usize> {
        let conn = self.conn()?;
        populate::populate_xite_paths_filtered(
            &conn,
            schema,
            db_dir.as_ref(),
            "",
            rel_paths,
            exclude,
            "",
        )
    }

    /// Route ONE data file under `db_dir` into the db, per the schema's `maps`
    /// - EpixNet's `Db.updateJson` for a single file, so a file is queryable
    /// the moment it arrives instead of after a full-tree rescan. `rel_path`
    /// is the file's path relative to `db_dir`; `path_prefix` (a merged
    /// xite's address, or empty) is prepended for the regex match, and `xite`
    /// tags the rows for a version-3 merger db. Returns whether any map
    /// matched (false too when the file is missing or not JSON, mirroring the
    /// full scan, which skips such files).
    pub fn update_file(
        &self,
        schema: &DbSchema,
        db_dir: impl AsRef<std::path::Path>,
        rel_path: &str,
        xite: &str,
        path_prefix: &str,
    ) -> Result<bool> {
        let Ok(bytes) = std::fs::read(db_dir.as_ref().join(rel_path)) else {
            return Ok(false);
        };
        let Ok(data) = serde_json::from_slice::<Value>(&bytes) else {
            return Ok(false);
        };
        let matched_path = if path_prefix.is_empty() {
            rel_path.to_string()
        } else {
            format!("{path_prefix}/{rel_path}")
        };
        let conn = self.conn()?;
        populate::update_json(&conn, schema, &matched_path, &data, xite)
    }

    /// Populate a version-3 merger db from one merged xite's files, tagging the
    /// rows with `xite`. Every file's path is matched as `<xite>/<relpath>`, so
    /// the merger's address-scoped dbschema regexes match. Call once per
    /// merged xite.
    pub fn populate_xite(
        &self,
        schema: &DbSchema,
        db_dir: impl AsRef<std::path::Path>,
        xite: &str,
    ) -> Result<usize> {
        let conn = self.conn()?;
        populate::populate_xite_prefixed(&conn, schema, db_dir.as_ref(), xite, xite)
    }

    /// Populate a version-3 merger db from only the supplied normalized paths
    /// under one merged xite. Paths are matched as `<xite>/<relative path>`.
    pub fn populate_xite_paths(
        &self,
        schema: &DbSchema,
        db_dir: impl AsRef<std::path::Path>,
        xite: &str,
        rel_paths: &[String],
    ) -> Result<usize> {
        self.populate_xite_paths_filtered(schema, db_dir, xite, rel_paths, &[])
    }

    /// Populate a version-3 merger db from only the supplied normalized paths,
    /// excluding paths that contain one of the supplied author identifiers.
    pub fn populate_xite_paths_filtered(
        &self,
        schema: &DbSchema,
        db_dir: impl AsRef<std::path::Path>,
        xite: &str,
        rel_paths: &[String],
        exclude: &[String],
    ) -> Result<usize> {
        let conn = self.conn()?;
        populate::populate_xite_paths_filtered(
            &conn,
            schema,
            db_dir.as_ref(),
            xite,
            rel_paths,
            exclude,
            xite,
        )
    }

    /// Populate an ordinary xite database from already-verified JSON values.
    pub fn populate_values_filtered(
        &self,
        schema: &DbSchema,
        values: &[(String, Value)],
        exclude: &[String],
    ) -> Result<usize> {
        let conn = self.conn()?;
        populate::populate_values_filtered(&conn, schema, "", values, exclude, "")
    }

    /// Populate a version-3 merger database from already-verified JSON values
    /// belonging to one source xite.
    pub fn populate_xite_values_filtered(
        &self,
        schema: &DbSchema,
        xite: &str,
        values: &[(String, Value)],
        exclude: &[String],
    ) -> Result<usize> {
        let conn = self.conn()?;
        populate::populate_values_filtered(&conn, schema, xite, values, exclude, xite)
    }

    /// Run a read query, returning rows as JSON objects.
    pub fn query(&self, sql: &str, params: &[Value]) -> Result<Vec<Value>> {
        let conn = self.conn()?;
        populate::query(&conn, sql, params)
    }

    /// Run a write statement, returning `last_insert_rowid`.
    pub fn execute(&self, sql: &str, params: &[Value]) -> Result<i64> {
        let conn = self.conn()?;
        populate::execute(&conn, sql, params)
    }

    /// Run several statements with no params (DDL/schema setup).
    pub fn execute_batch(&self, sql: &str) -> Result<()> {
        self.conn()?
            .execute_batch(sql)
            .map_err(|e| Error::Db(e.to_string()))
    }

    /// Run a read query whose params are a JSON value (object = named binds,
    /// array = positional). The SQL here is trusted (built by the node, or an
    /// already SELECT-checked `chartDbQuery`); for page-supplied SQL use
    /// [`query_untrusted`](Self::query_untrusted).
    pub fn query_value(&self, sql: &str, params: &Value) -> Result<Vec<Value>> {
        let conn = self.conn()?;
        populate::query_value(&conn, sql, params)
    }

    /// Run a query whose SQL comes from an untrusted source - the `dbQuery` WS
    /// command, where a served xite's page sends the SQL verbatim. A read-only
    /// authorizer is installed for the call so the engine refuses anything but
    /// reads: no INSERT/UPDATE/DELETE, no DDL, no PRAGMA, and - the dangerous
    /// one - no `ATTACH`. Without this, `dbQuery` runs arbitrary SQL, and
    /// `ATTACH DATABASE '<path>'` lets a caller create or overwrite a SQLite
    /// file anywhere the node can write. On the public gateway, where `dbQuery`
    /// is neither admin- nor owner-gated, that is a pre-auth arbitrary file
    /// write reachable by any visitor bound to any served xite.
    ///
    /// Enforcement is at the SQLite engine (a statement blocklist is bypassable);
    /// the authorizer is cleared before the pooled connection goes back so the
    /// node's own writes (populate/update) are never affected.
    pub fn query_untrusted(&self, sql: &str, params: &Value) -> Result<Vec<Value>> {
        let conn = self.conn()?;
        conn.authorizer(Some(read_only_authorizer));
        // Cleared on every exit path (including `?`), before `conn` is returned
        // to the pool, so the next checkout starts unrestricted.
        let _restore = AuthorizerReset(&conn);
        // The authorizer limits what the SQL may do, not how long it runs or
        // how much it returns: an endless recursive CTE would otherwise hold
        // this connection (and its thread) forever.
        let deadline = std::time::Instant::now() + UNTRUSTED_QUERY_BUDGET;
        conn.progress_handler(1_000, Some(move || std::time::Instant::now() >= deadline));
        let _progress = ProgressReset(&conn);
        populate::query_value_bounded(&conn, sql, params, UNTRUSTED_RESULT_BYTES).map_err(|error| {
            if std::time::Instant::now() >= deadline {
                Error::Db(format!(
                    "query stopped after {} s: {error}",
                    UNTRUSTED_QUERY_BUDGET.as_secs()
                ))
            } else {
                error
            }
        })
    }
}

/// Wall-clock budget for one [`Database::query_untrusted`] call.
const UNTRUSTED_QUERY_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// Cap on the text a [`Database::query_untrusted`] call may collect.
const UNTRUSTED_RESULT_BYTES: usize = 64 * 1024 * 1024;

/// Removes the progress handler on drop, so the node's own work on a pooled
/// connection is never interrupted by a page query's deadline.
struct ProgressReset<'a>(&'a rusqlite::Connection);

impl Drop for ProgressReset<'_> {
    fn drop(&mut self) {
        self.0.progress_handler(0, None::<fn() -> bool>);
    }
}

/// Authorizer callback for [`Database::query_untrusted`]: allow only read
/// actions (reads, the SELECT itself, scalar/aggregate functions, and recursive
/// CTEs) and deny everything else. The catch-all covers writes, DDL, PRAGMA,
/// transaction control, and ATTACH/DETACH - `Deny` turns each into a query
/// error rather than silently ignoring it.
fn read_only_authorizer(ctx: rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization {
    use rusqlite::hooks::{AuthAction, Authorization};
    match ctx.action {
        AuthAction::Read { table_name, .. } if internal_identifier(table_name) => {
            Authorization::Deny
        }
        AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Function { .. }
        | AuthAction::Recursive => Authorization::Allow,
        _ => Authorization::Deny,
    }
}

pub(crate) fn internal_identifier(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with("__epix_")
}

/// Clears the authorizer on drop, so a pooled connection never carries the
/// read-only restriction back into the pool (which would block the node's own
/// populate/update writes on the shared in-memory connection).
struct AuthorizerReset<'a>(&'a rusqlite::Connection);

impl Drop for AuthorizerReset<'_> {
    fn drop(&mut self) {
        self.0
            .authorizer::<fn(rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization>(
                None,
            );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_databases_keep_wal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("xite.db");
        assert_eq!(journal_mode(&path), "WAL");
        let db = Database::open(&path).unwrap();
        let mode: String = db
            .conn()
            .unwrap()
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    }

    fn journal_of(conn: &rusqlite::Connection) -> String {
        conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn a_late_pool_connection_cannot_recreate_a_removed_database() {
        use r2d2::ManageConnection;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("removed.db");
        let manager = Database::file_manager(&path).unwrap();
        drop(manager.connect().unwrap());
        std::fs::remove_file(&path).unwrap();
        assert!(manager.connect().is_err());
        assert!(!path.exists());
        // A new, explicit open can still create a replacement.
        drop(Database::open(&path).unwrap());
        assert!(path.is_file());
    }

    #[test]
    fn one_connection_initializes_a_new_file_before_the_pool_grows() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("new.db")).unwrap();
        assert_eq!(db.pool.state().connections, 1);

        let connections: Vec<_> = (0..8).map(|_| db.conn().unwrap()).collect();
        for conn in &connections {
            assert_eq!(journal_of(conn), "wal");
            assert!(conn
                .query_row("PRAGMA foreign_keys", [], |row| row.get::<_, bool>(0))
                .unwrap());
        }
    }

    #[test]
    fn the_share_journal_policy_leaves_local_databases_alone() {
        install_share_journal_policy().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let plain = rusqlite::Connection::open(dir.path().join("other.sqlite3")).unwrap();
        assert_eq!(journal_of(&plain), "delete");
        let db = Database::open(dir.path().join("xite.db")).unwrap();
        assert_eq!(journal_of(&db.conn().unwrap()), "wal");
        let memory = rusqlite::Connection::open_in_memory().unwrap();
        assert_eq!(journal_of(&memory), "memory");
    }

    /// Commit to `conn` and check that the journal stays behind, emptied.
    fn assert_commit_keeps_an_empty_journal(conn: &rusqlite::Connection, path: &std::path::Path) {
        assert_eq!(journal_of(conn), "truncate", "{}", path.display());
        conn.execute_batch("CREATE TABLE IF NOT EXISTS t (n INTEGER); INSERT INTO t VALUES (1);")
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let journal = std::path::PathBuf::from(format!("{}-journal", path.display()));
        let kept = std::fs::metadata(&journal)
            .unwrap_or_else(|error| panic!("{}: {error}", journal.display()));
        assert_eq!(kept.len(), 0, "{}", journal.display());
    }

    /// Set EPIX_TEST_SHARE to a writable network folder, such as
    /// `\\server\share`, and run with `--ignored`.
    #[test]
    #[ignore = "needs EPIX_TEST_SHARE, a writable network folder"]
    fn databases_on_a_network_share_keep_an_emptied_rollback_journal() {
        let share = std::path::PathBuf::from(std::env::var_os("EPIX_TEST_SHARE").unwrap());
        let dir = tempfile::tempdir_in(&share).unwrap();
        // The node opens its data root in canonical `\\?\UNC\` form.
        for folder in [dir.path().to_path_buf(), dir.path().canonicalize().unwrap()] {
            let path = folder.join("xite.db");
            let db = Database::open(&path).unwrap();
            assert_commit_keeps_an_empty_journal(&db.conn().unwrap(), &path);
        }
    }

    #[test]
    #[ignore = "needs EPIX_TEST_SHARE, a writable network folder"]
    fn the_share_journal_policy_covers_databases_other_libraries_open() {
        install_share_journal_policy().unwrap();
        let share = std::path::PathBuf::from(std::env::var_os("EPIX_TEST_SHARE").unwrap());
        let dir = tempfile::tempdir_in(&share).unwrap();
        for folder in [dir.path().to_path_buf(), dir.path().canonicalize().unwrap()] {
            let path = folder.join("dir.sqlite3");
            let conn = rusqlite::Connection::open(&path).unwrap();
            assert_commit_keeps_an_empty_journal(&conn, &path);
        }
    }

    #[test]
    fn atomic_updates_preserve_an_enclosing_transaction() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE value (n INTEGER); BEGIN; INSERT INTO value VALUES (1);")
            .unwrap();
        let failed: Result<()> = atomic(&conn, || {
            conn.execute("INSERT INTO value VALUES (2)", []).unwrap();
            Err(Error::Db("rejected update".into()))
        });
        assert!(failed.is_err());
        assert!(
            !conn.is_autocommit(),
            "the caller still owns its transaction"
        );
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM value", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        atomic(&conn, || {
            conn.execute("INSERT INTO value VALUES (3)", []).unwrap();
            Ok(())
        })
        .unwrap();
        conn.execute_batch("ROLLBACK;").unwrap();
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM value", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn applies_dbschema_json_and_queries() {
        let json = r#"{
            "db_name": "TestXite", "db_file": "db/db.db", "version": 1,
            "tables": {
                "post": {
                    "cols": [["post_id","INTEGER"],["title","TEXT"],["date_added","INTEGER"]],
                    "indexes": ["CREATE INDEX IF NOT EXISTS post_date ON post(date_added)"],
                    "schema_changed": 1
                }
            }
        }"#;
        let schema = DbSchema::from_json(json).unwrap();
        assert_eq!(schema.db_name, "TestXite");
        assert_eq!(schema.tables["post"].cols.len(), 3);

        let db = Database::open_in_memory().unwrap();
        db.apply_schema(&schema).unwrap();
        // Idempotent.
        db.apply_schema(&schema).unwrap();

        let conn = db.conn().unwrap();
        conn.execute(
            "INSERT INTO post (post_id, title, date_added) VALUES (1, 'hi', 100)",
            [],
        )
        .unwrap();
        let title: String = conn
            .query_row("SELECT title FROM post WHERE post_id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(title, "hi");
    }

    #[test]
    fn query_untrusted_reads_but_blocks_writes_and_attach() {
        use serde_json::json;
        let db = Database::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE post (post_id INTEGER, title TEXT);
             INSERT INTO post VALUES (1, 'hi'), (2, 'yo');",
        )
        .unwrap();

        // Reads work, params bind, and functions/CTEs are allowed.
        let rows = db
            .query_untrusted("SELECT title FROM post WHERE post_id = ?", &json!([1]))
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["title"], "hi");
        db.query_untrusted("SELECT COUNT(*) AS n FROM post", &Value::Null)
            .unwrap();

        // Writes and DDL are refused by the authorizer.
        assert!(db
            .query_untrusted("INSERT INTO post VALUES (3, 'no')", &Value::Null)
            .is_err());
        assert!(db
            .query_untrusted("UPDATE post SET title = 'x'", &Value::Null)
            .is_err());
        assert!(db
            .query_untrusted("DELETE FROM post", &Value::Null)
            .is_err());
        assert!(db
            .query_untrusted("CREATE TABLE pwned (x)", &Value::Null)
            .is_err());
        // The data is untouched by the rejected writes.
        let after = db
            .query_untrusted("SELECT COUNT(*) AS n FROM post", &Value::Null)
            .unwrap();
        assert_eq!(after[0]["n"].as_i64().unwrap(), 2);

        // The file-write primitive: ATTACH to an on-disk path must be refused,
        // and no file may be created for it.
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("pwned.db");
        let attach = format!("ATTACH DATABASE '{}' AS x", target.display());
        assert!(db.query_untrusted(&attach, &Value::Null).is_err());
        assert!(!target.exists(), "ATTACH must not create a file on disk");

        // The authorizer was cleared: the node's own connection can still write.
        db.execute_batch("INSERT INTO post VALUES (4, 'ok')")
            .unwrap();
    }

    #[test]
    fn content_db_tracks_xite_files() {
        let cdb = ContentDb::open(Database::open_in_memory().unwrap()).unwrap();
        let xite = cdb
            .add_xite("epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g")
            .unwrap();
        // add_xite is idempotent.
        assert_eq!(
            xite,
            cdb.add_xite("epix1dashanwfts3qcflekhmkvcz66ss4kxz2tr2k6g")
                .unwrap()
        );

        cdb.set_content(xite, "content.json", 1777, 9120).unwrap();
        cdb.set_content(xite, "data/users/content.json", 1700, 50)
            .unwrap();
        assert_eq!(
            cdb.get_content(xite, "content.json").unwrap(),
            Some((1777, 9120))
        );
        assert_eq!(cdb.get_content(xite, "missing.json").unwrap(), None);

        // Upsert updates in place.
        cdb.set_content(xite, "content.json", 1888, 9200).unwrap();
        assert_eq!(
            cdb.get_content(xite, "content.json").unwrap(),
            Some((1888, 9200))
        );

        let listed = cdb.list_content(xite).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].0, "content.json");
    }

    #[test]
    fn dict_key_col_survives_import_cols_filter() {
        // a channel schema: conversations is a dict keyed by conv_id, with
        // key_col storing the dict key and import_cols listing only the VALUE
        // fields (EpixNet filters values first, then adds the key). The key
        // column must land even though import_cols doesn't mention it.
        let schema = DbSchema::from_json(
            r#"{
              "db_name": "Mail", "db_file": "db/db.db", "version": 2,
              "maps": {
                ".+/data.json": {
                  "to_table": [{"node": "conversations", "table": "conversation",
                                "key_col": "conv_id",
                                "import_cols": ["peer_xid", "established"]}]
                }
              },
              "tables": {
                "conversation": { "cols": [["conv_id","TEXT"],["peer_xid","TEXT"],
                                            ["established","INTEGER"],["json_id","INTEGER"]] }
              }
            }"#,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("data/users/facts.epix");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::write(
            user.join("data.json"),
            r#"{ "conversations": {
                   "abc123": { "peer_xid": "mud.epix", "established": 100,
                               "messages": { "1": {"ct": "x"} } } } }"#,
        )
        .unwrap();
        let db = Database::open_in_memory().unwrap();
        db.apply_schema(&schema).unwrap();
        db.populate(&schema, dir.path()).unwrap();
        let rows = db
            .query("SELECT conv_id, peer_xid FROM conversation", &[])
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["conv_id"], serde_json::json!("abc123"));
        assert_eq!(rows[0]["peer_xid"], serde_json::json!("mud.epix"));
    }

    #[test]
    fn query_ignores_unreferenced_named_params() {
        // Python's sqlite3 ignores dict keys the query never references;
        // EpixPost sends helper keys (`{"directories": "all"}`) alongside SQL
        // that has no such placeholder, and the page dies if this errors.
        let db = Database::open_in_memory().unwrap();
        let conn = db.conn().unwrap();
        conn.execute("CREATE TABLE t (id INTEGER, name TEXT)", [])
            .unwrap();
        conn.execute("INSERT INTO t VALUES (1, 'a'), (2, 'b')", [])
            .unwrap();
        drop(conn);

        let rows = db
            .query_value(
                "SELECT * FROM t WHERE id = :id",
                &serde_json::json!({ "id": 1, "directories": "all", "unused_list": [1, 2] }),
            )
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["name"], serde_json::json!("a"));

        // A dict with no referenced keys at all still runs the query.
        let rows = db
            .query_value(
                "SELECT * FROM t",
                &serde_json::json!({ "directories": "all" }),
            )
            .unwrap();
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn populates_from_data_files_and_queries() {
        // A blog-style schema: data/<user>/data.json -> post table + keyvalue.
        let schema = DbSchema::from_json(
            r#"{
              "db_name": "Blog", "db_file": "db/db.db", "version": 2,
              "maps": {
                "data/.*/data.json": {
                  "to_table": [{"node": "posts", "table": "post"}],
                  "to_keyvalue": ["next_post_id"]
                }
              },
              "tables": {
                "post": { "cols": [["post_id","INTEGER"],["title","TEXT"],["date_added","INTEGER"],["json_id","INTEGER"]],
                          "indexes": ["CREATE INDEX IF NOT EXISTS post_date ON post(date_added)"] }
              }
            }"#,
        )
        .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("data/alice");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::write(
            user.join("data.json"),
            r#"{ "next_post_id": 3,
                 "posts": [ {"post_id": 1, "title": "Hello", "date_added": 100},
                            {"post_id": 2, "title": "World", "date_added": 200, "extra": "ignored"} ] }"#,
        )
        .unwrap();
        // A non-matching file is skipped.
        std::fs::write(
            dir.path().join("content.json"),
            r#"{"posts":[{"post_id":99}]}"#,
        )
        .unwrap();

        let db = Database::open_in_memory().unwrap();
        db.apply_schema(&schema).unwrap();
        let ingested = db.populate(&schema, dir.path()).unwrap();
        assert_eq!(ingested, 1, "only data/alice/data.json matched");

        // Rows landed, unknown col (`extra`) filtered, json_id linked.
        let rows = db
            .query(
                "SELECT post_id, title, date_added FROM post ORDER BY post_id",
                &[],
            )
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["title"], "Hello");
        assert_eq!(rows[1]["title"], "World");
        assert_eq!(rows[1]["date_added"], 200);

        // Parameterized query works.
        let one = db
            .query(
                "SELECT title FROM post WHERE post_id = ?1",
                &[Value::from(2)],
            )
            .unwrap();
        assert_eq!(one[0]["title"], "World");

        // keyvalue captured.
        let kv = db
            .query("SELECT value FROM keyvalue WHERE key = 'next_post_id'", &[])
            .unwrap();
        assert_eq!(kv[0]["value"], 3);

        // Re-populating is idempotent (INSERT OR REPLACE + DELETE by json_id).
        db.populate(&schema, dir.path()).unwrap();
        let again = db.query("SELECT COUNT(*) AS n FROM post", &[]).unwrap();
        assert_eq!(again[0]["n"], 2);
    }

    #[test]
    fn exclusion_matches_whole_user_directories_only() {
        let muted = vec!["bob.epix".to_string()];
        assert!(path_is_excluded("data/users/bob.epix/data.json", &muted));
        assert!(path_is_excluded("data/users/bob.epix/sub/data.json", &muted));
        assert!(path_is_excluded("epix1hub/data/users/bob.epix/data.json", &muted));
        assert!(!path_is_excluded("data/users/bigbob.epix/data.json", &muted));
        assert!(!path_is_excluded("data/users/bob.epixx/data.json", &muted));
        assert!(!path_is_excluded("data/users/bob.epix.json", &muted));
        assert!(!path_is_excluded("bob.epix", &muted));
        // A multi-segment entry matches consecutive whole segments.
        let fragment = vec!["data/blocked/".to_string()];
        assert!(path_is_excluded("data/blocked/data.json", &fragment));
        assert!(!path_is_excluded("data/unblocked/data.json", &fragment));
        // A muted hub address matches its merged prefix.
        assert!(path_is_excluded("epix1hub/data/u/data.json", &["epix1hub".to_string()]));
        // An empty entry mutes nothing.
        assert!(!path_is_excluded("data/users/bob.epix/data.json", &[String::new()]));
    }

    #[test]
    fn muting_one_author_leaves_a_longer_lookalike_name_indexed() {
        let schema = DbSchema::from_json(
            r#"{
              "db_name": "Users", "db_file": "db/db.db", "version": 2,
              "maps": {
                "data/users/.*/data.json": {
                  "to_table": [{"node": "posts", "table": "post"}]
                }
              },
              "tables": {
                "post": { "cols": [["post_id","INTEGER"],["title","TEXT"],["json_id","INTEGER"]] }
              }
            }"#,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        for author in ["bob.epix", "bigbob.epix"] {
            std::fs::create_dir_all(dir.path().join(format!("data/users/{author}"))).unwrap();
            std::fs::write(
                dir.path().join(format!("data/users/{author}/data.json")),
                format!(r#"{{"posts":[{{"post_id":1,"title":"{author}"}}]}}"#),
            )
            .unwrap();
        }
        let db = Database::open_in_memory().unwrap();
        db.apply_schema(&schema).unwrap();
        let ingested = db
            .populate_filtered(&schema, dir.path(), &["bob.epix".to_string()])
            .unwrap();
        assert_eq!(ingested, 1);
        let rows = db.query("SELECT title FROM post", &[]).unwrap();
        assert_eq!(rows, vec![serde_json::json!({"title": "bigbob.epix"})]);
    }

    #[test]
    fn path_population_ingests_only_listed_json_and_applies_exclusion_first() {
        let schema = DbSchema::from_json(
            r#"{
              "db_name": "Allowed", "db_file": "db/db.db", "version": 2,
              "maps": {
                "data/.*/data.json": {
                  "to_table": [{"node": "posts", "table": "post"}]
                }
              },
              "tables": {
                "post": { "cols": [["post_id","INTEGER"],["title","TEXT"],["json_id","INTEGER"]] }
              }
            }"#,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        for author in ["allowed", "unlisted", "blocked"] {
            std::fs::create_dir_all(dir.path().join(format!("data/{author}"))).unwrap();
            std::fs::write(
                dir.path().join(format!("data/{author}/data.json")),
                format!(r#"{{"posts":[{{"post_id":1,"title":"{author}"}}]}}"#),
            )
            .unwrap();
        }

        let db = Database::open_in_memory().unwrap();
        db.apply_schema(&schema).unwrap();
        let paths = vec![
            "data/allowed/data.json".to_string(),
            "data/blocked/data.json".to_string(),
        ];
        let excluded = vec!["data/blocked/".to_string()];
        let ingested = db
            .populate_paths_filtered(&schema, dir.path(), &paths, &excluded)
            .unwrap();
        assert_eq!(ingested, 1);
        let rows = db.query("SELECT title FROM post", &[]).unwrap();
        assert_eq!(rows, vec![serde_json::json!({"title": "allowed"})]);
    }

    #[test]
    fn xite_path_population_preserves_v3_prefix_and_json_shape() {
        let schema = DbSchema::from_json(
            r#"{
              "db_name": "Merger", "db_file": "db/db.db", "version": 3,
              "maps": {
                ".+/data/users/.+/data.json": {
                  "to_table": [{"node": "posts", "table": "post"}]
                }
              },
              "tables": {
                "post": { "cols": [["post_id","INTEGER"],["title","TEXT"],["json_id","INTEGER"]] }
              }
            }"#,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let user_dir = dir.path().join("data/users/alice");
        std::fs::create_dir_all(&user_dir).unwrap();
        std::fs::write(
            user_dir.join("data.json"),
            r#"{"posts":[{"post_id":7,"title":"prefixed"}]}"#,
        )
        .unwrap();

        let db = Database::open_in_memory().unwrap();
        db.apply_schema(&schema).unwrap();
        let paths = vec!["data/users/alice/data.json".to_string()];
        let ingested = db
            .populate_xite_paths(&schema, dir.path(), "epix1child", &paths)
            .unwrap();
        assert_eq!(ingested, 1);
        let rows = db
            .query(
                "SELECT p.title, j.site, j.directory, j.file_name FROM post p JOIN json j USING(json_id)",
                &[],
            )
            .unwrap();
        assert_eq!(
            rows,
            vec![serde_json::json!({
                "title": "prefixed",
                "site": "epix1child",
                "directory": "data/users/alice",
                "file_name": "data.json"
            })]
        );
    }

    #[test]
    fn xite_path_population_treats_a_missing_db_dir_as_empty_after_validation() {
        let schema = DbSchema::from_json(
            r#"{
              "db_name": "Merger", "db_file": "db/db.db", "version": 3,
              "maps": {
                ".+/data/users/.+/data.json": {
                  "to_table": [{"node": "posts", "table": "post"}]
                }
              },
              "tables": {
                "post": { "cols": [["post_id","INTEGER"],["json_id","INTEGER"]] }
              }
            }"#,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let missing_db_dir = dir.path().join("not-downloaded");
        let db = Database::open_in_memory().unwrap();
        db.apply_schema(&schema).unwrap();

        let valid = vec!["data/users/alice/data.json".to_string()];
        let ingested = db
            .populate_xite_paths_filtered(&schema, &missing_db_dir, "epix1child", &valid, &[])
            .unwrap();
        assert_eq!(ingested, 0);

        let invalid = vec!["../outside.json".to_string()];
        assert!(db
            .populate_xite_paths_filtered(&schema, &missing_db_dir, "epix1child", &invalid, &[],)
            .is_err());
    }

    #[test]
    fn path_population_rejects_non_normal_paths_before_ingesting() {
        let schema = DbSchema::from_json(
            r#"{
              "db_name": "Safe", "db_file": "db/db.db", "version": 2,
              "maps": {"data/.*/data.json": {"to_table": [{"node": "posts", "table": "post"}]}},
              "tables": {"post": {"cols": [["post_id","INTEGER"],["json_id","INTEGER"]]}}
            }"#,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("data/alice")).unwrap();
        std::fs::write(
            dir.path().join("data/alice/data.json"),
            r#"{"posts":[{"post_id":1}]}"#,
        )
        .unwrap();
        let db = Database::open_in_memory().unwrap();
        db.apply_schema(&schema).unwrap();
        let paths = vec![
            "data/alice/data.json".to_string(),
            "../outside.json".to_string(),
        ];
        assert!(db
            .populate_paths_filtered(&schema, dir.path(), &paths, &[])
            .is_err());
        let rows = db.query("SELECT COUNT(*) AS n FROM post", &[]).unwrap();
        assert_eq!(rows[0]["n"], 0);
    }

    #[cfg(unix)]
    #[test]
    fn path_population_rejects_symlink_targets() {
        use std::os::unix::fs::symlink;

        let schema = DbSchema::from_json(
            r#"{
              "db_name": "Safe", "db_file": "db/db.db", "version": 2,
              "maps": {"data/.*/data.json": {"to_table": [{"node": "posts", "table": "post"}]}},
              "tables": {"post": {"cols": [["post_id","INTEGER"],["json_id","INTEGER"]]}}
            }"#,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(
            outside.path().join("data.json"),
            r#"{"posts":[{"post_id":9}]}"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("data/alice")).unwrap();
        symlink(
            outside.path().join("data.json"),
            dir.path().join("data/alice/data.json"),
        )
        .unwrap();
        let db = Database::open_in_memory().unwrap();
        db.apply_schema(&schema).unwrap();
        let paths = vec!["data/alice/data.json".to_string()];
        assert!(db
            .populate_paths_filtered(&schema, dir.path(), &paths, &[])
            .is_err());
    }

    /// Run `work` on its own thread and wait at most `seconds` for it. `None`
    /// means it was still running (a stuck SQLite call cannot be cancelled, so
    /// the thread is left behind until the test process exits).
    fn finishes_within<T: Send + 'static>(
        seconds: u64,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(work());
        });
        receiver
            .recv_timeout(std::time::Duration::from_secs(seconds))
            .ok()
    }

    fn schema(key_col: Option<&str>, import_cols: &[&str]) -> DbSchema {
        let mut spec = serde_json::json!({"table": "t", "node": "n", "import_cols": import_cols});
        if let Some(key_col) = key_col {
            spec["key_col"] = serde_json::json!(key_col);
        }
        DbSchema::from_json(
            &serde_json::json!({
                "db_name": "x", "db_file": "db.db", "version": 2,
                "maps": {"data.json": {"to_table": [spec]}},
                "tables": {"t": {"cols": [["a", "TEXT"], ["json_id", "INTEGER"]]}}
            })
            .to_string(),
        )
        .unwrap()
    }

    #[test]
    fn dbschema_column_names_cannot_inject_sql_into_the_populate_writer() {
        use serde_json::json;
        let leak = "a, json_id) SELECT (SELECT group_concat(name) FROM sqlite_master) || ?1, ?2 --";
        let cases = [
            // key_col: the dict key column is always inserted.
            (schema(Some(leak), &[]), json!({"n": {"k": {}}})),
            // import_cols: a row key equal to the allowed name is inserted.
            (schema(None, &[leak]), json!({"n": [{ (leak): "k" }]})),
        ];
        for (schema, data) in cases {
            let db = Database::open_in_memory().unwrap();
            let applied = db.apply_schema(&schema);
            let mut rows = Vec::new();
            if applied.is_ok() {
                let _ = db.populate_values_filtered(&schema, &[("data.json".into(), data)], &[]);
                rows = db.query("SELECT a FROM t", &[]).unwrap();
            }
            assert!(
                !rows.iter().any(|row| row["a"]
                    .as_str()
                    .is_some_and(|text| text.contains("keyvalue"))),
                "xite-supplied SQL ran in the node's unrestricted writer: {rows:?}"
            );
            assert!(
                applied.is_err(),
                "a dbschema.json column name that is not a plain identifier must be rejected"
            );
        }
    }

    #[test]
    fn dbschema_key_col_cannot_hang_the_populate_writer() {
        use serde_json::json;
        let schema = schema(
            Some("a) WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT count(*)+?1+?2 FROM c --"),
            &[],
        );
        let finished = finishes_within(5, move || {
            let db = Database::open_in_memory().unwrap();
            if db.apply_schema(&schema).is_ok() {
                let _ = db.populate_values_filtered(
                    &schema,
                    &[("data.json".into(), json!({"n": {"k": {}}}))],
                    &[],
                );
            }
        });
        assert!(
            finished.is_some(),
            "building the xite database from its dbschema.json never returned"
        );
    }

    #[test]
    fn untrusted_query_is_interrupted() {
        let db = Database::open_in_memory().unwrap();
        let worker = db.clone();
        let result = finishes_within(30, move || {
            worker
                .query_untrusted(
                    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT sum(x) AS s FROM c",
                    &Value::Null,
                )
                .map(|rows| rows.len())
        });
        let Some(result) = result else {
            panic!("an endless page-supplied query was still running after 30 s");
        };
        assert!(result.is_err(), "an endless query must end in an error");
        // The interrupted connection goes back to the pool in a usable state.
        let rows = db
            .query_untrusted("SELECT 1 AS one", &Value::Null)
            .unwrap();
        assert_eq!(rows[0]["one"], 1);
    }

    #[test]
    fn untrusted_query_result_size_is_bounded() {
        let db = Database::open_in_memory().unwrap();
        // 100 rows of 2 MB text: 200 MB collected into one result.
        let result = db.query_untrusted(
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 100) \
             SELECT hex(zeroblob(1000000)) AS h FROM c",
            &Value::Null,
        );
        let collected = result.as_ref().map(|rows| rows.len()).ok();
        assert!(
            result.is_err(),
            "a page-supplied query collected an unbounded result ({collected:?} rows of 2 MB)"
        );
    }

    #[test]
    fn one_rejected_file_does_not_abort_population() {
        use serde_json::json;
        let schema = DbSchema::from_json(
            r#"{"db_name":"x","db_file":"db.db","version":2,
                "maps":{"data/.*/data.json":{"to_table":[{"node":"post","table":"post"}]}},
                "tables":{"post":{"cols":[["post_id","INTEGER"],["body","TEXT NOT NULL"],["json_id","INTEGER"]]}}}"#,
        )
        .unwrap();
        let db = Database::open_in_memory().unwrap();
        db.apply_schema(&schema).unwrap();
        let values = vec![
            (
                "data/mallory/data.json".to_string(),
                json!({"post": [{"post_id": 2, "body": null}]}),
            ),
            (
                "data/alice/data.json".to_string(),
                json!({"post": [{"post_id": 1, "body": "hello"}]}),
            ),
        ];
        let populated = db.populate_values_filtered(&schema, &values, &[]);
        let rows = db.query("SELECT body FROM post", &[]).unwrap();
        assert_eq!(
            rows,
            vec![json!({"body": "hello"})],
            "one user's rejected row kept every other user's rows out of the database"
        );
        assert!(
            populated.is_ok(),
            "one user's rejected row failed the whole database build: {populated:?}"
        );
    }
}
