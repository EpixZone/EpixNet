//! Populate a xite's database from its JSON data files, per its `dbschema.json`
//! `maps`. This is EpixNet's `Db.updateJson`: for each data file whose path
//! matches a map's regex, load the JSON and route it into tables
//! (`to_table`), key/value pairs (`to_keyvalue`), and per-file columns
//! (`to_json_table`), each tagged with the file's `json_id`.

use crate::schema::{DbSchema, MapSettings, ToTable};
use epix_core::{Error, Result};
use regex::Regex;
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::Connection;
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

fn db_err(e: rusqlite::Error) -> Error {
    Error::Db(e.to_string())
}

/// serde_json value -> a SQLite-bindable value (containers become JSON text).
fn to_sql(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(*b as i64),
        Value::Number(n) => n
            .as_i64()
            .map(SqlValue::Integer)
            .unwrap_or_else(|| SqlValue::Real(n.as_f64().unwrap_or(0.0))),
        Value::String(s) => SqlValue::Text(s.clone()),
        other => SqlValue::Text(other.to_string()),
    }
}

/// SQLite value -> serde_json value (for query results).
pub fn from_sql(v: ValueRef) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(f) => Value::from(f),
        ValueRef::Text(t) => Value::from(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::from(format!("<{} bytes>", b.len())),
    }
}

/// Get (or create) the `json_id` for a data file's relative path. `xite` is the
/// merged-xite address for version-3 (merger) schemas, ignored otherwise.
fn json_id(conn: &Connection, schema: &DbSchema, rel_path: &str, xite: &str) -> Result<i64> {
    let rel_path = rel_path.replace('\\', "/");
    match schema.version {
        1 => {
            conn.execute("INSERT OR IGNORE INTO json (path) VALUES (?1)", [&rel_path])
                .map_err(db_err)?;
            conn.query_row(
                "SELECT json_id FROM json WHERE path = ?1",
                [&rel_path],
                |r| r.get(0),
            )
            .map_err(db_err)
        }
        3 => {
            // Merger paths are keyed `<xite>/<inner path>` so the schema
            // regexes match, but the json row's `directory` is stored WITHOUT
            // the xite segment (EpixNet's v3 getJsonRow splits the path into
            // xite / directory / file_name). Queries rely on that shape, e.g.
            // REPLACE(json.directory, 'data/users/', '') for the user name.
            let inner = rel_path
                .strip_prefix(&format!("{xite}/"))
                .unwrap_or(rel_path.as_str());
            let (dir, name) = inner.rsplit_once('/').unwrap_or(("", inner));
            conn.execute(
                "INSERT OR IGNORE INTO json (site, directory, file_name) VALUES (?1, ?2, ?3)",
                [xite, dir, name],
            )
            .map_err(db_err)?;
            conn.query_row(
                "SELECT json_id FROM json WHERE site = ?1 AND directory = ?2 AND file_name = ?3",
                [xite, dir, name],
                |r| r.get(0),
            )
            .map_err(db_err)
        }
        _ => {
            let (dir, name) = rel_path.rsplit_once('/').unwrap_or(("", rel_path.as_str()));
            conn.execute(
                "INSERT OR IGNORE INTO json (directory, file_name) VALUES (?1, ?2)",
                [dir, name],
            )
            .map_err(db_err)?;
            conn.query_row(
                "SELECT json_id FROM json WHERE directory = ?1 AND file_name = ?2",
                [dir, name],
                |r| r.get(0),
            )
            .map_err(db_err)
        }
    }
}

/// Insert a row (a JSON object) into `table`, keeping only `allowed` columns
/// plus `json_id`. `INSERT OR REPLACE` so a re-run refreshes cleanly.
fn insert_row(
    conn: &Connection,
    table: &str,
    allowed: &[String],
    row: &Map<String, Value>,
    json_id: i64,
) -> Result<()> {
    let mut cols: Vec<&str> = Vec::new();
    let mut params: Vec<SqlValue> = Vec::new();
    for (k, v) in row {
        if allowed.iter().any(|c| c == k) && k != "json_id" {
            cols.push(k);
            params.push(to_sql(v));
        }
    }
    cols.push("json_id");
    params.push(SqlValue::Integer(json_id));

    let placeholders = (1..=cols.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "INSERT OR REPLACE INTO {table} ({}) VALUES ({placeholders})",
        cols.join(", ")
    );
    conn.execute(&sql, rusqlite::params_from_iter(params.iter()))
        .map_err(db_err)?;
    Ok(())
}

/// Allowed columns for a `to_table` entry: its `import_cols`, else the table's
/// schema columns. The `key_col`/`val_col` names always pass: EpixNet applies
/// `import_cols` to a dict entry's VALUE fields before adding the dict key, so
/// a schema like a channel app's (`key_col: conv_id`, `import_cols` without it)
/// still stores the key - filtering it out left every conv_id NULL and the
/// inbox unable to look conversations up.
fn allowed_cols(schema: &DbSchema, entry: &ToTable) -> Vec<String> {
    if let ToTable::Spec {
        import_cols: Some(cols),
        key_col,
        val_col,
        ..
    } = entry
    {
        let mut cols = cols.clone();
        for extra in [key_col, val_col].into_iter().flatten() {
            if !cols.contains(extra) {
                cols.push(extra.clone());
            }
        }
        return cols;
    }
    schema
        .tables
        .get(entry.table())
        .map(|t| t.cols.iter().map(|(n, _)| n.clone()).collect())
        .unwrap_or_default()
}

/// Route one already-loaded data file's JSON into the db per the matching maps.
/// `xite` tags the rows for a version-3 merger db (empty for a normal xite).
pub fn update_json(
    conn: &Connection,
    schema: &DbSchema,
    rel_path: &str,
    data: &Value,
    xite: &str,
) -> Result<bool> {
    crate::atomic(conn, || {
        update_json_inner(conn, schema, rel_path, data, xite, false)
    })
}

/// The derived index installs replacement guards on this connection. Keep the
/// current logical target aligned with each table route, including aliases.
pub(crate) fn update_json_scoped(
    conn: &Connection,
    schema: &DbSchema,
    rel_path: &str,
    data: &Value,
    xite: &str,
) -> Result<bool> {
    update_json_inner(conn, schema, rel_path, data, xite, true)
}

fn update_json_inner(
    conn: &Connection,
    schema: &DbSchema,
    rel_path: &str,
    data: &Value,
    xite: &str,
    scoped: bool,
) -> Result<bool> {
    let mut matched = false;
    for (pattern, map) in &schema.maps {
        let re = Regex::new(&format!("^(?:{pattern})")).map_err(|e| Error::Db(e.to_string()))?;
        if !re.is_match(rel_path) {
            continue;
        }
        matched = true;
        populate_map(conn, schema, rel_path, data, xite, map, scoped)?;
    }
    Ok(matched)
}

fn populate_map(
    conn: &Connection,
    schema: &DbSchema,
    rel_path: &str,
    data: &Value,
    xite: &str,
    map: &MapSettings,
    scoped: bool,
) -> Result<()> {
    let jid = json_id(conn, schema, rel_path, xite)?;
    for key in &map.to_keyvalue {
        let val = to_sql(data.get(key).unwrap_or(&Value::Null));
        conn.execute(
            "INSERT OR REPLACE INTO keyvalue (json_id, key, value) VALUES (?1, ?2, ?3)",
            rusqlite::params![jid, key, val],
        )
        .map_err(db_err)?;
    }

    // A user's content.json can attach cert_user_id to its sibling data.json,
    // where post/profile queries join it. Preserve metadata-before-rows order.
    if !map.to_json_table.is_empty() {
        let target_jid = map_json_id(conn, schema, rel_path, xite, map.file_name.as_deref(), jid)?;
        for key in &map.to_json_table {
            let val = to_sql(data.get(key).unwrap_or(&Value::Null));
            conn.execute(
                &format!("UPDATE json SET {key} = ?1 WHERE json_id = ?2"),
                rusqlite::params![val, target_jid],
            )
            .map_err(db_err)?;
        }
    }

    // The sibling json row is created even for maps with no table entries.
    let table_jid = map_json_id(conn, schema, rel_path, xite, map.file_name.as_deref(), jid)?;
    let table_data = folded_table_data(data, map.fold_crdt.as_deref());
    if scoped {
        conn.execute(
            "UPDATE temp.__epix_write_target SET json_id = ?1",
            [table_jid],
        )
        .map_err(db_err)?;
    }
    for entry in &map.to_table {
        replace_mapped_rows(conn, schema, entry, &table_data, table_jid)?;
    }
    Ok(())
}

fn map_json_id(
    conn: &Connection,
    schema: &DbSchema,
    rel_path: &str,
    xite: &str,
    file_name: Option<&str>,
    own_jid: i64,
) -> Result<i64> {
    let Some(file_name) = file_name else {
        return Ok(own_jid);
    };
    let dir = rel_path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    let sibling = if dir.is_empty() {
        file_name.to_string()
    } else {
        format!("{dir}/{file_name}")
    };
    json_id(conn, schema, &sibling, xite)
}

/// Fold merge-file records to live CRDT winners before table routing, without
/// copying ordinary JSON files. Tombstones and losing versions stay excluded.
fn folded_table_data<'a>(data: &'a Value, fold_node: Option<&str>) -> Cow<'a, Value> {
    let Some(fold_node) = fold_node else {
        return Cow::Borrowed(data);
    };
    let live = epix_content::live_records(data);
    let mut folded = data.clone();
    if let Value::Object(fields) = &mut folded {
        fields.insert(fold_node.to_string(), Value::Array(live));
    }
    Cow::Owned(folded)
}

fn replace_mapped_rows(
    conn: &Connection,
    schema: &DbSchema,
    entry: &ToTable,
    data: &Value,
    jid: i64,
) -> Result<()> {
    let table = entry.table();
    let allowed = allowed_cols(schema, entry);
    conn.execute(&format!("DELETE FROM {table} WHERE json_id = ?1"), [jid])
        .map_err(db_err)?;
    let Some(node_data) = data.get(entry.node()) else {
        return Ok(());
    };
    match entry {
        ToTable::Spec {
            key_col: Some(key_col),
            val_col,
            ..
        } => {
            insert_dict_rows(
                conn,
                table,
                &allowed,
                node_data,
                key_col,
                val_col.as_deref(),
                jid,
            )?;
        }
        _ => {
            if let Some(rows) = node_data.as_array() {
                for row in rows.iter().filter_map(Value::as_object) {
                    insert_row(conn, table, &allowed, row, jid)?;
                }
            }
        }
    }
    Ok(())
}

fn insert_dict_rows(
    conn: &Connection,
    table: &str,
    allowed: &[String],
    data: &Value,
    key_col: &str,
    val_col: Option<&str>,
    jid: i64,
) -> Result<()> {
    let Some(entries) = data.as_object() else {
        return Ok(());
    };
    for (key, value) in entries {
        if let Some(val_col) = val_col {
            let mut row = Map::new();
            row.insert(key_col.to_string(), Value::from(key.clone()));
            row.insert(val_col.to_string(), value.clone());
            insert_row(conn, table, allowed, &row, jid)?;
        } else if let Some(fields) = value.as_object() {
            let mut row = fields.clone();
            row.insert(key_col.to_string(), Value::from(key.clone()));
            insert_row(conn, table, allowed, &row, jid)?;
        } else if let Some(rows) = value.as_array() {
            for fields in rows.iter().filter_map(Value::as_object) {
                let mut row = fields.clone();
                row.insert(key_col.to_string(), Value::from(key.clone()));
                insert_row(conn, table, allowed, &row, jid)?;
            }
        }
    }
    Ok(())
}

/// Populate the db by scanning every file under `db_dir` and routing the ones
/// that match a map. `db_dir` is the xite's content root; paths are matched
/// relative to it (forward slashes), like EpixNet.
pub fn populate(conn: &Connection, schema: &DbSchema, db_dir: &Path) -> Result<usize> {
    populate_xite_filtered(conn, schema, db_dir, "", &[], "")
}

/// Like [`populate`], but tags every row with `xite` - for a version-3 merger
/// db aggregating data from several merged xites (call once per merged xite).
pub fn populate_xite(
    conn: &Connection,
    schema: &DbSchema,
    db_dir: &Path,
    xite: &str,
) -> Result<usize> {
    populate_xite_filtered(conn, schema, db_dir, xite, &[], "")
}

/// Like [`populate_xite`], but every scanned file's path is matched against the
/// schema as `<path_prefix>/<relative path>`. Merger databases use this: a
/// merged xite's files are keyed under its address (e.g.
/// `epix1…/data/users/x/data.json`), which is what the merger's dbschema
/// regexes match on (a plain `data/users/x/data.json` matches nothing, since
/// the patterns require an address segment before `data/`).
pub fn populate_xite_prefixed(
    conn: &Connection,
    schema: &DbSchema,
    db_dir: &Path,
    xite: &str,
    path_prefix: &str,
) -> Result<usize> {
    populate_xite_filtered(conn, schema, db_dir, xite, &[], path_prefix)
}

/// Whether `path` (a data file path, possibly prefixed by a merged hub) lies
/// under a directory named by one of `exclude` - the ContentFilter mute
/// match. An entry matches whole directory segments only, so muting
/// `bob.epix` leaves out `data/users/bob.epix/…` (or `<hub>/data/bob.epix/…`)
/// but not `data/users/bigbob.epix/…`. An entry with slashes
/// (`data/blocked/`) matches that run of consecutive segments. The file name
/// itself and empty entries never match.
pub fn path_is_excluded(path: &str, exclude: &[String]) -> bool {
    let Some((dir, _file)) = path.rsplit_once('/') else {
        return false;
    };
    let haystack = format!("/{dir}/");
    exclude.iter().any(|entry| {
        let entry = entry.trim_matches('/');
        !entry.is_empty() && haystack.contains(&format!("/{entry}/"))
    })
}

/// Like [`populate_xite`], but skips any data file under a directory named by
/// one of `exclude` (see [`path_is_excluded`]) - the ContentFilter mute
/// enforcement point (muted authors' `data/<auth_address>/…` files are left
/// out of the database).
pub fn populate_xite_filtered(
    conn: &Connection,
    schema: &DbSchema,
    db_dir: &Path,
    xite: &str,
    exclude: &[String],
    path_prefix: &str,
) -> Result<usize> {
    let mut count = 0;
    let mut stack = vec![db_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(std::ffi::OsStr::to_str) != Some("json") {
                continue;
            }
            let Ok(rel) = path.strip_prefix(db_dir) else {
                continue;
            };
            let rel_body = rel.to_string_lossy().replace('\\', "/");
            let rel_str = if path_prefix.is_empty() {
                rel_body
            } else {
                format!("{path_prefix}/{rel_body}")
            };
            if path_is_excluded(&rel_str, exclude) {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let Ok(data) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            // update_json is atomic per file. A file whose rows the schema rejects
            // (NOT NULL, CHECK, UNIQUE, ...) keeps its previous rows and is left
            // out, like an unreadable file, so one author cannot fail the build.
            if update_json(conn, schema, &rel_str, &data, xite).unwrap_or(false) {
                count += 1;
            }
        }
    }
    Ok(count)
}

fn unsafe_population_path(rel_path: &str, reason: &str) -> Error {
    Error::Db(format!("unsafe population path `{rel_path}`: {reason}"))
}

fn validate_relative_path(rel_path: &str) -> Result<PathBuf> {
    if rel_path.is_empty() || rel_path.contains('\\') {
        return Err(unsafe_population_path(rel_path, "path is not normalized"));
    }
    let path = Path::new(rel_path);
    if path.is_absolute() {
        return Err(unsafe_population_path(rel_path, "path is absolute"));
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        let Component::Normal(part) = component else {
            return Err(unsafe_population_path(rel_path, "path is not normalized"));
        };
        normalized.push(part);
    }
    if normalized.to_string_lossy().replace('\\', "/") != rel_path {
        return Err(unsafe_population_path(rel_path, "path is not normalized"));
    }
    Ok(normalized)
}

#[cfg(windows)]
fn is_link_like(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link_like(metadata: &std::fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

fn population_root(db_dir: &Path) -> Result<Option<PathBuf>> {
    let metadata = match std::fs::symlink_metadata(db_dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(Error::Db(format!(
                "invalid population directory `{}`: {error}",
                db_dir.display()
            )))
        }
    };
    if is_link_like(&metadata) || !metadata.is_dir() {
        return Err(Error::Db(format!(
            "invalid population directory `{}`: expected a real directory",
            db_dir.display()
        )));
    }
    db_dir.canonicalize().map(Some).map_err(|error| {
        Error::Db(format!(
            "invalid population directory `{}`: {error}",
            db_dir.display()
        ))
    })
}

fn read_regular_relative_file(
    db_dir: &Path,
    canonical_db_dir: &Path,
    rel_path: &str,
    normalized: &Path,
) -> Result<Option<Vec<u8>>> {
    let mut path = db_dir.to_path_buf();
    let component_count = normalized.components().count();
    for (index, component) in normalized.components().enumerate() {
        let Component::Normal(part) = component else {
            unreachable!()
        };
        path.push(part);
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Ok(None),
        };
        if is_link_like(&metadata) {
            return Err(unsafe_population_path(rel_path, "path contains a symlink"));
        }
        let is_target = index + 1 == component_count;
        if (!is_target && !metadata.is_dir()) || (is_target && !metadata.is_file()) {
            return Err(unsafe_population_path(
                rel_path,
                "target is not a regular file",
            ));
        }
    }

    let canonical_path = match path.canonicalize() {
        Ok(path) => path,
        Err(_) => return Ok(None),
    };
    if !canonical_path.starts_with(canonical_db_dir) {
        return Err(unsafe_population_path(
            rel_path,
            "path escapes the population directory",
        ));
    }
    let mut file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(_) => return Ok(None),
    };
    if !file
        .metadata()
        .map(|metadata| metadata.is_file())
        .unwrap_or(false)
    {
        return Err(unsafe_population_path(
            rel_path,
            "target is not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return Ok(None);
    }
    Ok(Some(bytes))
}

/// Populate only the supplied normalized relative paths. Unlike
/// [`populate_xite_filtered`], this never walks `db_dir`.
pub fn populate_xite_paths_filtered(
    conn: &Connection,
    schema: &DbSchema,
    db_dir: &Path,
    xite: &str,
    rel_paths: &[String],
    exclude: &[String],
    path_prefix: &str,
) -> Result<usize> {
    let normalized_paths = rel_paths
        .iter()
        .map(|rel_path| validate_relative_path(rel_path))
        .collect::<Result<Vec<_>>>()?;
    let Some(canonical_db_dir) = population_root(db_dir)? else {
        return Ok(0);
    };
    let mut count = 0;
    for (rel_path, normalized) in rel_paths.iter().zip(normalized_paths) {
        if normalized
            .extension()
            .and_then(|extension| extension.to_str())
            != Some("json")
        {
            continue;
        }
        let matched_path = if path_prefix.is_empty() {
            rel_path.clone()
        } else {
            format!("{path_prefix}/{rel_path}")
        };
        if path_is_excluded(&matched_path, exclude) {
            continue;
        }
        let Some(bytes) =
            read_regular_relative_file(db_dir, &canonical_db_dir, rel_path, &normalized)?
        else {
            continue;
        };
        let Ok(data) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        // update_json is atomic per file. A file whose rows the schema rejects
        // (NOT NULL, CHECK, UNIQUE, ...) keeps its previous rows and is left
        // out, like an unreadable file, so one author cannot fail the build.
        if update_json(conn, schema, &matched_path, &data, xite).unwrap_or(false) {
            count += 1;
        }
    }
    Ok(count)
}

/// Populate already-verified JSON values. Every path is validated before any
/// database mutation, and exclusions are applied to the same matched path the
/// schema sees.
pub fn populate_values_filtered(
    conn: &Connection,
    schema: &DbSchema,
    xite: &str,
    values: &[(String, Value)],
    exclude: &[String],
    path_prefix: &str,
) -> Result<usize> {
    let normalized_paths = values
        .iter()
        .map(|(rel_path, _)| validate_relative_path(rel_path))
        .collect::<Result<Vec<_>>>()?;
    let mut count = 0;
    for ((rel_path, data), normalized) in values.iter().zip(normalized_paths) {
        if normalized
            .extension()
            .and_then(|extension| extension.to_str())
            != Some("json")
        {
            continue;
        }
        let matched_path = if path_prefix.is_empty() {
            rel_path.clone()
        } else {
            format!("{path_prefix}/{rel_path}")
        };
        if path_is_excluded(&matched_path, exclude) {
            continue;
        }
        // update_json is atomic per file. A file whose rows the schema rejects
        // (NOT NULL, CHECK, UNIQUE, ...) keeps its previous rows and is left
        // out, like an unreadable file, so one author cannot fail the build.
        if update_json(conn, schema, &matched_path, data, xite).unwrap_or(false) {
            count += 1;
        }
    }
    Ok(count)
}

/// Collect a prepared statement's rows as JSON objects (column -> value),
/// failing once the collected names and values pass `max_bytes`.
fn collect(
    stmt: &mut rusqlite::Statement,
    params: impl rusqlite::Params,
    max_bytes: usize,
) -> Result<Vec<Value>> {
    let col_names: Vec<String> = stmt.column_names().into_iter().map(String::from).collect();
    let mut rows = stmt.query(params).map_err(db_err)?;
    let mut out = Vec::new();
    let mut bytes = 0usize;
    while let Some(row) = rows.next().map_err(db_err)? {
        let mut obj = Map::new();
        for (i, name) in col_names.iter().enumerate() {
            let value = row.get_ref(i).map_err(db_err)?;
            let size = match value {
                ValueRef::Text(text) => text.len(),
                _ => 16,
            };
            bytes = bytes.saturating_add(name.len()).saturating_add(size);
            if bytes > max_bytes {
                return Err(Error::Db(format!(
                    "query result exceeds {} MB",
                    max_bytes / (1024 * 1024)
                )));
            }
            obj.insert(name.clone(), from_sql(value));
        }
        out.push(Value::Object(obj));
    }
    Ok(out)
}

/// Run a read query with positional params, returning rows as JSON objects.
pub fn query(conn: &Connection, sql: &str, params: &[Value]) -> Result<Vec<Value>> {
    query_bounded(conn, sql, params, usize::MAX)
}

fn query_bounded(
    conn: &Connection,
    sql: &str,
    params: &[Value],
    max_bytes: usize,
) -> Result<Vec<Value>> {
    let sql_params: Vec<SqlValue> = params.iter().map(to_sql).collect();
    let mut stmt = conn.prepare(sql).map_err(db_err)?;
    collect(&mut stmt, rusqlite::params_from_iter(sql_params.iter()), max_bytes)
}

/// Run a write statement with positional params, returning the row id inserted
/// by the statement (`last_insert_rowid`).
pub fn execute(conn: &Connection, sql: &str, params: &[Value]) -> Result<i64> {
    let sql_params: Vec<SqlValue> = params.iter().map(to_sql).collect();
    conn.execute(sql, rusqlite::params_from_iter(sql_params.iter()))
        .map_err(db_err)?;
    Ok(conn.last_insert_rowid())
}

/// Run a read query whose params are a JSON value: an object binds by name
/// (`{"post_id": 1}` -> `:post_id`), an array binds positionally, null/absent
/// means no params. This is the shape the `dbQuery` WS command receives.
/// Keep only characters that can appear in a column reference - the dict keys
/// become SQL identifiers (EpixNet's safe_sql_identifier).
fn safe_sql_identifier(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
        .collect()
}

/// Quote a JSON value for embedding directly in SQL (only used for the
/// >100-element IN lists, like EpixNet's sqlquote).
fn sql_quote(v: &Value) -> String {
    match v {
        Value::Number(n) => n.to_string(),
        other => {
            let s = match other {
                Value::String(s) => s.clone(),
                v => v.to_string(),
            };
            format!("'{}'", s.replace('\'', "''"))
        }
    }
}

/// EpixNet's `WHERE ?` + dict convention (DbCursor.parseQuery): the LAST `?`
/// in a SELECT/DELETE/UPDATE expands to conditions built from the dict -
/// a list value becomes `key IN (...)`, scalars `key = ?`, with `not__`,
/// `__like`, and trailing `>`/`<` key modifiers. Xites query this way
/// (Epix Post: `... FROM comment ... WHERE ? AND date_added < n` with
/// `{post_uri: [...]}`).
fn expand_where_dict(sql: &str, map: &Map<String, Value>) -> Option<(String, Vec<SqlValue>)> {
    let pos = sql.rfind('?')?;
    let head = sql
        .trim_start()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_uppercase();
    if !matches!(head.as_str(), "SELECT" | "DELETE" | "UPDATE") {
        return None;
    }
    let mut wheres: Vec<String> = Vec::new();
    let mut values: Vec<SqlValue> = Vec::new();
    for (key, value) in map {
        match value {
            Value::Array(items) => {
                let (field, op) = match key.strip_prefix("not__") {
                    Some(k) => (safe_sql_identifier(k.trim()), "NOT IN"),
                    None => (safe_sql_identifier(key.trim()), "IN"),
                };
                if items.len() > 100 {
                    // Embed values to avoid "too many SQL variables".
                    let embedded: Vec<String> = items.iter().map(sql_quote).collect();
                    wheres.push(format!("{field} {op} ({})", embedded.join(",")));
                } else {
                    let marks = vec!["?"; items.len()].join(",");
                    wheres.push(format!("{field} {op} ({marks})"));
                    values.extend(items.iter().map(to_sql));
                }
            }
            v => {
                let cond = if let Some(k) = key.strip_prefix("not__") {
                    format!("{} != ?", safe_sql_identifier(k.trim()))
                } else if let Some(k) = key.strip_suffix("__like") {
                    format!("{} LIKE ?", safe_sql_identifier(k.trim()))
                } else if let Some(k) = key.strip_suffix('>') {
                    format!("{} > ?", safe_sql_identifier(k.trim()))
                } else if let Some(k) = key.strip_suffix('<') {
                    format!("{} < ?", safe_sql_identifier(k.trim()))
                } else {
                    format!("{} = ?", safe_sql_identifier(key.trim()))
                };
                wheres.push(cond);
                values.push(to_sql(v));
            }
        }
    }
    let clause = if wheres.is_empty() {
        "1".to_string()
    } else {
        wheres.join(" AND ")
    };
    let out = format!("{}{}{}", &sql[..pos], clause, &sql[pos + 1..]);
    Some((out, values))
}

pub fn query_value(conn: &Connection, sql: &str, params: &Value) -> Result<Vec<Value>> {
    query_value_bounded(conn, sql, params, usize::MAX)
}

/// [`query_value`] that fails once the collected result passes `max_bytes`.
pub(crate) fn query_value_bounded(
    conn: &Connection,
    sql: &str,
    params: &Value,
    max_bytes: usize,
) -> Result<Vec<Value>> {
    match params {
        Value::Object(map) if sql.contains('?') => {
            let Some((sql, values)) = expand_where_dict(sql, map) else {
                return query_bounded(conn, sql, &[], max_bytes);
            };
            let mut stmt = conn.prepare(&sql).map_err(db_err)?;
            collect(&mut stmt, rusqlite::params_from_iter(values.iter()), max_bytes)
        }
        Value::Object(map) => {
            // A list-valued param expands `IN :key` into `IN (:key__0, :key__1,
            // …)`, binding each element (matching EpixNet's DbCursor). This is
            // what the Stats page's chartDbQuery relies on for `type_id IN
            // :type_ids`.
            let mut sql = sql.to_string();
            let mut named: Vec<(String, SqlValue)> = Vec::new();
            for (k, v) in map {
                let base = k.strip_prefix(':').unwrap_or(k);
                // Python's sqlite3 ignores dict keys the query never references
                // (EpixPost passes helper keys like `directories` alongside its
                // feed SQL); binding an unreferenced name errors in rusqlite,
                // so skip them.
                let referenced = Regex::new(&format!(r":{}([^0-9A-Za-z_]|$)", regex::escape(base)))
                    .map_err(|e| Error::Db(e.to_string()))?
                    .is_match(&sql);
                if !referenced {
                    continue;
                }
                match v {
                    Value::Array(items) => {
                        let placeholders: Vec<String> =
                            (0..items.len()).map(|i| format!(":{base}__{i}")).collect();
                        // Replace `:key` when followed by `)`, whitespace, or end.
                        let re = Regex::new(&format!(r":{}([)\s]|$)", regex::escape(base)))
                            .map_err(|e| Error::Db(e.to_string()))?;
                        sql = re
                            .replace_all(&sql, format!("({})$1", placeholders.join(", ")))
                            .into_owned();
                        for (i, item) in items.iter().enumerate() {
                            named.push((format!(":{base}__{i}"), to_sql(item)));
                        }
                    }
                    _ => named.push((format!(":{base}"), to_sql(v))),
                }
            }
            let refs: Vec<(&str, &dyn rusqlite::ToSql)> = named
                .iter()
                .map(|(k, v)| (k.as_str(), v as &dyn rusqlite::ToSql))
                .collect();
            let mut stmt = conn.prepare(&sql).map_err(db_err)?;
            collect(&mut stmt, refs.as_slice(), max_bytes)
        }
        Value::Array(arr) => query_bounded(conn, sql, arr, max_bytes),
        _ => query_bounded(conn, sql, &[], max_bytes),
    }
}

#[cfg(test)]
mod merge_tests {
    use super::*;
    use crate::schema::{apply, DbSchema};
    use rusqlite::Connection;
    use serde_json::json;

    #[test]
    fn failed_json_update_preserves_previous_rows_and_metadata() {
        let schema = DbSchema::from_json(
            r#"{"db_name":"Atomic","db_file":"db.db","version":2,
                "maps":{"data.json":{"to_table":["post"],"to_keyvalue":["revision"]}},
                "tables":{"post":{"cols":[["body","TEXT NOT NULL"],["json_id","INTEGER"]]}}}"#,
        )
        .unwrap();
        let conn = Connection::open_in_memory().unwrap();
        apply(&conn, &schema).unwrap();
        update_json(
            &conn,
            &schema,
            "data.json",
            &json!({
                "revision": 1, "post": [{"body": "original"}]
            }),
            "",
        )
        .unwrap();

        let error = update_json(
            &conn,
            &schema,
            "data.json",
            &json!({
                "revision": 2, "post": [{"body": "partial replacement"}, {"body": null}]
            }),
            "",
        );
        assert!(error.is_err(), "the second row must violate NOT NULL");
        assert_eq!(
            query(&conn, "SELECT body FROM post", &[]).unwrap(),
            vec![json!({"body": "original"})],
            "failed updates must roll back all rows"
        );
        assert_eq!(
            query(
                &conn,
                "SELECT value FROM keyvalue WHERE key = 'revision'",
                &[]
            )
            .unwrap(),
            vec![json!({"value": 1})],
            "metadata must roll back with the rows"
        );
        assert!(
            conn.is_autocommit(),
            "failed updates must release the transaction"
        );
    }

    fn epixpost_schema() -> DbSchema {
        DbSchema::from_json(
            r#"{ "db_name":"T","db_file":"db.db","version":3,
              "maps":{
                ".+/data/users/.+/posts.json":{"to_table":[{"node":"post","table":"post"}],"file_name":"data.json","fold_crdt":"post"},
                ".+/data/users/.+/data.json":{"to_json_table":["user_name"]}
              },
              "tables":{"post":{"cols":[["post_id","INTEGER"],["body","TEXT"],["json_id","INTEGER"]],
                                "indexes":["CREATE UNIQUE INDEX post_key ON post(json_id,post_id)"],"schema_changed":1}} }"#,
        )
        .unwrap()
    }

    #[test]
    fn crdt_fold_ingests_live_winners_under_the_sibling_json_row() {
        let conn = Connection::open_in_memory().unwrap();
        let schema = epixpost_schema();
        apply(&conn, &schema).unwrap();
        let xite = "epix1hub";
        // The user's data.json (profile) creates its json row.
        update_json(
            &conn,
            &schema,
            "epix1hub/data/users/u/data.json",
            &json!({"user_name":"alice"}),
            xite,
        )
        .unwrap();
        // posts.json: post 1 live, post 2 edited (v2 supersedes v1), post 3 tombstoned.
        let posts = json!({ "record_format":"epix-orset-1", "post":[
            {"post_id":1,"body":"one","clock":1,"supersedes":0,"deleted":false},
            {"post_id":2,"body":"two-v1","clock":1,"supersedes":0,"deleted":false},
            {"post_id":2,"body":"two-v2","clock":5,"supersedes":1,"deleted":false},
            {"post_id":3,"body":"gone","clock":1,"supersedes":0,"deleted":false},
            {"post_id":3,"body":"","clock":5,"supersedes":1,"deleted":true}
        ]});
        update_json(
            &conn,
            &schema,
            "epix1hub/data/users/u/posts.json",
            &posts,
            xite,
        )
        .unwrap();

        // Live winners only, joined to the data.json profile row.
        let mut stmt = conn
            .prepare("SELECT p.post_id, p.body, j.user_name FROM post p JOIN json j USING(json_id) ORDER BY p.post_id")
            .unwrap();
        let rows: Vec<(i64, String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        assert_eq!(
            rows,
            vec![
                (1, "one".into(), "alice".into()),
                (2, "two-v2".into(), "alice".into())
            ],
            "post 3 tombstoned (absent), post 2 folded to the edit, both joined to alice"
        );
    }

    #[test]
    fn crdt_fold_ignores_another_authors_version_of_a_post() {
        let conn = Connection::open_in_memory().unwrap();
        let schema = epixpost_schema();
        apply(&conn, &schema).unwrap();
        let xite = "epix1hub";
        let (alice, moderator) = ("epix1alice", "epix1moderator");
        // Nonces are generated at runtime: CodeQL's hard-coded-cryptographic-value
        // rule flags literal nonces even in tests.
        let nonce = || {
            use std::hash::BuildHasher;
            format!("{:016x}", std::collections::hash_map::RandomState::new().hash_one(0u8))
        };
        let (n1, n2) = (nonce(), nonce());
        let edited = epix_content::derive_post_id(alice, &n1, 1);
        let modded = epix_content::derive_post_id(alice, &n2, 1);
        // The fold reads already verified records, so signatures are omitted.
        let rec = |pid: i64, author: &str, nonce: &str, clock: i64, sup: i64, deleted: bool, body: &str| {
            json!({"post_id": pid, "author": author, "nonce": nonce, "date_added": 1,
                   "clock": clock, "supersedes": sup, "deleted": deleted, "body": body,
                   "sign": format!("{author}-{pid}-{clock}")})
        };
        let posts = json!({ "record_format":"epix-orset-1", "post":[
            // Alice's post with a newer version from another signer: ignored.
            rec(edited, alice, &n1, 1, 0, false, "alice wrote this"),
            rec(edited, moderator, &n1, 9, 1, false, "replaced"),
            // A moderation tombstone from another signer still hides a post.
            rec(modded, alice, &n2, 1, 0, false, "spam"),
            rec(modded, moderator, &n2, 9, 1, true, "")
        ]});
        update_json(&conn, &schema, "epix1hub/data/users/u/posts.json", &posts, xite).unwrap();
        assert_eq!(
            query(&conn, "SELECT post_id, body FROM post", &[]).unwrap(),
            vec![json!({"post_id": edited, "body": "alice wrote this"})]
        );
    }
}
