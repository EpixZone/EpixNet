//! The identity and revoked-device rows that `identity.db` and every channel
//! file both keep, read and written the same way in each.
//!
//! `identity.db` is the authority for an identity. A channel file keeps a copy
//! under the same id, because its own rows refer to the identity by that id.
//! Both files have these two tables with these columns, so one set of
//! statements serves both.

use crate::db::{IdentityRow, IdentitySetup, RevokedDevice};
use epix_core::{Error, Result};
use epix_db::Database;
use serde_json::Value;

fn db_err(e: rusqlite::Error) -> Error {
    Error::Db(e.to_string())
}

/// A name as both files store it: trimmed, with the `.epix` ending.
pub(crate) fn canonical_xid(xid: &str) -> String {
    let xid = xid.trim().trim_end_matches('.');
    if xid.ends_with(".epix") {
        xid.to_string()
    } else {
        format!("{xid}.epix")
    }
}

fn text_or_null(value: Option<&str>) -> Value {
    value.map(Value::from).unwrap_or(Value::Null)
}

/// Insert or update one identity, keyed by its linked address and derive
/// index. Returns its id.
pub(crate) fn upsert(
    db: &Database,
    xid: &str,
    auth_address: &str,
    derive_index: i64,
    bundle_json: Option<&str>,
) -> Result<i64> {
    db.execute(
        "INSERT INTO identity (xid, auth_address, derive_index, bundle_json)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(auth_address, derive_index)
         DO UPDATE SET xid=excluded.xid, bundle_json=excluded.bundle_json",
        &[
            Value::from(xid),
            Value::from(auth_address),
            Value::from(derive_index),
            text_or_null(bundle_json),
        ],
    )?;
    let rows = db.query(
        "SELECT identity_id FROM identity WHERE auth_address=? AND derive_index=?",
        &[Value::from(auth_address), Value::from(derive_index)],
    )?;
    rows.first()
        .and_then(|r| r.get("identity_id").and_then(|v| v.as_i64()))
        .ok_or_else(|| Error::Db("identity upsert did not return id".into()))
}

const COLUMNS: &str = "identity_id, xid, auth_address, derive_index, bundle_json, \
     enabled, setup_state, setup_error, setup_attempts, setup_next_ms, published_path, \
     published_ms, published_peers";

/// The identities that match `where_sql`, newest first.
pub(crate) fn select(db: &Database, where_sql: &str, params: &[Value]) -> Result<Vec<IdentityRow>> {
    let rows = db.query(
        &format!("SELECT {COLUMNS} FROM identity {where_sql} ORDER BY identity_id DESC"),
        params,
    )?;
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            let text = |key: &str| r.get(key).and_then(|v| v.as_str()).map(String::from);
            let int = |key: &str| r.get(key).and_then(|v| v.as_i64()).unwrap_or(0);
            Some(IdentityRow {
                identity_id: r.get("identity_id")?.as_i64()?,
                xid: r.get("xid")?.as_str()?.to_string(),
                auth_address: r.get("auth_address")?.as_str()?.to_string(),
                derive_index: r.get("derive_index")?.as_i64()?,
                bundle_json: text("bundle_json"),
                enabled: int("enabled") != 0,
                setup: IdentitySetup {
                    state: text("setup_state").unwrap_or_else(|| "keys".to_string()),
                    error: text("setup_error"),
                    attempts: int("setup_attempts"),
                    next_ms: int("setup_next_ms"),
                    published_path: text("published_path"),
                    published_ms: int("published_ms"),
                    published_peers: int("published_peers"),
                },
            })
        })
        .collect())
}

pub(crate) fn by_id(db: &Database, identity_id: i64) -> Result<Option<IdentityRow>> {
    Ok(select(db, "WHERE identity_id=?", &[Value::from(identity_id)])?
        .into_iter()
        .next())
}

/// One identity by its linked address (any derive index; the first wins).
pub(crate) fn by_auth(db: &Database, auth_address: &str) -> Result<Option<IdentityRow>> {
    Ok(select(db, "WHERE auth_address=?", &[Value::from(auth_address)])?
        .into_iter()
        .next())
}

pub(crate) fn set_enabled(db: &Database, identity_id: i64, enabled: bool) -> Result<()> {
    db.execute(
        "UPDATE identity SET enabled=? WHERE identity_id=?",
        &[Value::from(enabled as i64), Value::from(identity_id)],
    )?;
    Ok(())
}

/// Persist one identity's setup-job state.
pub(crate) fn set_setup(db: &Database, identity_id: i64, setup: &IdentitySetup) -> Result<()> {
    db.execute(
        "UPDATE identity SET setup_state=?, setup_error=?, setup_attempts=?, setup_next_ms=?,
                published_path=?, published_ms=?, published_peers=?
         WHERE identity_id=?",
        &[
            Value::from(setup.state.as_str()),
            text_or_null(setup.error.as_deref()),
            Value::from(setup.attempts),
            Value::from(setup.next_ms),
            text_or_null(setup.published_path.as_deref()),
            Value::from(setup.published_ms),
            Value::from(setup.published_peers),
            Value::from(identity_id),
        ],
    )?;
    Ok(())
}

/// Persist one finalized revocation snapshot atomically. A partial set must
/// never become visible if any row of the snapshot fails.
pub(crate) fn remember_revoked(
    db: &Database,
    devices: &[RevokedDevice],
    observed_ms: i64,
) -> Result<()> {
    if devices.is_empty() {
        return Ok(());
    }
    let mut conn = db.conn()?;
    let tx = conn.transaction().map_err(db_err)?;
    for device in devices {
        tx.execute(
            "INSERT OR IGNORE INTO revoked_device
                (xid, auth_address, peer_ik, observed_ms) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                canonical_xid(&device.xid),
                device.auth_address,
                device.peer_ik,
                observed_ms,
            ],
        )
        .map_err(db_err)?;
    }
    tx.commit().map_err(db_err)
}

/// Every revocation on record.
pub(crate) fn revoked(db: &Database) -> Result<Vec<RevokedDevice>> {
    let conn = db.conn()?;
    let mut stmt = conn
        .prepare("SELECT xid, auth_address, peer_ik FROM revoked_device")
        .map_err(db_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(RevokedDevice {
                xid: row.get(0)?,
                auth_address: row.get(1)?,
                peer_ik: row.get(2)?,
            })
        })
        .map_err(db_err)?;
    rows.map(|row| row.map_err(db_err)).collect()
}
