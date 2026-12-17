//! Local source checks can precede consent and survive revocation. Neither a
//! successful check nor a change to the requirement grants execution rights.

use std::collections::BTreeMap;

use rusqlite::params;

use crate::{connect, identifier, sha256_hex, transaction, DurableState, Error, Result};

/// Maximum number of distinct program results retained for each xite.
pub const MAX_SOURCE_CHECKS: usize = 256;

pub(crate) const SCHEMA_V13: &str = "
CREATE TABLE IF NOT EXISTS source_required (
 xite TEXT NOT NULL PRIMARY KEY);
CREATE TABLE IF NOT EXISTS source_checks (
 id INTEGER PRIMARY KEY, xite TEXT NOT NULL, program TEXT NOT NULL,
 fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
 matched INTEGER NOT NULL CHECK(matched IN (0,1)), UNIQUE(xite,program));
CREATE INDEX IF NOT EXISTS source_checks_by_xite ON source_checks (xite,id);
";

/// One snapshot of the operator's preference and recent rebuilds for a xite.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourcePolicy {
    /// Whether the host must require a current exact match before running.
    pub required: bool,
    /// Program id to (input fingerprint, byte match). A result only applies
    /// when its fingerprint equals the host's current signed input binding.
    pub checks: BTreeMap<String, (String, bool)>,
}

impl DurableState {
    /// Read the preference and checks together, even during a concurrent update.
    pub fn source_policy(&self, xite: &str) -> Result<SourcePolicy> {
        identifier(xite)?;
        let mut conn = connect(&self.path)?;
        let tx = conn.transaction()?;
        let required = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM source_required WHERE xite=?1)",
            [xite],
            |row| row.get(0),
        )?;
        let mut checks = BTreeMap::new();
        {
            let mut statement = tx
                .prepare("SELECT program, fingerprint, matched FROM source_checks WHERE xite=?1")?;
            let mut rows = statement.query([xite])?;
            while let Some(row) = rows.next()? {
                if checks.len() == MAX_SOURCE_CHECKS {
                    return Err(Error::conflict("too many stored source checks"));
                }
                let program: String = row.get(0)?;
                let fingerprint: String = row.get(1)?;
                identifier(&program)?;
                sha256_hex(&fingerprint)?;
                let matched = match row.get::<_, i64>(2)? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::conflict("invalid stored source check")),
                };
                checks.insert(program, (fingerprint, matched));
            }
        }
        tx.commit()?;
        Ok(SourcePolicy { required, checks })
    }

    /// Change only the local requirement. No row means the default, off.
    pub fn set_source_required(&self, xite: &str, required: bool) -> Result<()> {
        identifier(xite)?;
        transaction(&self.path, |conn| {
            if required {
                conn.execute(
                    "INSERT INTO source_required (xite) VALUES (?1) ON CONFLICT(xite) DO NOTHING",
                    [xite],
                )?;
            } else {
                conn.execute("DELETE FROM source_required WHERE xite=?1", [xite])?;
            }
            Ok(())
        })
    }

    /// Replace the last result for one program and evict the oldest results
    /// above the per-xite limit. A mismatch also replaces a previous match.
    pub fn record_source_check(
        &self,
        xite: &str,
        program: &str,
        fingerprint: &str,
        matched: bool,
    ) -> Result<()> {
        identifier(xite)?;
        identifier(program)?;
        sha256_hex(fingerprint)?;
        transaction(&self.path, |conn| {
            // A new row id moves a rechecked program to the front without
            // relying on wall time or a timestamp tie-breaker.
            conn.execute(
                "INSERT OR REPLACE INTO source_checks (xite,program,fingerprint,matched) \
                 VALUES (?1,?2,?3,?4)",
                params![xite, program, fingerprint, matched],
            )?;
            conn.execute(
                "DELETE FROM source_checks WHERE id IN \
                 (SELECT id FROM source_checks WHERE xite=?1 ORDER BY id DESC LIMIT -1 OFFSET ?2)",
                params![xite, MAX_SOURCE_CHECKS],
            )?;
            Ok(())
        })
    }
}
