//! Register small local files in bounded groups during a verified manifest walk.
//! No write transaction spans filesystem IO. Only a complete, synced append can
//! become visible in the index, and a warm scan still verifies both copies.

use super::{
    db_err, dec, enc, ns_to_u8, sync_directory_entry, Loc, Ns, ObjId, ObjRecord, SlabMeta, Store,
    OBJECTS, SLABS,
};
use crate::{bundle, verified};
use redb::{ReadableDatabase, ReadableTable};
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::{self, Write},
};

const MAX_FILES: usize = 256;
const MAX_BYTES: usize = 2 * 1024 * 1024;

/// A bounded group of small verified files for one manifest. Call
/// [`Self::finish`] to register the final group.
#[must_use]
pub struct SmallManifestBatch<'a> {
    store: &'a Store,
    now: u64,
    files: BTreeMap<ObjId, Vec<u8>>,
    size: usize,
}

impl SmallManifestBatch<'_> {
    /// Returns false for a local file that does not match its signed ID.
    /// Verify before deduplication so even a duplicate path must match.
    pub fn add(&mut self, id: ObjId, bytes: Vec<u8>) -> io::Result<bool> {
        if !bundle::is_bundleable(bytes.len() as u64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a small file",
            ));
        }
        if !verified::verify_whole(&bytes, id) {
            return Ok(false);
        }
        if self.files.contains_key(&id) {
            return Ok(true);
        }
        if self.files.len() == MAX_FILES || self.size + bytes.len() > MAX_BYTES {
            self.flush()?;
        }
        self.size += bytes.len();
        self.files.insert(id, bytes);
        Ok(true)
    }

    pub fn finish(mut self) -> io::Result<()> {
        self.flush()
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.files.is_empty() {
            return Ok(());
        }
        // Consume the group before any I/O. If a commit fails with an
        // uncertain outcome, finishing other pending claims must never
        // implicitly retry this group.
        let files = std::mem::take(&mut self.files);
        self.size = 0;
        // An eviction may start as soon as a row is visible. Keep each
        // object until its durable manifest claim has landed.
        let _holds: Vec<_> = files
            .keys()
            .map(|id| self.store.hold_eviction(*id))
            .collect();
        let other = self.store.register_slab_files(&files, self.now)?;
        // Sparse and external records have their own writer barriers and
        // cleanup. Reuse the single-object path outside the group locks.
        for id in other {
            self.store
                .insert_bytes(id, Ns::Plain, &files[&id], self.now)?;
            self.store.claim_manifest(id)?;
        }
        Ok(())
    }
}

impl Store {
    /// Small plain files in one signed manifest, bounded by count and bytes.
    pub fn small_manifest_batch(&self, now: u64) -> SmallManifestBatch<'_> {
        SmallManifestBatch {
            store: self,
            now,
            files: BTreeMap::new(),
            size: 0,
        }
    }

    fn register_slab_files(
        &self,
        files: &BTreeMap<ObjId, Vec<u8>>,
        now: u64,
    ) -> io::Result<Vec<ObjId>> {
        let _externs = self.extern_mutation_gate.read().expect("extern mutation");
        // Always lock distinct IDs in ascending order, including when two
        // manifests declare the same files in opposite path order.
        let locks: Vec<_> = {
            // Prune weak entries once per group rather than scanning the
            // entire lock table for each new key in a large import.
            let mut registry = self
                .object_mutation_locks
                .lock()
                .expect("object mutation locks");
            registry.retain(|_, lock| lock.strong_count() > 0);
            files
                .keys()
                .map(|id| Self::mutation_lock_for(&mut registry, *id))
                .collect()
        };
        let _objects: Vec<_> = locks
            .iter()
            .map(|lock| lock.lock().expect("object mutation"))
            .collect();
        let mut append = Vec::new();
        let mut claim = Vec::new();
        let mut other = Vec::new();
        {
            let read = self.db.begin_read().map_err(db_err)?;
            let table = read.open_table(OBJECTS).map_err(db_err)?;
            for (&id, bytes) in files {
                let previous = table
                    .get(id.0.as_slice())
                    .map_err(db_err)?
                    .map(|row| dec::<ObjRecord>(row.value()))
                    .transpose()?;
                if let Some(record) = previous {
                    let Loc::Slab { slab, off } = record.loc else {
                        other.push(id);
                        continue;
                    };
                    // A manifest pin excludes eviction. Rechecking it at boot
                    // is not user access and must not cause one LRU write per file.
                    if record.size == bytes.len() as u64 && self.slab_matches(slab, off, bytes)? {
                        claim.push(id);
                        continue;
                    }
                }
                append.push((id, bytes.as_slice()));
                claim.push(id);
            }
        }
        if !append.is_empty() {
            self.append_verified(&append, Ns::Plain, now)?;
        }
        self.claim_manifests(&claim)?;
        Ok(other)
    }

    fn slab_matches(&self, slab: u32, off: u64, verified: &[u8]) -> io::Result<bool> {
        match self.read_slab(slab, off, verified.len() as u64) {
            Ok(stored) => Ok(stored == verified),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::InvalidData
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// Append a nonempty set of distinct objects. Callers verified the
    /// inputs and hold every affected object lock through cleanup.
    pub(super) fn append_verified(
        &self,
        files: &[(ObjId, &[u8])],
        ns: Ns,
        now: u64,
    ) -> io::Result<()> {
        let mut open = self.open_slab.lock().expect("slab lock");
        let (slab, off) = (open.0, open.1);
        let total = files
            .iter()
            .map(|(_, bytes)| bytes.len() as u64)
            .sum::<u64>();
        let new_len = off
            .checked_add(total)
            .ok_or_else(|| io::Error::other("slab size overflow"))?;

        let f = self.write_slab_files(slab, off, files)?;
        let txn = self.index_slab_files(slab, off..new_len, files, ns, now)?;
        let next_open = if new_len >= self.cfg.slab_seal_bytes {
            (slab + 1, 0)
        } else {
            (slab, new_len)
        };
        if let Err(commit_error) = txn.commit().map_err(db_err) {
            // The rows commit atomically. The first row witnesses the
            // outcome for the entire append, even if durability is unknown.
            let (id, first) = files[0];
            match self.get_record(id) {
                Ok(Some(record))
                    if record.loc == (Loc::Slab { slab, off })
                        && record.size == first.len() as u64 =>
                {
                    // The new row is visible, but the failed commit did not
                    // prove it durable. Keep every prior backing intact and
                    // return the original error. A later idempotent insert can
                    // verify this row and finish cleanup.
                    *open = next_open;
                }
                Ok(_) => {
                    // A successful status read proves this process still sees
                    // the prior row. Roll back only the unindexed append.
                    if f.set_len(off).and_then(|()| f.sync_data()).is_err() {
                        let recovery = self.book_dead_slab_append(slab, new_len, total);
                        *open = next_open;
                        if let Err(recovery_error) = recovery {
                            return Err(io::Error::other(format!(
                                "{commit_error}; could not record failed slab append: {recovery_error}"
                            )));
                        }
                    }
                }
                Err(_) => {
                    // The outcome is unknown. Never truncate bytes that a
                    // durable row may name. Stop appending to this slab for
                    // this process. Startup will reconcile its physical tail
                    // against the committed metadata.
                    *open = (slab.saturating_add(1), 0);
                }
            }
            return Err(commit_error);
        }
        *open = next_open;

        Ok(())
    }

    fn write_slab_files(
        &self,
        slab: u32,
        off: u64,
        files: &[(ObjId, &[u8])],
    ) -> io::Result<std::fs::File> {
        let slab_path = self.slab_path(slab);
        let slab_existed = slab_path.exists();
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&slab_path)?;
        if f.metadata()?.len() != off {
            // A runtime-discovered torn slab can be physically shorter than
            // its committed tracked length. Restore the append position
            // before recording this verified repair at `off`.
            f.set_len(off)?;
            f.sync_data()?;
        }
        let written = files.iter().try_for_each(|(_, bytes)| f.write_all(bytes));
        if let Err(e) = written.and_then(|()| f.sync_data()) {
            // Torn append (e.g. disk full): shrink the slab back to the
            // pre-write offset so the next insert is not mis-addressed.
            let _ = f.set_len(off);
            let _ = f.sync_data();
            return Err(e);
        }
        if !slab_existed {
            sync_directory_entry(self.root.join("slabs").as_path())?;
        }

        Ok(f)
    }

    fn index_slab_files(
        &self,
        slab: u32,
        range: std::ops::Range<u64>,
        files: &[(ObjId, &[u8])],
        ns: Ns,
        now: u64,
    ) -> io::Result<redb::WriteTransaction> {
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut objects = txn.open_table(OBJECTS).map_err(db_err)?;
            let mut slabs = txn.open_table(SLABS).map_err(db_err)?;
            let mut m: SlabMeta = slabs
                .get(slab)
                .map_err(db_err)?
                .map(|g| dec(g.value()))
                .transpose()?
                .unwrap_or_default();
            m.len = range.end;

            let mut off = range.start;
            for &(id, bytes) in files {
                let previous = objects
                    .get(id.0.as_slice())
                    .map_err(db_err)?
                    .map(|guard| dec::<ObjRecord>(guard.value()))
                    .transpose()?;
                let rec = ObjRecord {
                    size: bytes.len() as u64,
                    ns: ns_to_u8(ns),
                    loc: Loc::Slab { slab, off },
                    present: Vec::new(),
                    refcount: previous.as_ref().map(|record| record.refcount).unwrap_or(0),
                    last_access: previous
                        .as_ref()
                        .map(|record| record.last_access.max(now))
                        .unwrap_or(now),
                };
                objects
                    .insert(id.0.as_slice(), enc(&rec).as_slice())
                    .map_err(db_err)?;
                match previous {
                    Some(ObjRecord {
                        loc: Loc::Extern, ..
                    }) => {
                        Self::put_extern_in(&txn, id, None)?;
                    }
                    Some(ObjRecord {
                        loc: Loc::Slab { slab: old, .. },
                        size,
                        ..
                    }) => {
                        if old == slab {
                            m.dead = m.dead.saturating_add(size);
                        } else {
                            Self::mark_dead(&mut slabs, old, size)?;
                        }
                    }
                    _ => {}
                }
                off += bytes.len() as u64;
            }
            if m.len >= self.cfg.slab_seal_bytes {
                m.sealed = true;
                slabs
                    .insert(slab + 1, enc(&SlabMeta::default()).as_slice())
                    .map_err(db_err)?;
            }
            slabs.insert(slab, enc(&m).as_slice()).map_err(db_err)?;
        }
        Ok(txn)
    }

    fn mark_dead(
        slabs: &mut redb::Table<'_, u32, &'static [u8]>,
        slab: u32,
        size: u64,
    ) -> io::Result<()> {
        let mut meta: SlabMeta = slabs
            .get(slab)
            .map_err(db_err)?
            .map(|row| dec(row.value()))
            .transpose()?
            .unwrap_or_default();
        meta.dead = meta.dead.saturating_add(size);
        slabs.insert(slab, enc(&meta).as_slice()).map_err(db_err)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
