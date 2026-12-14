// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

mod failure;
mod rows;
mod schema;

use std::collections::BTreeMap;
use std::fs;
use std::hash::{BuildHasher as _, Hasher as _, RandomState};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, TryLockError};
use std::thread;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use voidport_meta::{
    FileFingerprint, LiveStatus, MetadataCapabilities, MetadataError, MetadataStore,
    MetadataTarget, ObjectId, StoredMetadata, XattrSetMode, validate_xattr_name,
};
use voidport_session::backoff::Pauses;

use crate::failure::failed;
use crate::rows::StoredObject;

const WRITER_FLAGS: OpenFlags = OpenFlags::SQLITE_OPEN_READ_WRITE
    .union(OpenFlags::SQLITE_OPEN_CREATE)
    .union(OpenFlags::SQLITE_OPEN_NO_MUTEX);

const READER_FLAGS: OpenFlags =
    OpenFlags::SQLITE_OPEN_READ_ONLY.union(OpenFlags::SQLITE_OPEN_NO_MUTEX);

#[derive(Debug)]
pub struct SqliteMetadataStore {
    path: PathBuf,
    writer: Mutex<Connection>,
    readers: Mutex<Vec<Connection>>,
}

struct ReaderLease<'a> {
    store: &'a SqliteMetadataStore,
    connection: Option<Connection>,
}

impl Drop for ReaderLease<'_> {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            self.store
                .readers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(connection);
        }
    }
}

enum Lookup<T> {
    Absent,
    Matching(T),
    Stale(FileFingerprint),
}

enum RekeyProbe {
    AbsentOrStale,
    SameFingerprint(StoredMetadata),
    ChangedFingerprint,
}

fn configure_busy_handler(connection: &mut Connection) -> Result<(), MetadataError> {
    let mut pauses = Pauses::seeded(RandomState::new().build_hasher().finish());
    connection
        .busy_timeout(Duration::ZERO)
        .map_err(failed("clear busy timeout"))?;
    connection
        .busy_handler(Some(move |prior_attempts| {
            if prior_attempts == 0 {
                pauses.restart();
            }
            thread::sleep(pauses.draw().pause.duration());
            true
        }))
        .map_err(failed("install busy handler"))
}

fn open_reader(path: &Path) -> Result<Connection, MetadataError> {
    let mut connection =
        Connection::open_with_flags(path, READER_FLAGS).map_err(failed("open metadata reader"))?;
    configure_busy_handler(&mut connection)?;
    Ok(connection)
}

impl SqliteMetadataStore {
    pub fn open(path: &Path) -> Result<Self, MetadataError> {
        if path.as_os_str().is_empty() {
            return Err(MetadataError::InvalidPath {
                detail: "database path is empty",
            });
        }
        schema::check_sqlite_version()?;
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|source| MetadataError::Io {
                operation: "create metadata database directory",
                source,
            })?;
        }
        let mut connection = Connection::open_with_flags(path, WRITER_FLAGS)
            .map_err(failed("open metadata database"))?;
        configure_busy_handler(&mut connection)?;
        let journal_mode = connection
            .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get::<_, String>(0))
            .map_err(failed("enable write-ahead logging"))?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(MetadataError::Unsupported);
        }
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(failed("set synchronous mode"))?;
        connection
            .pragma_update(None, "foreign_keys", true)
            .map_err(failed("enable foreign keys"))?;
        let enforces_foreign_keys = connection
            .pragma_query_value(None, "foreign_keys", |row| row.get::<_, bool>(0))
            .map_err(failed("verify foreign keys"))?;
        if !enforces_foreign_keys {
            return Err(MetadataError::Unsupported);
        }
        schema::prepare_schema(&mut connection)?;
        Ok(Self {
            path: path.to_path_buf(),
            writer: Mutex::new(connection),
            readers: Mutex::new(Vec::new()),
        })
    }

    fn with_writer<T>(
        &self,
        op: impl FnOnce(&mut Connection) -> Result<T, MetadataError>,
    ) -> Result<T, MetadataError> {
        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        op(&mut guard)
    }

    fn with_reader<T>(
        &self,
        op: impl FnOnce(&mut Connection) -> Result<T, MetadataError>,
    ) -> Result<T, MetadataError> {
        let connection = {
            let mut pool = self.readers.lock().unwrap_or_else(PoisonError::into_inner);
            pool.pop()
        };
        let connection = match connection {
            Some(existing) => existing,
            None => open_reader(&self.path)?,
        };
        let mut lease = ReaderLease {
            store: self,
            connection: None,
        };
        let conn = lease.connection.insert(connection);
        op(conn)
    }

    fn try_purge_stale(&self, id: ObjectId, stale: FileFingerprint) -> Result<(), MetadataError> {
        let mut connection = match self.writer.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return Ok(()),
        };
        match purge_stale(&mut connection, id, stale) {
            Ok(()) | Err(MetadataError::ReadOnly | MetadataError::PermissionDenied) => Ok(()),
            Err(err) => Err(err),
        }
    }
}

fn begin(
    connection: &mut Connection,
    behavior: TransactionBehavior,
) -> Result<Transaction<'_>, MetadataError> {
    connection
        .transaction_with_behavior(behavior)
        .map_err(failed("begin metadata transaction"))
}

fn commit(transaction: Transaction<'_>) -> Result<(), MetadataError> {
    transaction
        .commit()
        .map_err(failed("commit metadata transaction"))
}

fn purge_stale(
    connection: &mut Connection,
    id: ObjectId,
    stale: FileFingerprint,
) -> Result<(), MetadataError> {
    let removing = begin(connection, TransactionBehavior::Immediate)?;
    rows::delete_object_written_for(&removing, id, stale).map(|_| ())?;
    commit(removing)
}

fn lookup_object(
    connection: &Connection,
    target: &MetadataTarget<'_>,
) -> Result<Lookup<StoredObject>, MetadataError> {
    let Some(stored) = rows::read_object(connection, target.id)? else {
        return Ok(Lookup::Absent);
    };
    if target.fingerprint.matches(&stored.fingerprint) {
        Ok(Lookup::Matching(stored))
    } else {
        Ok(Lookup::Stale(stored.fingerprint))
    }
}

impl MetadataStore for SqliteMetadataStore {
    fn capabilities(&self) -> MetadataCapabilities {
        MetadataCapabilities::WRITES
            | MetadataCapabilities::PRIVILEGED_BITS
            | MetadataCapabilities::VIRTUAL_MODE
            | MetadataCapabilities::VIRTUAL_OWNER
            | MetadataCapabilities::XATTRS
            | MetadataCapabilities::NON_REGULAR_FILES
    }

    fn get(&self, target: &MetadataTarget<'_>) -> Result<Option<StoredMetadata>, MetadataError> {
        let found = self.with_reader(|connection| {
            let reading = begin(connection, TransactionBehavior::Deferred)?;
            let found = match lookup_object(&reading, target)? {
                Lookup::Absent => Lookup::Absent,
                Lookup::Stale(stale) => Lookup::Stale(stale),
                Lookup::Matching(stored) => {
                    let xattrs = rows::read_xattrs(&reading, target.id)?;
                    Lookup::Matching(StoredMetadata {
                        privileged_bits: stored.privileged_bits,
                        virtual_mode: stored.virtual_mode,
                        virtual_owner: stored.virtual_owner,
                        xattrs,
                    })
                }
            };
            commit(reading)?;
            Ok(found)
        })?;
        match found {
            Lookup::Absent => Ok(None),
            Lookup::Matching(metadata) => Ok(Some(metadata)),
            Lookup::Stale(stale) => {
                self.try_purge_stale(target.id, stale)?;
                Ok(None)
            }
        }
    }

    fn put(
        &self,
        target: &MetadataTarget<'_>,
        metadata: &StoredMetadata,
    ) -> Result<(), MetadataError> {
        metadata.validate()?;
        self.with_writer(|connection| {
            let transaction = begin(connection, TransactionBehavior::Immediate)?;
            if metadata.is_empty() {
                rows::delete_object(&transaction, target.id)?;
            } else {
                let before_xattrs = match lookup_object(&transaction, target)? {
                    Lookup::Absent => BTreeMap::new(),
                    Lookup::Stale(_) => {
                        rows::delete_object(&transaction, target.id)?;
                        BTreeMap::new()
                    }
                    Lookup::Matching(_) => rows::read_xattrs(&transaction, target.id)?,
                };
                rows::upsert_object(&transaction, target.id, target.fingerprint, metadata)?;
                rows::sync_xattrs(&transaction, target.id, &before_xattrs, &metadata.xattrs)?;
            }
            commit(transaction)
        })
    }

    fn remove(&self, target: &MetadataTarget<'_>) -> Result<(), MetadataError> {
        let present = self.with_reader(|connection| {
            let reading = begin(connection, TransactionBehavior::Deferred)?;
            let present = rows::has_object(&reading, target.id)?;
            commit(reading)?;
            Ok(present)
        })?;
        if !present {
            return Ok(());
        }
        self.with_writer(|connection| {
            let transaction = begin(connection, TransactionBehavior::Immediate)?;
            rows::delete_object(&transaction, target.id)?;
            commit(transaction)
        })
    }

    fn update(
        &self,
        target: &MetadataTarget<'_>,
        apply: &mut dyn FnMut(
            Option<StoredMetadata>,
        ) -> Result<Option<StoredMetadata>, MetadataError>,
    ) -> Result<Option<StoredMetadata>, MetadataError> {
        self.with_writer(|connection| {
            let transaction = begin(connection, TransactionBehavior::Immediate)?;
            let (current, before_xattrs, had_row) = match lookup_object(&transaction, target)? {
                Lookup::Absent => (None, BTreeMap::new(), false),
                Lookup::Stale(_) => {
                    rows::delete_object(&transaction, target.id)?;
                    (None, BTreeMap::new(), false)
                }
                Lookup::Matching(stored) => {
                    let xattrs = rows::read_xattrs(&transaction, target.id)?;
                    let meta = StoredMetadata {
                        privileged_bits: stored.privileged_bits,
                        virtual_mode: stored.virtual_mode,
                        virtual_owner: stored.virtual_owner,
                        xattrs: xattrs.clone(),
                    };
                    (Some(meta), xattrs, true)
                }
            };
            let result = match apply(current)? {
                Some(meta) if !meta.is_empty() => {
                    meta.validate()?;
                    rows::upsert_object(&transaction, target.id, target.fingerprint, &meta)?;
                    rows::sync_xattrs(&transaction, target.id, &before_xattrs, &meta.xattrs)?;
                    Some(meta)
                }
                Some(_) | None => {
                    if had_row {
                        rows::delete_object(&transaction, target.id)?;
                    }
                    None
                }
            };
            commit(transaction)?;
            Ok(result)
        })
    }

    fn rekey(
        &self,
        target: &MetadataTarget<'_>,
        previous_fingerprint: FileFingerprint,
        apply: &mut dyn FnMut(StoredMetadata) -> Option<StoredMetadata>,
    ) -> Result<Option<StoredMetadata>, MetadataError> {
        let probe = self.with_reader(|connection| {
            let reading = begin(connection, TransactionBehavior::Deferred)?;
            let outcome = match rows::read_object(&reading, target.id)? {
                None => RekeyProbe::AbsentOrStale,
                Some(stored) => match stored
                    .fingerprint
                    .rekey_target(&previous_fingerprint, &target.fingerprint)
                {
                    None => RekeyProbe::AbsentOrStale,
                    Some(next_fingerprint) if next_fingerprint == stored.fingerprint => {
                        let xattrs = rows::read_xattrs(&reading, target.id)?;
                        RekeyProbe::SameFingerprint(StoredMetadata {
                            privileged_bits: stored.privileged_bits,
                            virtual_mode: stored.virtual_mode,
                            virtual_owner: stored.virtual_owner,
                            xattrs,
                        })
                    }
                    Some(_) => RekeyProbe::ChangedFingerprint,
                },
            };
            commit(reading)?;
            Ok(outcome)
        })?;
        match probe {
            RekeyProbe::AbsentOrStale => return Ok(None),
            RekeyProbe::SameFingerprint(original) => {
                if let Some(updated) = apply(original.clone())
                    && !updated.is_empty()
                    && updated == original
                {
                    return Ok(Some(updated));
                }
            }
            RekeyProbe::ChangedFingerprint => {}
        }
        self.with_writer(|connection| {
            let transaction = begin(connection, TransactionBehavior::Immediate)?;
            let Some(stored) = rows::read_object(&transaction, target.id)? else {
                commit(transaction)?;
                return Ok(None);
            };
            let Some(next_fingerprint) = stored
                .fingerprint
                .rekey_target(&previous_fingerprint, &target.fingerprint)
            else {
                commit(transaction)?;
                return Ok(None);
            };
            let before_xattrs = rows::read_xattrs(&transaction, target.id)?;
            let original = StoredMetadata {
                privileged_bits: stored.privileged_bits,
                virtual_mode: stored.virtual_mode,
                virtual_owner: stored.virtual_owner,
                xattrs: before_xattrs.clone(),
            };
            let result = match apply(original.clone()) {
                Some(meta) if !meta.is_empty() => {
                    if next_fingerprint != stored.fingerprint || meta != original {
                        meta.validate()?;
                        rows::upsert_object(&transaction, target.id, next_fingerprint, &meta)?;
                        rows::sync_xattrs(&transaction, target.id, &before_xattrs, &meta.xattrs)?;
                    }
                    Some(meta)
                }
                Some(_) | None => {
                    rows::delete_object(&transaction, target.id)?;
                    None
                }
            };
            commit(transaction)?;
            Ok(result)
        })
    }

    fn get_xattr(
        &self,
        target: &MetadataTarget<'_>,
        name: &[u8],
    ) -> Result<Option<Vec<u8>>, MetadataError> {
        if validate_xattr_name(name).is_err() {
            return Ok(None);
        }
        let found = self.with_reader(|connection| {
            let reading = begin(connection, TransactionBehavior::Deferred)?;
            let found = match lookup_object(&reading, target)? {
                Lookup::Absent => Lookup::Absent,
                Lookup::Stale(stale) => Lookup::Stale(stale),
                Lookup::Matching(_) => {
                    Lookup::Matching(rows::read_xattr(&reading, target.id, name)?)
                }
            };
            commit(reading)?;
            Ok(found)
        })?;
        match found {
            Lookup::Absent => Ok(None),
            Lookup::Matching(value) => Ok(value),
            Lookup::Stale(stale) => {
                self.try_purge_stale(target.id, stale)?;
                Ok(None)
            }
        }
    }

    fn set_xattr_with_mode(
        &self,
        target: &MetadataTarget<'_>,
        name: &[u8],
        value: &[u8],
        mode: XattrSetMode,
    ) -> Result<(), MetadataError> {
        validate_xattr_name(name)?;
        self.with_writer(|connection| {
            let transaction = begin(connection, TransactionBehavior::Immediate)?;
            let has_matching = match lookup_object(&transaction, target)? {
                Lookup::Absent => false,
                Lookup::Stale(_) => {
                    rows::delete_object(&transaction, target.id)?;
                    false
                }
                Lookup::Matching(_) => true,
            };
            match mode {
                XattrSetMode::Upsert => {}
                XattrSetMode::Create => {
                    if has_matching && rows::read_xattr(&transaction, target.id, name)?.is_some() {
                        return Err(MetadataError::AlreadyExists);
                    }
                }
                XattrSetMode::Replace => {
                    if !has_matching || rows::read_xattr(&transaction, target.id, name)?.is_none() {
                        return Err(MetadataError::NotFound);
                    }
                }
                XattrSetMode::CreateAndReplace => {
                    return if has_matching
                        && rows::read_xattr(&transaction, target.id, name)?.is_some()
                    {
                        Err(MetadataError::AlreadyExists)
                    } else {
                        Err(MetadataError::NotFound)
                    };
                }
            }
            if !has_matching {
                rows::upsert_object(
                    &transaction,
                    target.id,
                    target.fingerprint,
                    &StoredMetadata::default(),
                )?;
            }
            rows::upsert_xattr(&transaction, target.id, name, value)?;
            commit(transaction)
        })
    }

    fn remove_xattr(
        &self,
        target: &MetadataTarget<'_>,
        name: &[u8],
    ) -> Result<bool, MetadataError> {
        if validate_xattr_name(name).is_err() {
            return Ok(false);
        }
        self.with_writer(|connection| {
            let transaction = begin(connection, TransactionBehavior::Immediate)?;
            let removed = match lookup_object(&transaction, target)? {
                Lookup::Absent => false,
                Lookup::Stale(_) => {
                    rows::delete_object(&transaction, target.id)?;
                    false
                }
                Lookup::Matching(stored) => {
                    let deleted = rows::delete_xattr(&transaction, target.id, name)?;
                    if deleted
                        && stored.is_base_empty()
                        && !rows::has_any_xattrs(&transaction, target.id)?
                    {
                        rows::delete_object(&transaction, target.id)?;
                    }
                    deleted
                }
            };
            commit(transaction)?;
            Ok(removed)
        })
    }

    fn list_xattrs(&self, target: &MetadataTarget<'_>) -> Result<Vec<Vec<u8>>, MetadataError> {
        let found = self.with_reader(|connection| {
            let reading = begin(connection, TransactionBehavior::Deferred)?;
            let found = match lookup_object(&reading, target)? {
                Lookup::Absent => Lookup::Absent,
                Lookup::Stale(stale) => Lookup::Stale(stale),
                Lookup::Matching(_) => {
                    Lookup::Matching(rows::list_xattr_names(&reading, target.id)?)
                }
            };
            commit(reading)?;
            Ok(found)
        })?;
        match found {
            Lookup::Absent => Ok(Vec::new()),
            Lookup::Matching(names) => Ok(names),
            Lookup::Stale(stale) => {
                self.try_purge_stale(target.id, stale)?;
                Ok(Vec::new())
            }
        }
    }

    fn scrub_orphans(
        &self,
        check_live: &dyn Fn(ObjectId, &FileFingerprint) -> LiveStatus,
    ) -> Result<u64, MetadataError> {
        let mut dead = Vec::new();
        self.with_reader(|connection| {
            let reading = begin(connection, TransactionBehavior::Deferred)?;
            rows::scan_object_fingerprints(&reading, |id, fingerprint| {
                if matches!(check_live(id, &fingerprint), LiveStatus::Missing) {
                    dead.push((id, fingerprint));
                }
            })?;
            commit(reading)
        })?;
        if dead.is_empty() {
            return Ok(0);
        }
        self.with_writer(|connection| {
            let transaction = begin(connection, TransactionBehavior::Immediate)?;
            let mut removed = 0u64;
            for (id, fingerprint) in dead {
                if rows::delete_object_written_for(&transaction, id, fingerprint)? {
                    removed += 1;
                }
            }
            commit(transaction)?;
            Ok(removed)
        })
    }
}

#[cfg(test)]
mod tests;
