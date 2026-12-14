// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

mod codec;
mod sys;

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::ffi::CStr;
use std::sync::{Arc, Mutex, PoisonError};

use voidport_meta::{
    FileFingerprint, FileKind, LEGACY_MODE_XATTR_NAME, LiveStatus, MetadataCapabilities,
    MetadataError, MetadataStore, MetadataTarget, ObjectId, StoredMetadata, XattrIo,
    decode_legacy_mode,
};

use crate::codec::StoredRecord;

pub use crate::sys::FdXattrIo;

pub const META_XATTR_NAME: &CStr = c"user.voidport.meta";

#[derive(Debug, Default)]
pub struct XattrMetadataStore {
    locks: Mutex<HashMap<ObjectId, Arc<Mutex<()>>>>,
}

struct ObjectLockCleanup<'a> {
    locks: &'a Mutex<HashMap<ObjectId, Arc<Mutex<()>>>>,
    id: ObjectId,
}

impl Drop for ObjectLockCleanup<'_> {
    fn drop(&mut self) {
        let mut table = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
        if let Entry::Occupied(slot) = table.entry(self.id)
            && Arc::strong_count(slot.get()) == 1
        {
            drop(slot.remove());
        }
    }
}

enum ReadOutcome {
    Absent,
    Matching(StoredMetadata),
    Stale(FileFingerprint),
}

impl XattrMetadataStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn with_object_lock<T>(&self, id: ObjectId, op: impl FnOnce() -> T) -> T {
        let cleanup = ObjectLockCleanup {
            locks: &self.locks,
            id,
        };
        let entry = {
            let mut table = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(table.entry(id).or_insert_with(|| Arc::new(Mutex::new(()))))
        };
        let guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
        let result = op();
        drop(guard);
        drop(entry);
        drop(cleanup);
        result
    }

    fn cleanup_stale_xattr(
        &self,
        io: &dyn XattrIo,
        target: &MetadataTarget<'_>,
        stale: FileFingerprint,
    ) -> Result<(), MetadataError> {
        self.with_object_lock(target.id, || {
            let Some(raw) = read_optional_xattr(io, target.fingerprint.kind(), META_XATTR_NAME)?
            else {
                return Ok(());
            };
            let StoredRecord { fingerprint, .. } = codec::decode(&raw)?;
            if fingerprint == stale && !target.fingerprint.matches(&fingerprint) {
                remove_stale_xattr(io)?;
            }
            Ok(())
        })
    }
}

fn read_optional_xattr(
    io: &dyn XattrIo,
    kind: FileKind,
    name: &CStr,
) -> Result<Option<Vec<u8>>, MetadataError> {
    match io.get_xattr(name) {
        Ok(value) => Ok(value),
        Err(MetadataError::Unsupported) => Ok(None),
        Err(MetadataError::PermissionDenied) if !kind.is_regular_or_dir() => Ok(None),
        Err(err) => Err(err),
    }
}

fn remove_optional_xattr(
    io: &dyn XattrIo,
    kind: FileKind,
    name: &CStr,
) -> Result<(), MetadataError> {
    match io.remove_xattr(name) {
        Ok(()) | Err(MetadataError::Unsupported) => Ok(()),
        Err(MetadataError::PermissionDenied) if !kind.is_regular_or_dir() => Ok(()),
        Err(err) => Err(err),
    }
}

fn remove_stale_xattr(io: &dyn XattrIo) -> Result<(), MetadataError> {
    match io.remove_xattr(META_XATTR_NAME) {
        Ok(())
        | Err(
            MetadataError::ReadOnly | MetadataError::PermissionDenied | MetadataError::Unsupported,
        ) => Ok(()),
        Err(err) => Err(err),
    }
}

fn remove_with_io(io: &dyn XattrIo, kind: FileKind) -> Result<(), MetadataError> {
    remove_optional_xattr(io, kind, META_XATTR_NAME)?;
    remove_optional_xattr(io, kind, LEGACY_MODE_XATTR_NAME)
}

fn read_record(
    io: &dyn XattrIo,
    fingerprint: FileFingerprint,
) -> Result<ReadOutcome, MetadataError> {
    if let Some(raw) = read_optional_xattr(io, fingerprint.kind(), META_XATTR_NAME)? {
        let StoredRecord {
            fingerprint: stored_fingerprint,
            metadata,
        } = codec::decode(&raw)?;
        if fingerprint.matches(&stored_fingerprint) {
            return Ok(ReadOutcome::Matching(metadata));
        }
        return Ok(ReadOutcome::Stale(stored_fingerprint));
    }
    if let Some(raw) = read_optional_xattr(io, fingerprint.kind(), LEGACY_MODE_XATTR_NAME)? {
        return Ok(match decode_legacy_mode(&raw) {
            Some(mode) => ReadOutcome::Matching(StoredMetadata {
                virtual_mode: Some(mode),
                ..StoredMetadata::default()
            }),
            None => ReadOutcome::Absent,
        });
    }
    Ok(ReadOutcome::Absent)
}

fn write_record(
    io: &dyn XattrIo,
    fingerprint: FileFingerprint,
    metadata: &StoredMetadata,
) -> Result<(), MetadataError> {
    if metadata.is_empty() {
        return remove_with_io(io, fingerprint.kind());
    }
    let encoded = codec::encode(&StoredRecord {
        fingerprint,
        metadata: metadata.clone(),
    })?;
    io.set_xattr(META_XATTR_NAME, &encoded)?;
    io.remove_xattr(LEGACY_MODE_XATTR_NAME)
}

impl MetadataStore for XattrMetadataStore {
    fn capabilities(&self) -> MetadataCapabilities {
        MetadataCapabilities::WRITES
            | MetadataCapabilities::PRIVILEGED_BITS
            | MetadataCapabilities::VIRTUAL_MODE
            | MetadataCapabilities::VIRTUAL_OWNER
            | MetadataCapabilities::XATTRS
    }

    fn get(&self, target: &MetadataTarget<'_>) -> Result<Option<StoredMetadata>, MetadataError> {
        let io = target.xattr_io.ok_or(MetadataError::Unsupported)?;
        match read_record(io, target.fingerprint)? {
            ReadOutcome::Absent => Ok(None),
            ReadOutcome::Matching(metadata) => Ok(Some(metadata)),
            ReadOutcome::Stale(stale) => {
                self.cleanup_stale_xattr(io, target, stale)?;
                Ok(None)
            }
        }
    }

    fn put(
        &self,
        target: &MetadataTarget<'_>,
        metadata: &StoredMetadata,
    ) -> Result<(), MetadataError> {
        let io = target.xattr_io.ok_or(MetadataError::Unsupported)?;
        metadata.validate()?;
        self.with_object_lock(target.id, || write_record(io, target.fingerprint, metadata))
    }

    fn remove(&self, target: &MetadataTarget<'_>) -> Result<(), MetadataError> {
        let io = target.xattr_io.ok_or(MetadataError::Unsupported)?;
        self.with_object_lock(target.id, || remove_with_io(io, target.fingerprint.kind()))
    }

    fn update(
        &self,
        target: &MetadataTarget<'_>,
        apply: &mut dyn FnMut(
            Option<StoredMetadata>,
        ) -> Result<Option<StoredMetadata>, MetadataError>,
    ) -> Result<Option<StoredMetadata>, MetadataError> {
        let io = target.xattr_io.ok_or(MetadataError::Unsupported)?;
        self.with_object_lock(target.id, || {
            let (current, had_matching, had_stale) = match read_record(io, target.fingerprint)? {
                ReadOutcome::Absent => (None, false, false),
                ReadOutcome::Matching(meta) => (Some(meta), true, false),
                ReadOutcome::Stale(_) => (None, false, true),
            };
            match apply(current)? {
                Some(meta) if !meta.is_empty() => {
                    meta.validate()?;
                    write_record(io, target.fingerprint, &meta)?;
                    Ok(Some(meta))
                }
                Some(_) | None => {
                    if had_matching {
                        remove_with_io(io, target.fingerprint.kind())?;
                    } else if had_stale {
                        remove_stale_xattr(io)?;
                    }
                    Ok(None)
                }
            }
        })
    }

    fn rekey(
        &self,
        target: &MetadataTarget<'_>,
        previous_fingerprint: FileFingerprint,
        apply: &mut dyn FnMut(StoredMetadata) -> Option<StoredMetadata>,
    ) -> Result<Option<StoredMetadata>, MetadataError> {
        let io = target.xattr_io.ok_or(MetadataError::Unsupported)?;
        self.with_object_lock(target.id, || {
            let (stored_fingerprint, next_fingerprint, original) = if let Some(raw) =
                read_optional_xattr(io, target.fingerprint.kind(), META_XATTR_NAME)?
            {
                let StoredRecord {
                    fingerprint: stored_fp,
                    metadata,
                } = codec::decode(&raw)?;
                let Some(next_fp) =
                    stored_fp.rekey_target(&previous_fingerprint, &target.fingerprint)
                else {
                    return Ok(None);
                };
                (Some(stored_fp), next_fp, metadata)
            } else if let Some(raw) =
                read_optional_xattr(io, target.fingerprint.kind(), LEGACY_MODE_XATTR_NAME)?
            {
                let Some(mode) = decode_legacy_mode(&raw) else {
                    return Ok(None);
                };
                (
                    None,
                    target.fingerprint,
                    StoredMetadata {
                        virtual_mode: Some(mode),
                        ..StoredMetadata::default()
                    },
                )
            } else {
                return Ok(None);
            };
            match apply(original.clone()) {
                Some(meta) if !meta.is_empty() => {
                    if stored_fingerprint == Some(next_fingerprint) && meta == original {
                        return Ok(Some(meta));
                    }
                    meta.validate()?;
                    write_record(io, next_fingerprint, &meta)?;
                    Ok(Some(meta))
                }
                Some(_) | None => {
                    remove_with_io(io, target.fingerprint.kind())?;
                    Ok(None)
                }
            }
        })
    }

    fn scrub_orphans(
        &self,
        _check_live: &dyn Fn(ObjectId, &FileFingerprint) -> LiveStatus,
    ) -> Result<u64, MetadataError> {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::path::Path;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use rustix::fs::{CWD, Mode, OFlags, openat};
    use tempfile::TempDir;
    use voidport_meta::{PrivilegedBits, Timestamp, VirtualOwner};

    use super::*;

    const PIN_FLAGS: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

    fn pin(path: &Path) -> Result<OwnedFd, Box<dyn std::error::Error>> {
        Ok(openat(CWD, path, PIN_FLAGS, Mode::empty())?)
    }

    fn timestamp_of(time: SystemTime) -> Option<Timestamp> {
        let since = time.duration_since(UNIX_EPOCH).ok()?;
        Timestamp::new(i64::try_from(since.as_secs()).ok()?, since.subsec_nanos())
    }

    fn identify(path: &Path) -> Result<(ObjectId, FileFingerprint), Box<dyn std::error::Error>> {
        let meta = fs::symlink_metadata(path)?;
        let kind = if meta.is_dir() {
            FileKind::Directory
        } else if meta.file_type().is_symlink() {
            FileKind::Symlink
        } else if meta.is_file() {
            FileKind::Regular
        } else {
            FileKind::Other
        };
        let mtime = Timestamp::new(meta.mtime(), u32::try_from(meta.mtime_nsec())?)
            .ok_or("invalid kernel mtime")?;
        let birth = meta.created().ok().and_then(timestamp_of);
        Ok((
            ObjectId::new(meta.dev(), meta.ino()),
            FileFingerprint::new(kind, meta.size(), mtime, birth),
        ))
    }

    fn full_metadata() -> StoredMetadata {
        StoredMetadata {
            privileged_bits: PrivilegedBits::of(0o6000),
            virtual_mode: Some(0o0444),
            virtual_owner: Some(VirtualOwner { uid: 0, gid: 42 }),
            xattrs: BTreeMap::from([
                (b"trusted.overlay.opaque".to_vec(), b"y".to_vec()),
                (b"security.capability".to_vec(), vec![0, 1, 255]),
            ]),
        }
    }

    struct FailingXattrIo {
        kind: fn() -> MetadataError,
    }

    impl XattrIo for FailingXattrIo {
        fn get_xattr(&self, _name: &CStr) -> Result<Option<Vec<u8>>, MetadataError> {
            Err((self.kind)())
        }

        fn set_xattr(&self, _name: &CStr, _value: &[u8]) -> Result<(), MetadataError> {
            Err((self.kind)())
        }

        fn remove_xattr(&self, _name: &CStr) -> Result<(), MetadataError> {
            Err((self.kind)())
        }
    }

    #[test]
    fn capabilities_and_missing_xattr_io_return_unsupported()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = XattrMetadataStore::new();
        let caps = store.capabilities();
        assert!(caps.supports_writes());
        assert!(caps.supports_privileged_bits());
        assert!(caps.supports_virtual_mode());
        assert!(caps.supports_virtual_owner());
        assert!(caps.supports_xattrs());
        assert!(!caps.supports_non_regular_files());
        assert!(!store.is_noop());

        let ts = Timestamp::new(100, 5).ok_or("valid timestamp")?;
        let target = MetadataTarget::new(
            ObjectId::new(1, 2),
            FileFingerprint::new(FileKind::Regular, 10, ts, Some(ts)),
        );
        assert!(matches!(
            store.get(&target),
            Err(MetadataError::Unsupported)
        ));
        assert!(matches!(
            store.put(&target, &full_metadata()),
            Err(MetadataError::Unsupported)
        ));
        assert!(matches!(
            store.put(&target, &StoredMetadata::default()),
            Err(MetadataError::Unsupported)
        ));
        assert!(matches!(
            store.remove(&target),
            Err(MetadataError::Unsupported)
        ));
        assert!(matches!(
            store.update(&target, &mut Ok),
            Err(MetadataError::Unsupported)
        ));
        assert_eq!(store.scrub_orphans(&|_, _| LiveStatus::Missing)?, 0);
        Ok(())
    }

    #[test]
    fn unsupported_filesystem_reads_as_none_and_fails_on_write()
    -> Result<(), Box<dyn std::error::Error>> {
        let ts = Timestamp::new(100, 5).ok_or("valid timestamp")?;
        let unsupported = FailingXattrIo {
            kind: || MetadataError::Unsupported,
        };
        let target = MetadataTarget::with_xattr_io(
            ObjectId::new(1, 2),
            FileFingerprint::new(FileKind::Regular, 10, ts, Some(ts)),
            &unsupported,
        );
        let store = XattrMetadataStore::new();
        assert_eq!(store.get(&target)?, None);
        assert!(matches!(
            store.put(&target, &full_metadata()),
            Err(MetadataError::Unsupported)
        ));

        let too_big = FailingXattrIo {
            kind: || MetadataError::ValueTooLarge,
        };
        let big_target = MetadataTarget::with_xattr_io(
            ObjectId::new(1, 2),
            FileFingerprint::new(FileKind::Regular, 10, ts, Some(ts)),
            &too_big,
        );
        assert!(matches!(
            store.put(&big_target, &full_metadata()),
            Err(MetadataError::ValueTooLarge)
        ));
        Ok(())
    }

    #[test]
    fn round_trip_all_fields_xattr_helpers_update_and_empty_removal()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let path = dir.path().join("entry");
        fs::write(&path, b"hello")?;

        let fd = pin(&path)?;
        let io = FdXattrIo::new(fd.as_fd());
        let (id, fp) = identify(&path)?;
        let target = MetadataTarget::with_xattr_io(id, fp, &io);
        let store = XattrMetadataStore::new();

        assert_eq!(store.get(&target)?, None);
        let meta = full_metadata();
        store.put(&target, &meta)?;
        assert_eq!(store.get(&target)?, Some(meta));

        let updated = store.update(&target, &mut |current| {
            let mut next = current.unwrap_or_default();
            next.virtual_mode = Some(0o1640);
            Ok(Some(next))
        })?;
        assert_eq!(updated.as_ref().and_then(|m| m.virtual_mode), Some(0o1640));
        assert_eq!(store.get(&target)?, updated);

        assert!(matches!(
            store.update(&target, &mut |_| Err(MetadataError::AlreadyExists)),
            Err(MetadataError::AlreadyExists)
        ));
        assert_eq!(store.get(&target)?, updated);

        assert_eq!(
            store.get_xattr(&target, b"trusted.overlay.opaque")?,
            Some(b"y".to_vec())
        );
        assert_eq!(
            store.list_xattrs(&target)?,
            vec![
                b"security.capability".to_vec(),
                b"trusted.overlay.opaque".to_vec(),
            ]
        );
        store.set_xattr(&target, b"user.extra", b"val")?;
        assert_eq!(
            store.get_xattr(&target, b"user.extra")?,
            Some(b"val".to_vec())
        );
        assert!(store.remove_xattr(&target, b"user.extra")?);
        assert!(!store.remove_xattr(&target, b"user.extra")?);

        store.put(&target, &StoredMetadata::default())?;
        assert_eq!(store.get(&target)?, None);
        assert_eq!(io.get_xattr(META_XATTR_NAME)?, None);
        Ok(())
    }

    #[test]
    fn directory_metadata_round_trips_cleanly() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let sub = dir.path().join("subdir");
        fs::create_dir(&sub)?;

        let fd = pin(&sub)?;
        let io = FdXattrIo::new(fd.as_fd());
        let (id, fp) = identify(&sub)?;
        assert_eq!(fp.kind(), FileKind::Directory);
        let target = MetadataTarget::with_xattr_io(id, fp, &io);
        let store = XattrMetadataStore::new();

        let expected = full_metadata();
        store.put(&target, &expected)?;
        assert_eq!(store.get(&target)?, Some(expected));
        store.remove(&target)?;
        assert_eq!(store.get(&target)?, None);
        Ok(())
    }

    #[test]
    fn legacy_mode_xattr_reads_ignores_malformed_and_migrates_on_write()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let path = dir.path().join("legacy");
        fs::write(&path, b"data")?;

        let fd = pin(&path)?;
        let io = FdXattrIo::new(fd.as_fd());
        let (id, fp) = identify(&path)?;
        let target = MetadataTarget::with_xattr_io(id, fp, &io);
        let store = XattrMetadataStore::new();

        for malformed in [b"not-octal".as_slice(), b"", b"4755", b"04444"] {
            io.set_xattr(LEGACY_MODE_XATTR_NAME, malformed)?;
            assert_eq!(store.get(&target)?, None, "{malformed:?}");
        }

        io.set_xattr(LEGACY_MODE_XATTR_NAME, b"0444")?;
        assert_eq!(
            store.get(&target)?,
            Some(StoredMetadata {
                virtual_mode: Some(0o0444),
                ..StoredMetadata::default()
            })
        );

        store.set_xattr(&target, b"trusted.a", b"1")?;
        assert_eq!(io.get_xattr(LEGACY_MODE_XATTR_NAME)?, None);
        assert!(io.get_xattr(META_XATTR_NAME)?.is_some());
        assert_eq!(
            store.get(&target)?,
            Some(StoredMetadata {
                virtual_mode: Some(0o0444),
                xattrs: BTreeMap::from([(b"trusted.a".to_vec(), b"1".to_vec())]),
                ..StoredMetadata::default()
            })
        );
        Ok(())
    }

    #[test]
    fn inplace_file_overwrite_invalidates_stale_metadata() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = TempDir::new()?;
        let path = dir.path().join("overwrite");
        fs::write(&path, b"original")?;

        let fd = pin(&path)?;
        let io = FdXattrIo::new(fd.as_fd());
        let (id, fp_before) = identify(&path)?;
        let store = XattrMetadataStore::new();

        store.put(
            &MetadataTarget::with_xattr_io(id, fp_before, &io),
            &full_metadata(),
        )?;
        assert_eq!(
            store.get(&MetadataTarget::with_xattr_io(id, fp_before, &io))?,
            Some(full_metadata())
        );

        fs::write(&path, b"overwritten with different size")?;
        let (id_after, fp_after) = identify(&path)?;
        assert_eq!(id_after, id);
        assert_ne!(fp_after, fp_before);

        assert_eq!(
            store.get(&MetadataTarget::with_xattr_io(id_after, fp_after, &io))?,
            None
        );
        assert_eq!(io.get_xattr(META_XATTR_NAME)?, None);
        Ok(())
    }

    #[test]
    fn stale_fingerprint_clears_record_and_corruption_is_rejected()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let path = dir.path().join("stale");
        fs::write(&path, b"data")?;

        let fd = pin(&path)?;
        let io = FdXattrIo::new(fd.as_fd());
        let (id, _) = identify(&path)?;
        let t1 = Timestamp::new(1_700_000_000, 1).ok_or("valid timestamp")?;
        let t2 = Timestamp::new(1_700_000_001, 2).ok_or("valid timestamp")?;
        let original = MetadataTarget::with_xattr_io(
            id,
            FileFingerprint::new(FileKind::Regular, 4, t1, None),
            &io,
        );
        let mutated = MetadataTarget::with_xattr_io(
            id,
            FileFingerprint::new(FileKind::Regular, 4, t2, None),
            &io,
        );
        let store = XattrMetadataStore::new();

        store.put(&original, &full_metadata())?;
        assert_eq!(store.get(&mutated)?, None);
        assert_eq!(io.get_xattr(META_XATTR_NAME)?, None);

        io.set_xattr(META_XATTR_NAME, b"VPM\x01corrupted")?;
        assert!(matches!(
            store.get(&original),
            Err(MetadataError::Corrupt { .. })
        ));
        Ok(())
    }

    #[test]
    fn oversized_xattr_payload_returns_size_or_space_error()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let path = dir.path().join("oversized");
        fs::write(&path, b"x")?;

        let fd = pin(&path)?;
        let io = FdXattrIo::new(fd.as_fd());
        let (id, fp) = identify(&path)?;
        let target = MetadataTarget::with_xattr_io(id, fp, &io);
        let store = XattrMetadataStore::new();

        let huge = StoredMetadata {
            xattrs: BTreeMap::from([(b"user.huge".to_vec(), vec![0x42; 128 * 1024])]),
            ..StoredMetadata::default()
        };
        let err = store.put(&target, &huge);
        assert!(
            matches!(
                err,
                Err(MetadataError::ValueTooLarge | MetadataError::NoSpace)
            ),
            "expected ValueTooLarge or NoSpace, got {err:?}"
        );
        Ok(())
    }

    #[test]
    fn hardlinks_share_record_and_rename_preserves_it() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let first = dir.path().join("first");
        let linked = dir.path().join("linked");
        let renamed = dir.path().join("renamed");
        fs::write(&first, b"payload")?;

        let store = XattrMetadataStore::new();
        let first_fd = pin(&first)?;
        let first_io = FdXattrIo::new(first_fd.as_fd());
        let (id, fp) = identify(&first)?;
        let expected = full_metadata();
        store.put(&MetadataTarget::with_xattr_io(id, fp, &first_io), &expected)?;

        fs::hard_link(&first, &linked)?;
        fs::rename(&first, &renamed)?;

        for path in [&linked, &renamed] {
            let fd = pin(path)?;
            let io = FdXattrIo::new(fd.as_fd());
            let (cur_id, cur_fp) = identify(path)?;
            assert_eq!(cur_id, id);
            assert_eq!(
                store.get(&MetadataTarget::with_xattr_io(cur_id, cur_fp, &io))?,
                Some(expected.clone())
            );
        }
        Ok(())
    }

    #[test]
    fn symlink_reads_as_none_and_remove_succeeds() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let target_file = dir.path().join("target");
        let link = dir.path().join("link");
        fs::write(&target_file, b"x")?;
        symlink(&target_file, &link)?;

        let fd = pin(&link)?;
        let io = FdXattrIo::new(fd.as_fd());
        let (id, fp) = identify(&link)?;
        assert_eq!(fp.kind(), FileKind::Symlink);
        let target = MetadataTarget::with_xattr_io(id, fp, &io);
        let store = XattrMetadataStore::new();

        assert_eq!(store.get(&target)?, None);
        store.remove(&target)?;
        assert!(matches!(
            store.put(&target, &full_metadata()),
            Err(MetadataError::PermissionDenied)
        ));
        Ok(())
    }

    #[test]
    fn truncate_with_same_size_different_mtime_invalidates_stale_metadata()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let path = dir.path().join("mtime_only");
        fs::write(&path, b"abcd")?;

        let fd = pin(&path)?;
        let io = FdXattrIo::new(fd.as_fd());
        let (id, fp_before) = identify(&path)?;
        let store = XattrMetadataStore::new();

        store.put(
            &MetadataTarget::with_xattr_io(id, fp_before, &io),
            &full_metadata(),
        )?;

        let file = fs::OpenOptions::new().write(true).open(&path)?;
        file.set_modified(UNIX_EPOCH + Duration::from_secs(1_800_000_001))?;
        drop(file);

        let (_, fp_after) = identify(&path)?;
        assert_eq!(fp_after.size(), fp_before.size());
        assert_ne!(fp_after.mtime(), fp_before.mtime());
        assert_eq!(
            store.get(&MetadataTarget::with_xattr_io(id, fp_after, &io))?,
            None
        );
        Ok(())
    }

    #[test]
    fn atomic_update_and_set_xattr_lose_zero_updates_under_concurrent_threads()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let path = dir.path().join("concurrent");
        fs::write(&path, b"shared")?;

        let fd = Arc::new(pin(&path)?);
        let (id, fp) = identify(&path)?;
        let store = Arc::new(XattrMetadataStore::new());
        let workers = 8usize;
        let per_worker = 15usize;
        let barrier = Arc::new(Barrier::new(workers));
        let leaders = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for worker in 0..workers {
            let store = Arc::clone(&store);
            let fd = Arc::clone(&fd);
            let barrier = Arc::clone(&barrier);
            let leaders = Arc::clone(&leaders);
            handles.push(thread::spawn(move || -> Result<(), MetadataError> {
                if barrier.wait().is_leader() {
                    assert_eq!(leaders.fetch_add(1, Ordering::Relaxed), 0);
                }
                let io = FdXattrIo::new(fd.as_fd());
                let target = MetadataTarget::with_xattr_io(id, fp, &io);
                for step in 0..per_worker {
                    let key = format!("w{worker}s{step}").into_bytes();
                    let val = format!("{worker}:{step}").into_bytes();
                    if step % 2 == 0 {
                        store.set_xattr(&target, &key, &val)?;
                    } else {
                        let updated = store.update(&target, &mut |current| {
                            let mut meta = current.unwrap_or_default();
                            drop(meta.xattrs.insert(key.clone(), val.clone()));
                            Ok(Some(meta))
                        })?;
                        assert!(updated.is_some());
                    }
                }
                Ok(())
            }));
        }

        for handle in handles {
            handle
                .join()
                .unwrap_or_else(|_| panic!("update worker panicked"))?;
        }

        assert_eq!(leaders.load(Ordering::Relaxed), 1);
        let io = FdXattrIo::new(fd.as_fd());
        let final_meta = store
            .get(&MetadataTarget::with_xattr_io(id, fp, &io))?
            .ok_or("missing updated object")?;
        assert_eq!(final_meta.xattrs.len(), workers * per_worker);
        for worker in 0..workers {
            for step in 0..per_worker {
                let key = format!("w{worker}s{step}").into_bytes();
                let expected = format!("{worker}:{step}").into_bytes();
                assert_eq!(final_meta.xattrs.get(&key), Some(&expected));
            }
        }
        assert!(
            store
                .locks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn stale_cleanup_does_not_clobber_concurrent_fresh_put()
    -> Result<(), Box<dyn std::error::Error>> {
        struct RacingXattrIo<'a> {
            inner: FdXattrIo<'a>,
            store: &'a XattrMetadataStore,
            id: ObjectId,
            fresh_fp: FileFingerprint,
            fresh_meta: StoredMetadata,
            raced: AtomicBool,
        }

        impl XattrIo for RacingXattrIo<'_> {
            fn get_xattr(&self, name: &CStr) -> Result<Option<Vec<u8>>, MetadataError> {
                let value = self.inner.get_xattr(name)?;
                if name == META_XATTR_NAME && !self.raced.swap(true, Ordering::AcqRel) {
                    let fresh_target =
                        MetadataTarget::with_xattr_io(self.id, self.fresh_fp, &self.inner);
                    self.store.put(&fresh_target, &self.fresh_meta)?;
                }
                Ok(value)
            }

            fn set_xattr(&self, name: &CStr, value: &[u8]) -> Result<(), MetadataError> {
                self.inner.set_xattr(name, value)
            }

            fn remove_xattr(&self, name: &CStr) -> Result<(), MetadataError> {
                self.inner.remove_xattr(name)
            }
        }

        let dir = TempDir::new()?;
        let path = dir.path().join("racy-stale");
        fs::write(&path, b"data")?;

        let fd = pin(&path)?;
        let io = FdXattrIo::new(fd.as_fd());
        let (id, _) = identify(&path)?;
        let t1 = Timestamp::new(1_700_000_000, 1).ok_or("valid timestamp")?;
        let t2 = Timestamp::new(1_700_000_001, 2).ok_or("valid timestamp")?;
        let stale_fp = FileFingerprint::new(FileKind::Regular, 4, t1, None);
        let fresh_fp = FileFingerprint::new(FileKind::Regular, 4, t2, None);
        let fresh_meta = StoredMetadata {
            privileged_bits: PrivilegedBits::of(0o4000),
            virtual_mode: Some(0o0640),
            ..StoredMetadata::default()
        };
        let store = XattrMetadataStore::new();

        store.put(
            &MetadataTarget::with_xattr_io(id, stale_fp, &io),
            &full_metadata(),
        )?;

        let racing_io = RacingXattrIo {
            inner: io,
            store: &store,
            id,
            fresh_fp,
            fresh_meta: fresh_meta.clone(),
            raced: AtomicBool::new(false),
        };
        assert_eq!(
            store.get(&MetadataTarget::with_xattr_io(id, fresh_fp, &racing_io))?,
            None
        );
        assert!(racing_io.raced.load(Ordering::Acquire));
        assert_eq!(
            store.get(&MetadataTarget::with_xattr_io(id, fresh_fp, &io))?,
            Some(fresh_meta)
        );
        assert!(
            store
                .locks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn rekey_preserves_concurrent_chmod_clear_and_skips_replaced_file()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let path = dir.path().join("rekey-race");
        fs::write(&path, b"data")?;

        let fd = pin(&path)?;
        let io = FdXattrIo::new(fd.as_fd());
        let (id, _) = identify(&path)?;
        let birth1 = Some(Timestamp::new(1_700_000_000, 0).ok_or("valid timestamp")?);
        let birth2 = Some(Timestamp::new(1_700_000_005, 0).ok_or("valid timestamp")?);
        let t1 = Timestamp::new(1_700_000_000, 1).ok_or("valid timestamp")?;
        let t2 = Timestamp::new(1_700_000_001, 2).ok_or("valid timestamp")?;
        let t3 = Timestamp::new(1_700_000_006, 0).ok_or("valid timestamp")?;
        let fp_before = FileFingerprint::new(FileKind::Regular, 4, t1, birth1);
        let fp_after = FileFingerprint::new(FileKind::Regular, 8, t2, birth1);
        let fp_reborn = FileFingerprint::new(FileKind::Regular, 8, t3, birth2);
        let store = XattrMetadataStore::new();

        let initial = StoredMetadata {
            privileged_bits: PrivilegedBits::of(0o4000),
            virtual_mode: Some(0o0444),
            ..StoredMetadata::default()
        };
        store.put(&MetadataTarget::with_xattr_io(id, fp_before, &io), &initial)?;

        let cleared = store.update(
            &MetadataTarget::with_xattr_io(id, fp_before, &io),
            &mut |cur| {
                let Some(mut meta) = cur else {
                    return Ok(None);
                };
                meta.privileged_bits = PrivilegedBits::NONE;
                Ok((!meta.is_empty()).then_some(meta))
            },
        )?;
        assert_eq!(
            cleared,
            Some(StoredMetadata {
                virtual_mode: Some(0o0444),
                ..StoredMetadata::default()
            })
        );

        let rekeyed = store.rekey(
            &MetadataTarget::with_xattr_io(id, fp_after, &io),
            fp_before,
            &mut Some,
        )?;
        assert_eq!(rekeyed, cleared);
        assert_eq!(
            store.get(&MetadataTarget::with_xattr_io(id, fp_after, &io))?,
            cleared
        );

        store.put(
            &MetadataTarget::with_xattr_io(id, fp_reborn, &io),
            &StoredMetadata {
                virtual_mode: Some(0o0400),
                ..StoredMetadata::default()
            },
        )?;
        let stale_rekey = store.rekey(
            &MetadataTarget::with_xattr_io(id, fp_after, &io),
            fp_before,
            &mut |_| Some(initial.clone()),
        )?;
        assert_eq!(stale_rekey, None);
        assert_eq!(
            store.get(&MetadataTarget::with_xattr_io(id, fp_reborn, &io))?,
            Some(StoredMetadata {
                virtual_mode: Some(0o0400),
                ..StoredMetadata::default()
            })
        );
        Ok(())
    }

    #[test]
    fn rekey_survives_concurrent_writes_in_either_completion_order()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let birth = Some(Timestamp::new(1_700_000_000, 0).ok_or("valid timestamp")?);
        let f0 = FileFingerprint::new(
            FileKind::Regular,
            10,
            Timestamp::new(1_700_000_010, 0).ok_or("valid timestamp")?,
            birth,
        );
        let f1 = FileFingerprint::new(
            FileKind::Regular,
            20,
            Timestamp::new(1_700_000_011, 0).ok_or("valid timestamp")?,
            birth,
        );
        let f2 = FileFingerprint::new(
            FileKind::Regular,
            30,
            Timestamp::new(1_700_000_012, 0).ok_or("valid timestamp")?,
            birth,
        );
        let store = XattrMetadataStore::new();
        let initial = StoredMetadata {
            privileged_bits: PrivilegedBits::of(0o4000),
            virtual_mode: Some(0o0444),
            ..StoredMetadata::default()
        };
        let expected_after_strip = StoredMetadata {
            virtual_mode: Some(0o0444),
            ..StoredMetadata::default()
        };

        for (name, first_fp, second_fp) in [("in-order", f1, f2), ("reversed", f2, f1)] {
            let path = dir.path().join(name);
            fs::write(&path, b"data")?;
            let pinned = pin(&path)?;
            let xattr = FdXattrIo::new(pinned.as_fd());
            let (object_id, _) = identify(&path)?;

            store.put(
                &MetadataTarget::with_xattr_io(object_id, f0, &xattr),
                &initial,
            )?;
            assert_eq!(
                store.rekey(
                    &MetadataTarget::with_xattr_io(object_id, first_fp, &xattr),
                    f0,
                    &mut Some,
                )?,
                Some(initial.clone())
            );
            assert_eq!(
                store.rekey(
                    &MetadataTarget::with_xattr_io(object_id, second_fp, &xattr),
                    f0,
                    &mut |mut meta| {
                        meta.privileged_bits = PrivilegedBits::NONE;
                        (!meta.is_empty()).then_some(meta)
                    },
                )?,
                Some(expected_after_strip.clone())
            );
            assert_eq!(
                store.get(&MetadataTarget::with_xattr_io(object_id, f2, &xattr))?,
                Some(expected_after_strip.clone())
            );
        }
        Ok(())
    }

    #[test]
    fn noop_rekey_skips_xattr_rewrite() -> Result<(), Box<dyn std::error::Error>> {
        struct ReadOnlyXattrIo<'a> {
            inner: FdXattrIo<'a>,
        }

        impl XattrIo for ReadOnlyXattrIo<'_> {
            fn get_xattr(&self, name: &CStr) -> Result<Option<Vec<u8>>, MetadataError> {
                self.inner.get_xattr(name)
            }

            fn set_xattr(&self, _name: &CStr, _value: &[u8]) -> Result<(), MetadataError> {
                Err(MetadataError::ReadOnly)
            }

            fn remove_xattr(&self, _name: &CStr) -> Result<(), MetadataError> {
                Err(MetadataError::ReadOnly)
            }
        }

        let dir = TempDir::new()?;
        let path = dir.path().join("noop-rekey");
        fs::write(&path, b"data")?;

        let fd = pin(&path)?;
        let io = FdXattrIo::new(fd.as_fd());
        let (id, _) = identify(&path)?;
        let birth = Some(Timestamp::new(1_700_000_000, 0).ok_or("valid timestamp")?);
        let f0 = FileFingerprint::new(
            FileKind::Regular,
            10,
            Timestamp::new(1_700_000_010, 0).ok_or("valid timestamp")?,
            birth,
        );
        let f1 = FileFingerprint::new(
            FileKind::Regular,
            20,
            Timestamp::new(1_700_000_011, 0).ok_or("valid timestamp")?,
            birth,
        );
        let f2 = FileFingerprint::new(
            FileKind::Regular,
            30,
            Timestamp::new(1_700_000_012, 0).ok_or("valid timestamp")?,
            birth,
        );
        let f3 = FileFingerprint::new(
            FileKind::Regular,
            40,
            Timestamp::new(1_700_000_013, 0).ok_or("valid timestamp")?,
            birth,
        );
        let expected = full_metadata();
        let store = XattrMetadataStore::new();
        store.put(&MetadataTarget::with_xattr_io(id, f2, &io), &expected)?;

        let ro = ReadOnlyXattrIo { inner: io };
        assert_eq!(
            store.rekey(&MetadataTarget::with_xattr_io(id, f2, &ro), f2, &mut Some)?,
            Some(expected.clone())
        );
        assert_eq!(
            store.rekey(&MetadataTarget::with_xattr_io(id, f1, &ro), f0, &mut Some)?,
            Some(expected)
        );
        assert!(matches!(
            store.rekey(&MetadataTarget::with_xattr_io(id, f3, &ro), f2, &mut Some),
            Err(MetadataError::ReadOnly)
        ));
        Ok(())
    }
}
