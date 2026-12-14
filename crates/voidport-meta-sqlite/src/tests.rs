// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::params;
use tempfile::TempDir;
use voidport_meta::{FileKind, PrivilegedBits, Timestamp, VirtualOwner};

use super::*;
use crate::schema::SCHEMA_VERSION;

fn ts(sec: i64, nsec: u32) -> Timestamp {
    Timestamp::new(sec, nsec).unwrap_or_else(|| panic!("invalid test timestamp"))
}

fn db_path(scratch: &TempDir) -> PathBuf {
    scratch.path().join("state/metadata.db")
}

fn target(file_id: u64, fingerprint: FileFingerprint) -> MetadataTarget<'static> {
    MetadataTarget::new(ObjectId::new(7, file_id), fingerprint)
}

fn regular() -> FileFingerprint {
    FileFingerprint::new(
        FileKind::Regular,
        128,
        ts(1_700_000_010, 7),
        Some(ts(1_700_000_000, 5)),
    )
}

fn full_metadata() -> StoredMetadata {
    StoredMetadata {
        privileged_bits: PrivilegedBits::of(0o6000),
        virtual_mode: Some(0o0444),
        virtual_owner: Some(VirtualOwner { uid: 0, gid: 4 }),
        xattrs: BTreeMap::from([
            (b"trusted.overlay.opaque".to_vec(), b"y".to_vec()),
            (b"security.capability".to_vec(), vec![0, 255]),
        ]),
    }
}

fn row_counts(path: &Path) -> Result<(i64, i64), rusqlite::Error> {
    let connection = Connection::open(path)?;
    let objects = connection.query_row("SELECT count(*) FROM objects", [], |row| row.get(0))?;
    let xattrs =
        connection.query_row("SELECT count(*) FROM object_xattrs", [], |row| row.get(0))?;
    Ok((objects, xattrs))
}

fn timestamp_of(time: SystemTime) -> Option<Timestamp> {
    let since = time.duration_since(UNIX_EPOCH).ok()?;
    Timestamp::new(i64::try_from(since.as_secs()).ok()?, since.subsec_nanos())
}

fn identify_file(path: &Path) -> Result<(ObjectId, FileFingerprint), Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    let mtime = Timestamp::new(metadata.mtime(), u32::try_from(metadata.mtime_nsec())?)
        .ok_or("invalid kernel mtime")?;
    let birth = metadata.created().ok().and_then(timestamp_of);
    Ok((
        ObjectId::new(metadata.dev(), metadata.ino()),
        FileFingerprint::new(FileKind::Regular, metadata.size(), mtime, birth),
    ))
}

#[test]
fn empty_path_is_refused() {
    assert!(matches!(
        SqliteMetadataStore::open(Path::new("")),
        Err(MetadataError::InvalidPath { .. })
    ));
}

#[test]
fn literal_uri_looking_filename_opens_as_regular_file() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let literal = scratch.path().join("file:foo.db");
    let store = SqliteMetadataStore::open(&literal)?;
    store.put(&target(1, regular()), &full_metadata())?;
    assert!(literal.exists());
    assert!(!scratch.path().join("foo.db").exists());
    assert_eq!(store.get(&target(1, regular()))?, Some(full_metadata()));
    Ok(())
}

#[test]
fn full_crud_persists_across_reopen_with_wal_full_sync_and_foreign_keys()
-> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let path = db_path(&scratch);
    let obj = target(1, regular());
    let expected = full_metadata();

    {
        let store = SqliteMetadataStore::open(&path)?;
        let caps = store.capabilities();
        assert!(caps.supports_writes());
        assert!(caps.supports_privileged_bits());
        assert!(caps.supports_virtual_mode());
        assert!(caps.supports_virtual_owner());
        assert!(caps.supports_xattrs());
        assert!(caps.supports_non_regular_files());
        assert!(!store.is_noop());
        let synchronous = store.with_writer(|conn| {
            conn.pragma_query_value(None, "synchronous", |row| row.get::<_, i64>(0))
                .map_err(failed("read synchronous mode"))
        })?;
        assert_eq!(synchronous, 2);
        assert_eq!(store.get(&obj)?, None);
        store.put(&obj, &expected)?;
        assert_eq!(store.get(&obj)?, Some(expected.clone()));
    }

    let connection = Connection::open(&path)?;
    let journal_mode: String =
        connection.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    assert_eq!(journal_mode, "wal");
    assert_eq!(schema::schema_version(&connection)?, SCHEMA_VERSION);
    drop(connection);

    let reopened = SqliteMetadataStore::open(&path)?;
    assert_eq!(reopened.get(&obj)?, Some(expected));
    Ok(())
}

#[test]
fn hardlinks_share_one_row_and_rename_touches_zero_rows() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let path = db_path(&scratch);
    let store = SqliteMetadataStore::open(&path)?;

    let first = scratch.path().join("first");
    let linked = scratch.path().join("linked");
    let renamed = scratch.path().join("renamed");
    fs::write(&first, b"contents")?;

    let (id, fp) = identify_file(&first)?;
    let expected = full_metadata();
    store.put(&MetadataTarget::new(id, fp), &expected)?;
    assert_eq!(row_counts(&path)?, (1, 2));

    fs::hard_link(&first, &linked)?;
    fs::rename(&first, &renamed)?;

    for entry in [&linked, &renamed] {
        let (cur_id, cur_fp) = identify_file(entry)?;
        assert_eq!(cur_id, id);
        assert_eq!(
            store.get(&MetadataTarget::new(cur_id, cur_fp))?,
            Some(expected.clone())
        );
    }
    assert_eq!(row_counts(&path)?, (1, 2));
    Ok(())
}

#[test]
fn inplace_file_overwrite_and_truncate_invalidate_stale_metadata() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let path = db_path(&scratch);
    let store = SqliteMetadataStore::open(&path)?;

    let file_path = scratch.path().join("suid-bin");
    fs::write(&file_path, b"original-binary")?;

    let (id, fp_before) = identify_file(&file_path)?;
    store.put(&MetadataTarget::new(id, fp_before), &full_metadata())?;
    assert_eq!(row_counts(&path)?, (1, 2));

    fs::write(&file_path, b"overwritten-binary-longer")?;
    let (id_after, fp_after) = identify_file(&file_path)?;
    assert_eq!(id_after, id);
    assert_ne!(fp_after, fp_before);
    assert_eq!(store.get(&MetadataTarget::new(id_after, fp_after))?, None);
    assert_eq!(row_counts(&path)?, (0, 0));

    store.put(&MetadataTarget::new(id_after, fp_after), &full_metadata())?;
    let file = fs::OpenOptions::new().write(true).open(&file_path)?;
    file.set_len(0)?;
    drop(file);
    let (_, fp_truncated) = identify_file(&file_path)?;
    assert_eq!(fp_truncated.size(), 0);
    assert_eq!(
        store.get(&MetadataTarget::new(id_after, fp_truncated))?,
        None
    );
    assert_eq!(row_counts(&path)?, (0, 0));
    Ok(())
}

#[test]
fn birth_none_invalidation_clears_stale_entries_on_size_or_mtime_change()
-> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let path = db_path(&scratch);
    let store = SqliteMetadataStore::open(&path)?;

    let m1 = ts(1_700_000_000, 100);
    let m2 = ts(1_700_000_000, 200);
    let orig = FileFingerprint::new(FileKind::Regular, 64, m1, None);
    let diff_size = FileFingerprint::new(FileKind::Regular, 65, m1, None);
    let diff_mtime = FileFingerprint::new(FileKind::Regular, 64, m2, None);

    store.put(&target(10, orig), &full_metadata())?;
    assert_eq!(store.get(&target(10, diff_size))?, None);
    assert_eq!(row_counts(&path)?, (0, 0));

    store.put(&target(11, orig), &full_metadata())?;
    assert_eq!(store.get(&target(11, diff_mtime))?, None);
    assert_eq!(row_counts(&path)?, (0, 0));

    let same_size_file = scratch.path().join("same-size");
    fs::write(&same_size_file, b"abcd")?;
    let (id, real_fp) = identify_file(&same_size_file)?;
    let no_birth_before =
        FileFingerprint::new(real_fp.kind(), real_fp.size(), real_fp.mtime(), None);
    store.put(&MetadataTarget::new(id, no_birth_before), &full_metadata())?;

    let handle = fs::OpenOptions::new().write(true).open(&same_size_file)?;
    handle.set_modified(UNIX_EPOCH + Duration::from_secs(1_850_000_001))?;
    drop(handle);
    let (_, real_after) = identify_file(&same_size_file)?;
    let no_birth_after = FileFingerprint::new(
        real_after.kind(),
        real_after.size(),
        real_after.mtime(),
        None,
    );
    assert_eq!(store.get(&MetadataTarget::new(id, no_birth_after))?, None);
    assert_eq!(row_counts(&path)?, (0, 0));
    Ok(())
}

#[test]
fn fingerprint_mismatch_clears_stale_metadata_and_xattrs() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let path = db_path(&scratch);
    let store = SqliteMetadataStore::open(&path)?;

    store.put(&target(1, regular()), &full_metadata())?;
    assert_eq!(row_counts(&path)?, (1, 2));

    let reborn = target(
        1,
        FileFingerprint::new(
            FileKind::Regular,
            128,
            ts(1_700_000_010, 7),
            Some(ts(1_800_000_000, 0)),
        ),
    );
    assert_eq!(store.get(&reborn)?, None);
    assert_eq!(row_counts(&path)?, (0, 0));

    store.put(&target(2, regular()), &full_metadata())?;
    let reborn_dir = target(
        2,
        FileFingerprint::new(
            FileKind::Directory,
            128,
            ts(1_700_000_010, 7),
            Some(ts(1_700_000_000, 5)),
        ),
    );
    assert_eq!(
        store.get_xattr(&reborn_dir, b"trusted.overlay.opaque")?,
        None
    );
    assert_eq!(row_counts(&path)?, (0, 0));

    store.put(&target(3, regular()), &full_metadata())?;
    let reborn_three = target(
        3,
        FileFingerprint::new(
            FileKind::Directory,
            128,
            ts(1_700_000_010, 7),
            Some(ts(1_700_000_000, 5)),
        ),
    );
    assert_eq!(store.list_xattrs(&reborn_three)?, Vec::<Vec<u8>>::new());
    assert_eq!(row_counts(&path)?, (0, 0));

    store.put(&target(4, regular()), &full_metadata())?;
    let reborn_four = target(
        4,
        FileFingerprint::new(
            FileKind::Directory,
            128,
            ts(1_700_000_010, 7),
            Some(ts(1_700_000_000, 5)),
        ),
    );
    store.set_xattr(&reborn_four, b"user.fresh", b"v")?;
    assert_eq!(
        store.get(&reborn_four)?,
        Some(StoredMetadata {
            xattrs: BTreeMap::from([(b"user.fresh".to_vec(), b"v".to_vec())]),
            ..StoredMetadata::default()
        })
    );
    assert_eq!(row_counts(&path)?, (1, 1));
    Ok(())
}

#[test]
fn stale_reads_do_not_fail_when_database_is_read_only() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let path = db_path(&scratch);
    let store = SqliteMetadataStore::open(&path)?;

    store.put(&target(1, regular()), &full_metadata())?;
    store.with_writer(|conn| {
        conn.pragma_update(None, "query_only", true)
            .map_err(failed("enable query_only"))
    })?;

    let stale_target = target(
        1,
        FileFingerprint::new(FileKind::Regular, 999, ts(1_800_000_000, 0), None),
    );
    assert_eq!(store.get(&stale_target)?, None);
    assert_eq!(
        store.get_xattr(&stale_target, b"trusted.overlay.opaque")?,
        None
    );
    assert_eq!(store.list_xattrs(&stale_target)?, Vec::<Vec<u8>>::new());
    assert!(matches!(
        store.put(&stale_target, &full_metadata()),
        Err(MetadataError::ReadOnly)
    ));
    Ok(())
}

#[test]
fn xattr_operations_and_empty_removal_leave_no_tombstones() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let path = db_path(&scratch);
    let store = SqliteMetadataStore::open(&path)?;
    let obj = target(1, regular());

    store.set_xattr(&obj, b"trusted.b", b"2")?;
    store.set_xattr(&obj, b"trusted.a", b"1")?;
    assert_eq!(
        store.list_xattrs(&obj)?,
        vec![b"trusted.a".to_vec(), b"trusted.b".to_vec()]
    );
    assert_eq!(store.get_xattr(&obj, b"trusted.a")?, Some(b"1".to_vec()));
    assert_eq!(row_counts(&path)?, (1, 2));

    assert!(store.remove_xattr(&obj, b"trusted.a")?);
    assert!(!store.remove_xattr(&obj, b"trusted.a")?);
    assert_eq!(row_counts(&path)?, (1, 1));

    assert!(store.remove_xattr(&obj, b"trusted.b")?);
    assert_eq!(row_counts(&path)?, (0, 0));
    assert_eq!(store.get(&obj)?, None);

    store.put(&obj, &full_metadata())?;
    assert_eq!(row_counts(&path)?, (1, 2));
    store.put(&obj, &StoredMetadata::default())?;
    assert_eq!(row_counts(&path)?, (0, 0));
    Ok(())
}

#[test]
fn remove_deletes_object_and_cascades_xattrs() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let path = db_path(&scratch);
    let store = SqliteMetadataStore::open(&path)?;

    store.put(&target(1, regular()), &full_metadata())?;
    store.put(
        &target(2, regular()),
        &StoredMetadata {
            privileged_bits: PrivilegedBits::of(0o4000),
            ..StoredMetadata::default()
        },
    )?;
    assert_eq!(row_counts(&path)?, (2, 2));

    store.remove(&target(1, regular()))?;
    assert_eq!(row_counts(&path)?, (1, 0));
    store.remove(&target(1, regular()))?;
    assert!(store.get(&target(2, regular()))?.is_some());
    Ok(())
}

#[test]
fn scrub_orphans_preserves_live_indeterminate_and_replaced_records() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let path = db_path(&scratch);
    let store = SqliteMetadataStore::open(&path)?;

    for file_id in [1, 2, 3, 4] {
        store.put(&target(file_id, regular()), &full_metadata())?;
    }

    let replaced_fp = FileFingerprint::new(
        FileKind::Regular,
        256,
        ts(1_900_000_010, 9),
        Some(ts(1_900_000_000, 9)),
    );
    let removed = store.scrub_orphans(&|id, fp| match id.file_id {
        1 => LiveStatus::Missing,
        2 => {
            assert_eq!(*fp, regular());
            LiveStatus::Live
        }
        3 => {
            let replaced = MetadataTarget::new(id, replaced_fp);
            assert!(
                store
                    .put(
                        &replaced,
                        &StoredMetadata {
                            privileged_bits: PrivilegedBits::of(0o2000),
                            ..StoredMetadata::default()
                        },
                    )
                    .is_ok()
            );
            LiveStatus::Missing
        }
        4 => LiveStatus::Indeterminate,
        other => panic!("unexpected file_id {other}"),
    })?;
    assert_eq!(removed, 1);
    assert_eq!(store.get(&target(1, regular()))?, None);
    assert_eq!(store.get(&target(2, regular()))?, Some(full_metadata()));
    assert_eq!(
        store.get(&target(3, replaced_fp))?,
        Some(StoredMetadata {
            privileged_bits: PrivilegedBits::of(0o2000),
            ..StoredMetadata::default()
        })
    );
    assert_eq!(store.get(&target(4, regular()))?, Some(full_metadata()));
    Ok(())
}

#[test]
fn high_bit_object_ids_and_extreme_values_round_trip() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let store = SqliteMetadataStore::open(&db_path(&scratch))?;
    let id = ObjectId::new(u64::MAX, u64::MAX - 1);
    let fp = FileFingerprint::new(
        FileKind::Other,
        u64::MAX,
        ts(-100, 999_999_999),
        Some(ts(i64::MIN, 999_999_999)),
    );
    let obj = MetadataTarget::new(id, fp);
    let meta = StoredMetadata {
        privileged_bits: PrivilegedBits::of(0o6000),
        virtual_mode: Some(0o1777),
        virtual_owner: Some(VirtualOwner {
            uid: u32::MAX,
            gid: u32::MAX - 1,
        }),
        xattrs: BTreeMap::from([(b"user.empty".to_vec(), Vec::new())]),
    };

    store.put(&obj, &meta)?;
    assert_eq!(store.get(&obj)?, Some(meta));

    let seen = RefCell::new(Vec::new());
    let removed = store.scrub_orphans(&|seen_id, _| {
        seen.borrow_mut().push(seen_id);
        LiveStatus::Live
    })?;
    assert_eq!(removed, 0);
    assert_eq!(seen.into_inner(), vec![id]);
    Ok(())
}

#[test]
fn rejects_newer_schema_corrupt_file_and_invalid_inputs() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let path = db_path(&scratch);
    drop(SqliteMetadataStore::open(&path)?);

    let newer = SCHEMA_VERSION + 1;
    Connection::open(&path)?.pragma_update(None, "user_version", newer)?;
    assert!(matches!(
        SqliteMetadataStore::open(&path),
        Err(MetadataError::SchemaVersion { found, supported })
            if found == newer && supported == SCHEMA_VERSION
    ));

    let garbage = scratch.path().join("garbage.db");
    fs::write(&garbage, [0x5a; 4096])?;
    assert!(matches!(
        SqliteMetadataStore::open(&garbage),
        Err(MetadataError::Corrupt { .. })
    ));

    let valid_store = SqliteMetadataStore::open(&scratch.path().join("valid.db"))?;
    let obj = target(1, regular());
    assert!(matches!(
        valid_store.set_xattr(&obj, b"", b"v"),
        Err(MetadataError::InvalidValue { .. })
    ));
    for invalid_mode in [0o4755, 0o2755, 0o7777, 0o100_644] {
        assert!(matches!(
            valid_store.put(
                &obj,
                &StoredMetadata {
                    virtual_mode: Some(invalid_mode),
                    ..StoredMetadata::default()
                }
            ),
            Err(MetadataError::InvalidValue { .. })
        ));
    }

    let busy_err = failed("test busy")(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error {
            code: rusqlite::ErrorCode::DatabaseBusy,
            extended_code: 5,
        },
        None,
    ));
    assert!(matches!(busy_err, MetadataError::Busy));

    let backend_err = failed("test backend")(rusqlite::Error::InvalidQuery);
    assert!(matches!(backend_err, MetadataError::Backend { .. }));
    assert!(backend_err.source().is_some());
    Ok(())
}

#[test]
fn scrub_orphans_skips_corrupt_row_and_scrubs_valid_missing_rows() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let path = db_path(&scratch);
    let store = SqliteMetadataStore::open(&path)?;

    store.put(&target(1, regular()), &full_metadata())?;
    store.put(&target(2, regular()), &full_metadata())?;

    let raw = Connection::open(&path)?;
    raw.pragma_update(None, "ignore_check_constraints", true)?;
    let inserted = raw.execute(
        "INSERT INTO objects (
             volume_id, file_id, fingerprint_kind, fingerprint_size,
             fingerprint_mtime_sec, fingerprint_mtime_nsec,
             fingerprint_birth_sec, fingerprint_birth_nsec,
             privileged_bits, virtual_mode, virtual_uid, virtual_gid
         ) VALUES (?1, ?2, 'bogus', ?3, 0, 0, NULL, NULL, 0, NULL, NULL, NULL)",
        params![
            7u64.to_be_bytes().as_slice(),
            99u64.to_be_bytes().as_slice(),
            0u64.to_be_bytes().as_slice(),
        ],
    )?;
    assert_eq!(inserted, 1);
    drop(raw);

    let removed = store.scrub_orphans(&|id, _| {
        if id.file_id == 1 {
            LiveStatus::Missing
        } else {
            LiveStatus::Live
        }
    })?;
    assert_eq!(removed, 1);
    assert_eq!(store.get(&target(1, regular()))?, None);
    assert_eq!(store.get(&target(2, regular()))?, Some(full_metadata()));
    Ok(())
}

#[test]
fn update_rolls_back_on_invalid_metadata() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let store = SqliteMetadataStore::open(&db_path(&scratch))?;
    let obj = target(1, regular());
    store.put(&obj, &full_metadata())?;

    let err = store.update(&obj, &mut |current| {
        let mut next = current.unwrap_or_default();
        next.virtual_mode = Some(0o4755);
        Ok(Some(next))
    });
    assert!(matches!(err, Err(MetadataError::InvalidValue { .. })));
    assert_eq!(store.get(&obj)?, Some(full_metadata()));

    let aborted = store.update(&obj, &mut |_| Err(MetadataError::AlreadyExists));
    assert!(matches!(aborted, Err(MetadataError::AlreadyExists)));
    assert_eq!(store.get(&obj)?, Some(full_metadata()));
    Ok(())
}

#[test]
fn atomic_update_loses_zero_updates_under_concurrent_threads() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let store = Arc::new(SqliteMetadataStore::open(&db_path(&scratch))?);
    let workers = 8usize;
    let per_worker = 25usize;
    let barrier = Arc::new(Barrier::new(workers));
    let leaders = Arc::new(AtomicUsize::new(0));
    let shared = target(42, regular());

    let mut handles = Vec::new();
    for worker in 0..workers {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let leaders = Arc::clone(&leaders);
        handles.push(thread::spawn(move || -> Result<(), MetadataError> {
            if barrier.wait().is_leader() {
                assert_eq!(leaders.fetch_add(1, Ordering::Relaxed), 0);
            }
            for step in 0..per_worker {
                let key = format!("user.w{worker}.s{step}").into_bytes();
                let val = format!("{worker}:{step}").into_bytes();
                let updated = store.update(&shared, &mut |current| {
                    let mut meta = current.unwrap_or_default();
                    drop(meta.xattrs.insert(key.clone(), val.clone()));
                    Ok(Some(meta))
                })?;
                assert!(updated.is_some());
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
    let final_meta = store.get(&shared)?.ok_or("missing updated object")?;
    assert_eq!(final_meta.xattrs.len(), workers * per_worker);
    for worker in 0..workers {
        for step in 0..per_worker {
            let key = format!("user.w{worker}.s{step}").into_bytes();
            let expected = format!("{worker}:{step}").into_bytes();
            assert_eq!(final_meta.xattrs.get(&key), Some(&expected));
        }
    }
    Ok(())
}

#[test]
fn two_independent_stores_on_same_db_race_concurrently_without_busy_errors()
-> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let path = db_path(&scratch);
    let store_a = Arc::new(SqliteMetadataStore::open(&path)?);
    let store_b = Arc::new(SqliteMetadataStore::open(&path)?);
    let barrier = Arc::new(Barrier::new(4));
    let leaders = Arc::new(AtomicUsize::new(0));
    let iterations = 40u64;

    let mut handles = Vec::new();
    for (idx, store) in [
        (0u64, Arc::clone(&store_a)),
        (1u64, Arc::clone(&store_b)),
        (2u64, Arc::clone(&store_a)),
        (3u64, Arc::clone(&store_b)),
    ] {
        let barrier = Arc::clone(&barrier);
        let leaders = Arc::clone(&leaders);
        handles.push(thread::spawn(move || -> Result<(), MetadataError> {
            if barrier.wait().is_leader() {
                assert_eq!(leaders.fetch_add(1, Ordering::Relaxed), 0);
            }
            let shared = target(500, regular());
            let own = target(600 + idx, regular());
            for step in 0..iterations {
                let key = format!("user.c{idx}.s{step}").into_bytes();
                let val = format!("v{step}").into_bytes();
                drop(store.update(&shared, &mut |current| {
                    let mut meta = current.unwrap_or_default();
                    drop(meta.xattrs.insert(key.clone(), val.clone()));
                    Ok(Some(meta))
                })?);
                assert_eq!(store.get_xattr(&shared, &key)?, Some(val));
                store.put(
                    &own,
                    &StoredMetadata {
                        privileged_bits: PrivilegedBits::of(0o4000),
                        virtual_mode: Some(0o0644),
                        virtual_owner: Some(VirtualOwner {
                            uid: u32::try_from(idx).unwrap_or(0),
                            gid: u32::try_from(step).unwrap_or(0),
                        }),
                        xattrs: BTreeMap::new(),
                    },
                )?;
                assert!(store.get(&own)?.is_some());
            }
            Ok(())
        }));
    }

    for handle in handles {
        handle
            .join()
            .unwrap_or_else(|_| panic!("multi-store worker panicked"))?;
    }

    assert_eq!(leaders.load(Ordering::Relaxed), 1);
    let merged_a = store_a
        .get(&target(500, regular()))?
        .ok_or("missing shared record")?;
    let merged_b = store_b
        .get(&target(500, regular()))?
        .ok_or("missing shared record")?;
    assert_eq!(merged_a, merged_b);
    assert_eq!(merged_a.xattrs.len(), usize::try_from(4 * iterations)?);
    Ok(())
}

#[test]
fn concurrent_access_stress_preserves_consistency() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let store = Arc::new(SqliteMetadataStore::open(&db_path(&scratch))?);
    let workers = 8u64;
    let iterations = 40u64;
    let barrier = Arc::new(Barrier::new(usize::try_from(workers)?));
    let leaders = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for worker in 0..workers {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let leaders = Arc::clone(&leaders);
        handles.push(thread::spawn(move || -> Result<(), MetadataError> {
            if barrier.wait().is_leader() {
                assert_eq!(leaders.fetch_add(1, Ordering::Relaxed), 0);
            }
            let shared = target(1000, regular());
            let private = target(worker + 1, regular());

            for step in 0..iterations {
                let name = format!("user.w{worker}.s{step}");
                let value = format!("v{step}");
                store.set_xattr(&shared, name.as_bytes(), value.as_bytes())?;
                assert_eq!(
                    store.get_xattr(&shared, name.as_bytes())?,
                    Some(value.as_bytes().to_vec())
                );
                assert!(store.remove_xattr(&shared, name.as_bytes())?);

                let meta = StoredMetadata {
                    privileged_bits: PrivilegedBits::of(if step % 2 == 0 {
                        0o4000
                    } else {
                        0o2000
                    }),
                    virtual_mode: Some(0o0444),
                    virtual_owner: Some(VirtualOwner {
                        uid: u32::try_from(worker).unwrap_or(0),
                        gid: u32::try_from(step).unwrap_or(0),
                    }),
                    xattrs: BTreeMap::from([(b"trusted.k".to_vec(), value.into_bytes())]),
                };
                store.put(&private, &meta)?;
                assert_eq!(store.get(&private)?, Some(meta));
            }
            store.remove(&private)?;
            Ok(())
        }));
    }

    for handle in handles {
        handle
            .join()
            .unwrap_or_else(|_| panic!("worker thread panicked"))?;
    }

    assert_eq!(leaders.load(Ordering::Relaxed), 1);
    assert_eq!(store.get(&target(1000, regular()))?, None);
    assert_eq!(row_counts(&db_path(&scratch))?, (0, 0));
    Ok(())
}

#[test]
fn wal_readers_proceed_concurrently_while_writer_holds_transaction() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let store = Arc::new(SqliteMetadataStore::open(&db_path(&scratch))?);
    let obj = target(1, regular());
    store.put(&obj, &full_metadata())?;

    let (locked_tx, locked_rx) = mpsc::sync_channel::<()>(0);
    let (done_tx, done_rx) = mpsc::sync_channel::<()>(0);

    let writer_store = Arc::clone(&store);
    let writer = thread::spawn(move || -> Result<(), Box<dyn Error + Send + Sync>> {
        writer_store.with_writer(|conn| {
            let tx = begin(conn, TransactionBehavior::Immediate)?;
            locked_tx.send(()).map_err(|_| MetadataError::Corrupt {
                detail: "channel closed",
            })?;
            done_rx.recv().map_err(|_| MetadataError::Corrupt {
                detail: "channel closed",
            })?;
            commit(tx)
        })?;
        Ok(())
    });

    locked_rx.recv()?;
    assert_eq!(store.get(&obj)?, Some(full_metadata()));
    assert_eq!(
        store.get_xattr(&obj, b"trusted.overlay.opaque")?,
        Some(b"y".to_vec())
    );
    let stale_obj = target(
        1,
        FileFingerprint::new(FileKind::Regular, 999, ts(1_800_000_000, 0), None),
    );
    assert_eq!(store.get(&stale_obj)?, None);
    assert_eq!(
        store.get_xattr(&stale_obj, b"trusted.overlay.opaque")?,
        None
    );
    assert_eq!(store.list_xattrs(&stale_obj)?, Vec::<Vec<u8>>::new());
    done_tx.send(())?;

    writer
        .join()
        .unwrap_or_else(|_| panic!("writer thread panicked"))
        .map_err(|err| err.to_string())?;
    assert_eq!(row_counts(&db_path(&scratch))?, (1, 2));
    assert_eq!(store.get(&stale_obj)?, None);
    assert_eq!(row_counts(&db_path(&scratch))?, (0, 0));
    Ok(())
}

#[test]
fn rekey_preserves_concurrent_chmod_clear_and_never_resurrects_privileged_bits()
-> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let store = SqliteMetadataStore::open(&db_path(&scratch))?;
    let fp_before = regular();
    let fp_after = FileFingerprint::new(
        FileKind::Regular,
        2048,
        ts(1_700_000_010, 0),
        Some(ts(1_699_000_000, 12)),
    );
    let cleared_before = target(1, fp_before);
    let cleared_after = target(1, fp_after);

    let initial = StoredMetadata {
        privileged_bits: PrivilegedBits::of(0o4000),
        virtual_mode: Some(0o0444),
        ..StoredMetadata::default()
    };
    store.put(&cleared_before, &initial)?;

    let cleared = store.update(&cleared_before, &mut |cur| {
        let Some(mut meta) = cur else {
            return Ok(None);
        };
        meta.privileged_bits = PrivilegedBits::NONE;
        Ok((!meta.is_empty()).then_some(meta))
    })?;
    assert_eq!(
        cleared,
        Some(StoredMetadata {
            virtual_mode: Some(0o0444),
            ..StoredMetadata::default()
        })
    );

    let rekeyed = store.rekey(&cleared_after, fp_before, &mut Some)?;
    assert_eq!(rekeyed, cleared);
    assert_eq!(store.get(&cleared_after)?, cleared);

    let stale_rekey = store.rekey(&cleared_after, fp_before, &mut |_| Some(initial.clone()))?;
    assert_eq!(stale_rekey, None);
    assert_eq!(store.get(&cleared_after)?, cleared);

    let deleted_before = target(2, fp_before);
    let deleted_after = target(2, fp_after);
    store.put(
        &deleted_before,
        &StoredMetadata {
            privileged_bits: PrivilegedBits::of(0o4000),
            ..StoredMetadata::default()
        },
    )?;
    assert_eq!(store.update(&deleted_before, &mut |_| Ok(None))?, None);
    assert_eq!(store.rekey(&deleted_after, fp_before, &mut Some)?, None);
    assert_eq!(store.get(&deleted_after)?, None);

    let stripped_before = target(3, fp_before);
    let stripped_after = target(3, fp_after);
    store.put(&stripped_before, &initial)?;
    let stripped = store.rekey(&stripped_after, fp_before, &mut |mut meta| {
        meta.privileged_bits = PrivilegedBits::NONE;
        (!meta.is_empty()).then_some(meta)
    })?;
    assert_eq!(stripped, cleared);
    assert_eq!(store.get(&stripped_after)?, cleared);
    Ok(())
}

#[test]
fn rekey_survives_concurrent_writes_in_either_completion_order() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let store = SqliteMetadataStore::open(&db_path(&scratch))?;
    let birth = Some(ts(1_700_000_000, 5));
    let f0 = FileFingerprint::new(FileKind::Regular, 10, ts(1_700_000_010, 0), birth);
    let f1 = FileFingerprint::new(FileKind::Regular, 20, ts(1_700_000_011, 0), birth);
    let f2 = FileFingerprint::new(FileKind::Regular, 30, ts(1_700_000_012, 0), birth);

    let initial = StoredMetadata {
        privileged_bits: PrivilegedBits::of(0o4000),
        virtual_mode: Some(0o0444),
        ..StoredMetadata::default()
    };
    let expected_after_strip = StoredMetadata {
        virtual_mode: Some(0o0444),
        ..StoredMetadata::default()
    };

    store.put(&target(10, f0), &initial)?;
    assert_eq!(
        store.rekey(&target(10, f1), f0, &mut Some)?,
        Some(initial.clone())
    );
    assert_eq!(
        store.rekey(&target(10, f2), f0, &mut |mut meta| {
            meta.privileged_bits = PrivilegedBits::NONE;
            (!meta.is_empty()).then_some(meta)
        })?,
        Some(expected_after_strip.clone())
    );
    assert_eq!(
        store.get(&target(10, f2))?,
        Some(expected_after_strip.clone())
    );

    store.put(&target(11, f0), &initial)?;
    assert_eq!(store.rekey(&target(11, f2), f0, &mut Some)?, Some(initial));
    assert_eq!(
        store.rekey(&target(11, f1), f0, &mut |mut meta| {
            meta.privileged_bits = PrivilegedBits::NONE;
            (!meta.is_empty()).then_some(meta)
        })?,
        Some(expected_after_strip.clone())
    );
    assert_eq!(store.get(&target(11, f2))?, Some(expected_after_strip));
    Ok(())
}

#[test]
fn set_xattr_with_mode_enforces_create_replace_and_upsert() -> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let store = SqliteMetadataStore::open(&db_path(&scratch))?;
    let obj = target(42, regular());

    assert!(matches!(
        store.set_xattr_with_mode(&obj, b"user.a", b"v1", XattrSetMode::Replace),
        Err(MetadataError::NotFound)
    ));
    assert!(matches!(
        store.set_xattr_with_mode(&obj, b"user.a", b"v1", XattrSetMode::CreateAndReplace),
        Err(MetadataError::NotFound)
    ));
    assert_eq!(store.get(&obj)?, None);

    store.set_xattr_with_mode(&obj, b"user.a", b"v1", XattrSetMode::Create)?;
    assert_eq!(store.get_xattr(&obj, b"user.a")?, Some(b"v1".to_vec()));
    assert!(matches!(
        store.set_xattr_with_mode(&obj, b"user.a", b"v2", XattrSetMode::Create),
        Err(MetadataError::AlreadyExists)
    ));
    assert!(matches!(
        store.set_xattr_with_mode(&obj, b"user.a", b"v2", XattrSetMode::CreateAndReplace),
        Err(MetadataError::AlreadyExists)
    ));
    assert_eq!(store.get_xattr(&obj, b"user.a")?, Some(b"v1".to_vec()));
    store.set_xattr_with_mode(&obj, b"user.a", b"v2", XattrSetMode::Replace)?;
    assert_eq!(store.get_xattr(&obj, b"user.a")?, Some(b"v2".to_vec()));
    store.set_xattr_with_mode(&obj, b"user.a", b"v3", XattrSetMode::Upsert)?;
    assert_eq!(store.get_xattr(&obj, b"user.a")?, Some(b"v3".to_vec()));
    Ok(())
}

#[test]
fn noop_rekey_succeeds_on_read_only_database_without_write_transaction()
-> Result<(), Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let store = Arc::new(SqliteMetadataStore::open(&db_path(&scratch))?);
    let birth = Some(ts(1_700_000_000, 5));
    let f0 = FileFingerprint::new(FileKind::Regular, 10, ts(1_700_000_010, 0), birth);
    let f1 = FileFingerprint::new(FileKind::Regular, 20, ts(1_700_000_011, 0), birth);
    let f2 = FileFingerprint::new(FileKind::Regular, 30, ts(1_700_000_012, 0), birth);
    let f3 = FileFingerprint::new(FileKind::Regular, 40, ts(1_700_000_013, 0), birth);
    let expected = full_metadata();

    store.put(&target(77, f2), &expected)?;

    let (locked_tx, locked_rx) = mpsc::sync_channel::<()>(0);
    let (done_tx, done_rx) = mpsc::sync_channel::<()>(0);
    let writer_store = Arc::clone(&store);
    let writer = thread::spawn(move || -> Result<(), Box<dyn Error + Send + Sync>> {
        writer_store.with_writer(|conn| {
            let tx = begin(conn, TransactionBehavior::Immediate)?;
            locked_tx.send(()).map_err(|_| MetadataError::Corrupt {
                detail: "channel closed",
            })?;
            done_rx.recv().map_err(|_| MetadataError::Corrupt {
                detail: "channel closed",
            })?;
            commit(tx)
        })?;
        Ok(())
    });

    locked_rx.recv()?;
    assert_eq!(
        store.rekey(&target(77, f2), f2, &mut Some)?,
        Some(expected.clone())
    );
    assert_eq!(
        store.rekey(&target(77, f1), f0, &mut Some)?,
        Some(expected.clone())
    );
    done_tx.send(())?;
    writer
        .join()
        .unwrap_or_else(|_| panic!("writer thread panicked"))
        .map_err(|err| err.to_string())?;

    store.with_writer(|conn| {
        conn.pragma_update(None, "query_only", true)
            .map_err(failed("enable query_only"))
    })?;
    assert_eq!(
        store.rekey(&target(77, f2), f2, &mut Some)?,
        Some(expected.clone())
    );
    assert_eq!(
        store.rekey(&target(77, f1), f0, &mut Some)?,
        Some(expected.clone())
    );
    assert!(matches!(
        store.rekey(&target(77, f3), f2, &mut Some),
        Err(MetadataError::ReadOnly)
    ));
    assert!(matches!(
        store.rekey(&target(77, f2), f2, &mut |mut meta| {
            meta.privileged_bits = PrivilegedBits::NONE;
            Some(meta)
        }),
        Err(MetadataError::ReadOnly)
    ));
    assert_eq!(store.get(&target(77, f2))?, Some(expected));
    Ok(())
}
