// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::ops::RangeInclusive;

use rusqlite::{Connection, OptionalExtension, Params, params};
use voidport_meta::{
    FileFingerprint, FileKind, MetadataError, ObjectId, PrivilegedBits, StoredMetadata, Timestamp,
    VIRTUAL_MODE_MASK, VirtualOwner,
};

use crate::failure::failed;

const ONE_ROW: RangeInclusive<usize> = 1..=1;
const AT_MOST_ONE_ROW: RangeInclusive<usize> = 0..=1;

fn kind_text(kind: FileKind) -> &'static str {
    match kind {
        FileKind::Directory => "directory",
        FileKind::Symlink => "symlink",
        FileKind::Regular => "regular",
        FileKind::Other => "other",
    }
}

fn kind_of_text(text: &str) -> Option<FileKind> {
    match text {
        "directory" => Some(FileKind::Directory),
        "symlink" => Some(FileKind::Symlink),
        "regular" => Some(FileKind::Regular),
        "other" => Some(FileKind::Other),
        _ => None,
    }
}

fn corrupt(detail: &'static str) -> MetadataError {
    MetadataError::Corrupt { detail }
}

fn encode_u64(value: u64) -> [u8; 8] {
    value.to_be_bytes()
}

fn decode_u64(bytes: &[u8], detail: &'static str) -> Result<u64, MetadataError> {
    <[u8; 8]>::try_from(bytes)
        .map(u64::from_be_bytes)
        .map_err(|_| corrupt(detail))
}

fn id_params(id: ObjectId) -> ([u8; 8], [u8; 8]) {
    (encode_u64(id.volume_id), encode_u64(id.file_id))
}

fn change_rows_counted(
    connection: &Connection,
    sql: &str,
    params: impl Params,
    operation: &'static str,
    allowed: &RangeInclusive<usize>,
) -> Result<usize, MetadataError> {
    let changed = connection.execute(sql, params).map_err(failed(operation))?;
    if allowed.contains(&changed) {
        Ok(changed)
    } else {
        Err(corrupt(
            "metadata write changed unexpected number of rows for primary key",
        ))
    }
}

fn change_rows(
    connection: &Connection,
    sql: &str,
    params: impl Params,
    operation: &'static str,
    allowed: &RangeInclusive<usize>,
) -> Result<(), MetadataError> {
    change_rows_counted(connection, sql, params, operation, allowed).map(|_| ())
}

struct FingerprintColumns {
    kind: String,
    size: Vec<u8>,
    mtime_sec: i64,
    mtime_nsec: i64,
    birth_sec: Option<i64>,
    birth_nsec: Option<i64>,
}

impl FingerprintColumns {
    fn decode(self) -> Result<FileFingerprint, MetadataError> {
        let kind = kind_of_text(&self.kind)
            .ok_or_else(|| corrupt("metadata record has unknown file kind"))?;
        let size = decode_u64(&self.size, "metadata record has invalid file size")?;
        let mtime_nsec = u32::try_from(self.mtime_nsec)
            .map_err(|_| corrupt("metadata record has invalid mtime nanoseconds"))?;
        let mtime = Timestamp::new(self.mtime_sec, mtime_nsec)
            .ok_or_else(|| corrupt("metadata record has invalid mtime nanoseconds"))?;
        let birth = match (self.birth_sec, self.birth_nsec) {
            (Some(seconds), Some(nanoseconds)) => {
                let nsec = u32::try_from(nanoseconds)
                    .map_err(|_| corrupt("metadata record has invalid birth nanoseconds"))?;
                let timestamp = Timestamp::new(seconds, nsec)
                    .ok_or_else(|| corrupt("metadata record has invalid birth nanoseconds"))?;
                Some(timestamp)
            }
            (None, None) => None,
            _ => return Err(corrupt("metadata record has incomplete birth time")),
        };
        Ok(FileFingerprint::new(kind, size, mtime, birth))
    }
}

struct ObjectRow {
    fingerprint: FingerprintColumns,
    privileged_bits: i64,
    virtual_mode: Option<i64>,
    virtual_uid: Option<i64>,
    virtual_gid: Option<i64>,
}

pub(crate) struct StoredObject {
    pub(crate) fingerprint: FileFingerprint,
    pub(crate) privileged_bits: PrivilegedBits,
    pub(crate) virtual_mode: Option<u32>,
    pub(crate) virtual_owner: Option<VirtualOwner>,
}

impl StoredObject {
    pub(crate) const fn is_base_empty(&self) -> bool {
        self.privileged_bits.is_empty()
            && self.virtual_mode.is_none()
            && self.virtual_owner.is_none()
    }
}

impl ObjectRow {
    fn decode(self) -> Result<StoredObject, MetadataError> {
        let fingerprint = self.fingerprint.decode()?;
        let privileged_bits = u32::try_from(self.privileged_bits)
            .ok()
            .and_then(PrivilegedBits::from_stored)
            .ok_or_else(|| corrupt("metadata record has unknown privileged bits"))?;
        let virtual_mode = self
            .virtual_mode
            .map(|raw| {
                let mode = u32::try_from(raw)
                    .map_err(|_| corrupt("metadata record has invalid virtual mode"))?;
                if mode & !VIRTUAL_MODE_MASK != 0 {
                    return Err(corrupt("metadata record has invalid virtual mode"));
                }
                Ok(mode)
            })
            .transpose()?;
        let virtual_owner = match (self.virtual_uid, self.virtual_gid) {
            (Some(uid), Some(gid)) => Some(VirtualOwner {
                uid: u32::try_from(uid)
                    .map_err(|_| corrupt("metadata record has invalid virtual uid"))?,
                gid: u32::try_from(gid)
                    .map_err(|_| corrupt("metadata record has invalid virtual gid"))?,
            }),
            (None, None) => None,
            _ => return Err(corrupt("metadata record has incomplete virtual owner")),
        };
        Ok(StoredObject {
            fingerprint,
            privileged_bits,
            virtual_mode,
            virtual_owner,
        })
    }
}

pub(crate) fn has_object(connection: &Connection, id: ObjectId) -> Result<bool, MetadataError> {
    let (volume_id, file_id) = id_params(id);
    let found = connection
        .query_row(
            "SELECT 1 FROM objects WHERE volume_id = ?1 AND file_id = ?2 LIMIT 1",
            params![volume_id.as_slice(), file_id.as_slice()],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(failed("check metadata object"))?;
    Ok(found.is_some())
}

pub(crate) fn read_object(
    connection: &Connection,
    id: ObjectId,
) -> Result<Option<StoredObject>, MetadataError> {
    let (volume_id, file_id) = id_params(id);
    connection
        .query_row(
            "SELECT fingerprint_kind, fingerprint_size, fingerprint_mtime_sec,
                    fingerprint_mtime_nsec, fingerprint_birth_sec, fingerprint_birth_nsec,
                    privileged_bits, virtual_mode, virtual_uid, virtual_gid
             FROM objects WHERE volume_id = ?1 AND file_id = ?2",
            params![volume_id.as_slice(), file_id.as_slice()],
            |row| {
                Ok(ObjectRow {
                    fingerprint: FingerprintColumns {
                        kind: row.get(0)?,
                        size: row.get(1)?,
                        mtime_sec: row.get(2)?,
                        mtime_nsec: row.get(3)?,
                        birth_sec: row.get(4)?,
                        birth_nsec: row.get(5)?,
                    },
                    privileged_bits: row.get(6)?,
                    virtual_mode: row.get(7)?,
                    virtual_uid: row.get(8)?,
                    virtual_gid: row.get(9)?,
                })
            },
        )
        .optional()
        .map_err(failed("read metadata object"))?
        .map(ObjectRow::decode)
        .transpose()
}

pub(crate) fn read_xattr(
    connection: &Connection,
    id: ObjectId,
    name: &[u8],
) -> Result<Option<Vec<u8>>, MetadataError> {
    let (volume_id, file_id) = id_params(id);
    connection
        .query_row(
            "SELECT value FROM object_xattrs
             WHERE volume_id = ?1 AND file_id = ?2 AND name = ?3",
            params![volume_id.as_slice(), file_id.as_slice(), name],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(failed("read metadata xattr"))
}

pub(crate) fn read_xattrs(
    connection: &Connection,
    id: ObjectId,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, MetadataError> {
    let (volume_id, file_id) = id_params(id);
    let mut statement = connection
        .prepare("SELECT name, value FROM object_xattrs WHERE volume_id = ?1 AND file_id = ?2")
        .map_err(failed("prepare xattr read"))?;
    let rows = statement
        .query_map(params![volume_id.as_slice(), file_id.as_slice()], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(failed("read metadata xattrs"))?;
    let mut xattrs = BTreeMap::new();
    for row in rows {
        let (name, value) = row.map_err(failed("read metadata xattrs"))?;
        if name.is_empty() {
            return Err(corrupt("metadata xattr name is empty"));
        }
        drop(xattrs.insert(name, value));
    }
    Ok(xattrs)
}

pub(crate) fn list_xattr_names(
    connection: &Connection,
    id: ObjectId,
) -> Result<Vec<Vec<u8>>, MetadataError> {
    let (volume_id, file_id) = id_params(id);
    let mut statement = connection
        .prepare(
            "SELECT name FROM object_xattrs
             WHERE volume_id = ?1 AND file_id = ?2
             ORDER BY name",
        )
        .map_err(failed("prepare xattr list"))?;
    let rows = statement
        .query_map(params![volume_id.as_slice(), file_id.as_slice()], |row| {
            row.get::<_, Vec<u8>>(0)
        })
        .map_err(failed("list metadata xattrs"))?;
    let mut names = Vec::new();
    for row in rows {
        let name = row.map_err(failed("list metadata xattrs"))?;
        if name.is_empty() {
            return Err(corrupt("metadata xattr name is empty"));
        }
        names.push(name);
    }
    Ok(names)
}

pub(crate) fn has_any_xattrs(connection: &Connection, id: ObjectId) -> Result<bool, MetadataError> {
    let (volume_id, file_id) = id_params(id);
    let found = connection
        .query_row(
            "SELECT 1 FROM object_xattrs WHERE volume_id = ?1 AND file_id = ?2 LIMIT 1",
            params![volume_id.as_slice(), file_id.as_slice()],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(failed("check remaining xattrs"))?;
    Ok(found.is_some())
}

pub(crate) fn scan_object_fingerprints(
    connection: &Connection,
    mut on_entry: impl FnMut(ObjectId, FileFingerprint),
) -> Result<(), MetadataError> {
    let mut statement = connection
        .prepare(
            "SELECT volume_id, file_id, fingerprint_kind, fingerprint_size,
                    fingerprint_mtime_sec, fingerprint_mtime_nsec,
                    fingerprint_birth_sec, fingerprint_birth_nsec
             FROM objects",
        )
        .map_err(failed("prepare object scan"))?;
    let mut rows = statement
        .query([])
        .map_err(failed("scan metadata objects"))?;
    while let Some(row) = rows.next().map_err(failed("scan metadata objects"))? {
        let raw = (|| -> Result<(ObjectId, FileFingerprint), MetadataError> {
            let volume_bytes: Vec<u8> = row.get(0).map_err(failed("scan metadata objects"))?;
            let file_bytes: Vec<u8> = row.get(1).map_err(failed("scan metadata objects"))?;
            let columns = FingerprintColumns {
                kind: row.get(2).map_err(failed("scan metadata objects"))?,
                size: row.get(3).map_err(failed("scan metadata objects"))?,
                mtime_sec: row.get(4).map_err(failed("scan metadata objects"))?,
                mtime_nsec: row.get(5).map_err(failed("scan metadata objects"))?,
                birth_sec: row.get(6).map_err(failed("scan metadata objects"))?,
                birth_nsec: row.get(7).map_err(failed("scan metadata objects"))?,
            };
            let id = ObjectId::new(
                decode_u64(&volume_bytes, "metadata record has invalid volume id")?,
                decode_u64(&file_bytes, "metadata record has invalid file id")?,
            );
            let fingerprint = columns.decode()?;
            Ok((id, fingerprint))
        })();
        match raw {
            Ok((id, fingerprint)) => on_entry(id, fingerprint),
            Err(MetadataError::Corrupt { .. }) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

pub(crate) fn upsert_object(
    connection: &Connection,
    id: ObjectId,
    fingerprint: FileFingerprint,
    metadata: &StoredMetadata,
) -> Result<(), MetadataError> {
    let (volume_id, file_id) = id_params(id);
    let size = encode_u64(fingerprint.size());
    let mtime = fingerprint.mtime();
    let birth = fingerprint.birth();
    change_rows(
        connection,
        "INSERT INTO objects (
             volume_id, file_id, fingerprint_kind, fingerprint_size,
             fingerprint_mtime_sec, fingerprint_mtime_nsec,
             fingerprint_birth_sec, fingerprint_birth_nsec,
             privileged_bits, virtual_mode, virtual_uid, virtual_gid
         )
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT (volume_id, file_id) DO UPDATE SET
             fingerprint_kind = excluded.fingerprint_kind,
             fingerprint_size = excluded.fingerprint_size,
             fingerprint_mtime_sec = excluded.fingerprint_mtime_sec,
             fingerprint_mtime_nsec = excluded.fingerprint_mtime_nsec,
             fingerprint_birth_sec = excluded.fingerprint_birth_sec,
             fingerprint_birth_nsec = excluded.fingerprint_birth_nsec,
             privileged_bits = excluded.privileged_bits,
             virtual_mode = excluded.virtual_mode,
             virtual_uid = excluded.virtual_uid,
             virtual_gid = excluded.virtual_gid",
        params![
            volume_id.as_slice(),
            file_id.as_slice(),
            kind_text(fingerprint.kind()),
            size.as_slice(),
            mtime.sec(),
            i64::from(mtime.nsec()),
            birth.map(Timestamp::sec),
            birth.map(|ts| i64::from(ts.nsec())),
            i64::from(metadata.privileged_bits.bits()),
            metadata.virtual_mode.map(i64::from),
            metadata.virtual_owner.map(|owner| i64::from(owner.uid)),
            metadata.virtual_owner.map(|owner| i64::from(owner.gid)),
        ],
        "write metadata object",
        &ONE_ROW,
    )
}

pub(crate) fn upsert_xattr(
    connection: &Connection,
    id: ObjectId,
    name: &[u8],
    value: &[u8],
) -> Result<(), MetadataError> {
    let (volume_id, file_id) = id_params(id);
    change_rows(
        connection,
        "INSERT INTO object_xattrs (volume_id, file_id, name, value)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (volume_id, file_id, name) DO UPDATE SET value = excluded.value",
        params![volume_id.as_slice(), file_id.as_slice(), name, value],
        "write metadata xattr",
        &ONE_ROW,
    )
}

pub(crate) fn delete_xattr(
    connection: &Connection,
    id: ObjectId,
    name: &[u8],
) -> Result<bool, MetadataError> {
    let (volume_id, file_id) = id_params(id);
    let removed = change_rows_counted(
        connection,
        "DELETE FROM object_xattrs WHERE volume_id = ?1 AND file_id = ?2 AND name = ?3",
        params![volume_id.as_slice(), file_id.as_slice(), name],
        "remove metadata xattr",
        &AT_MOST_ONE_ROW,
    )?;
    Ok(removed == 1)
}

pub(crate) fn sync_xattrs(
    connection: &Connection,
    id: ObjectId,
    before: &BTreeMap<Vec<u8>, Vec<u8>>,
    after: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<(), MetadataError> {
    let (volume_id, file_id) = id_params(id);
    for name in before.keys().filter(|name| !after.contains_key(*name)) {
        change_rows(
            connection,
            "DELETE FROM object_xattrs WHERE volume_id = ?1 AND file_id = ?2 AND name = ?3",
            params![volume_id.as_slice(), file_id.as_slice(), name],
            "remove metadata xattr",
            &ONE_ROW,
        )?;
    }
    for (name, value) in after
        .iter()
        .filter(|(name, value)| before.get(*name) != Some(*value))
    {
        upsert_xattr(connection, id, name, value)?;
    }
    Ok(())
}

pub(crate) fn delete_object(connection: &Connection, id: ObjectId) -> Result<(), MetadataError> {
    let (volume_id, file_id) = id_params(id);
    change_rows(
        connection,
        "DELETE FROM objects WHERE volume_id = ?1 AND file_id = ?2",
        params![volume_id.as_slice(), file_id.as_slice()],
        "remove metadata object",
        &AT_MOST_ONE_ROW,
    )
}

pub(crate) fn delete_object_written_for(
    connection: &Connection,
    id: ObjectId,
    fingerprint: FileFingerprint,
) -> Result<bool, MetadataError> {
    let (volume_id, file_id) = id_params(id);
    let size = encode_u64(fingerprint.size());
    let mtime = fingerprint.mtime();
    let birth = fingerprint.birth();
    let removed = change_rows_counted(
        connection,
        "DELETE FROM objects
         WHERE volume_id = ?1 AND file_id = ?2 AND fingerprint_kind = ?3
           AND fingerprint_size = ?4 AND fingerprint_mtime_sec = ?5
           AND fingerprint_mtime_nsec = ?6
           AND fingerprint_birth_sec IS ?7 AND fingerprint_birth_nsec IS ?8",
        params![
            volume_id.as_slice(),
            file_id.as_slice(),
            kind_text(fingerprint.kind()),
            size.as_slice(),
            mtime.sec(),
            i64::from(mtime.nsec()),
            birth.map(Timestamp::sec),
            birth.map(|ts| i64::from(ts.nsec())),
        ],
        "remove stale metadata object",
        &AT_MOST_ONE_ROW,
    )?;
    Ok(removed == 1)
}
