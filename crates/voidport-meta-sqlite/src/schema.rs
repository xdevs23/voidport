// SPDX-License-Identifier: AGPL-3.0-only

use rusqlite::{Connection, TransactionBehavior};
use voidport_meta::{MetadataError, NSEC_PER_SEC, PRIVILEGED_BITS, VIRTUAL_MODE_MASK};

use crate::failure::failed;

pub(crate) const SCHEMA_VERSION: u32 = 1;

// https://www.sqlite.org/stricttables.html (STRICT tables added in SQLite 3.37.0)
const MIN_SQLITE_VERSION: i32 = 3_037_000;

pub(crate) fn check_sqlite_version() -> Result<(), MetadataError> {
    if rusqlite::version_number() < MIN_SQLITE_VERSION {
        return Err(MetadataError::IncompatibleBackend {
            required: "SQLite 3.37.0 or newer",
            actual: rusqlite::version().to_owned(),
        });
    }
    Ok(())
}

fn schema_sql() -> String {
    format!(
        "
CREATE TABLE objects (
    volume_id BLOB NOT NULL CHECK (length(volume_id) = 8),
    file_id BLOB NOT NULL CHECK (length(file_id) = 8),
    fingerprint_kind TEXT NOT NULL CHECK (fingerprint_kind IN ('directory', 'symlink', 'regular', 'other')),
    fingerprint_size BLOB NOT NULL CHECK (length(fingerprint_size) = 8),
    fingerprint_mtime_sec INTEGER NOT NULL,
    fingerprint_mtime_nsec INTEGER NOT NULL CHECK (fingerprint_mtime_nsec >= 0 AND fingerprint_mtime_nsec < {nsec_per_sec}),
    fingerprint_birth_sec INTEGER,
    fingerprint_birth_nsec INTEGER,
    privileged_bits INTEGER NOT NULL CHECK (privileged_bits >= 0 AND (privileged_bits & ~{privileged_bits}) = 0),
    virtual_mode INTEGER CHECK (virtual_mode IS NULL OR (virtual_mode >= 0 AND virtual_mode <= {virtual_mode_mask})),
    virtual_uid INTEGER CHECK (virtual_uid IS NULL OR (virtual_uid >= 0 AND virtual_uid <= {max_u32})),
    virtual_gid INTEGER CHECK (virtual_gid IS NULL OR (virtual_gid >= 0 AND virtual_gid <= {max_u32})),
    CHECK ((fingerprint_birth_sec IS NULL) = (fingerprint_birth_nsec IS NULL)),
    CHECK (fingerprint_birth_nsec IS NULL OR (fingerprint_birth_nsec >= 0 AND fingerprint_birth_nsec < {nsec_per_sec})),
    CHECK ((virtual_uid IS NULL) = (virtual_gid IS NULL)),
    PRIMARY KEY (volume_id, file_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE object_xattrs (
    volume_id BLOB NOT NULL CHECK (length(volume_id) = 8),
    file_id BLOB NOT NULL CHECK (length(file_id) = 8),
    name BLOB NOT NULL CHECK (length(name) > 0),
    value BLOB NOT NULL,
    PRIMARY KEY (volume_id, file_id, name),
    FOREIGN KEY (volume_id, file_id) REFERENCES objects (volume_id, file_id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
",
        nsec_per_sec = NSEC_PER_SEC,
        privileged_bits = PRIVILEGED_BITS,
        virtual_mode_mask = VIRTUAL_MODE_MASK,
        max_u32 = u32::MAX,
    )
}

pub(crate) fn schema_version(connection: &Connection) -> Result<u32, MetadataError> {
    let version = connection
        .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .map_err(failed("read schema version"))?;
    u32::try_from(version).map_err(|_| MetadataError::Corrupt {
        detail: "metadata database has negative schema version",
    })
}

pub(crate) fn prepare_schema(connection: &mut Connection) -> Result<(), MetadataError> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(failed("begin schema migration"))?;
    match schema_version(&transaction)? {
        0 => {
            let ddl = schema_sql();
            transaction
                .execute_batch(&ddl)
                .map_err(failed("create metadata tables"))?;
            transaction
                .pragma_update(None, "user_version", SCHEMA_VERSION)
                .map_err(failed("write schema version"))?;
        }
        SCHEMA_VERSION => {}
        found => {
            return Err(MetadataError::SchemaVersion {
                found,
                supported: SCHEMA_VERSION,
            });
        }
    }
    transaction.commit().map_err(failed("commit schema"))
}
