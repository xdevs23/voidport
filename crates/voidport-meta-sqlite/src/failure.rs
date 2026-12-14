// SPDX-License-Identifier: AGPL-3.0-only

use rusqlite::ErrorCode;
use voidport_meta::MetadataError;

pub(crate) fn failed(operation: &'static str) -> impl Fn(rusqlite::Error) -> MetadataError {
    move |error| match error.sqlite_error() {
        Some(failure) => match failure.code {
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => MetadataError::Busy,
            ErrorCode::DiskFull => MetadataError::NoSpace,
            ErrorCode::ReadOnly => MetadataError::ReadOnly,
            ErrorCode::PermissionDenied => MetadataError::PermissionDenied,
            ErrorCode::TooBig => MetadataError::ValueTooLarge,
            ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase => MetadataError::Corrupt {
                detail: "metadata database file is corrupt or not a database",
            },
            _ => MetadataError::Backend {
                operation,
                source: Box::new(error),
            },
        },
        None => MetadataError::Backend {
            operation,
            source: Box::new(error),
        },
    }
}
