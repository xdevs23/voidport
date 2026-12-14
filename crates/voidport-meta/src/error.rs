// SPDX-License-Identifier: AGPL-3.0-only

use std::error::Error;
use std::io;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MetadataError {
    #[error("metadata storage is not supported for this target")]
    Unsupported,
    #[error("metadata storage is busy")]
    Busy,
    #[error("metadata storage is read-only")]
    ReadOnly,
    #[error("metadata operation denied")]
    PermissionDenied,
    #[error("metadata entry already exists")]
    AlreadyExists,
    #[error("metadata entry not found")]
    NotFound,
    #[error("metadata storage has no space left")]
    NoSpace,
    #[error("metadata value exceeds storage size limit")]
    ValueTooLarge,
    #[error("metadata value is invalid: {detail}")]
    InvalidValue { detail: &'static str },
    #[error("metadata record is corrupt: {detail}")]
    Corrupt { detail: &'static str },
    #[error("metadata path is invalid: {detail}")]
    InvalidPath { detail: &'static str },
    #[error("metadata schema version {found} exceeds supported version {supported}")]
    SchemaVersion { found: u32, supported: u32 },
    #[error("metadata backend requires {required}, found {actual}")]
    IncompatibleBackend {
        required: &'static str,
        actual: String,
    },
    #[error("metadata I/O failed during {operation}")]
    Io {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("metadata backend failed during {operation}")]
    Backend {
        operation: &'static str,
        #[source]
        source: Box<dyn Error + Send + Sync>,
    },
}
