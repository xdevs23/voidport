// SPDX-License-Identifier: AGPL-3.0-only

use std::io;

use voidport_meta::MetadataError;

// Linux asm-generic errno values (include/uapi/asm-generic/errno-base.h and errno.h).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("storage error (errno {0})")]
pub struct StorageError(i32);

impl StorageError {
    pub const PERM: Self = Self(1);
    pub const NOENT: Self = Self(2);
    pub const IO: Self = Self(5);
    pub const TOOBIG: Self = Self(7);
    pub const BADF: Self = Self(9);
    pub const NOMEM: Self = Self(12);
    pub const ACCESS: Self = Self(13);
    pub const BUSY: Self = Self(16);
    pub const EXIST: Self = Self(17);
    pub const NOTDIR: Self = Self(20);
    pub const INVAL: Self = Self(22);
    pub const NOSPC: Self = Self(28);
    pub const ROFS: Self = Self(30);
    pub const RANGE: Self = Self(34);
    pub const NOSYS: Self = Self(38);
    pub const LOOP: Self = Self(40);
    pub const NODATA: Self = Self(61);
    pub const OVERFLOW: Self = Self(75);
    pub const OPNOTSUPP: Self = Self(95);
    pub const DQUOT: Self = Self(122);

    #[must_use]
    pub const fn from_raw_errno(errno: i32) -> Self {
        Self(errno)
    }

    #[must_use]
    pub const fn raw_errno(self) -> i32 {
        self.0
    }

    #[must_use]
    pub const fn is_not_supported(self) -> bool {
        matches!(self, Self::OPNOTSUPP | Self::NOSYS)
    }

    #[must_use]
    pub const fn is_no_data(self) -> bool {
        matches!(self, Self::NODATA)
    }

    #[must_use]
    pub fn from_metadata_error(error: &MetadataError) -> Self {
        match error {
            MetadataError::Unsupported => Self::OPNOTSUPP,
            MetadataError::Busy => Self::BUSY,
            MetadataError::ReadOnly => Self::ROFS,
            MetadataError::PermissionDenied => Self::PERM,
            MetadataError::AlreadyExists => Self::EXIST,
            MetadataError::NotFound => Self::NODATA,
            MetadataError::NoSpace => Self::NOSPC,
            MetadataError::ValueTooLarge => Self::TOOBIG,
            MetadataError::InvalidValue { .. } | MetadataError::InvalidPath { .. } => Self::INVAL,
            MetadataError::Io { source, .. } => {
                source.raw_os_error().map_or(Self::IO, Self::from_raw_errno)
            }
            _ => Self::IO,
        }
    }

    #[must_use]
    pub fn to_metadata_error(self, operation: &'static str) -> MetadataError {
        match self {
            Self::OPNOTSUPP | Self::NOSYS => MetadataError::Unsupported,
            Self::ROFS => MetadataError::ReadOnly,
            Self::ACCESS | Self::PERM => MetadataError::PermissionDenied,
            Self::NOSPC | Self::DQUOT => MetadataError::NoSpace,
            Self::TOOBIG => MetadataError::ValueTooLarge,
            other => MetadataError::Io {
                operation,
                source: io::Error::from_raw_os_error(other.raw_errno()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_error_predicates_and_metadata_conversions_match_wire_errnos() {
        assert!(StorageError::OPNOTSUPP.is_not_supported());
        assert!(StorageError::NOSYS.is_not_supported());
        assert!(!StorageError::IO.is_not_supported());
        assert!(StorageError::NODATA.is_no_data());
        assert!(!StorageError::NOENT.is_no_data());

        assert_eq!(
            StorageError::from_raw_errno(StorageError::OPNOTSUPP.raw_errno()),
            StorageError::OPNOTSUPP
        );
        assert_eq!(
            StorageError::from_metadata_error(&MetadataError::Unsupported),
            StorageError::OPNOTSUPP
        );
        assert_eq!(
            StorageError::from_metadata_error(&MetadataError::AlreadyExists),
            StorageError::EXIST
        );
        assert_eq!(
            StorageError::from_metadata_error(&MetadataError::NotFound),
            StorageError::NODATA
        );
        assert!(matches!(
            StorageError::OPNOTSUPP.to_metadata_error("op"),
            MetadataError::Unsupported
        ));
    }
}
