// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

mod bits;
mod error;
mod metadata;
mod object;
mod store;

pub use bits::{
    LEGACY_MODE_XATTR_NAME, MODE_PERM_MASK, PRIVILEGED_BITS, Privileged, PrivilegedBits,
    StripReason, VIRTUAL_MODE_MASK, decode_legacy_mode, host_mode,
};
pub use error::MetadataError;
pub use metadata::{SECURITY_CAPABILITY_XATTR, StoredMetadata, VirtualOwner, validate_xattr_name};
pub use object::{
    FileFingerprint, FileKind, MetadataTarget, NSEC_PER_SEC, ObjectId, Timestamp, XattrIo,
};
pub use store::{LiveStatus, MetadataCapabilities, MetadataStore, NullMetadataStore, XattrSetMode};
