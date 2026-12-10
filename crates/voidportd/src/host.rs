// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

pub use voidport_host::{
    Birth, Closed, Closes, DirChunk, DirReadError, FileKind, FileOffset, GraftError, Grafts,
    HostAttr, HostIdentity, HostLocator, IdentityMatch, IfExists, ImmutableFingerprint, MadeEntry,
    MetadataError, MetadataStore, NodeIdentity, Opened, PresentOutcome, Privileged, PrivilegedBits,
    PrivilegedRecord, RawDirEntry, RecordHome, RecordMove, RecordedKind, ReopenPolicy,
    ReopenedBacking, SidecarDocument, SidecarMetadataStore, SidecarRow, StoredMetadata,
    StripReason, SynthesizedTimes, Transfer, TransferError, WatchId, XattrMetadataStore, attr,
    closes, dir, direct, metadata, open, sidecar, synthesized_attr, xattr,
};

pub mod lease {
    pub use voidport_host::lease::LeaseKind as Kind;
    pub use voidport_host::lease::*;
}

pub mod lock {
    pub use voidport_host::lock::*;
}
