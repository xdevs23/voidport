// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

pub use voidport_host::{
    Birth, Closed, Closes, DirChunk, DirReadError, FdXattrIo, FileKind, FileOffset, GraftError,
    Grafts, HostAttr, HostIdentity, IdentityMatch, IfExists, ImmutableFingerprint, NodeIdentity,
    Opened, PresentOutcome, RawDirEntry, ReopenPolicy, ReopenedBacking, SynthesizedTimes, Transfer,
    TransferError, VolumeIds, WatchId, attr, closes, dir, direct, metadata, open, synthesized_attr,
    xattr,
};

pub mod lease {
    pub use voidport_host::lease::LeaseKind as Kind;
    pub use voidport_host::lease::*;
}

pub mod lock {
    pub use voidport_host::lock::*;
}
