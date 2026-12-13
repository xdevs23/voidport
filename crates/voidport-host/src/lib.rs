// SPDX-License-Identifier: AGPL-3.0-only

#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod attr;
pub mod closes;
pub mod dir;
pub mod direct;
pub mod fs_ops;
pub mod io_uring;
pub mod lease;
pub mod lock;
pub mod metadata;
pub mod open;
pub mod reclaim;
pub mod sidecar;
pub mod xattr;

#[cfg(test)]
mod tests;

use std::io;

use rustix::io::Errno;

pub use attr::{
    Birth, FileKind, HostAttr, HostIdentity, IdentityMatch, NodeIdentity, PresentOutcome,
    SynthesizedTimes, synthesized_attr,
};
pub use closes::{Closed, Closes, WatchId};
pub use dir::{
    DirChunk, DirReadError, RawDirEntry, default_dir_buf_size, read_dir_chunk, seek_dir,
};
pub use direct::{
    FileOffset, Transfer, TransferError, fallocate, fdatasync, fsync, ftruncate, pread, preadv,
    pwrite, pwritev2, pwritev2_append, set_direct,
};
pub use fs_ops::{
    AtomicWriteError, chmod_fd, chown_fd, fstatfs, fstatvfs, getrandom_bytes, linkat_fd, mkdirat,
    mknodat, readlink_fd, renameat_with, symlinkat, unlinkat, utimens_fd, write_and_rename,
};
pub use io_uring::{HostIo, IntoSharedFd, IoUringReactor, SharedFd, TransferFd};
pub use lease::{Breaks, LeaseError, LeaseKind};
pub use lock::{Conflict, FlockMode, Interrupt, LockKind, LockRange};
pub use metadata::{
    MODE_PERM_MASK, MetadataError, MetadataStore, PRIVILEGED_BITS, Privileged, PrivilegedBits,
    StoredMetadata, StripReason, XattrMetadataStore, host_mode, host_mode_with_owner_floor,
};
pub use open::{
    CONTAINMENT, GraftError, Grafts, IfExists, ImmutableFingerprint, MadeEntry, Opened, PIN_FLAGS,
    ReopenPolicy, ReopenedBacking, create_or_pin, dup, open_without_waiting, out_of_descriptors,
    pin_child, pin_relative, pin_relative_no_symlinks, proc_path, reopen, reopen_backing,
    reopen_backing_without_waiting,
};
pub use reclaim::{confine_arenas, trim_heap};
pub use sidecar::{
    HostLocator, PrivilegedRecord, RecordHome, RecordMove, RecordedKind, SidecarDocument,
    SidecarMetadataStore, SidecarRow,
};
pub use xattr::{
    ChildXattrProbe, POSIX_ACL_ACCESS, POSIX_ACL_DEFAULT, USER_VOIDPORT_MODE, USER_VOIDPORT_PREFIX,
    filter_guest_xattr_list, get_xattr_checked, is_internal_xattr, is_posix_acl,
    list_xattr_checked, remove_xattr_checked, set_xattr_checked, size_xattr_checked,
};

#[inline]
pub(crate) fn retry_eintr<T>(mut op: impl FnMut() -> Result<T, Errno>) -> Result<T, Errno> {
    loop {
        match op() {
            Err(Errno::INTR) => {}
            other => return other,
        }
    }
}

#[inline]
pub(crate) fn retry_eintr_io<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match op() {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

#[inline]
pub(crate) fn last_errno() -> Errno {
    Errno::from_raw_os_error(
        io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO),
    )
}

pub(crate) const fn c_int_of(raw: u32) -> libc::c_int {
    assert!(
        raw <= libc::c_int::MAX.cast_unsigned(),
        "constant fits c_int"
    );
    raw.cast_signed()
}

pub(crate) const fn c_short_of(raw: libc::c_int) -> libc::c_short {
    let bytes = raw.to_le_bytes();
    let narrow = libc::c_short::from_le_bytes([bytes[0], bytes[1]]);
    assert!(narrow as libc::c_int == raw, "constant fits c_short");
    narrow
}

pub(crate) const fn u16_of(raw: u32) -> u16 {
    let bytes = raw.to_le_bytes();
    let narrow = u16::from_le_bytes([bytes[0], bytes[1]]);
    assert!(narrow as u32 == raw, "constant fits u16");
    narrow
}
