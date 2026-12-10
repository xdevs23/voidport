// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, ResolveFlags, fcntl_getfl, fcntl_setfl, open, openat,
    openat2, readlinkat, unlinkat,
};
use rustix::io::{Errno, fcntl_dupfd_cloexec};
use voidport_actor::try_vec_with_capacity;
use voidport_rules::{
    EffectiveMode, HostBacking, HostTarget, Name, NamespacePath, Resolution, RuleTable,
};

use crate::attr::{FileKind, HostAttr, NodeIdentity};
use crate::metadata::host_mode;
use crate::retry_eintr;

pub const CONTAINMENT: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_MAGICLINKS);
pub const PIN_FLAGS: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);
const MODE_PERM_MASK: u32 = 0o7777;

#[derive(Debug, Default)]
pub struct Grafts {
    pinned: BTreeMap<HostTarget, PinnedGraft>,
}

#[derive(Debug)]
struct PinnedGraft {
    fd: OwnedFd,
    kind: Option<FileKind>,
}

impl Grafts {
    /// # Errors
    /// Returns [`GraftError`] with the first graft target that fails to open or `statx`.
    pub fn pin(table: &RuleTable) -> Result<Self, GraftError> {
        let mut pinned = BTreeMap::new();
        for target in table.graft_targets() {
            let fd = retry_eintr(|| openat(CWD, target.as_str(), PIN_FLAGS, Mode::empty()))
                .map_err(|source| GraftError {
                    target: target.clone(),
                    source,
                })?;
            let kind = match HostAttr::of(fd.as_fd()) {
                Ok(attr) => Some(attr.kind()),
                Err(Errno::NOENT) => None,
                Err(source) => {
                    return Err(GraftError {
                        target: target.clone(),
                        source,
                    });
                }
            };
            drop(pinned.insert(target.clone(), PinnedGraft { fd, kind }));
        }
        Ok(Self { pinned })
    }

    #[must_use]
    pub fn get(&self, target: &HostTarget) -> Option<BorrowedFd<'_>> {
        self.pinned.get(target).map(|graft| graft.fd.as_fd())
    }

    #[must_use]
    pub fn kind(&self, target: &HostTarget) -> Option<FileKind> {
        self.pinned.get(target)?.kind
    }

    #[must_use]
    pub fn graft_of(&self, backing: &HostBacking) -> Option<BorrowedFd<'_>> {
        self.get(backing.graft())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.pinned.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pinned.is_empty()
    }
}

impl PartialEq for Grafts {
    fn eq(&self, other: &Self) -> bool {
        self.pinned.keys().eq(other.pinned.keys())
    }
}

impl Eq for Grafts {}

#[derive(Debug, thiserror::Error)]
#[error("cannot open graft target {target}")]
pub struct GraftError {
    pub target: HostTarget,
    #[source]
    pub source: Errno,
}

#[must_use]
pub const fn out_of_descriptors(errno: Errno) -> bool {
    matches!(errno, Errno::MFILE | Errno::NFILE)
}

/// # Errors
/// Returns the host errno from `openat2` (including `ENOENT`, `EXDEV`, or `EMFILE`/`ENFILE`).
pub fn pin_child(parent: BorrowedFd<'_>, name: &Name) -> Result<OwnedFd, Errno> {
    retry_eintr(|| {
        openat2(
            parent,
            name.as_bytes(),
            PIN_FLAGS,
            Mode::empty(),
            CONTAINMENT,
        )
    })
}

/// # Errors
/// Returns the host errno from `dup` or `openat2`, or `ENOMEM` on allocation failure.
pub fn pin_relative(graft: BorrowedFd<'_>, relative: &[Name]) -> Result<OwnedFd, Errno> {
    pin_relative_with(graft, relative, CONTAINMENT)
}

/// # Errors
/// Returns the host errno from `dup` or `openat2` (including `ELOOP` on any symlink), or `ENOMEM`.
pub fn pin_relative_no_symlinks(
    graft: BorrowedFd<'_>,
    relative: &[Name],
) -> Result<OwnedFd, Errno> {
    pin_relative_with(
        graft,
        relative,
        CONTAINMENT.union(ResolveFlags::NO_SYMLINKS),
    )
}

fn pin_relative_with(
    graft: BorrowedFd<'_>,
    relative: &[Name],
    resolve: ResolveFlags,
) -> Result<OwnedFd, Errno> {
    if relative.is_empty() {
        return dup(graft);
    }
    let path = join_components(relative)?;
    retry_eintr(|| openat2(graft, path.as_slice(), PIN_FLAGS, Mode::empty(), resolve))
}

fn join_components(components: &[Name]) -> Result<Vec<u8>, Errno> {
    let total = components
        .iter()
        .map(|component| component.as_bytes().len())
        .sum::<usize>()
        .saturating_add(components.len().saturating_sub(1));
    let mut path = try_vec_with_capacity(total).map_err(|_| Errno::NOMEM)?;
    for (index, component) in components.iter().enumerate() {
        if index > 0 {
            path.push(b'/');
        }
        path.extend_from_slice(component.as_bytes());
    }
    Ok(path)
}

/// # Errors
/// Returns the host errno from `F_DUPFD_CLOEXEC`.
pub fn dup(fd: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    retry_eintr(|| fcntl_dupfd_cloexec(fd, 0))
}

/// # Errors
/// Returns the host errno from opening `/proc/self/fd/<fd>`.
pub fn reopen(pinned: BorrowedFd<'_>, flags: OFlags) -> Result<OwnedFd, Errno> {
    let path = proc_path(pinned);
    retry_eintr(|| open(path.as_str(), flags | OFlags::CLOEXEC, Mode::empty()))
}

/// # Errors
/// Returns `EWOULDBLOCK` if opening would block on a host lease break, or any host errno from
/// `open` or `F_SETFL`.
pub fn open_without_waiting(pinned: BorrowedFd<'_>, flags: OFlags) -> Result<OwnedFd, Errno> {
    let fd = reopen(pinned, flags | OFlags::NONBLOCK)?;
    if !flags.contains(OFlags::NONBLOCK) {
        let status = retry_eintr(|| fcntl_getfl(&fd))?;
        retry_eintr(|| fcntl_setfl(&fd, status.difference(OFlags::NONBLOCK)))?;
    }
    Ok(fd)
}

#[must_use]
pub fn proc_path(fd: BorrowedFd<'_>) -> String {
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IfExists {
    Refuse,
    Open,
}

#[derive(Debug)]
pub struct Opened {
    pub pinned: OwnedFd,
    pub created: Option<OwnedFd>,
}

/// # Errors
/// Returns the host errno from `openat2` or reopening the newly created descriptor as `O_PATH`.
pub fn create_or_pin(
    parent: BorrowedFd<'_>,
    name: &Name,
    mode: Mode,
    if_exists: IfExists,
) -> Result<Opened, Errno> {
    let create_flags =
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let safe_mode = Mode::from_bits_truncate(host_mode(mode.bits()));
    loop {
        match (
            retry_eintr(|| {
                openat2(
                    parent,
                    name.as_bytes(),
                    create_flags,
                    safe_mode,
                    CONTAINMENT,
                )
            }),
            if_exists,
        ) {
            (Ok(fd), _) => match reopen(fd.as_fd(), OFlags::PATH) {
                Ok(pinned) => {
                    return Ok(Opened {
                        pinned,
                        created: Some(fd),
                    });
                }
                Err(err) => {
                    cleanup_created(parent, name, fd.as_fd());
                    return Err(err);
                }
            },
            (Err(Errno::EXIST), IfExists::Open) => match pin_child(parent, name) {
                Ok(pinned) => {
                    return Ok(Opened {
                        pinned,
                        created: None,
                    });
                }
                Err(Errno::NOENT) => {}
                Err(err) => return Err(err),
            },
            (Err(err), _) => return Err(err),
        }
    }
}

fn cleanup_created(parent: BorrowedFd<'_>, name: &Name, created: BorrowedFd<'_>) {
    let Ok(created_id) = HostAttr::of(created).map(|attr| attr.node_identity()) else {
        return;
    };
    let Ok(child_id) = HostAttr::of_child(parent, name).map(|attr| attr.node_identity()) else {
        return;
    };
    if created_id.matches(&child_id)
        && let Err(errno) = retry_eintr(|| unlinkat(parent, name.as_bytes(), AtFlags::empty()))
    {
        tracing::debug!(%errno, "failed to unlink newly created file after O_PATH reopen failure");
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MadeEntry<'a> {
    Directory,
    Fifo,
    Socket,
    Symlink(&'a [u8]),
}

impl MadeEntry<'_> {
    /// # Errors
    /// Returns the host errno from `readlinkat` when verifying a symlink target.
    pub fn matches(
        self,
        pinned: BorrowedFd<'_>,
        found: &HostAttr,
        made_by: u32,
    ) -> Result<bool, Errno> {
        let new_links = match self {
            Self::Directory => 1..=2,
            Self::Fifo | Self::Socket | Self::Symlink(_) => 1..=1,
        };
        let made_here = FileType::from_raw_mode(found.host_mode()) == self.file_type()
            && found.owner().uid == made_by
            && new_links.contains(&found.link_count());
        match self {
            Self::Symlink(target) if made_here => {
                let actual = retry_eintr(|| readlinkat(pinned, "", Vec::new()))?;
                Ok(actual.as_bytes() == target)
            }
            _ => Ok(made_here),
        }
    }

    #[must_use]
    pub const fn file_type(self) -> FileType {
        match self {
            Self::Directory => FileType::Directory,
            Self::Fifo => FileType::Fifo,
            Self::Socket => FileType::Socket,
            Self::Symlink(_) => FileType::Symlink,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImmutableFingerprint {
    pub size: u64,
    pub perm_mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
}

impl ImmutableFingerprint {
    #[must_use]
    pub fn from_attr(attr: &HostAttr) -> Self {
        let owner = attr.owner();
        let (sec, nsec) = attr.mtime();
        Self {
            size: attr.size(),
            perm_mode: attr.host_mode() & MODE_PERM_MASK,
            uid: owner.uid,
            gid: owner.gid,
            mtime_sec: sec,
            mtime_nsec: nsec,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReopenPolicy {
    Strict,
    ImmutableRebind(ImmutableFingerprint),
}

#[derive(Debug)]
pub struct ReopenedBacking {
    pub fd: OwnedFd,
    pub attr: HostAttr,
    pub identity: NodeIdentity,
    pub mode: EffectiveMode,
    pub rebound: bool,
}

fn requests_write(flags: OFlags) -> bool {
    flags.intersects(OFlags::WRONLY | OFlags::RDWR | OFlags::TRUNC | OFlags::APPEND)
}

/// # Errors
/// Returns `ESTALE` if the live rule hid or removed the entry, the host entry vanished, or the
/// node identity diverged under the active [`ReopenPolicy`]; `EROFS` if write flags are requested
/// on a live read-only or immutable rule; `ENXIO` if a non-`O_PATH` open targets a special host
/// node (`FileKind::Other`); or the underlying host errno.
pub fn reopen_backing(
    table: &RuleTable,
    grafts: &Grafts,
    path: &NamespacePath,
    flags: OFlags,
    expected: &NodeIdentity,
    policy: ReopenPolicy,
) -> Result<ReopenedBacking, Errno> {
    reopen_backing_inner(table, grafts, path, flags, expected, policy, false)
}

/// # Errors
/// As [`reopen_backing`], plus `EWOULDBLOCK` if opening would wait on a host lease break.
pub fn reopen_backing_without_waiting(
    table: &RuleTable,
    grafts: &Grafts,
    path: &NamespacePath,
    flags: OFlags,
    expected: &NodeIdentity,
    policy: ReopenPolicy,
) -> Result<ReopenedBacking, Errno> {
    reopen_backing_inner(table, grafts, path, flags, expected, policy, true)
}

fn reopen_backing_inner(
    table: &RuleTable,
    grafts: &Grafts,
    path: &NamespacePath,
    flags: OFlags,
    expected: &NodeIdentity,
    policy: ReopenPolicy,
    without_waiting: bool,
) -> Result<ReopenedBacking, Errno> {
    let Resolution::HostBacked { backing, mode } = table.resolve_path(path) else {
        return Err(Errno::STALE);
    };
    if requests_write(flags) && !mode.is_writable() {
        return Err(Errno::ROFS);
    }
    let graft = grafts.graft_of(&backing).ok_or(Errno::STALE)?;
    let pinned = match pin_relative(graft, backing.relative()) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NOTDIR) => return Err(Errno::STALE),
        Err(err) => return Err(err),
    };
    let attr = HostAttr::of(pinned.as_fd())?;
    let found = attr.node_identity();
    if !flags.contains(OFlags::PATH) && found.kind == FileKind::Other {
        return Err(Errno::NXIO);
    }
    let rebound = if expected.matches(&found) {
        false
    } else {
        match (policy, mode.is_immutable()) {
            (ReopenPolicy::ImmutableRebind(fingerprint), true)
                if expected.kind == FileKind::Regular
                    && found.kind == FileKind::Regular
                    && ImmutableFingerprint::from_attr(&attr) == fingerprint =>
            {
                true
            }
            _ => return Err(Errno::STALE),
        }
    };
    let fd = if flags.contains(OFlags::PATH) {
        pinned
    } else if without_waiting {
        open_without_waiting(pinned.as_fd(), flags)?
    } else {
        reopen(pinned.as_fd(), flags)?
    };
    Ok(ReopenedBacking {
        fd,
        attr,
        identity: found,
        mode,
        rebound,
    })
}
