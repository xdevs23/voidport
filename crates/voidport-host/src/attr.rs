// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::CString;
use std::fmt;
use std::num::NonZeroU32;
use std::os::fd::BorrowedFd;
use std::path::Path;
use std::time::SystemTime;

use rustix::fs::{AtFlags, CWD, FileType, Statx, StatxFlags, makedev, statx};
use rustix::io::Errno;
use voidport_backend::{BackendAttr, ZERO_TIMESTAMP, host_mode_with_owner_floor, mode_bits};
use voidport_meta::{MODE_PERM_MASK, Privileged, Timestamp, VirtualOwner, host_mode};
use voidport_proto::attr::{Attr, Timespec, file_type};
use voidport_rules::{GuestIds, HostIds, Name, OwnerPresentation, Ownership};
use zerocopy::byteorder::little_endian::{U32, U64};

use crate::io_uring::{HostIo, IntoSharedFd};
use crate::retry_eintr;

const SYNTHESIZED_NLINK: u32 = 2;
const SYNTHESIZED_DIR_PERMISSIONS: u32 = 0o555;
const NSEC_PER_SEC: u32 = 1_000_000_000;
const WANTED: StatxFlags = StatxFlags::BASIC_STATS.union(StatxFlags::BTIME);

fn synthesized_blksize() -> u32 {
    u32::try_from(rustix::param::page_size()).unwrap_or(u32::MAX)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynthesizedTimes(Timespec);

impl SynthesizedTimes {
    #[must_use]
    pub fn at_startup() -> Self {
        Self::at(SystemTime::now())
    }

    #[must_use]
    pub fn at(now: SystemTime) -> Self {
        let since_epoch = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        Self(Timespec::new(
            i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX),
            since_epoch.subsec_nanos(),
        ))
    }

    #[must_use]
    pub const fn timestamp(self) -> Timespec {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileKind {
    Directory,
    Symlink,
    Regular,
    Other,
}

impl FileKind {
    #[must_use]
    pub fn of(mode: u32) -> Self {
        match FileType::from_raw_mode(mode) {
            FileType::Directory => Self::Directory,
            FileType::Symlink => Self::Symlink,
            FileType::RegularFile => Self::Regular,
            _ => Self::Other,
        }
    }

    #[must_use]
    pub const fn is_directory(self) -> bool {
        matches!(self, Self::Directory)
    }

    #[must_use]
    pub fn dirent_type(self, mode: u32) -> u32 {
        match self {
            Self::Directory => file_type::DIR,
            Self::Symlink => file_type::LNK,
            Self::Regular => file_type::REG,
            Self::Other => match FileType::from_raw_mode(mode) {
                FileType::CharacterDevice => file_type::CHR,
                FileType::BlockDevice => file_type::BLK,
                FileType::Fifo => file_type::FIFO,
                FileType::Socket => file_type::SOCK,
                _ => file_type::UNKNOWN,
            },
        }
    }
}

impl From<voidport_meta::FileKind> for FileKind {
    fn from(kind: voidport_meta::FileKind) -> Self {
        match kind {
            voidport_meta::FileKind::Directory => Self::Directory,
            voidport_meta::FileKind::Symlink => Self::Symlink,
            voidport_meta::FileKind::Regular => Self::Regular,
            voidport_meta::FileKind::Other => Self::Other,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostIdentity {
    pub device: u64,
    pub inode: u64,
    pub kind: FileKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeIdentity {
    pub device: u64,
    pub inode: u64,
    pub kind: FileKind,
    pub birth: Option<Birth>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Birth {
    seconds: i64,
    nanoseconds_and_one: NonZeroU32,
}

impl Birth {
    #[must_use]
    pub fn new(seconds: i64, nanoseconds: u32) -> Option<Self> {
        if nanoseconds >= NSEC_PER_SEC {
            return None;
        }
        Some(Self {
            seconds,
            nanoseconds_and_one: NonZeroU32::new(nanoseconds.checked_add(1)?)?,
        })
    }

    #[must_use]
    pub const fn seconds(self) -> i64 {
        self.seconds
    }

    #[must_use]
    pub const fn nanoseconds(self) -> u32 {
        self.nanoseconds_and_one.get() - 1
    }
}

impl fmt::Debug for Birth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Birth")
            .field("seconds", &self.seconds())
            .field("nanoseconds", &self.nanoseconds())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityMatch {
    Different,
    ProvenByBirth,
    ByNumbers,
}

impl NodeIdentity {
    #[must_use]
    pub fn from_backend_attr(attr: &BackendAttr) -> Self {
        Self {
            device: attr.device(),
            inode: attr.inode(),
            kind: attr.kind().into(),
            birth: attr.birth().and_then(|b| Birth::new(b.sec(), b.nsec())),
        }
    }

    #[must_use]
    pub fn matching(&self, found: &Self) -> IdentityMatch {
        if !self.names(found.host_identity()) {
            return IdentityMatch::Different;
        }
        match (self.birth, found.birth) {
            (Some(recorded), Some(now)) if recorded == now => IdentityMatch::ProvenByBirth,
            (Some(_), Some(_)) => IdentityMatch::Different,
            _ => IdentityMatch::ByNumbers,
        }
    }

    #[must_use]
    pub fn matches(&self, found: &Self) -> bool {
        self.matching(found) != IdentityMatch::Different
    }

    #[must_use]
    pub fn names(&self, entry: HostIdentity) -> bool {
        self.device == entry.device && self.inode == entry.inode && self.kind == entry.kind
    }

    #[must_use]
    pub const fn host_identity(&self) -> HostIdentity {
        HostIdentity {
            device: self.device,
            inode: self.inode,
            kind: self.kind,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresentOutcome {
    Visible(Attr),
    HiddenOwner,
    DeviceNumberTooWide,
}

impl PresentOutcome {
    #[must_use]
    pub const fn into_attr(self) -> Option<Attr> {
        match self {
            Self::Visible(attr) => Some(attr),
            Self::HiddenOwner | Self::DeviceNumberTooWide => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HostAttr {
    stat: Statx,
    atime: Timestamp,
    mtime: Timestamp,
    ctime: Timestamp,
    birth: Option<Birth>,
}

impl HostAttr {
    pub fn of(fd: BorrowedFd<'_>) -> Result<Self, Errno> {
        let stat = retry_eintr(|| {
            statx(
                fd,
                "",
                AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
                WANTED,
            )
        })?;
        Self::from_statx(stat)
    }

    pub fn of_host_path(path: &Path) -> Result<Self, Errno> {
        let stat = retry_eintr(|| statx(CWD, path, AtFlags::SYMLINK_NOFOLLOW, WANTED))?;
        Self::from_statx(stat)
    }

    pub fn of_child(parent: BorrowedFd<'_>, name: &Name) -> Result<Self, Errno> {
        let stat =
            retry_eintr(|| statx(parent, name.as_bytes(), AtFlags::SYMLINK_NOFOLLOW, WANTED))?;
        Self::from_statx(stat)
    }

    pub async fn of_io(io: &HostIo, fd: impl IntoSharedFd) -> Result<Self, Errno> {
        let stat = io
            .statx(
                fd,
                CString::default(),
                AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
                WANTED,
            )
            .await?;
        Self::from_statx(stat)
    }

    pub async fn of_child_io(
        io: &HostIo,
        parent: impl IntoSharedFd,
        name: &Name,
    ) -> Result<Self, Errno> {
        let child = CString::new(name.as_bytes()).map_err(|_| Errno::INVAL)?;
        let stat = io
            .statx(parent, child, AtFlags::SYMLINK_NOFOLLOW, WANTED)
            .await?;
        Self::from_statx(stat)
    }

    pub fn from_statx(stat: Statx) -> Result<Self, Errno> {
        let filled = StatxFlags::from_bits_truncate(stat.stx_mask);
        let atime = if filled.contains(StatxFlags::ATIME) {
            Timestamp::new(stat.stx_atime.tv_sec, stat.stx_atime.tv_nsec).ok_or(Errno::IO)?
        } else {
            ZERO_TIMESTAMP
        };
        let mtime = if filled.contains(StatxFlags::MTIME) {
            Timestamp::new(stat.stx_mtime.tv_sec, stat.stx_mtime.tv_nsec).ok_or(Errno::IO)?
        } else {
            ZERO_TIMESTAMP
        };
        let ctime = if filled.contains(StatxFlags::CTIME) {
            Timestamp::new(stat.stx_ctime.tv_sec, stat.stx_ctime.tv_nsec).ok_or(Errno::IO)?
        } else {
            ZERO_TIMESTAMP
        };
        let birth = filled
            .contains(StatxFlags::BTIME)
            .then(|| Birth::new(stat.stx_btime.tv_sec, stat.stx_btime.tv_nsec).ok_or(Errno::IO))
            .transpose()?;
        Ok(Self {
            stat,
            atime,
            mtime,
            ctime,
            birth,
        })
    }

    #[must_use]
    pub const fn raw(&self) -> &Statx {
        &self.stat
    }

    #[must_use]
    pub fn host_identity(&self) -> HostIdentity {
        HostIdentity {
            device: makedev(self.stat.stx_dev_major, self.stat.stx_dev_minor),
            inode: self.stat.stx_ino,
            kind: self.kind(),
        }
    }

    #[must_use]
    pub fn node_identity(&self) -> NodeIdentity {
        let entry = self.host_identity();
        NodeIdentity {
            device: entry.device,
            inode: entry.inode,
            kind: entry.kind,
            birth: self.birth,
        }
    }

    #[must_use]
    pub const fn birth(&self) -> Option<Birth> {
        self.birth
    }

    #[must_use]
    pub const fn size(&self) -> u64 {
        self.stat.stx_size
    }

    #[must_use]
    pub const fn mtime(&self) -> (i64, u32) {
        (self.stat.stx_mtime.tv_sec, self.stat.stx_mtime.tv_nsec)
    }

    #[must_use]
    pub const fn ctime(&self) -> (i64, u32) {
        (self.stat.stx_ctime.tv_sec, self.stat.stx_ctime.tv_nsec)
    }

    #[must_use]
    pub const fn blocks(&self) -> u64 {
        self.stat.stx_blocks
    }

    #[must_use]
    pub const fn blksize(&self) -> u32 {
        self.stat.stx_blksize
    }

    #[must_use]
    pub fn host_mode(&self) -> u32 {
        u32::from(self.stat.stx_mode)
    }

    #[must_use]
    pub fn kind(&self) -> FileKind {
        FileKind::of(self.host_mode())
    }

    #[must_use]
    pub fn owner(&self) -> HostIds {
        HostIds::new(self.stat.stx_uid, self.stat.stx_gid)
    }

    #[must_use]
    pub const fn link_count(&self) -> u32 {
        self.stat.stx_nlink
    }

    #[must_use]
    pub const fn has_no_name(&self) -> bool {
        self.link_count() == 0
    }

    #[must_use]
    pub fn to_backend_attr(&self) -> BackendAttr {
        let host_id = self.host_identity();
        BackendAttr {
            device: host_id.device,
            inode: host_id.inode,
            kind: host_id.kind.into(),
            mode: self.host_mode(),
            nlink: self.link_count(),
            uid: self.stat.stx_uid,
            gid: self.stat.stx_gid,
            rdev: makedev(self.stat.stx_rdev_major, self.stat.stx_rdev_minor),
            size: self.size(),
            blocks: self.blocks(),
            blksize: self.blksize(),
            atime: self.atime,
            mtime: self.mtime,
            ctime: self.ctime,
            birth: self
                .birth
                .and_then(|b| Timestamp::new(b.seconds(), b.nanoseconds())),
        }
    }
}

#[must_use]
pub fn present_backend_attr(
    attr: &BackendAttr,
    ino: u64,
    ownership: &Ownership,
    privileged: Privileged,
    virtual_mode: Option<u32>,
    virtual_owner: Option<VirtualOwner>,
) -> PresentOutcome {
    let OwnerPresentation::Visible(host_guest) =
        ownership.forward(HostIds::new(attr.uid, attr.gid))
    else {
        return PresentOutcome::HiddenOwner;
    };
    let guest = match virtual_owner {
        Some(owner) if !ownership.is_static() => GuestIds::new(owner.uid, owner.gid),
        _ => host_guest,
    };
    let Ok(device) = u32::try_from(attr.rdev) else {
        return PresentOutcome::DeviceNumberTooWide;
    };
    let current_mode = attr.mode;
    let base_mode = match virtual_mode {
        Some(vmode) => {
            let (expected_host, _) = host_mode_with_owner_floor(attr.kind, vmode);
            let current_host_perm = host_mode(current_mode) & MODE_PERM_MASK;
            if current_host_perm == expected_host {
                (current_mode & mode_bits::S_IFMT) | (vmode & MODE_PERM_MASK)
            } else {
                current_mode
            }
        }
        None => current_mode,
    };
    PresentOutcome::Visible(Attr {
        ino: U64::new(ino),
        size: U64::new(attr.size),
        blocks: U64::new(attr.blocks),
        atime: Timespec::new(attr.atime.sec(), attr.atime.nsec()),
        mtime: Timespec::new(attr.mtime.sec(), attr.mtime.nsec()),
        ctime: Timespec::new(attr.ctime.sec(), attr.ctime.nsec()),
        mode: U32::new(privileged.apply(base_mode)),
        nlink: U32::new(attr.nlink),
        uid: U32::new(guest.uid),
        gid: U32::new(guest.gid),
        rdev: U32::new(device),
        blksize: U32::new(attr.blksize),
    })
}

#[must_use]
pub fn synthesized_attr(ino: u64, ownership: &Ownership, times: SynthesizedTimes) -> Attr {
    let identity = ownership.identity().as_host_ids();
    let guest = match ownership.forward(identity) {
        OwnerPresentation::Visible(guest) => guest,
        OwnerPresentation::Hidden => {
            let squash = ownership.squash();
            GuestIds::new(squash.uid, squash.gid)
        }
    };
    Attr {
        ino: U64::new(ino),
        size: U64::ZERO,
        blocks: U64::ZERO,
        atime: times.timestamp(),
        mtime: times.timestamp(),
        ctime: times.timestamp(),
        mode: U32::new(libc::S_IFDIR | SYNTHESIZED_DIR_PERMISSIONS),
        nlink: U32::new(SYNTHESIZED_NLINK),
        uid: U32::new(guest.uid),
        gid: U32::new(guest.gid),
        rdev: U32::ZERO,
        blksize: U32::new(synthesized_blksize()),
    }
}
