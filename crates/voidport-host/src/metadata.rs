// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::os::fd::BorrowedFd;
use std::path::PathBuf;

use rustix::fs::XattrFlags;
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use voidport_actor::OomError;

use crate::attr::{FileKind, HostAttr, NodeIdentity};
use crate::sidecar::{HostLocator, RecordMove};
use crate::xattr::{self, ChildXattrProbe, USER_VOIDPORT_MODE};

const SETUID: u32 = libc::S_ISUID;
const SETGID: u32 = libc::S_ISGID;
const GROUP_EXECUTE: u32 = libc::S_IXGRP;
pub const PRIVILEGED_BITS: u32 = SETUID | SETGID;
pub const MODE_PERM_MASK: u32 =
    libc::S_ISUID | libc::S_ISGID | libc::S_ISVTX | libc::S_IRWXU | libc::S_IRWXG | libc::S_IRWXO;
const DIR_OWNER_FLOOR: u32 = libc::S_IRWXU;
const FILE_OWNER_FLOOR: u32 = libc::S_IRUSR | libc::S_IWUSR;

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct PrivilegedBits(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StripReason {
    Write,
    Truncate,
    OpenTrunc,
    Chown { is_dir: bool },
}

impl PrivilegedBits {
    pub const NONE: Self = Self(0);

    #[must_use]
    pub const fn of(mode: u32) -> Self {
        Self(mode & PRIVILEGED_BITS)
    }

    #[must_use]
    pub const fn new(setuid: bool, setgid: bool) -> Self {
        let uid_bit = if setuid { SETUID } else { 0 };
        let gid_bit = if setgid { SETGID } else { 0 };
        Self(uid_bit | gid_bit)
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn setuid(self) -> bool {
        self.0 & SETUID != 0
    }

    #[must_use]
    pub const fn setgid(self) -> bool {
        self.0 & SETGID != 0
    }

    #[must_use]
    pub const fn stripped_for_write(self, mode: u32) -> Self {
        let mut left = self.0 & !SETUID;
        if mode & GROUP_EXECUTE != 0 {
            left &= !SETGID;
        }
        Self(left)
    }

    #[must_use]
    pub const fn stripped_for_chown(self, is_dir: bool) -> Self {
        if is_dir { self } else { Self::NONE }
    }

    #[must_use]
    pub const fn stripped_for(self, reason: StripReason, mode: u32) -> Self {
        match reason {
            StripReason::Write | StripReason::Truncate | StripReason::OpenTrunc => {
                self.stripped_for_write(mode)
            }
            StripReason::Chown { is_dir } => self.stripped_for_chown(is_dir),
        }
    }
}

#[must_use]
pub const fn host_mode(delivered: u32) -> u32 {
    delivered & !PRIVILEGED_BITS
}

#[must_use]
const fn owner_floor(kind: FileKind) -> u32 {
    match kind {
        FileKind::Directory => DIR_OWNER_FLOOR,
        FileKind::Regular => FILE_OWNER_FLOOR,
        FileKind::Symlink | FileKind::Other => 0,
    }
}

#[must_use]
pub const fn host_mode_with_owner_floor(kind: FileKind, guest_mode: u32) -> (u32, Option<u32>) {
    let base = host_mode(guest_mode) & MODE_PERM_MASK;
    let floor = owner_floor(kind);
    let actual = base | floor;
    if actual == base {
        (actual, None)
    } else {
        (actual, Some(base))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Privileged {
    Recorded(PrivilegedBits),
    #[default]
    Masked,
}

impl Privileged {
    #[must_use]
    pub const fn apply(self, mode: u32) -> u32 {
        match self {
            Self::Recorded(bits) => mode | bits.bits(),
            Self::Masked => mode & !PRIVILEGED_BITS,
        }
    }

    #[must_use]
    pub const fn is_masked(self) -> bool {
        matches!(self, Self::Masked)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoredMetadata {
    pub privileged: PrivilegedBits,
    pub virtual_mode: Option<u32>,
}

#[derive(Debug, thiserror::Error)]
pub enum MetadataError {
    #[error("host metadata operation failed")]
    Errno(#[from] Errno),
    #[error("metadata I/O failed at {path}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("metadata parse failed at {path}")]
    Parse {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("metadata serialization failed")]
    Serialize(#[from] toml::ser::Error),
    #[error("metadata committed, but directory fsync failed at {path}")]
    Committed {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("conflicting duplicate sidecar records for inode {inode}")]
    ConflictingRecord { inode: u64 },
    #[error("invalid or empty host locator")]
    InvalidLocator,
    #[error("state file path must end in a file name")]
    InvalidStatePath,
    #[error("metadata store is retired")]
    Retired,
    #[error(transparent)]
    Oom(#[from] OomError),
}

pub trait MetadataStore {
    fn read(
        &self,
        fd: BorrowedFd<'_>,
        identity: &NodeIdentity,
    ) -> Result<StoredMetadata, MetadataError>;

    fn set_privileged(
        &mut self,
        fd: BorrowedFd<'_>,
        identity: NodeIdentity,
        locators: &[HostLocator],
        bits: PrivilegedBits,
    ) -> Result<bool, MetadataError>;

    fn set_virtual_mode(
        &mut self,
        fd: BorrowedFd<'_>,
        identity: NodeIdentity,
        virtual_mode: Option<u32>,
    ) -> Result<(), MetadataError>;

    fn strip_privileged(
        &mut self,
        fd: BorrowedFd<'_>,
        identity: NodeIdentity,
        locators: &[HostLocator],
        reason: StripReason,
        guest_mode: u32,
    ) -> Result<bool, MetadataError> {
        let current = self.read(fd, &identity)?.privileged;
        if current.is_empty() {
            return Ok(false);
        }
        let next = current.stripped_for(reason, guest_mode);
        if next == current {
            return Ok(false);
        }
        self.set_privileged(fd, identity, locators, next)
    }

    fn relocate(&mut self, _moves: &[RecordMove]) -> Result<(), MetadataError> {
        Ok(())
    }

    fn flush(&mut self) -> Result<(), MetadataError> {
        Ok(())
    }

    fn retire(&mut self) -> Result<(), MetadataError> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct XattrMetadataStore;

impl XattrMetadataStore {
    pub fn read_virtual_mode(fd: BorrowedFd<'_>) -> Result<Option<u32>, Errno> {
        let mut buf = [0u8; 4];
        decode_virtual_mode(xattr::get_into(fd, USER_VOIDPORT_MODE, &mut buf), buf)
    }

    #[must_use]
    pub fn needs_virtual_mode(attr: &HostAttr) -> bool {
        let floor = owner_floor(attr.kind());
        floor != 0 && (attr.host_mode() & floor) == floor
    }

    pub fn read_virtual_mode_for(
        fd: BorrowedFd<'_>,
        attr: &HostAttr,
    ) -> Result<Option<u32>, Errno> {
        if !Self::needs_virtual_mode(attr) {
            return Ok(None);
        }
        Self::read_virtual_mode(fd)
    }

    pub fn read_virtual_mode_of_child(
        parent_fd: BorrowedFd<'_>,
        name: &[u8],
        attr: &HostAttr,
        probe: ChildXattrProbe,
    ) -> Result<Option<u32>, Errno> {
        if !Self::needs_virtual_mode(attr) {
            return Ok(None);
        }
        let mut buf = [0u8; 4];
        match xattr::get_child_into(parent_fd, name, USER_VOIDPORT_MODE, &mut buf, probe) {
            Err(Errno::NOENT) => Ok(None),
            res => decode_virtual_mode(res, buf),
        }
    }

    pub fn write_virtual_mode(fd: BorrowedFd<'_>, virtual_mode: Option<u32>) -> Result<(), Errno> {
        match virtual_mode {
            Some(mode) => {
                let encoded = encode_mode(mode & MODE_PERM_MASK);
                xattr::set(fd, USER_VOIDPORT_MODE, &encoded, XattrFlags::empty())
            }
            None => match xattr::remove(fd, USER_VOIDPORT_MODE) {
                Ok(()) | Err(Errno::NODATA | Errno::OPNOTSUPP | Errno::PERM) => Ok(()),
                Err(err) => Err(err),
            },
        }
    }
}

impl MetadataStore for XattrMetadataStore {
    fn read(
        &self,
        fd: BorrowedFd<'_>,
        _identity: &NodeIdentity,
    ) -> Result<StoredMetadata, MetadataError> {
        Ok(StoredMetadata {
            privileged: PrivilegedBits::NONE,
            virtual_mode: Self::read_virtual_mode(fd)?,
        })
    }

    fn set_privileged(
        &mut self,
        _fd: BorrowedFd<'_>,
        _identity: NodeIdentity,
        _locators: &[HostLocator],
        bits: PrivilegedBits,
    ) -> Result<bool, MetadataError> {
        if bits.is_empty() {
            Ok(false)
        } else {
            Err(MetadataError::Errno(Errno::OPNOTSUPP))
        }
    }

    fn set_virtual_mode(
        &mut self,
        fd: BorrowedFd<'_>,
        _identity: NodeIdentity,
        virtual_mode: Option<u32>,
    ) -> Result<(), MetadataError> {
        Ok(Self::write_virtual_mode(fd, virtual_mode)?)
    }
}

fn encode_mode(mode: u32) -> [u8; 4] {
    let mut out = [b'0'; 4];
    for (idx, shift) in [9u32, 6, 3, 0].into_iter().enumerate() {
        let digit = ((mode >> shift) & 0o7) as u8;
        out[idx] = b'0' + digit;
    }
    out
}

fn decode_virtual_mode(res: Result<usize, Errno>, buf: [u8; 4]) -> Result<Option<u32>, Errno> {
    match res {
        Ok(len) => Ok(decode_mode(&buf[..len])),
        Err(Errno::NODATA | Errno::OPNOTSUPP | Errno::PERM | Errno::RANGE) => Ok(None),
        Err(err) => Err(err),
    }
}

fn decode_mode(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 4 || !bytes.iter().all(|b| matches!(b, b'0'..=b'7')) {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let parsed = u32::from_str_radix(text, 8).ok()?;
    (parsed <= MODE_PERM_MASK).then_some(parsed)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use rustix::fs::{CWD, Mode, openat};
    use tempfile::TempDir;

    use super::*;
    use crate::open::PIN_FLAGS;

    #[test]
    fn read_virtual_mode_for_skips_xattr_when_owner_floor_absent()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;

        let file = dir.path().join("file");
        fs::write(&file, b"x")?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
        let file_fd = openat(CWD, &file, PIN_FLAGS, Mode::empty())?;
        XattrMetadataStore::write_virtual_mode(file_fd.as_fd(), Some(0o444))?;

        let floored_attr = HostAttr::of(file_fd.as_fd())?;
        assert_eq!(
            XattrMetadataStore::read_virtual_mode_for(file_fd.as_fd(), &floored_attr)?,
            Some(0o444)
        );

        fs::set_permissions(&file, fs::Permissions::from_mode(0o444))?;
        let non_floored_attr = HostAttr::of(file_fd.as_fd())?;
        assert_eq!(
            XattrMetadataStore::read_virtual_mode(file_fd.as_fd())?,
            Some(0o444)
        );
        assert_eq!(
            XattrMetadataStore::read_virtual_mode_for(file_fd.as_fd(), &non_floored_attr)?,
            None
        );

        let sub = dir.path().join("sub");
        fs::create_dir(&sub)?;
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700))?;
        let dir_fd = openat(CWD, &sub, PIN_FLAGS, Mode::empty())?;
        XattrMetadataStore::write_virtual_mode(dir_fd.as_fd(), Some(0o555))?;

        let floored_dir = HostAttr::of(dir_fd.as_fd())?;
        assert_eq!(
            XattrMetadataStore::read_virtual_mode_for(dir_fd.as_fd(), &floored_dir)?,
            Some(0o555)
        );

        fs::set_permissions(&sub, fs::Permissions::from_mode(0o555))?;
        let non_floored_dir = HostAttr::of(dir_fd.as_fd())?;
        assert_eq!(
            XattrMetadataStore::read_virtual_mode(dir_fd.as_fd())?,
            Some(0o555)
        );
        assert_eq!(
            XattrMetadataStore::read_virtual_mode_for(dir_fd.as_fd(), &non_floored_dir)?,
            None
        );
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755))?;

        let link = dir.path().join("link");
        symlink("file", &link)?;
        let link_fd = openat(CWD, &link, PIN_FLAGS, Mode::empty())?;
        let link_attr = HostAttr::of(link_fd.as_fd())?;
        assert_eq!(
            XattrMetadataStore::read_virtual_mode_for(link_fd.as_fd(), &link_attr)?,
            None
        );
        Ok(())
    }

    #[test]
    fn read_virtual_mode_of_child_handles_floored_unfloored_and_missing()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let parent_fd = openat(CWD, dir.path(), PIN_FLAGS, Mode::empty())?;

        let probes = [ChildXattrProbe::detect(), ChildXattrProbe::fallback()];
        let with_xattr = dir.path().join("with_xattr");
        fs::write(&with_xattr, b"x")?;
        fs::set_permissions(&with_xattr, fs::Permissions::from_mode(0o600))?;
        let with_fd = openat(CWD, &with_xattr, PIN_FLAGS, Mode::empty())?;
        XattrMetadataStore::write_virtual_mode(with_fd.as_fd(), Some(0o444))?;
        let floored_with = HostAttr::of(with_fd.as_fd())?;
        for probe in probes {
            assert_eq!(
                XattrMetadataStore::read_virtual_mode_of_child(
                    parent_fd.as_fd(),
                    b"with_xattr",
                    &floored_with,
                    probe,
                )?,
                Some(0o444)
            );
        }

        let without_xattr = dir.path().join("without_xattr");
        fs::write(&without_xattr, b"y")?;
        fs::set_permissions(&without_xattr, fs::Permissions::from_mode(0o600))?;
        let without_fd = openat(CWD, &without_xattr, PIN_FLAGS, Mode::empty())?;
        let floored_without = HostAttr::of(without_fd.as_fd())?;
        for probe in probes {
            assert_eq!(
                XattrMetadataStore::read_virtual_mode_of_child(
                    parent_fd.as_fd(),
                    b"without_xattr",
                    &floored_without,
                    probe,
                )?,
                None
            );
        }

        fs::set_permissions(&with_xattr, fs::Permissions::from_mode(0o444))?;
        let non_floored = HostAttr::of(with_fd.as_fd())?;
        assert_eq!(
            XattrMetadataStore::read_virtual_mode(with_fd.as_fd())?,
            Some(0o444)
        );
        for probe in probes {
            assert_eq!(
                XattrMetadataStore::read_virtual_mode_of_child(
                    parent_fd.as_fd(),
                    b"with_xattr",
                    &non_floored,
                    probe,
                )?,
                None
            );
            assert_eq!(
                XattrMetadataStore::read_virtual_mode_of_child(
                    parent_fd.as_fd(),
                    b"missing",
                    &floored_with,
                    probe,
                )?,
                None
            );
            assert_eq!(
                XattrMetadataStore::read_virtual_mode_of_child(
                    parent_fd.as_fd(),
                    b"",
                    &floored_with,
                    probe,
                )?,
                None
            );
        }
        Ok(())
    }
}
