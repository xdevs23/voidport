// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::ffi::{CStr, OsString};
use std::fs;
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

use rustix::fs::{XattrFlags, major, minor};
use rustix::io::Errno;
use voidport_meta::{
    FileFingerprint, MODE_PERM_MASK, MetadataError, ObjectId, Timestamp, XattrIo, host_mode,
};
use voidport_rules::Name;

use crate::attr::{FileKind, HostAttr};
use crate::fs_ops::fstatvfs;
use crate::open::{pin_child, proc_path};
use crate::xattr::{self, ChildXattrProbe};

const DIR_OWNER_FLOOR: u32 = libc::S_IRWXU;
const FILE_OWNER_FLOOR: u32 = libc::S_IRUSR | libc::S_IWUSR;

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

#[must_use]
pub fn needs_virtual_mode(attr: &HostAttr) -> bool {
    let floor = owner_floor(attr.kind());
    floor != 0 && (attr.host_mode() & floor) == floor
}

impl From<FileKind> for voidport_meta::FileKind {
    fn from(kind: FileKind) -> Self {
        match kind {
            FileKind::Directory => Self::Directory,
            FileKind::Symlink => Self::Symlink,
            FileKind::Regular => Self::Regular,
            FileKind::Other => Self::Other,
        }
    }
}

pub fn fingerprint_of(attr: &HostAttr) -> Result<FileFingerprint, Errno> {
    let kind = voidport_meta::FileKind::from(attr.kind());
    let birth = attr
        .birth()
        .map(|b| Timestamp::new(b.seconds(), b.nanoseconds()).ok_or(Errno::IO))
        .transpose()?;
    if kind.is_directory() {
        let zero = Timestamp::new(0, 0).ok_or(Errno::IO)?;
        return Ok(FileFingerprint::new(kind, 0, zero, birth));
    }
    let (sec, nsec) = attr.mtime();
    let mtime = Timestamp::new(sec, nsec).ok_or(Errno::IO)?;
    Ok(FileFingerprint::new(kind, attr.size(), mtime, birth))
}

#[must_use]
pub fn object_id_of(attr: &HostAttr, volume_id: u64) -> ObjectId {
    ObjectId::new(volume_id, attr.host_identity().inode)
}

#[derive(Debug, Default)]
pub struct VolumeIds(BTreeMap<u64, u64>);

impl VolumeIds {
    pub fn record(
        &mut self,
        device: u64,
        fd: BorrowedFd<'_>,
        fallback_target: Option<&Path>,
    ) -> Result<u64, Errno> {
        if let Some(&volume) = self.0.get(&device) {
            return Ok(volume);
        }
        let volume = resolve_volume_id(device, fd, fallback_target)?;
        Ok(*self.0.entry(device).or_insert(volume))
    }

    pub fn of(&self, device: u64, fd: BorrowedFd<'_>) -> Result<u64, Errno> {
        if let Some(&volume) = self.0.get(&device) {
            return Ok(volume);
        }
        resolve_volume_id(device, fd, None)
    }

    pub fn of_child(
        &self,
        device: u64,
        parent_fd: BorrowedFd<'_>,
        name: &Name,
    ) -> Result<u64, Errno> {
        if let Some(&volume) = self.0.get(&device) {
            return Ok(volume);
        }
        let pinned = pin_child(parent_fd, name)?;
        resolve_volume_id(device, pinned.as_fd(), None)
    }
}

const FNV1A_64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01b3;

fn stable_volume_hash(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_64_OFFSET;
    for &byte in b"voidport-mount\0".iter().chain(bytes.iter()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    if hash == 0 { 1 } else { hash }
}

fn decode_octal_escape(a: u8, b: u8, c: u8) -> Option<u8> {
    let d0 = a.checked_sub(b'0').filter(|&d| d < 8)?;
    let d1 = b.checked_sub(b'0').filter(|&d| d < 8)?;
    let d2 = c.checked_sub(b'0').filter(|&d| d < 8)?;
    u8::try_from((u16::from(d0) << 6) | (u16::from(d1) << 3) | u16::from(d2)).ok()
}

fn unescape_mountinfo(raw: &str) -> PathBuf {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'\\'
            && idx + 3 < bytes.len()
            && let Some(octal) = decode_octal_escape(bytes[idx + 1], bytes[idx + 2], bytes[idx + 3])
        {
            out.push(octal);
            idx += 4;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    PathBuf::from(OsString::from_vec(out))
}

fn find_mountpoint_in_mountinfo(
    contents: &str,
    dev_major: u32,
    dev_minor: u32,
    fd_path: Option<&Path>,
) -> Option<PathBuf> {
    let wanted = format!("{dev_major}:{dev_minor}");
    let mut matches: Vec<PathBuf> = contents
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let _mount_id = fields.next()?;
            let _parent_id = fields.next()?;
            let dev = fields.next()?;
            if dev != wanted {
                return None;
            }
            let _root = fields.next()?;
            let mount_point = fields.next()?;
            Some(unescape_mountinfo(mount_point))
        })
        .collect();
    if matches.is_empty() {
        return None;
    }
    matches.sort();
    matches.dedup();
    if let Some(path) = fd_path
        && let Some(best) = matches
            .iter()
            .filter(|mp| path.starts_with(mp))
            .max_by(|a, b| {
                a.as_os_str()
                    .len()
                    .cmp(&b.as_os_str().len())
                    .then_with(|| b.cmp(a))
            })
    {
        return Some(best.clone());
    }
    matches.into_iter().next()
}

fn mountpoint_for_device(device: u64, fd_path: Option<&Path>) -> Option<PathBuf> {
    let contents = fs::read_to_string("/proc/self/mountinfo").ok()?;
    find_mountpoint_in_mountinfo(&contents, major(device), minor(device), fd_path)
}

fn resolve_volume_id(
    device: u64,
    fd: BorrowedFd<'_>,
    fallback_target: Option<&Path>,
) -> Result<u64, Errno> {
    let fsid = fstatvfs(fd)?.f_fsid;
    if fsid != 0 {
        return Ok(fsid);
    }
    let fd_path = fs::read_link(proc_path(fd)).ok();
    if let Some(mountpoint) = mountpoint_for_device(device, fd_path.as_deref()) {
        return Ok(stable_volume_hash(mountpoint.as_os_str().as_bytes()));
    }
    if let Some(target) = fallback_target {
        let canonical = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
        return Ok(stable_volume_hash(canonical.as_os_str().as_bytes()));
    }
    if let Some(path) = fd_path {
        return Ok(stable_volume_hash(path.as_os_str().as_bytes()));
    }
    Ok(device)
}

#[derive(Clone, Copy, Debug)]
pub struct FdXattrIo<'a> {
    fd: BorrowedFd<'a>,
}

impl<'a> FdXattrIo<'a> {
    #[must_use]
    pub const fn new(fd: BorrowedFd<'a>) -> Self {
        Self { fd }
    }
}

impl XattrIo for FdXattrIo<'_> {
    fn get_xattr(&self, name: &CStr) -> Result<Option<Vec<u8>>, MetadataError> {
        xattr::get_alloc(self.fd, name.to_bytes())
            .map_err(|err| map_xattr_errno(err, "read extended attribute"))
    }

    fn set_xattr(&self, name: &CStr, value: &[u8]) -> Result<(), MetadataError> {
        xattr::set(self.fd, name.to_bytes(), value, XattrFlags::empty())
            .map_err(|err| map_xattr_errno(err, "write extended attribute"))
    }

    fn remove_xattr(&self, name: &CStr) -> Result<(), MetadataError> {
        match xattr::remove(self.fd, name.to_bytes()) {
            Ok(()) | Err(Errno::NODATA) => Ok(()),
            Err(err) => Err(map_xattr_errno(err, "remove extended attribute")),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ChildXattrIo<'a> {
    parent_fd: BorrowedFd<'a>,
    child_name: &'a [u8],
    probe: ChildXattrProbe,
}

impl<'a> ChildXattrIo<'a> {
    #[must_use]
    pub const fn new(
        parent_fd: BorrowedFd<'a>,
        child_name: &'a [u8],
        probe: ChildXattrProbe,
    ) -> Self {
        Self {
            parent_fd,
            child_name,
            probe,
        }
    }
}

impl XattrIo for ChildXattrIo<'_> {
    fn get_xattr(&self, name: &CStr) -> Result<Option<Vec<u8>>, MetadataError> {
        xattr::get_child_alloc(self.parent_fd, self.child_name, name.to_bytes(), self.probe)
            .map_err(|err| map_xattr_errno(err, "read child extended attribute"))
    }

    fn set_xattr(&self, _name: &CStr, _value: &[u8]) -> Result<(), MetadataError> {
        Err(MetadataError::Unsupported)
    }

    fn remove_xattr(&self, _name: &CStr) -> Result<(), MetadataError> {
        Err(MetadataError::Unsupported)
    }
}

fn map_xattr_errno(errno: Errno, operation: &'static str) -> MetadataError {
    match errno {
        Errno::OPNOTSUPP | Errno::NOSYS => MetadataError::Unsupported,
        Errno::ROFS => MetadataError::ReadOnly,
        Errno::ACCESS | Errno::PERM => MetadataError::PermissionDenied,
        Errno::NOSPC | Errno::DQUOT => MetadataError::NoSpace,
        Errno::TOOBIG => MetadataError::ValueTooLarge,
        other => MetadataError::Io {
            operation,
            source: io::Error::from_raw_os_error(other.raw_os_error()),
        },
    }
}

#[must_use]
pub fn errno_of_metadata_error(error: &MetadataError) -> Errno {
    match error {
        MetadataError::Unsupported => Errno::OPNOTSUPP,
        MetadataError::Busy => Errno::BUSY,
        MetadataError::ReadOnly => Errno::ROFS,
        MetadataError::PermissionDenied => Errno::PERM,
        MetadataError::AlreadyExists => Errno::EXIST,
        MetadataError::NotFound => Errno::NODATA,
        MetadataError::NoSpace => Errno::NOSPC,
        MetadataError::ValueTooLarge => Errno::TOOBIG,
        MetadataError::InvalidValue { .. } | MetadataError::InvalidPath { .. } => Errno::INVAL,
        MetadataError::Io { source, .. } => source
            .raw_os_error()
            .map_or(Errno::IO, Errno::from_raw_os_error),
        _ => Errno::IO,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_parsing_handles_escapes_bind_mounts_and_stable_hash() {
        let mountinfo = "\
101 1 0:42 / /mnt/fuse\\040share rw,nosuid - fuse.sshfs remote:/data rw\n\
102 1 0:42 /sub /mnt/other\\040bind rw - fuse.sshfs remote:/data rw\n\
103 1 0:55 / /mnt/fuse\\040share rw,nosuid - fuse.sshfs remote:/data rw\n";

        let mp1 = find_mountpoint_in_mountinfo(
            mountinfo,
            0,
            42,
            Some(Path::new("/mnt/fuse share/dir/file.txt")),
        );
        assert_eq!(mp1, Some(PathBuf::from("/mnt/fuse share")));

        let mp_bind = find_mountpoint_in_mountinfo(
            mountinfo,
            0,
            42,
            Some(Path::new("/mnt/other bind/file.txt")),
        );
        assert_eq!(mp_bind, Some(PathBuf::from("/mnt/other bind")));

        let mp_remounted = find_mountpoint_in_mountinfo(
            mountinfo,
            0,
            55,
            Some(Path::new("/mnt/fuse share/dir/file.txt")),
        );
        assert_eq!(mp_remounted, mp1);

        let Some(first) = mp1 else {
            panic!("expected mountpoint");
        };
        let Some(second) = mp_remounted else {
            panic!("expected remounted mountpoint");
        };
        let hash1 = stable_volume_hash(first.as_os_str().as_bytes());
        let hash2 = stable_volume_hash(second.as_os_str().as_bytes());
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, 0);
        assert_ne!(hash1, stable_volume_hash(b"/mnt/other bind"));
        assert_eq!(find_mountpoint_in_mountinfo(mountinfo, 0, 99, None), None);
    }
}
