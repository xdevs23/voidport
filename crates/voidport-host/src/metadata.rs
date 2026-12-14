// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::ffi::{CStr, OsString};
use std::fs;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

use rustix::fs::{XattrFlags, major, minor};
use rustix::io::Errno;
use voidport_backend::StorageError;
pub use voidport_backend::{host_mode_with_owner_floor, needs_virtual_mode};
use voidport_meta::{MetadataError, XattrIo};
use voidport_rules::Name;

use crate::attr::FileKind;
use crate::fs_ops::fstatvfs;
use crate::open::{pin_child, proc_path};
use crate::xattr;

#[must_use]
pub const fn storage_of_errno(errno: Errno) -> StorageError {
    StorageError::from_raw_errno(errno.raw_os_error())
}

#[must_use]
pub const fn errno_of_storage(error: StorageError) -> Errno {
    Errno::from_raw_os_error(error.raw_errno())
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

#[derive(Debug, Default)]
pub struct VolumeIds(BTreeMap<u64, u64>);

impl VolumeIds {
    #[must_use]
    pub fn get(&self, device: u64) -> Option<u64> {
        self.0.get(&device).copied()
    }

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

pub fn resolve_volume_id(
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

pub fn resolve_child_volume_id(
    device: u64,
    parent_fd: BorrowedFd<'_>,
    name: &Name,
) -> Result<u64, Errno> {
    let pinned = pin_child(parent_fd, name)?;
    resolve_volume_id(device, pinned.as_fd(), None)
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

fn map_xattr_errno(errno: Errno, operation: &'static str) -> MetadataError {
    storage_of_errno(errno).to_metadata_error(operation)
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
