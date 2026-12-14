// SPDX-License-Identifier: AGPL-3.0-only

use voidport_meta::{FileFingerprint, FileKind, MODE_PERM_MASK, ObjectId, Timestamp, host_mode};

// POSIX file mode type and owner permission bits (IEEE Std 1003.1 <sys/stat.h>).
pub mod mode_bits {
    pub const S_IFMT: u32 = 0o170_000;
    pub const S_IFIFO: u32 = 0o010_000;
    pub const S_IFDIR: u32 = 0o040_000;
    pub const S_IFREG: u32 = 0o100_000;
    pub const S_IFLNK: u32 = 0o120_000;
    pub const S_IFSOCK: u32 = 0o140_000;

    pub const S_IRWXU: u32 = 0o0700;
    pub const S_IRUSR: u32 = 0o0400;
    pub const S_IWUSR: u32 = 0o0200;
}

const DIR_OWNER_FLOOR: u32 = mode_bits::S_IRWXU;
const FILE_OWNER_FLOOR: u32 = mode_bits::S_IRUSR | mode_bits::S_IWUSR;

pub const ZERO_TIMESTAMP: Timestamp = match Timestamp::new(0, 0) {
    Some(ts) => ts,
    None => unreachable!(),
};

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
pub const fn needs_virtual_mode(kind: FileKind, mode: u32) -> bool {
    let floor = owner_floor(kind);
    floor != 0 && (mode & floor) == floor
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendAttr {
    pub device: u64,
    pub inode: u64,
    pub kind: FileKind,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: u64,
    pub blocks: u64,
    pub blksize: u32,
    pub atime: Timestamp,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
    pub birth: Option<Timestamp>,
}

impl BackendAttr {
    #[must_use]
    pub const fn object_id(&self, volume_id: u64) -> ObjectId {
        ObjectId::new(volume_id, self.inode)
    }

    #[must_use]
    pub const fn device(&self) -> u64 {
        self.device
    }

    #[must_use]
    pub const fn inode(&self) -> u64 {
        self.inode
    }

    #[must_use]
    pub const fn kind(&self) -> FileKind {
        self.kind
    }

    #[must_use]
    pub const fn mode(&self) -> u32 {
        self.mode
    }

    #[must_use]
    pub const fn link_count(&self) -> u32 {
        self.nlink
    }

    #[must_use]
    pub const fn has_no_name(&self) -> bool {
        self.nlink == 0
    }

    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    #[must_use]
    pub const fn mtime(&self) -> Timestamp {
        self.mtime
    }

    #[must_use]
    pub const fn ctime(&self) -> Timestamp {
        self.ctime
    }

    #[must_use]
    pub const fn birth(&self) -> Option<Timestamp> {
        self.birth
    }

    #[must_use]
    pub const fn fingerprint(&self) -> FileFingerprint {
        if self.kind.is_directory() {
            FileFingerprint::new(self.kind, 0, ZERO_TIMESTAMP, self.birth)
        } else {
            FileFingerprint::new(self.kind, self.size, self.mtime, self.birth)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_attr(kind: FileKind, mode: u32) -> BackendAttr {
        let ts = Timestamp::new(1_700_000_000, 123).unwrap_or(ZERO_TIMESTAMP);
        BackendAttr {
            device: 3,
            inode: 42,
            kind,
            mode,
            nlink: 1,
            uid: 1000,
            gid: 1000,
            rdev: 0,
            size: 512,
            blocks: 1,
            blksize: 4096,
            atime: ts,
            mtime: ts,
            ctime: ts,
            birth: Some(ts),
        }
    }

    #[test]
    fn fingerprint_zeroes_size_and_mtime_for_directories() {
        let dir = sample_attr(FileKind::Directory, mode_bits::S_IFDIR | 0o755);
        let dir_fp = dir.fingerprint();
        assert_eq!(dir_fp.size(), 0);
        assert_eq!(dir_fp.mtime(), ZERO_TIMESTAMP);
        assert_eq!(dir_fp.birth(), dir.birth());
        assert_eq!(dir.object_id(7), ObjectId::new(7, 42));

        let file = sample_attr(FileKind::Regular, mode_bits::S_IFREG | 0o644);
        let file_fp = file.fingerprint();
        assert_eq!(file_fp.size(), 512);
        assert_eq!(file_fp.mtime(), file.mtime());
    }

    #[test]
    fn owner_floor_and_virtual_mode_predicates_match_kinds() {
        assert_eq!(
            host_mode_with_owner_floor(FileKind::Directory, 0o555),
            (0o755, Some(0o555))
        );
        assert_eq!(
            host_mode_with_owner_floor(FileKind::Regular, 0o444),
            (0o644, Some(0o444))
        );
        assert_eq!(
            host_mode_with_owner_floor(FileKind::Regular, 0o644),
            (0o644, None)
        );
        assert!(needs_virtual_mode(FileKind::Directory, 0o755));
        assert!(!needs_virtual_mode(FileKind::Regular, 0o444));
        assert!(!needs_virtual_mode(FileKind::Symlink, 0o777));
    }
}
