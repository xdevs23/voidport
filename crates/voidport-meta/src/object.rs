// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::CStr;
use std::fmt;

use crate::error::MetadataError;

pub const NSEC_PER_SEC: u32 = 1_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId {
    pub volume_id: u64,
    pub file_id: u64,
}

impl ObjectId {
    #[must_use]
    pub const fn new(volume_id: u64, file_id: u64) -> Self {
        Self { volume_id, file_id }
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
    pub const fn is_directory(self) -> bool {
        matches!(self, Self::Directory)
    }

    #[must_use]
    pub const fn is_regular_or_dir(self) -> bool {
        matches!(self, Self::Regular | Self::Directory)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    sec: i64,
    nsec: u32,
}

impl Timestamp {
    #[must_use]
    pub const fn new(sec: i64, nsec: u32) -> Option<Self> {
        if nsec < NSEC_PER_SEC {
            Some(Self { sec, nsec })
        } else {
            None
        }
    }

    #[must_use]
    pub const fn sec(self) -> i64 {
        self.sec
    }

    #[must_use]
    pub const fn nsec(self) -> u32 {
        self.nsec
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileFingerprint {
    kind: FileKind,
    size: u64,
    mtime: Timestamp,
    birth: Option<Timestamp>,
}

impl FileFingerprint {
    #[must_use]
    pub const fn new(
        kind: FileKind,
        size: u64,
        mtime: Timestamp,
        birth: Option<Timestamp>,
    ) -> Self {
        Self {
            kind,
            size,
            mtime,
            birth,
        }
    }

    #[must_use]
    pub const fn kind(&self) -> FileKind {
        self.kind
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
    pub const fn birth(&self) -> Option<Timestamp> {
        self.birth
    }

    #[must_use]
    pub fn matches(&self, stored: &Self) -> bool {
        self == stored
    }

    #[must_use]
    pub fn rekey_target(&self, previous: &Self, candidate: &Self) -> Option<Self> {
        if self.matches(previous) {
            return Some(*candidate);
        }
        let concurrent_same_file = self.kind == candidate.kind
            && self.kind == previous.kind
            && self.birth == candidate.birth
            && self.birth == previous.birth
            && self.mtime >= previous.mtime;
        if !concurrent_same_file {
            return None;
        }
        let keep_stored = self.mtime > candidate.mtime
            || (self.mtime == candidate.mtime && self.size > candidate.size);
        Some(if keep_stored { *self } else { *candidate })
    }
}

pub trait XattrIo: Sync {
    fn get_xattr(&self, name: &CStr) -> Result<Option<Vec<u8>>, MetadataError>;

    fn set_xattr(&self, name: &CStr, value: &[u8]) -> Result<(), MetadataError>;

    fn remove_xattr(&self, name: &CStr) -> Result<(), MetadataError>;
}

#[derive(Clone, Copy)]
pub struct MetadataTarget<'a> {
    pub id: ObjectId,
    pub fingerprint: FileFingerprint,
    pub xattr_io: Option<&'a dyn XattrIo>,
}

impl<'a> MetadataTarget<'a> {
    #[must_use]
    pub const fn new(id: ObjectId, fingerprint: FileFingerprint) -> Self {
        Self {
            id,
            fingerprint,
            xattr_io: None,
        }
    }

    #[must_use]
    pub const fn with_xattr_io(
        id: ObjectId,
        fingerprint: FileFingerprint,
        xattr_io: &'a dyn XattrIo,
    ) -> Self {
        Self {
            id,
            fingerprint,
            xattr_io: Some(xattr_io),
        }
    }
}

impl fmt::Debug for MetadataTarget<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetadataTarget")
            .field("id", &self.id)
            .field("fingerprint", &self.fingerprint)
            .field("has_xattr_io", &self.xattr_io.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(sec: i64, nsec: u32) -> Timestamp {
        Timestamp::new(sec, nsec).unwrap_or_else(|| panic!("invalid test timestamp"))
    }

    #[test]
    fn object_id_equality_and_ordering() {
        let a = ObjectId::new(1, 2);
        let b = ObjectId {
            volume_id: 1,
            file_id: 2,
        };
        let c = ObjectId::new(1, 3);
        let d = ObjectId::new(2, 1);
        assert_eq!(a, b);
        assert!(a < c);
        assert!(c < d);
    }

    #[test]
    fn timestamp_rejects_out_of_range_nanoseconds() {
        assert_eq!(Timestamp::new(0, NSEC_PER_SEC), None);
        assert_eq!(Timestamp::new(0, u32::MAX), None);
        let valid = ts(-1_700_000_000, NSEC_PER_SEC - 1);
        assert_eq!(valid.sec(), -1_700_000_000);
        assert_eq!(valid.nsec(), NSEC_PER_SEC - 1);
    }

    #[test]
    fn fingerprint_matching_checks_kind_size_mtime_and_birth() {
        let mtime = ts(1_700_000_010, 42);
        let birth = Some(ts(1_700_000_000, 7));
        let regular = FileFingerprint::new(FileKind::Regular, 128, mtime, birth);
        assert_eq!(regular.kind(), FileKind::Regular);
        assert_eq!(regular.size(), 128);
        assert_eq!(regular.mtime(), mtime);
        assert_eq!(regular.birth(), birth);
        assert!(regular.matches(&FileFingerprint::new(FileKind::Regular, 128, mtime, birth)));
        assert!(
            FileFingerprint::new(FileKind::Directory, 0, mtime, None)
                .matches(&FileFingerprint::new(FileKind::Directory, 0, mtime, None))
        );

        for other in [
            FileFingerprint::new(FileKind::Directory, 128, mtime, birth),
            FileFingerprint::new(FileKind::Regular, 129, mtime, birth),
            FileFingerprint::new(FileKind::Regular, 128, ts(1_700_000_010, 43), birth),
            FileFingerprint::new(FileKind::Regular, 128, ts(1_700_000_011, 42), birth),
            FileFingerprint::new(FileKind::Regular, 128, mtime, Some(ts(1_700_000_000, 8))),
            FileFingerprint::new(FileKind::Regular, 128, mtime, Some(ts(1_700_000_001, 7))),
            FileFingerprint::new(FileKind::Regular, 128, mtime, None),
        ] {
            assert!(!regular.matches(&other), "{other:?}");
        }
        assert!(!FileFingerprint::new(FileKind::Regular, 128, mtime, None).matches(&regular));
    }

    #[test]
    fn file_kind_predicates() {
        assert!(FileKind::Directory.is_directory());
        assert!(FileKind::Directory.is_regular_or_dir());
        assert!(FileKind::Regular.is_regular_or_dir());
        for kind in [FileKind::Symlink, FileKind::Regular, FileKind::Other] {
            assert!(!kind.is_directory(), "{kind:?}");
        }
        for kind in [FileKind::Symlink, FileKind::Other] {
            assert!(!kind.is_regular_or_dir(), "{kind:?}");
        }
    }

    #[test]
    fn rekey_target_handles_exact_concurrent_out_of_order_and_reborn_fingerprints() {
        let birth = Some(ts(1_700_000_000, 1));
        let f0 = FileFingerprint::new(FileKind::Regular, 100, ts(1_700_000_010, 0), birth);
        let f1 = FileFingerprint::new(FileKind::Regular, 120, ts(1_700_000_011, 0), birth);
        let f2 = FileFingerprint::new(FileKind::Regular, 140, ts(1_700_000_012, 0), birth);
        let f1_larger_same_mtime =
            FileFingerprint::new(FileKind::Regular, 200, ts(1_700_000_011, 0), birth);
        let shrunk_same_mtime =
            FileFingerprint::new(FileKind::Regular, 50, ts(1_700_000_010, 0), birth);
        let backdated_mtime =
            FileFingerprint::new(FileKind::Regular, 100, ts(1_700_000_005, 0), birth);

        assert_eq!(
            f0.rekey_target(&f0, &shrunk_same_mtime),
            Some(shrunk_same_mtime)
        );
        assert_eq!(
            f0.rekey_target(&f0, &backdated_mtime),
            Some(backdated_mtime)
        );

        assert_eq!(f1.rekey_target(&f0, &f2), Some(f2));
        assert_eq!(
            f1.rekey_target(&f0, &f1_larger_same_mtime),
            Some(f1_larger_same_mtime)
        );

        assert_eq!(f2.rekey_target(&f0, &f1), Some(f2));
        assert_eq!(
            f1_larger_same_mtime.rekey_target(&f0, &f1),
            Some(f1_larger_same_mtime)
        );

        let reborn_birth = FileFingerprint::new(
            FileKind::Regular,
            140,
            ts(1_700_000_012, 0),
            Some(ts(1_700_000_009, 0)),
        );
        let different_kind =
            FileFingerprint::new(FileKind::Directory, 0, ts(1_700_000_012, 0), birth);
        assert_eq!(reborn_birth.rekey_target(&f0, &f2), None);
        assert_eq!(reborn_birth.rekey_target(&f0, &reborn_birth), None);
        assert_eq!(different_kind.rekey_target(&f0, &f2), None);
        assert_eq!(backdated_mtime.rekey_target(&f0, &f2), None);
    }
}
