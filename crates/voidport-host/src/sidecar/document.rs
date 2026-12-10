// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use voidport_actor::{try_push_vec, try_vec_with_capacity};

use crate::attr::{Birth, FileKind, HostAttr, NodeIdentity};
use crate::metadata::{MetadataError, PrivilegedBits};

use super::{HostLocator, PrivilegedRecord};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordedKind {
    Directory,
    Symlink,
    Regular,
    Other,
}

impl From<FileKind> for RecordedKind {
    fn from(kind: FileKind) -> Self {
        match kind {
            FileKind::Directory => Self::Directory,
            FileKind::Symlink => Self::Symlink,
            FileKind::Regular => Self::Regular,
            FileKind::Other => Self::Other,
        }
    }
}

impl From<RecordedKind> for FileKind {
    fn from(kind: RecordedKind) -> Self {
        match kind {
            RecordedKind::Directory => Self::Directory,
            RecordedKind::Symlink => Self::Symlink,
            RecordedKind::Regular => Self::Regular,
            RecordedKind::Other => Self::Other,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarRow {
    pub inode: u64,
    pub kind: RecordedKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub birth_sec: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub birth_nsec: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locator_hex: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub setuid: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub setgid: bool,
}

impl SidecarRow {
    #[must_use]
    pub fn encode_locator(locator: &HostLocator) -> (Option<String>, Option<String>) {
        let bytes = locator.path().as_os_str().as_bytes();
        match std::str::from_utf8(bytes) {
            Ok(utf8) => (Some(utf8.to_owned()), None),
            Err(_) => (None, Some(hex::encode(bytes))),
        }
    }

    /// # Errors
    /// Returns [`MetadataError::InvalidLocator`] if neither or both locator fields are populated,
    /// hex decoding fails, or the decoded path is empty.
    pub fn decode_locator(&self) -> Result<HostLocator, MetadataError> {
        let path = match (&self.locator, &self.locator_hex) {
            (Some(utf8), None) => PathBuf::from(utf8),
            (None, Some(encoded)) => {
                let bytes = hex::decode(encoded).map_err(|_| MetadataError::InvalidLocator)?;
                PathBuf::from(OsString::from_vec(bytes))
            }
            _ => return Err(MetadataError::InvalidLocator),
        };
        HostLocator::from_path(path)
    }

    #[must_use]
    pub fn birth(&self) -> Option<Birth> {
        Birth::new(self.birth_sec?, self.birth_nsec?)
    }

    #[must_use]
    pub fn describes(&self, identity: &NodeIdentity) -> bool {
        self.birth().is_some_and(|birth| {
            identity.inode == self.inode
                && identity.kind == FileKind::from(self.kind)
                && identity.birth == Some(birth)
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarDocument {
    #[serde(default, rename = "record", skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<SidecarRow>,
}

impl SidecarDocument {
    /// # Errors
    /// Returns [`MetadataError::Oom`] if allocating the row list fails.
    pub fn of(records: &BTreeMap<NodeIdentity, PrivilegedRecord>) -> Result<Self, MetadataError> {
        let count: usize = records.values().map(|record| record.locators.len()).sum();
        let mut rows = try_vec_with_capacity(count)?;
        for (identity, record) in records {
            for locator in &record.locators {
                let (utf8, hex_bytes) = SidecarRow::encode_locator(locator);
                try_push_vec(
                    &mut rows,
                    SidecarRow {
                        inode: identity.inode,
                        kind: identity.kind.into(),
                        birth_sec: identity.birth.map(Birth::seconds),
                        birth_nsec: identity.birth.map(Birth::nanoseconds),
                        locator: utf8,
                        locator_hex: hex_bytes,
                        setuid: record.bits.setuid(),
                        setgid: record.bits.setgid(),
                    },
                )?;
            }
        }
        Ok(Self { records: rows })
    }

    /// # Errors
    /// Returns [`MetadataError::InvalidLocator`] for empty/malformed locators,
    /// [`MetadataError::Errno`] for stat failures other than `ENOENT`/`ENOTDIR`,
    /// [`MetadataError::ConflictingRecord`] when two rows disagree on bits for the same inode, or
    /// [`MetadataError::Oom`].
    pub fn revalidate(&self) -> Result<BTreeMap<NodeIdentity, PrivilegedRecord>, MetadataError> {
        let mut table: BTreeMap<NodeIdentity, PrivilegedRecord> = BTreeMap::new();
        for row in &self.records {
            let locator = row.decode_locator()?;
            if row.birth().is_none() {
                continue;
            }
            let found = match HostAttr::of_host_path(locator.path()) {
                Ok(attr) => attr,
                Err(Errno::NOENT | Errno::NOTDIR) => continue,
                Err(err) => return Err(MetadataError::Errno(err)),
            };
            let identity = found.node_identity();
            let bits = PrivilegedBits::new(row.setuid, row.setgid);
            if !row.describes(&identity) || bits.is_empty() {
                continue;
            }
            if let Some(existing) = table.get_mut(&identity) {
                if existing.bits != bits {
                    return Err(MetadataError::ConflictingRecord {
                        inode: identity.inode,
                    });
                }
                if !existing.locators.contains(&locator) {
                    try_push_vec(&mut existing.locators, locator)?;
                }
            } else {
                let mut locators = try_vec_with_capacity(1)?;
                try_push_vec(&mut locators, locator)?;
                drop(table.insert(identity, PrivilegedRecord { bits, locators }));
            }
        }
        Ok(table)
    }
}
