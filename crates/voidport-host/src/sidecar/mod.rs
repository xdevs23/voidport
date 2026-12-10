// SPDX-License-Identifier: AGPL-3.0-only

mod document;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use voidport_actor::{try_push_vec, try_vec_with_capacity};
use voidport_rules::HostBacking;

use crate::attr::{HostIdentity, NodeIdentity};
use crate::fs_ops::{AtomicWriteError, write_and_rename};
use crate::metadata::{
    MetadataError, MetadataStore, PrivilegedBits, StoredMetadata, XattrMetadataStore,
};
use crate::retry_eintr_io;

pub use document::{RecordedKind, SidecarDocument, SidecarRow};

pub const SIDECAR_FILE_MODE: u32 = 0o600;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostLocator(PathBuf);

impl HostLocator {
    #[must_use]
    pub fn of(backing: &HostBacking) -> Self {
        let mut path = PathBuf::from(backing.graft().as_str());
        for component in backing.relative() {
            path.push(OsStr::from_bytes(component.as_bytes()));
        }
        Self(path)
    }

    /// # Errors
    /// Returns [`MetadataError::InvalidLocator`] if `path` is empty.
    pub fn from_path(path: PathBuf) -> Result<Self, MetadataError> {
        if path.as_os_str().is_empty() {
            return Err(MetadataError::InvalidLocator);
        }
        Ok(Self(path))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }

    #[must_use]
    pub fn rebased(&self, from: &Self, to: &Self) -> Option<Self> {
        let below = self.0.strip_prefix(&from.0).ok()?;
        if below.as_os_str().is_empty() {
            Some(to.clone())
        } else {
            Some(Self(to.0.join(below)))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordHome {
    directory: PathBuf,
    prefix: String,
}

impl RecordHome {
    /// # Errors
    /// Returns [`MetadataError::InvalidStatePath`] if `state_file` lacks a file name component.
    pub fn for_state_file(state_file: &Path) -> Result<Self, MetadataError> {
        let name = state_file
            .file_name()
            .and_then(OsStr::to_str)
            .filter(|name| !name.is_empty())
            .ok_or(MetadataError::InvalidStatePath)?;
        let directory = state_file
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        Ok(Self {
            directory,
            prefix: name.to_owned(),
        })
    }

    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    #[must_use]
    pub fn sidecar(&self, namespace: &str) -> PathBuf {
        let hash = hex::encode(Sha256::digest(namespace.as_bytes()));
        self.directory
            .join(format!(".{}.{hash}.records.toml", self.prefix))
    }

    #[must_use]
    pub fn temporary(&self, namespace: &str, sequence: u64) -> PathBuf {
        let hash = hex::encode(Sha256::digest(namespace.as_bytes()));
        let pid = std::process::id();
        self.directory.join(format!(
            ".{}.{hash}.records.{pid}.{sequence}.tmp",
            self.prefix
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordMove {
    pub entry: HostIdentity,
    pub from: Option<HostLocator>,
    pub to: HostLocator,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivilegedRecord {
    pub bits: PrivilegedBits,
    pub locators: Vec<HostLocator>,
}

#[derive(Debug)]
pub struct SidecarMetadataStore {
    namespace: String,
    home: RecordHome,
    sidecar_path: PathBuf,
    records: BTreeMap<NodeIdentity, PrivilegedRecord>,
    dirty: bool,
    retired: bool,
    sequence: u64,
}

impl SidecarMetadataStore {
    /// # Errors
    /// Returns [`MetadataError`] if an existing sidecar cannot be read, parsed, revalidated, or
    /// allocated.
    pub fn open(namespace: &str, home: &RecordHome) -> Result<Self, MetadataError> {
        let sidecar_path = home.sidecar(namespace);
        let records = load_sidecar(&sidecar_path)?;
        Ok(Self {
            namespace: namespace.to_owned(),
            home: home.clone(),
            sidecar_path,
            records,
            dirty: false,
            retired: false,
            sequence: 0,
        })
    }

    #[must_use]
    pub fn sidecar_path(&self) -> &Path {
        &self.sidecar_path
    }

    #[must_use]
    pub const fn records(&self) -> &BTreeMap<NodeIdentity, PrivilegedRecord> {
        &self.records
    }

    #[must_use]
    pub fn bits(&self, identity: &NodeIdentity) -> PrivilegedBits {
        self.records
            .get(identity)
            .map_or(PrivilegedBits::NONE, |record| record.bits)
    }

    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    #[must_use]
    pub const fn is_retired(&self) -> bool {
        self.retired
    }

    /// # Errors
    /// Returns [`MetadataError`] if the store is retired, any locator is empty, non-empty bits
    /// lack a locator, or allocation fails.
    pub fn set_privileged_bits(
        &mut self,
        identity: NodeIdentity,
        locators: &[HostLocator],
        bits: PrivilegedBits,
    ) -> Result<bool, MetadataError> {
        if self.retired {
            return Err(MetadataError::Retired);
        }
        let mut deduped = try_vec_with_capacity(locators.len())?;
        for locator in locators {
            if locator.path().as_os_str().is_empty() {
                return Err(MetadataError::InvalidLocator);
            }
            if !deduped.contains(locator) {
                try_push_vec(&mut deduped, locator.clone())?;
            }
        }
        if !bits.is_empty() && deduped.is_empty() {
            return Err(MetadataError::InvalidLocator);
        }
        let wanted = (!bits.is_empty()).then_some(PrivilegedRecord {
            bits,
            locators: deduped,
        });
        let held = self.records.get(&identity);
        if held == wanted.as_ref() {
            return Ok(false);
        }
        let changed = held.map(|record| record.bits) != wanted.as_ref().map(|record| record.bits);
        match wanted {
            Some(record) => drop(self.records.insert(identity, record)),
            None => drop(self.records.remove(&identity)),
        }
        self.dirty = true;
        Ok(changed)
    }
}

impl MetadataStore for SidecarMetadataStore {
    fn read(
        &self,
        fd: BorrowedFd<'_>,
        identity: &NodeIdentity,
    ) -> Result<StoredMetadata, MetadataError> {
        Ok(StoredMetadata {
            privileged: self.bits(identity),
            virtual_mode: XattrMetadataStore::read_virtual_mode(fd)?,
        })
    }

    fn set_privileged(
        &mut self,
        _fd: BorrowedFd<'_>,
        identity: NodeIdentity,
        locators: &[HostLocator],
        bits: PrivilegedBits,
    ) -> Result<bool, MetadataError> {
        self.set_privileged_bits(identity, locators, bits)
    }

    fn set_virtual_mode(
        &mut self,
        fd: BorrowedFd<'_>,
        _identity: NodeIdentity,
        virtual_mode: Option<u32>,
    ) -> Result<(), MetadataError> {
        if self.retired {
            return Err(MetadataError::Retired);
        }
        Ok(XattrMetadataStore::write_virtual_mode(fd, virtual_mode)?)
    }

    fn relocate(&mut self, moves: &[RecordMove]) -> Result<(), MetadataError> {
        if self.retired {
            return Err(MetadataError::Retired);
        }
        if moves.is_empty() {
            return Ok(());
        }
        let mut updates = Vec::new();
        for (identity, record) in &self.records {
            if let Some(next_locators) = rewrite_locators(moves, identity, &record.locators)? {
                try_push_vec(&mut updates, (*identity, next_locators))?;
            }
        }
        if updates.is_empty() {
            return Ok(());
        }
        for (identity, locators) in updates {
            if let Some(record) = self.records.get_mut(&identity) {
                record.locators = locators;
            }
        }
        self.dirty = true;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), MetadataError> {
        if self.retired {
            return Err(MetadataError::Retired);
        }
        if !self.dirty {
            return Ok(());
        }
        let text = toml::to_string(&SidecarDocument::of(&self.records)?)?;
        let temp = self.home.temporary(&self.namespace, self.sequence);
        self.sequence = self.sequence.wrapping_add(1);
        write_and_rename(
            &temp,
            &self.sidecar_path,
            self.home.directory(),
            text.as_bytes(),
            SIDECAR_FILE_MODE,
            false,
        )
        .map_err(|err| match err {
            AtomicWriteError::NotCommitted { path, source } => MetadataError::Io { path, source },
            AtomicWriteError::Committed { path, source } => {
                MetadataError::Committed { path, source }
            }
        })?;
        self.dirty = false;
        Ok(())
    }

    fn retire(&mut self) -> Result<(), MetadataError> {
        self.retired = true;
        self.dirty = false;
        self.records.clear();
        match retry_eintr_io(|| fs::remove_file(&self.sidecar_path)) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(io_err(&self.sidecar_path, source)),
        }
    }
}

fn rewrite_locators(
    moves: &[RecordMove],
    identity: &NodeIdentity,
    current: &[HostLocator],
) -> Result<Option<Vec<HostLocator>>, MetadataError> {
    let direct_count = moves
        .iter()
        .filter(|moved| identity.names(moved.entry))
        .count();
    let mut next = try_vec_with_capacity(current.len().saturating_add(direct_count))?;
    for moved in moves {
        if identity.names(moved.entry) && !next.contains(&moved.to) {
            try_push_vec(&mut next, moved.to.clone())?;
        }
    }
    for locator in current {
        let rewritten = moves
            .iter()
            .find_map(|moved| locator.rebased(moved.from.as_ref()?, &moved.to))
            .unwrap_or_else(|| locator.clone());
        if !next.contains(&rewritten) {
            try_push_vec(&mut next, rewritten)?;
        }
    }
    Ok((next != current).then_some(next))
}

fn load_sidecar(path: &Path) -> Result<BTreeMap<NodeIdentity, PrivilegedRecord>, MetadataError> {
    let text = match retry_eintr_io(|| fs::read_to_string(path)) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(source) => return Err(io_err(path, source)),
    };
    let document: SidecarDocument =
        toml::from_str(&text).map_err(|source| MetadataError::Parse {
            path: path.to_path_buf(),
            source: Box::new(source),
        })?;
    document.revalidate()
}

fn io_err(path: &Path, source: io::Error) -> MetadataError {
    MetadataError::Io {
        path: path.to_path_buf(),
        source,
    }
}
