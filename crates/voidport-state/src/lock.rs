// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::{self, File};
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use rustix::io::Errno;
use voidport_socket::lockfile;

#[derive(Debug)]
pub struct InstanceLock {
    resolved: PathBuf,
    path: PathBuf,
    sidecar: File,
    state_inode: Option<File>,
}

impl InstanceLock {
    /// # Errors
    /// Returns [`LockError::InvalidPath`] if `state_file` does not end in a file name,
    /// [`LockError::Held`] if another process owns the lock, [`LockError::NotRegularFile`]
    /// if an existing state path is not a regular file, or [`LockError::Io`] on filesystem failure.
    pub fn acquire(state_file: &Path) -> Result<Self, LockError> {
        if state_file.file_name().is_none() {
            return Err(LockError::InvalidPath {
                path: state_file.to_path_buf(),
            });
        }
        let resolved = resolve(state_file);
        if resolved.file_name().is_none() {
            return Err(LockError::InvalidPath { path: resolved });
        }
        let path = lockfile::sidecar_path(&resolved);
        let sidecar = lockfile::claim_sidecar(&resolved)
            .map_err(|source| LockError::Io {
                path: path.clone(),
                source,
            })?
            .ok_or_else(|| LockError::Held { path: path.clone() })?;
        let state_inode = claim_state_inode(&resolved)?;
        Ok(Self {
            resolved,
            path,
            sidecar,
            state_inode,
        })
    }

    #[must_use]
    pub fn resolved_path(&self) -> &Path {
        &self.resolved
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn into_parts(self) -> (PathBuf, OwnedFd, Option<OwnedFd>) {
        (
            self.path,
            OwnedFd::from(self.sidecar),
            self.state_inode.map(OwnedFd::from),
        )
    }
}

fn claim_state_inode(state_file: &Path) -> Result<Option<File>, LockError> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let fd = loop {
        match open(state_file, flags, Mode::empty()) {
            Ok(fd) => break fd,
            Err(Errno::INTR) => {}
            Err(Errno::NOENT) => return Ok(None),
            Err(errno) => {
                return Err(LockError::Io {
                    path: state_file.to_path_buf(),
                    source: errno.into(),
                });
            }
        }
    };
    let stat = fstat(&fd).map_err(|errno| LockError::Io {
        path: state_file.to_path_buf(),
        source: errno.into(),
    })?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(LockError::NotRegularFile {
            path: state_file.to_path_buf(),
        });
    }
    let file = File::from(fd);
    let taken = lockfile::lock_exclusive(&file).map_err(|source| LockError::Io {
        path: state_file.to_path_buf(),
        source,
    })?;
    if taken {
        Ok(Some(file))
    } else {
        Err(LockError::Held {
            path: state_file.to_path_buf(),
        })
    }
}

#[must_use]
pub fn lock_path(state_file: &Path) -> PathBuf {
    lockfile::sidecar_path(&resolve(state_file))
}

fn resolve(state_file: &Path) -> PathBuf {
    if let Ok(resolved) = fs::canonicalize(state_file) {
        return resolved;
    }
    let (Some(parent), Some(name)) = (state_file.parent(), state_file.file_name()) else {
        return state_file.to_path_buf();
    };
    fs::canonicalize(parent).map_or_else(|_| state_file.to_path_buf(), |parent| parent.join(name))
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LockError {
    #[error("state file path {} must end in a file name", path.display())]
    InvalidPath { path: PathBuf },
    #[error("state file {} is not a regular file", path.display())]
    NotRegularFile { path: PathBuf },
    #[error("another voidportd instance already owns this state file (lock {path})")]
    Held { path: PathBuf },
    #[error("cannot lock {path}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}
