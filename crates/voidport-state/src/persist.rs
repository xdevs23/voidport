// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use voidport_host::AtomicWriteError;

use crate::document::{StateDocument, containing_directory};
use crate::lock::InstanceLock;

pub const STATE_FILE_MODE: u32 = 0o600;

static TEMPORARY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// # Errors
/// Returns [`PersistError::InvalidPath`] if `path` does not end in a file name,
/// [`PersistError::Serialize`] if encoding fails, [`PersistError::NotCommitted`] before rename,
/// or [`PersistError::Committed`] if only directory fsync fails after rename.
pub fn persist(document: &StateDocument, path: &Path) -> Result<(), PersistError> {
    let name = file_name(path)?;
    let text = document.to_toml().map_err(PersistError::Serialize)?;
    let directory = containing_directory(path).to_path_buf();
    let mode = existing_mode(path)?;
    let temporary = directory.join(temporary_name(&name));

    write_and_rename(&temporary, path, &directory, text.as_bytes(), mode, false)
}

/// # Errors
/// Returns [`PersistError`] if inspection, serialization, or atomic creation fails.
pub fn create_if_missing(lock: &InstanceLock) -> Result<bool, PersistError> {
    let path = lock.resolved_path();
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let name = file_name(path)?;
            let text = StateDocument::default()
                .to_toml()
                .map_err(PersistError::Serialize)?;
            let directory = containing_directory(path).to_path_buf();
            let temporary = directory.join(temporary_name(&name));
            match write_and_rename(
                &temporary,
                path,
                &directory,
                text.as_bytes(),
                STATE_FILE_MODE,
                true,
            ) {
                Ok(()) => Ok(true),
                Err(PersistError::NotCommitted { source, .. })
                    if source.kind() == io::ErrorKind::AlreadyExists =>
                {
                    Ok(false)
                }
                Err(error) => Err(error),
            }
        }
        Err(source) => Err(PersistError::not_committed(path, source)),
    }
}

pub(crate) fn write_and_rename(
    temporary: &Path,
    path: &Path,
    directory: &Path,
    bytes: &[u8],
    mode: u32,
    noreplace: bool,
) -> Result<(), PersistError> {
    voidport_host::write_and_rename(temporary, path, directory, bytes, mode, noreplace).map_err(
        |err| match err {
            AtomicWriteError::NotCommitted { path, source } => {
                PersistError::NotCommitted { path, source }
            }
            AtomicWriteError::Committed { path, source } => {
                PersistError::Committed { path, source }
            }
        },
    )
}

fn file_name(path: &Path) -> Result<String, PersistError> {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or_else(|| PersistError::InvalidPath {
            path: path.to_path_buf(),
        })
}

fn existing_mode(path: &Path) -> Result<u32, PersistError> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.permissions().mode() & 0o7777),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(STATE_FILE_MODE),
        Err(source) => Err(PersistError::not_committed(path, source)),
    }
}

fn temporary_name(name: &str) -> String {
    let sequence = TEMPORARY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!(".{name}.{}.{sequence}.tmp", std::process::id())
}

/// # Errors
/// Returns [`PersistError`] if the path is invalid, directory cannot be read, or unlink fails.
pub fn sweep_orphans(lock: &InstanceLock) -> Result<(), PersistError> {
    let path = lock.resolved_path();
    let directory = containing_directory(path);
    let prefix = format!(".{}.", file_name(path)?);
    for entry in
        fs::read_dir(directory).map_err(|source| PersistError::not_committed(directory, source))?
    {
        let entry = entry.map_err(|source| PersistError::not_committed(directory, source))?;
        let entry_name = entry.file_name();
        let entry_name = entry_name.to_string_lossy();
        if entry_name.starts_with(&prefix) && entry_name.ends_with(".tmp") {
            fs::remove_file(entry.path())
                .map_err(|source| PersistError::not_committed(&entry.path(), source))?;
        }
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PersistError {
    #[error("state file path {} must end in a file name", path.display())]
    InvalidPath { path: PathBuf },
    #[error("cannot render the state document")]
    Serialize(#[source] toml::ser::Error),
    #[error("cannot write state to {path}")]
    NotCommitted {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("state written, but {path} could not be flushed: a crash may lose the change")]
    Committed {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl PersistError {
    fn not_committed(path: &Path, source: io::Error) -> Self {
        Self::NotCommitted {
            path: path.to_path_buf(),
            source,
        }
    }
}
