use super::{DirectoryError, InvalidComponent};
use rustix::fs::{self, Mode, OFlags};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::File,
    io::Read,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::Path,
};

/// Every directory and file the collector creates is for the account that
/// runs the collector only.
const ACCOUNT_ONLY_DIRECTORY: Mode = Mode::RWXU;
const ACCOUNT_ONLY_FILE: Mode = Mode::RUSR.union(Mode::WUSR);

pub struct Directory(pub File);
impl Directory {
    /// Creates the directory at `path` and syncs the directory that contains
    /// it, following a symlink in the path to that directory.
    ///
    /// # Errors
    ///
    /// Fails when the directory cannot be created or its parent cannot be
    /// synced. A directory that already exists fails with
    /// [`DirectoryError::Create`] of [`Errno::EXIST`].
    pub(crate) fn create_at(path: &Path) -> Result<(), DirectoryError> {
        fs::mkdir(path, ACCOUNT_ONLY_DIRECTORY).map_err(DirectoryError::Create)?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        File::open(parent)
            .and_then(|parent| parent.sync_all())
            .map_err(DirectoryError::Sync)
    }
    /// # Errors
    ///
    /// Fails when `path` cannot be opened as a directory without following a
    /// symlink.
    pub fn open(path: &Path) -> Result<Self, DirectoryError> {
        let directory = fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(DirectoryError::Open)?;
        Ok(Self(File::from(directory)))
    }
    pub(crate) fn child(&self, name: impl AsRef<OsStr>) -> Result<Self, DirectoryError> {
        component(name.as_ref())?;
        let directory = fs::openat(
            &self.0,
            name.as_ref(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(DirectoryError::Open)?;
        Ok(Self(File::from(directory)))
    }
    /// # Errors
    ///
    /// Fails when `name` is not one path component, and when the directory
    /// cannot be created or synced.
    pub fn create(&self, name: &str) -> Result<(), DirectoryError> {
        component(OsStr::new(name))?;
        fs::mkdirat(&self.0, name, ACCOUNT_ONLY_DIRECTORY).map_err(DirectoryError::Create)?;
        self.sync()
    }
    pub(crate) fn mkdir(&self, name: &str) -> Result<Self, DirectoryError> {
        self.create(name)?;
        self.child(name)
    }
    /// # Errors
    ///
    /// Fails when `name` is not one path component, when the file cannot be
    /// opened, and when it is not a regular file with one link.
    pub fn file(&self, name: impl AsRef<OsStr>, flags: OFlags) -> Result<File, DirectoryError> {
        component(name.as_ref())?;
        let file = File::from(
            fs::openat(
                &self.0,
                name.as_ref(),
                flags | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                ACCOUNT_ONLY_FILE,
            )
            .map_err(DirectoryError::Open)?,
        );
        let stat = fs::fstat(&file).map_err(DirectoryError::Stat)?;
        if fs::FileType::from_raw_mode(stat.st_mode) != fs::FileType::RegularFile
            || stat.st_nlink != 1
        {
            return Err(DirectoryError::LinkedOrIrregularFile);
        }
        Ok(file)
    }
    /// Delivered Maildir files may have aliases; they are copied, never adopted.
    pub(crate) fn maildir_input(&self, name: impl AsRef<OsStr>) -> Result<File, DirectoryError> {
        component(name.as_ref())?;
        let file = File::from(
            fs::openat(
                &self.0,
                name.as_ref(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(DirectoryError::Open)?,
        );
        let mode = fs::fstat(&file).map_err(DirectoryError::Stat)?.st_mode;
        if fs::FileType::from_raw_mode(mode) != fs::FileType::RegularFile {
            return Err(DirectoryError::IrregularMaildirInput);
        }
        Ok(file)
    }
    pub(crate) fn check_file(&self, name: impl AsRef<OsStr>) -> Result<(), DirectoryError> {
        let _checked = self.file(name, OFlags::RDONLY)?;
        Ok(())
    }
    pub(crate) fn read(&self, name: impl AsRef<OsStr>) -> Result<Vec<u8>, DirectoryError> {
        let mut bytes = Vec::new();
        self.file(name, OFlags::RDONLY)?
            .read_to_end(&mut bytes)
            .map(drop)
            .map_err(DirectoryError::Read)?;
        Ok(bytes)
    }
    pub(crate) fn entries(&self) -> Result<Vec<std::ffi::OsString>, DirectoryError> {
        let mut names = Vec::new();
        for entry in fs::Dir::read_from(&self.0).map_err(DirectoryError::List)? {
            let entry = entry.map_err(DirectoryError::List)?;
            let bytes = entry.file_name().to_bytes();
            if bytes != b"." && bytes != b".." {
                names.push(OsStr::from_bytes(bytes).to_os_string());
            }
        }
        names.sort();
        Ok(names)
    }
    /// # Errors
    ///
    /// Fails when `name` is not one path component, and when the entry cannot
    /// be examined.
    pub fn exists(&self, name: &str) -> Result<bool, DirectoryError> {
        component(OsStr::new(name))?;
        match fs::statat(&self.0, name, fs::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(error) => Err(DirectoryError::Stat(error)),
        }
    }
    pub(crate) fn sync(&self) -> Result<(), DirectoryError> {
        self.0.sync_all().map_err(DirectoryError::Sync)
    }
    pub(crate) fn process_path(&self) -> String {
        format!("/proc/{}/fd/{}", std::process::id(), self.0.as_raw_fd())
    }
}
pub(super) fn component(name: &OsStr) -> Result<(), InvalidComponent> {
    if matches!(
        Path::new(name).components().collect::<Vec<_>>().as_slice(),
        [std::path::Component::Normal(_)]
    ) {
        Ok(())
    } else {
        Err(InvalidComponent)
    }
}
#[must_use]
pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
pub(super) fn valid_digest(value: &str) -> bool {
    hex::decode(value).is_ok_and(|bytes| bytes.len() == 32 && hex::encode(bytes) == value)
}
