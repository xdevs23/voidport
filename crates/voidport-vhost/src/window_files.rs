//! The host files a backend maps into the shared memory window of a device.
//!
//! QEMU 11.1.2 adds every range it maps writable into a window to the guest
//! memory, and hands it to each vhost-user backend of the machine as a region
//! of guest memory (`VHOST_USER_ADD_MEM_REG`) with a descriptor of the file.
//! Any other opener of such a file may cut it, and a mapping of the region
//! would then raise `SIGBUS` in the backend, so a backend never maps it
//! ([`crate::memory::add_region`]). A file is told by the device and the inode
//! it lies on, since the frontend hands over a descriptor of its own.

use std::os::fd::AsFd;

/// A host file, by the device and the inode it lies on.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileId {
    device: u64,
    inode: u64,
}

impl FileId {
    /// # Errors
    ///
    /// The error of `fstat` on `file`.
    pub fn of(file: impl AsFd) -> rustix::io::Result<Self> {
        let stat = rustix::fs::fstat(file)?;
        Ok(Self {
            device: stat.st_dev,
            inode: stat.st_ino,
        })
    }

    #[must_use]
    pub const fn device(self) -> u64 {
        self.device
    }

    #[must_use]
    pub const fn inode(self) -> u64 {
        self.inode
    }
}

/// The files the windows of a backend map, or are mapping.
pub trait WindowFiles {
    /// Whether a window maps a range of `file`, or a map of a range of it is
    /// under way.
    fn maps(&self, file: FileId) -> bool;
}

/// A backend without a window maps no file into one.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoWindow;

impl WindowFiles for NoWindow {
    fn maps(&self, _file: FileId) -> bool {
        false
    }
}
