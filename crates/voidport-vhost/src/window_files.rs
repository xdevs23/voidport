use std::os::fd::AsFd;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileId {
    device: u64,
    inode: u64,
}

impl FileId {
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

pub trait WindowFiles {
    fn maps(&self, file: FileId) -> bool;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoWindow;

impl WindowFiles for NoWindow {
    fn maps(&self, _file: FileId) -> bool {
        false
    }
}
