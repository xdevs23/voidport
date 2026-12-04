//! The unix sockets voidportd binds ([`voidport_socket`]), and the copy of one
//! that the serving process is handed.

use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

pub(crate) use voidport_socket::listen_at_system_maximum;
pub use voidport_socket::{BindError, SOCKET_MODE, UnixSocket};

/// The copy of a [`UnixSocket`] that the serving process is handed. The process
/// that bound it has the claim and unlinks the path.
#[derive(Debug)]
pub struct HandedUnixSocket {
    path: PathBuf,
    listener: UnixListener,
}

impl HandedUnixSocket {
    #[must_use]
    pub(crate) fn new(path: PathBuf, listener: UnixListener) -> Self {
        Self { path, listener }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn into_listener(self) -> UnixListener {
        self.listener
    }
}

impl AsFd for HandedUnixSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
}

impl AsRef<Path> for HandedUnixSocket {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}
