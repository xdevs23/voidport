use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, StatxFlags};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};

use crate::lockfile;

pub const SOCKET_MODE: u32 = 0o600;

const BIND_UMASK: u32 = 0o177;

static UMASK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcceptMode {
    Blocking,
    NonBlocking,
}

impl AcceptMode {
    fn is_nonblocking(self) -> bool {
        matches!(self, Self::NonBlocking)
    }
}

#[derive(Debug)]
pub struct UnixSocket {
    listener: UnixListener,
    path: PathBuf,
    directory: OwnedFd,
    name: OsString,
    _claim: File,
}

impl UnixSocket {
    pub fn bind(path: &Path) -> Result<Self, BindError> {
        Self::bind_accepting(path, AcceptMode::NonBlocking)
    }

    pub fn bind_accepting(path: &Path, accept: AcceptMode) -> Result<Self, BindError> {
        verify_connectable(path)?;
        let file_name = path.file_name().ok_or_else(|| BindError::NoFileName {
            path: path.to_path_buf(),
        })?;
        let mut socket = Self::bind_hidden(path, file_name)?;
        socket.listen(accept)?;
        socket.publish(file_name)?;
        Ok(socket)
    }

    fn bind_hidden(path: &Path, file_name: &OsStr) -> Result<Self, BindError> {
        let claim = claim(path)?;
        let directory = open_directory(path).map_err(|errno| BindError::io(path, errno))?;
        let hidden = hidden_name(&claim).map_err(|source| BindError::io(path, source))?;
        reclaim(&directory, file_name, path)?;
        reclaim(&directory, &hidden, path)?;
        let listener = bind_owner_only(&in_directory(directory.as_fd(), &hidden))
            .map_err(|source| BindError::io(path, source))?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            directory,
            name: hidden,
            _claim: claim,
        })
    }

    fn listen(&self, accept: AcceptMode) -> Result<(), BindError> {
        self.verify_mode()?;
        self.listener
            .set_nonblocking(accept.is_nonblocking())
            .and_then(|()| listen_at_system_maximum(&self.listener))
            .map_err(|source| BindError::io(&self.path, source))
    }

    fn publish(&mut self, file_name: &OsStr) -> Result<(), BindError> {
        let directory = self.directory.as_fd();
        rustix::fs::linkat(
            directory,
            &self.name,
            directory,
            file_name,
            AtFlags::empty(),
        )
        .map_err(|errno| BindError::io(&self.path, errno))?;
        let hidden = std::mem::replace(&mut self.name, file_name.to_os_string());
        rustix::fs::unlinkat(directory, &hidden, AtFlags::empty())
            .map_err(|errno| BindError::io(&self.path, errno))
    }

    fn verify_mode(&self) -> Result<(), BindError> {
        let mode = mode_of(
            self.directory.as_fd(),
            &self.name,
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|errno| BindError::io(&self.path, errno))?;
        if mode.kind != FileType::Socket {
            return Err(BindError::NotASocket {
                path: self.path.clone(),
            });
        }
        if mode.permissions != SOCKET_MODE {
            self.set_socket_permissions()?;
        }
        Ok(())
    }

    fn set_socket_permissions(&self) -> Result<(), BindError> {
        let failed = |errno: Errno| BindError::io(&self.path, errno);
        let pinned = rustix::fs::openat(
            &self.directory,
            &self.name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(failed)?;
        let pinned_mode = mode_of(
            pinned.as_fd(),
            OsStr::new(""),
            AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(failed)?;
        if pinned_mode.kind != FileType::Socket {
            return Err(BindError::NotASocket {
                path: self.path.clone(),
            });
        }
        fs::set_permissions(
            through_descriptor(pinned.as_fd()),
            fs::Permissions::from_mode(SOCKET_MODE),
        )
        .map_err(|source| BindError::io(&self.path, source))
    }

    pub fn accept(&self) -> io::Result<UnixStream> {
        self.listener.accept().map(|(stream, _unnamed_peer)| stream)
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AsFd for UnixSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
}

impl AsRef<Path> for UnixSocket {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for UnixSocket {
    fn drop(&mut self) {
        if let Err(errno) = rustix::fs::unlinkat(&self.directory, &self.name, AtFlags::empty())
            && errno != Errno::NOENT
        {
            let error = io::Error::from(errno);
            tracing::warn!(%error, path = %self.path.display(), "a socket path could not be unlinked");
        }
    }
}

#[derive(Debug)]
pub struct HandedUnixSocket {
    path: PathBuf,
    listener: UnixListener,
}

impl HandedUnixSocket {
    #[must_use]
    pub fn new(path: PathBuf, listener: UnixListener) -> Self {
        Self { path, listener }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn into_listener(self) -> UnixListener {
        self.listener
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            path: self.path.clone(),
            listener: self.listener.try_clone()?,
        })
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

pub fn listen_at_system_maximum(listener: impl AsFd) -> io::Result<()> {
    rustix::net::listen(listener, i32::MAX).map_err(io::Error::from)
}

fn verify_connectable(path: &Path) -> Result<(), BindError> {
    SocketAddrUnix::new(path)
        .map(drop)
        .map_err(|errno| BindError::io(path, errno))?;
    std::os::unix::net::SocketAddr::from_pathname(path)
        .map(drop)
        .map_err(|_| BindError::io(path, Errno::NAMETOOLONG))
}

fn claim(path: &Path) -> Result<File, BindError> {
    lockfile::claim_sidecar(path)
        .map_err(|source| BindError::Io {
            path: lockfile::sidecar_path(path),
            source,
        })?
        .ok_or_else(|| BindError::InUse {
            path: path.to_path_buf(),
        })
}

fn open_directory(path: &Path) -> Result<OwnedFd, Errno> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    rustix::fs::openat(
        CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

fn hidden_name(claim: &File) -> io::Result<OsString> {
    Ok(format!(".vp.{}", claim.metadata()?.ino()).into())
}

fn in_directory(directory: BorrowedFd<'_>, name: &OsStr) -> PathBuf {
    through_descriptor(directory).join(name)
}

fn through_descriptor(descriptor: BorrowedFd<'_>) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", descriptor.as_raw_fd()))
}

fn reclaim(directory: &OwnedFd, name: &OsStr, path: &Path) -> Result<(), BindError> {
    let mode = match mode_of(directory.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(mode) => mode,
        Err(Errno::NOENT) => return Ok(()),
        Err(errno) => return Err(BindError::io(path, errno)),
    };
    if mode.kind != FileType::Socket {
        return Err(BindError::NotASocket {
            path: path.to_path_buf(),
        });
    }
    match probe(directory.as_fd(), name, path) {
        Ok(()) | Err(Errno::AGAIN) => Err(BindError::InUse {
            path: path.to_path_buf(),
        }),
        Err(Errno::NOENT) => Ok(()),
        Err(Errno::CONNREFUSED) => match rustix::fs::unlinkat(directory, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(errno) => Err(BindError::io(path, errno)),
        },
        Err(errno) => Err(BindError::io(path, errno)),
    }
}

fn probe(directory: BorrowedFd<'_>, name: &OsStr, path: &Path) -> Result<(), Errno> {
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    let address = match SocketAddrUnix::new(in_directory(directory, name)) {
        Err(Errno::NAMETOOLONG) => SocketAddrUnix::new(path),
        addressed => addressed,
    }?;
    connect(&socket, &address)
}

fn bind_owner_only(address: &Path) -> io::Result<UnixListener> {
    let umask_window = umask_lock();
    let bind_umask = Mode::from_bits_truncate(BIND_UMASK);
    let previous = rustix::process::umask(bind_umask);
    let bound = UnixListener::bind(address);
    let replaced = rustix::process::umask(previous);
    drop(umask_window);
    if replaced != bind_umask {
        tracing::error!(
            ?replaced,
            "another thread changed the umask while a socket was bound"
        );
    }
    bound
}

struct FileMode {
    kind: FileType,
    permissions: u32,
}

fn mode_of(directory: BorrowedFd<'_>, name: &OsStr, flags: AtFlags) -> Result<FileMode, Errno> {
    let status = rustix::fs::statx(directory, name, flags, StatxFlags::TYPE | StatxFlags::MODE)?;
    let mode = u32::from(status.stx_mode);
    Ok(FileMode {
        kind: FileType::from_raw_mode(mode),
        permissions: mode & 0o777,
    })
}

fn umask_lock() -> MutexGuard<'static, ()> {
    UMASK.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, thiserror::Error)]
pub enum BindError {
    #[error(
        "cannot bind unix socket path {path} because it does not end in a file name; configure a path that ends in the socket file name"
    )]
    NoFileName { path: PathBuf },
    #[error("unix socket {path} is already in use by another process")]
    InUse { path: PathBuf },
    #[error("unix socket path {path} exists and is not a socket")]
    NotASocket { path: PathBuf },
    #[error("cannot bind unix socket {path}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl BindError {
    fn io(path: &Path, source: impl Into<io::Error>) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            source: source.into(),
        }
    }
}

#[cfg(test)]
mod tests;
