//! A unix socket outlives the process that made it, so the path left behind by
//! a crash looks like the path of a running server. The bind decides by
//! connecting: a missing path is bound, a socket that accepts is in use, a
//! socket that refuses is abandoned and replaced, and anything else fails. A
//! file the binding process did not create is never deleted, and a symlink is
//! never followed.
//!
//! The path is claimed through the sidecar lock before that decision, and the
//! claim lasts as long as the socket. Probe, unlink and bind is not atomic: two
//! processes starting together could both find the socket abandoned, and the
//! loser would unlink the socket of the winner. With the claim, the second one
//! fails at once and never connects to the socket of the first.
//!
//! The umask is tightened around `bind`, so the socket is never briefly
//! accessible to a group or to the world.
//!
//! The socket is bound and listening under a hidden name in the directory of
//! the path, then linked at the path, and the hidden name is unlinked. A
//! client watching the directory sees the path appear only once a connect to
//! it succeeds. Every step names the file relative to the directory opened
//! once, and the socket is bound through `/proc/self/fd`, so the address the
//! kernel reads stays short: a path that fills all of `sun_path` binds too. A
//! longer path is refused before it is claimed, since no client could connect
//! to it.
//! The hidden name derives from the sidecar, so it is the same for every bind
//! of the path, and one that a crash left behind is reclaimed like the path.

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

/// The umask is process-wide, so concurrent binds take this lock from the
/// change of the umask until its restore.
static UMASK: Mutex<()> = Mutex::new(());

/// Whether `accept` on a bound socket waits for a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcceptMode {
    /// `accept` waits until a client connects.
    Blocking,
    /// `accept` fails with `WouldBlock` while no client waits, as an async
    /// runtime that polls the socket needs.
    NonBlocking,
}

impl AcceptMode {
    fn is_nonblocking(self) -> bool {
        matches!(self, Self::NonBlocking)
    }
}

/// A socket this process bound and listens on. The listener is in its
/// blocking-capable `std` form, so binding happens without a running async
/// runtime.
#[derive(Debug)]
pub struct UnixSocket {
    listener: UnixListener,
    /// The path as configured, which errors and logs name.
    path: PathBuf,
    /// The directory of the path, opened once, which every step names the
    /// socket in.
    directory: OwnedFd,
    /// The name of the socket in `directory`: the hidden name until the
    /// socket is published, so `Drop` unlinks the name the socket has.
    name: OsString,
    /// `Drop` unlinks the socket before this file closes, so the path is free
    /// before the next process claims it.
    _claim: File,
}

impl UnixSocket {
    /// Binds a socket at `path` whose `accept` does not wait, and whose
    /// backlog is as long as the system allows.
    ///
    /// # Errors
    ///
    /// See [`UnixSocket::bind_accepting`].
    pub fn bind(path: &Path) -> Result<Self, BindError> {
        Self::bind_accepting(path, AcceptMode::NonBlocking)
    }

    /// Binds a socket at `path` that only the account that runs the process
    /// can use, with a backlog as long as the system allows.
    ///
    /// # Errors
    ///
    /// Returns [`BindError::NoFileName`] if the path does not end in a file
    /// name, [`BindError::InUse`] if another process already uses the path,
    /// [`BindError::NotASocket`] if something else is at the path, and
    /// [`BindError::Io`] for a path longer than `sun_path` holds and for any
    /// failing filesystem or socket operation.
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

    /// Claims `path`, frees it and the hidden name where an abandoned socket
    /// is at them, and binds the socket at the hidden name. Every error after
    /// the bind is returned with the socket dropped, which unlinks the hidden
    /// name.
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

    /// A file that appeared at the path since it was reclaimed is not
    /// replaced: `linkat` fails on an existing name.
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

    /// Corrects the socket mode without ever following a replacement symlink.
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

    /// # Errors
    ///
    /// The error of `accept(2)`, which is `WouldBlock` for a socket bound
    /// with [`AcceptMode::NonBlocking`] while no client waits.
    pub fn accept(&self) -> io::Result<UnixStream> {
        self.listener.accept().map(|(stream, _unnamed_peer)| stream)
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// The listening socket, which is handed to the serving process.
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

    /// # Errors
    /// Returns an `io::Error` if duplicating the listener descriptor fails.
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

/// Linux caps a backlog at `net.core.somaxconn`, so asking for the largest one
/// queues as many connections as the system allows, where std and the vsock
/// crate ask for 128.
///
/// # Errors
///
/// The error of `listen(2)`.
pub fn listen_at_system_maximum(listener: impl AsFd) -> io::Result<()> {
    rustix::net::listen(listener, i32::MAX).map_err(io::Error::from)
}

/// Clients connect by `path`, and a bind probes an earlier socket by `path`
/// where its name is too long to address through the descriptor. So `path`
/// fits in `sun_path`, though the bind itself addresses the socket through the
/// descriptor.
fn verify_connectable(path: &Path) -> Result<(), BindError> {
    // `SocketAddrUnix::new` allows 108 non-NUL-terminated bytes on Linux, while
    // `std::os::unix::net` and C `sun_path` clients (QEMU) require room for the
    // trailing NUL byte (at most 107 bytes).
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

/// The sidecar of a path is created once and never replaced, so its inode
/// names the path among the sockets of its filesystem, in fewer bytes than
/// any file name of the path. Only the process holding the claim binds at it.
fn hidden_name(claim: &File) -> io::Result<OsString> {
    Ok(format!(".vp.{}", claim.metadata()?.ino()).into())
}

/// Names `name` in `directory` through the descriptor of this process. The
/// result is short whatever the length of the path of `directory`.
fn in_directory(directory: BorrowedFd<'_>, name: &OsStr) -> PathBuf {
    through_descriptor(directory).join(name)
}

fn through_descriptor(descriptor: BorrowedFd<'_>) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", descriptor.as_raw_fd()))
}

/// Removes the socket named `name` in `directory` where it refuses a
/// connection, and leaves any other file in place. Errors name `path`, the
/// path as configured.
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
        // A full backlog fails a connect that does not wait with `EAGAIN`, and
        // only a live listener has a backlog.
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

/// Connects to the socket named `name` in `directory` without waiting, so a
/// listener whose backlog is full cannot hold up the bind. A name too long to
/// address through the descriptor is addressed by `path`.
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
    // The mode of the socket is checked after the bind, so only the umask the
    // other thread set is lost.
    if replaced != bind_umask {
        tracing::error!(
            ?replaced,
            "another thread changed the umask while a socket was bound"
        );
    }
    bound
}

/// The type and the permission bits of a file.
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

/// Takes the umask window lock, continuing after a panicking caller restored
/// the mask during unwinding.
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
