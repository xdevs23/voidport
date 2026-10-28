//! A unix socket outlives the process that made it, so the path left behind by
//! a crash looks like the path of a running server. The bind decides by
//! connecting: a missing path is bound, a socket that accepts is in use, a
//! socket that refuses is stale and replaced, and anything else fails. A file
//! the server did not create is never deleted.
//!
//! The path is claimed through the sidecar lock before that decision, and the
//! claim lasts as long as the socket. Probe, unlink and bind is not atomic: two
//! daemons starting together could both find the socket stale, and the loser
//! would unlink the socket of the winner.
//!
//! The umask is tightened around `bind`, so the socket is never briefly
//! accessible to a group or to the world.
//!
//! The socket is bound and listening under a hidden name beside the public one,
//! then linked at the public name, and the hidden name is unlinked. A client
//! watching the directory sees the public name appear only once a connect to it
//! succeeds. A hidden name that a crash left behind is reclaimed like the public
//! one.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::{fs, os::unix::fs::PermissionsExt};

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, StatxFlags};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};

use crate::lockfile;

pub const SOCKET_MODE: u32 = 0o600;

const BIND_UMASK: u32 = 0o177;

/// The umask is process-wide, so concurrent binds take this lock from the
/// change of the umask until its restore.
static UMASK: Mutex<()> = Mutex::new(());

/// A socket this process bound, which it hands over and never serves. The
/// listener is in its blocking `std` form, so binding happens without a
/// running async runtime.
#[derive(Debug)]
pub struct UnixSocket {
    listener: UnixListener,
    /// The hidden name until the socket is published, so `Drop` unlinks the
    /// name the socket has.
    path: PathBuf,
    /// `Drop` unlinks the socket before this file closes, so the path is free
    /// before the next daemon claims it.
    _claim: File,
}

impl UnixSocket {
    /// # Errors
    ///
    /// Returns [`BindError::NoFileName`] if the path does not end in a file
    /// name, [`BindError::InUse`] if another daemon already uses the path,
    /// [`BindError::NotASocket`] if something else is at the path, and
    /// [`BindError::Io`] for any failing filesystem or socket operation.
    pub fn bind(path: &Path) -> Result<Self, BindError> {
        let hidden = hidden_path(path)?;
        let claim = claim(path)?;
        reclaim(path)?;
        reclaim(&hidden)?;
        // The errors of the steps on the hidden name name the configured path,
        // which is the one the operator knows.
        let listener = bind_owner_only(&hidden).map_err(|error| error.at(path))?;
        let mut socket = Self::finish(&hidden, claim, listener, |listener| {
            verify_mode(&hidden).map_err(|error| error.at(path))?;
            listener
                .set_nonblocking(true)
                .and_then(|()| listen_at_system_maximum(listener))
                .map_err(|source| BindError::Io {
                    path: path.to_path_buf(),
                    source,
                })
        })?;
        socket.publish(path)?;
        Ok(socket)
    }

    fn finish(
        path: &Path,
        claim: File,
        listener: UnixListener,
        setup: impl FnOnce(&UnixListener) -> Result<(), BindError>,
    ) -> Result<Self, BindError> {
        // The socket exists before the fallible setup runs, so a failed setup
        // still unlinks the path in `Drop`.
        let socket = Self {
            listener,
            path: path.to_path_buf(),
            _claim: claim,
        };
        setup(&socket.listener)?;
        Ok(socket)
    }

    /// A file that appeared at the public path since it was reclaimed is not
    /// replaced: `linkat` fails on an existing name.
    fn publish(&mut self, path: &Path) -> Result<(), BindError> {
        let failed_at_path = |source: rustix::io::Errno| BindError::Io {
            path: path.to_path_buf(),
            source: source.into(),
        };
        rustix::fs::linkat(CWD, &self.path, CWD, path, AtFlags::empty()).map_err(failed_at_path)?;
        let hidden = std::mem::replace(&mut self.path, path.to_path_buf());
        rustix::fs::unlink(&hidden).map_err(failed_at_path)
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
        if let Err(error) = fs::remove_file(&self.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(%error, path = %self.path.display(), "a socket path could not be unlinked");
        }
    }
}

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

/// In the directory of the public name, so the link never crosses a
/// filesystem. It is one byte longer, and `sun_path` bounds it as well.
fn hidden_path(path: &Path) -> Result<PathBuf, BindError> {
    let file_name = path.file_name().ok_or_else(|| BindError::NoFileName {
        path: path.to_path_buf(),
    })?;
    let mut name = OsString::from(".");
    name.push(file_name);
    Ok(path.with_file_name(name))
}

fn reclaim(path: &Path) -> Result<(), BindError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(BindError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if !is_socket(&metadata) {
        return Err(BindError::NotASocket {
            path: path.to_path_buf(),
        });
    }
    match probe(path) {
        // A full backlog fails a connect that does not wait with `EAGAIN`, and
        // only a live listener has a backlog.
        Ok(()) | Err(Errno::AGAIN) => Err(BindError::InUse {
            path: path.to_path_buf(),
        }),
        Err(Errno::NOENT) => Ok(()),
        Err(Errno::CONNREFUSED) => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(BindError::Io {
                path: path.to_path_buf(),
                source,
            }),
        },
        Err(errno) => Err(BindError::Io {
            path: path.to_path_buf(),
            source: errno.into(),
        }),
    }
}

/// Connects to `path` without waiting, so a listener whose backlog is full
/// cannot hold up the bind.
fn probe(path: &Path) -> Result<(), Errno> {
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    connect(&socket, &SocketAddrUnix::new(path)?)
}

fn is_socket(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    metadata.file_type().is_socket()
}

fn bind_owner_only(path: &Path) -> Result<UnixListener, BindError> {
    let _umask = umask_lock();
    let bind_umask = Mode::from_bits_truncate(BIND_UMASK);
    let previous = rustix::process::umask(bind_umask);
    let bound = UnixListener::bind(path);
    let replaced = rustix::process::umask(previous);
    // The mode of the socket is checked after the bind, so only the umask the
    // other thread set is lost.
    if replaced != bind_umask {
        tracing::error!(
            ?replaced,
            "another thread changed the umask while a socket was bound"
        );
    }
    bound.map_err(|source| BindError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn verify_mode(path: &Path) -> Result<(), BindError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| BindError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !is_socket(&metadata) {
        return Err(BindError::NotASocket {
            path: path.to_path_buf(),
        });
    }
    if metadata.permissions().mode() & 0o777 != SOCKET_MODE {
        set_socket_permissions(path)?;
    }
    Ok(())
}

/// Corrects the socket mode without ever following a replacement symlink.
fn set_socket_permissions(path: &Path) -> Result<(), BindError> {
    use std::os::fd::AsRawFd;

    let pinned = rustix::fs::openat(
        rustix::fs::CWD,
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|source| BindError::Io {
        path: path.to_path_buf(),
        source: source.into(),
    })?;
    let pinned_metadata = rustix::fs::statx(
        &pinned,
        "",
        AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
        StatxFlags::TYPE,
    )
    .map_err(|source| BindError::Io {
        path: path.to_path_buf(),
        source: source.into(),
    })?;
    if FileType::from_raw_mode(u32::from(pinned_metadata.stx_mode)) != FileType::Socket {
        return Err(BindError::NotASocket {
            path: path.to_path_buf(),
        });
    }
    let pinned_path = format!("/proc/self/fd/{}", pinned.as_raw_fd());
    fs::set_permissions(&pinned_path, fs::Permissions::from_mode(SOCKET_MODE)).map_err(|source| {
        BindError::Io {
            path: path.to_path_buf(),
            source,
        }
    })
}

/// Linux caps a backlog at `net.core.somaxconn`, so asking for the largest one
/// queues as many connections as the system allows, where std and the vsock
/// crate ask for 128.
pub(crate) fn listen_at_system_maximum(listener: impl AsFd) -> io::Result<()> {
    rustix::net::listen(listener, i32::MAX).map_err(io::Error::from)
}

/// Takes the umask window lock, continuing after a panicking caller restored
/// the mask during unwinding.
fn umask_lock() -> MutexGuard<'static, ()> {
    UMASK.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicU64, Ordering};

    use voidport_inotify::SocketWatch;
    use voidport_test_host::{TempDir, scratch_root};

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn path(label: &str) -> PathBuf {
        scratch_root().join(format!(
            "voidport-socket-{label}-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn a_post_bind_failure_unlinks_the_socket() {
        let path = path("setup-failure.sock");
        let claim = claim(&path).expect("the path is claimable");
        let listener = bind_owner_only(&path).expect("the socket binds");
        let error = UnixSocket::finish(&path, claim, listener, |_| {
            Err(BindError::Io {
                path: path.clone(),
                source: io::Error::other("forced setup failure"),
            })
        })
        .expect_err("setup fails");
        assert!(matches!(error, BindError::Io { .. }));
        assert!(!path.exists(), "the guard must unlink on every error path");
    }

    #[test]
    fn a_listener_with_a_full_backlog_is_in_use_without_waiting() {
        let path = path("full-backlog.sock");
        let listener = socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("a socket");
        rustix::net::bind(
            &listener,
            &SocketAddrUnix::new(&path).expect("a short path"),
        )
        .expect("the socket binds");
        // The queue of a unix listener holds one connection more than its
        // backlog.
        rustix::net::listen(&listener, 0).expect("the socket listens");
        let _queued = UnixStream::connect(&path).expect("the one queued connection");

        let error = reclaim(&path).expect_err("the listener is live");
        assert!(matches!(error, BindError::InUse { .. }), "{error}");
        drop(listener);
        fs::remove_file(&path).expect("the test unlinks its socket");
    }

    #[test]
    fn a_vanished_stale_socket_is_already_reclaimed() {
        let path = path("vanished.sock");
        drop(UnixListener::bind(&path).expect("the stale socket binds"));
        fs::remove_file(&path).expect("the socket vanishes");
        reclaim(&path).expect("a vanished path is free");
    }

    #[test]
    fn a_client_watching_for_the_socket_file_sees_it_appear_and_connects() {
        let directory = TempDir::new("publish");
        let path = directory.join("data.sock");
        let watch = SocketWatch::new(&path).expect("the directory is watched");
        let socket = UnixSocket::bind(&path).expect("the socket binds");
        assert_eq!(socket.path(), path);
        assert!(watch.may_have_appeared().expect("the events are read"));
        let _connected = UnixStream::connect(&path).expect("the socket listens");
        assert!(!hidden_path(&path).expect("a file name").exists());
    }

    #[test]
    fn a_path_without_a_file_name_is_refused() {
        let error = UnixSocket::bind(Path::new("/")).expect_err("no file name");
        assert!(matches!(error, BindError::NoFileName { .. }));
    }

    #[test]
    fn a_hidden_name_left_by_a_crash_is_reclaimed() {
        let directory = TempDir::new("hidden-leftover");
        let path = directory.join("data.sock");
        let hidden = hidden_path(&path).expect("a file name");
        drop(UnixListener::bind(&hidden).expect("the leftover binds"));
        let _socket = UnixSocket::bind(&path).expect("the socket binds");
        assert!(!hidden.exists());
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BindError {
    #[error(
        "cannot bind unix socket path {path} because it does not end in a file name; configure a path that ends in the socket file name"
    )]
    NoFileName { path: PathBuf },
    #[error("unix socket {path} is already served by another voidportd instance")]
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
    /// The same error, reported at `path`.
    fn at(self, path: &Path) -> Self {
        let path = path.to_path_buf();
        match self {
            Self::NoFileName { .. } => Self::NoFileName { path },
            Self::InUse { .. } => Self::InUse { path },
            Self::NotASocket { .. } => Self::NotASocket { path },
            Self::Io { source, .. } => Self::Io { path, source },
        }
    }
}
