use std::fs::File;
use std::io::{self, Write as _};
use std::mem::MaybeUninit;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
use rustix::io::{Errno, retry_on_intr};

/// `abort` ends the connection while the mountpoint is still mounted, because a
/// successful unmount alone may not end it: a process that copied the mount
/// namespace with private propagation, as a sandboxed build does, has a mount of
/// the connection that the unmount does not affect. The file is opened while the
/// mount goes up and kept open, because the directory is named after the device
/// number of the mount, which the kernel assigns to the next mount once this
/// connection is gone. A write through the descriptor affects this connection
/// or none.
///
/// Where `fusectl` is not mounted, the file does not exist.
#[derive(Debug)]
pub(super) struct KernelConnection {
    abort: Option<Abort>,
}

#[derive(Debug)]
struct Abort {
    /// The directory of the connection in `fusectl`.
    directory: PathBuf,
    file: Arc<File>,
}

/// Room for one inotify event with the longest name Linux allows (`NAME_MAX`,
/// 255, `include/uapi/linux/limits.h`, checked 2026-10-28), after the bytes
/// that [`inotify::Reader`] skips to align it.
const EVENT_ROOM: usize =
    size_of::<libc::inotify_event>() + 255 + 1 + align_of::<libc::inotify_event>();

#[derive(Clone, Debug)]
pub struct AbortHandle {
    file: Option<Arc<File>>,
}

impl AbortHandle {
    /// A connection that the kernel already destroyed ignores the write.
    ///
    /// # Errors
    ///
    /// [`AbortError::Unavailable`] for a connection whose abort file could not
    /// be opened, and [`AbortError::Write`] for a write to it that fails.
    pub fn abort(&self) -> Result<(), AbortError> {
        let file = self.file.as_deref().ok_or(AbortError::Unavailable)?;
        (&*file).write_all(b"1").map_err(AbortError::Write)
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AbortError {
    #[error("the abort file of the kernel connection could not be opened when the mount went up")]
    Unavailable,
    #[error("the write to the abort file of the kernel connection failed")]
    Write(#[source] io::Error),
}

/// A connection without an abort file is not logged again, since that was
/// reported when the mount went up.
pub(super) fn report_unended(aborted: Result<(), AbortError>) {
    if let Err(AbortError::Write(error)) = aborted {
        tracing::warn!(
            %error,
            "the kernel connection used by the mount could not be aborted, so it ends once every descriptor of it is closed"
        );
    }
}

impl KernelConnection {
    /// The directory of each connection in `fusectl` is named after the device
    /// number of the superblock, as `major << 20 | minor`. The `statx` requests
    /// no attributes and passes `AT_STATX_DONT_SYNC`, so the kernel answers from
    /// the superblock without a request through the session, which may be
    /// waiting on a server that does not answer.
    pub(super) fn of(mountpoint: &Path) -> Self {
        let directory = match statx(
            CWD,
            mountpoint,
            AtFlags::STATX_DONT_SYNC,
            StatxFlags::empty(),
        ) {
            Ok(mount) => Path::new("/sys/fs/fuse/connections")
                .join(((mount.stx_dev_major << 20) | mount.stx_dev_minor).to_string()),
            Err(error) => {
                tracing::warn!(
                    %error,
                    mountpoint = %mountpoint.display(),
                    "the device of the mount could not be read, so a teardown cannot abort \
                     the kernel connection, and a teardown on a signal waits for every \
                     copy of the mount in another mount namespace"
                );
                return Self { abort: None };
            }
        };
        let abort = directory.join("abort");
        Self {
            abort: match File::options().write(true).open(&abort) {
                Ok(file) => Some(Abort {
                    directory,
                    file: Arc::new(file),
                }),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    tracing::warn!(
                        directory = %directory.display(),
                        "fusectl has no directory for the kernel connection of the mount, so a \
                         teardown on a signal waits for every copy of the mount in another \
                         mount namespace, \
                         and an unmount cannot show that the pages of the mount are gone, which \
                         keeps the leases of the session until the window has passed; mount \
                         fusectl on /sys/fs/fuse/connections to avoid both"
                    );
                    None
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        file = %abort.display(),
                        "the abort file of the kernel connection could not be opened, so a \
                         teardown on a signal waits for every copy of the mount in another \
                         mount namespace"
                    );
                    None
                }
            },
        }
    }

    pub(super) fn abort(&self) -> Result<(), AbortError> {
        self.abort_handle().abort()
    }

    pub(super) fn abort_handle(&self) -> AbortHandle {
        AbortHandle {
            file: self.abort.as_ref().map(|abort| Arc::clone(&abort.file)),
        }
    }

    /// The kernel removes the directory of the connection from `fusectl` when
    /// it destroys the connection (`fuse_conn_destroy`). The path of the `abort`
    /// file then names no file, or the file of a later connection with the same
    /// device number, which is another inode than the file opened while the
    /// mount went up. Without `fusectl` the answer is `false`.
    pub(super) fn destroyed(&self) -> bool {
        let Some(abort) = &self.abort else {
            return false;
        };
        match (
            std::fs::metadata(abort.directory.join("abort")),
            abort.file.metadata(),
        ) {
            (Err(error), _) => error.kind() == io::ErrorKind::NotFound,
            (Ok(named), Ok(opened)) => (named.dev(), named.ino()) != (opened.dev(), opened.ino()),
            (Ok(_), Err(_)) => false,
        }
    }

    /// The kernel removes the directory of the connection only after a read of
    /// the FUSE device has already failed (`fuse_conn_destroy`), so a session
    /// that ended there waits here for the removal. The watch is set before
    /// [`Self::destroyed`] is first asked, so a removal in between still wakes
    /// the wait. A readable `stop` ends the wait as well. Without `fusectl` this
    /// returns at once.
    pub(super) fn wait_until_destroyed(&self, stop: Option<BorrowedFd<'_>>) {
        let Some(abort) = &self.abort else {
            return;
        };
        if let Err(errno) = self.wait_for_removal(&abort.directory, stop) {
            tracing::warn!(
                %errno,
                directory = %abort.directory.display(),
                "could not set up the inotify watch on the FUSE connection directory, so the client \
                 exits without notifying the server. The leases for this mount remain active on \
                 the server until the lease window expires. No data on this machine is lost"
            );
        }
    }

    fn wait_for_removal(
        &self,
        directory: &Path,
        stop: Option<BorrowedFd<'_>>,
    ) -> Result<(), Errno> {
        let removals = inotify::init(CreateFlags::CLOEXEC)?;
        match inotify::add_watch(
            &removals,
            directory,
            WatchFlags::DELETE | WatchFlags::ONLYDIR,
        ) {
            Ok(_) | Err(Errno::NOENT) => {}
            Err(errno) => return Err(errno),
        }
        let mut buffer = [MaybeUninit::uninit(); EVENT_ROOM];
        let mut removed = inotify::Reader::new(&removals, &mut buffer);
        while !self.destroyed() {
            let mut ready: Vec<PollFd<'_>> = std::iter::once(PollFd::new(&removals, PollFlags::IN))
                .chain(stop.as_ref().map(|stop| PollFd::new(stop, PollFlags::IN)))
                .collect();
            // The events of each descriptor are read below.
            let _ready = retry_on_intr(|| poll(&mut ready, None))?;
            if ready[1..].iter().any(|stop| !stop.revents().is_empty()) {
                return Ok(());
            }
            match removed.next() {
                Ok(_) | Err(Errno::INTR) => {}
                Err(errno) => return Err(errno),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_that_is_not_a_mount_has_no_connection_to_ask() {
        let connection = KernelConnection::of(Path::new("/proc/self"));
        assert!(connection.abort.is_none());
        assert!(
            !connection.destroyed(),
            "a connection that cannot be seen is not shown destroyed"
        );
        assert!(
            matches!(connection.abort(), Err(AbortError::Unavailable)),
            "a connection that cannot be seen cannot be ended"
        );
        assert!(
            matches!(
                connection.abort_handle().abort(),
                Err(AbortError::Unavailable)
            ),
            "nor through a handle"
        );
        connection.wait_until_destroyed(None);
    }

    #[test]
    fn the_removal_of_the_connection_directory_ends_the_wait() {
        let connections = voidport_test_support::TempDir::new("fusectl");
        let directory = connections.directory("7");
        let abort = directory.join("abort");
        let connection = KernelConnection {
            abort: Some(Abort {
                directory: directory.clone(),
                file: Arc::new(File::create(&abort).expect("an abort file")),
            }),
        };
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| connection.wait_until_destroyed(None));
            std::fs::remove_file(&abort).expect("the abort file is removed");
            std::fs::remove_dir(&directory).expect("the directory is removed");
            waiting.join().expect("the wait returns");
        });
        assert!(connection.destroyed());
    }
}
