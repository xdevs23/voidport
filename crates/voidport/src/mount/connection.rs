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
use voidport_inotify::EVENT_ROOM;

#[derive(Debug)]
pub(super) struct KernelConnection {
    abort: Option<Abort>,
}

#[derive(Debug)]
struct Abort {
    directory: PathBuf,
    file: Arc<File>,
}

#[derive(Clone, Debug)]
pub struct AbortHandle {
    file: Option<Arc<File>>,
}

impl AbortHandle {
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

pub(super) fn report_unended(aborted: Result<(), AbortError>) {
    if let Err(AbortError::Write(error)) = aborted {
        tracing::warn!(
            %error,
            "the kernel connection used by the mount could not be aborted, so it ends once every descriptor of it is closed"
        );
    }
}

impl KernelConnection {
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
