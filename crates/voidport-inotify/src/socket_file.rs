//! Linux does not report a new listener, but voidportd puts the socket file at
//! its path only once it listens. A client that could not connect therefore
//! watches the directory of that path and dials again when the name appears.

use std::ffi::OsString;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::inotify::{self, CreateFlags, Event, ReadFlags, WatchFlags};
use rustix::io::Errno;

use crate::EVENT_ROOM;

#[derive(Debug, thiserror::Error)]
pub enum SocketWatchError {
    #[error("cannot create an inotify instance to watch for the socket file")]
    Init(#[source] Errno),
    #[error("cannot watch the directory {} for the socket file", directory.display())]
    Add {
        directory: PathBuf,
        #[source]
        source: Errno,
    },
    #[error("the socket path {} does not end in a file name to watch for", path.display())]
    NoName { path: PathBuf },
    #[error("cannot read inotify events")]
    Read(#[source] Errno),
}

/// Made before a dial, so a socket file that appears after the dial started is
/// seen, and one that appeared before it is not reported.
///
/// Where the directory of the path does not exist yet, the nearest ancestor
/// that exists is watched for the next component of the path. Its appearance
/// is reported as well, and the next watch, made before the next dial, is set
/// one level deeper.
#[derive(Debug)]
pub struct SocketWatch {
    changes: OwnedFd,
    name: OsString,
}

impl SocketWatch {
    /// # Errors
    ///
    /// [`SocketWatchError`] names the step that failed. A directory that does
    /// not exist up to the root is the last one looked for.
    pub fn new(path: &Path) -> Result<Self, SocketWatchError> {
        let changes = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .map_err(SocketWatchError::Init)?;
        let mut missing = None;
        for (entry, directory) in path.ancestors().zip(path.ancestors().skip(1)) {
            let Some(name) = entry.file_name() else { break };
            let directory = if directory.as_os_str().is_empty() {
                Path::new(".")
            } else {
                directory
            };
            match inotify::add_watch(
                &changes,
                directory,
                WatchFlags::CREATE
                    | WatchFlags::MOVED_TO
                    | WatchFlags::MOVE_SELF
                    | WatchFlags::ONLYDIR,
            ) {
                // The watch ends with the instance.
                Ok(_watch) => {
                    return Ok(Self {
                        changes,
                        name: name.to_os_string(),
                    });
                }
                Err(Errno::NOENT) => missing = Some(directory),
                Err(source) => {
                    return Err(SocketWatchError::Add {
                        directory: directory.to_path_buf(),
                        source,
                    });
                }
            }
        }
        Err(match missing {
            Some(directory) => SocketWatchError::Add {
                directory: directory.to_path_buf(),
                source: Errno::NOENT,
            },
            None => SocketWatchError::NoName {
                path: path.to_path_buf(),
            },
        })
    }

    /// Reads the events queued so far. `true` when the name was created or
    /// moved in, and when the watch can no longer tell: its directory was
    /// moved, removed or unmounted, or the queue overflowed.
    ///
    /// # Errors
    ///
    /// [`SocketWatchError::Read`] with the error of `read(2)`.
    pub fn may_have_appeared(&self) -> Result<bool, SocketWatchError> {
        let mut buffer = [MaybeUninit::uninit(); EVENT_ROOM];
        let mut events = inotify::Reader::new(&self.changes, &mut buffer);
        loop {
            match events.next() {
                Ok(event) if self.tells(&event) => return Ok(true),
                Ok(_) | Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return Ok(false),
                Err(errno) => return Err(SocketWatchError::Read(errno)),
            }
        }
    }

    fn tells(&self, event: &Event<'_>) -> bool {
        let flags = event.events();
        let ended = ReadFlags::IGNORED | ReadFlags::MOVE_SELF | ReadFlags::QUEUE_OVERFLOW;
        flags.intersects(ended)
            || (flags.intersects(ReadFlags::CREATE | ReadFlags::MOVED_TO)
                && event
                    .file_name()
                    .is_some_and(|name| name.to_bytes() == self.name.as_bytes()))
    }
}

impl AsFd for SocketWatch {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.changes.as_fd()
    }
}

impl AsRawFd for SocketWatch {
    fn as_raw_fd(&self) -> RawFd {
        self.changes.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::net::UnixListener;

    use voidport_test_host::TempDir;

    #[test]
    fn the_name_moved_in_is_reported_and_other_names_are_not() {
        let directory = TempDir::new("socket-watch");
        let path = directory.join("data.sock");
        let watch = SocketWatch::new(&path).expect("a watch");
        let _other = UnixListener::bind(directory.join("other.sock")).expect("a socket");
        assert!(!watch.may_have_appeared().expect("readable events"));
        let hidden = directory.join(".data.sock");
        let _listening = UnixListener::bind(&hidden).expect("a socket");
        fs::rename(&hidden, &path).expect("a rename");
        assert!(watch.may_have_appeared().expect("readable events"));
    }

    #[test]
    fn a_missing_directory_is_watched_for_in_its_parent() {
        let directory = TempDir::new("socket-watch");
        let missing = directory.join("run");
        let watch = SocketWatch::new(&missing.join("data.sock")).expect("a watch");
        assert!(!watch.may_have_appeared().expect("readable events"));
        fs::create_dir(&missing).expect("the directory");
        assert!(watch.may_have_appeared().expect("readable events"));
    }

    #[test]
    fn a_path_without_a_file_name_is_refused() {
        assert!(matches!(
            SocketWatch::new(Path::new("/")),
            Err(SocketWatchError::NoName { .. })
        ));
    }

    #[test]
    fn a_removed_directory_ends_what_the_watch_can_tell() {
        let directory = TempDir::new("socket-watch");
        let watched = directory.directory("run");
        let watch = SocketWatch::new(&watched.join("data.sock")).expect("a watch");
        fs::remove_dir(&watched).expect("the removal");
        assert!(watch.may_have_appeared().expect("readable events"));
    }
}
