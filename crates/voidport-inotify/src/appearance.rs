// SPDX-License-Identifier: GPL-3.0-only

use std::ffi::OsString;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::inotify::{self, CreateFlags, Event, ReadFlags, WatchFlags};
use rustix::io::Errno;

use crate::EVENT_ROOM;

#[derive(Debug, thiserror::Error)]
pub enum AppearanceWatchError {
    #[error("cannot create inotify instance to watch for {}", path.display())]
    Init {
        path: PathBuf,
        #[source]
        source: Errno,
    },
    #[error("cannot watch directory {} for {}", directory.display(), path.display())]
    Add {
        path: PathBuf,
        directory: PathBuf,
        #[source]
        source: Errno,
    },
    #[error("path {} has no file name to watch", path.display())]
    NoName { path: PathBuf },
    #[error("cannot read inotify events for {}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: Errno,
    },
}

#[derive(Debug)]
pub struct AppearanceWatch {
    changes: OwnedFd,
    path: PathBuf,
    name: OsString,
}

impl AppearanceWatch {
    pub fn new(path: &Path) -> Result<Self, AppearanceWatchError> {
        let changes =
            inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).map_err(|source| {
                AppearanceWatchError::Init {
                    path: path.to_path_buf(),
                    source,
                }
            })?;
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
                Ok(_watch) => {
                    return Ok(Self {
                        changes,
                        path: path.to_path_buf(),
                        name: name.to_os_string(),
                    });
                }
                Err(Errno::NOENT) => missing = Some(directory),
                Err(source) => {
                    return Err(AppearanceWatchError::Add {
                        path: path.to_path_buf(),
                        directory: directory.to_path_buf(),
                        source,
                    });
                }
            }
        }
        Err(match missing {
            Some(directory) => AppearanceWatchError::Add {
                path: path.to_path_buf(),
                directory: directory.to_path_buf(),
                source: Errno::NOENT,
            },
            None => AppearanceWatchError::NoName {
                path: path.to_path_buf(),
            },
        })
    }

    pub fn may_have_appeared(&self) -> Result<bool, AppearanceWatchError> {
        let mut buffer = [MaybeUninit::uninit(); EVENT_ROOM];
        let mut events = inotify::Reader::new(&self.changes, &mut buffer);
        loop {
            match events.next() {
                Ok(event) if self.tells(&event) => return Ok(true),
                Ok(_) | Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return Ok(false),
                Err(source) => {
                    return Err(AppearanceWatchError::Read {
                        path: self.path.clone(),
                        source,
                    });
                }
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

impl AsFd for AppearanceWatch {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.changes.as_fd()
    }
}

impl AsRawFd for AppearanceWatch {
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
        let directory = TempDir::new("appearance-watch");
        let path = directory.join("data.sock");
        let watch = AppearanceWatch::new(&path).expect("a watch");
        let _other = UnixListener::bind(directory.join("other.sock")).expect("a socket");
        assert!(!watch.may_have_appeared().expect("readable events"));
        let hidden = directory.join(".data.sock");
        let _listening = UnixListener::bind(&hidden).expect("a socket");
        fs::rename(&hidden, &path).expect("a rename");
        assert!(watch.may_have_appeared().expect("readable events"));
    }

    #[test]
    fn a_missing_directory_is_watched_for_in_its_parent() {
        let directory = TempDir::new("appearance-watch");
        let missing = directory.join("run");
        let watch = AppearanceWatch::new(&missing.join("data.sock")).expect("a watch");
        assert!(!watch.may_have_appeared().expect("readable events"));
        fs::create_dir(&missing).expect("the directory");
        assert!(watch.may_have_appeared().expect("readable events"));
    }

    #[test]
    fn a_path_without_a_file_name_is_refused() {
        assert!(matches!(
            AppearanceWatch::new(Path::new("/")),
            Err(AppearanceWatchError::NoName { .. })
        ));
    }

    #[test]
    fn a_removed_directory_ends_what_the_watch_can_tell() {
        let directory = TempDir::new("appearance-watch");
        let watched = directory.directory("run");
        let watch = AppearanceWatch::new(&watched.join("data.sock")).expect("a watch");
        fs::remove_dir(&watched).expect("the removal");
        assert!(watch.may_have_appeared().expect("readable events"));
    }
}
