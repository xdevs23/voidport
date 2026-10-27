use std::ffi::OsString;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use rustix::fs::inotify::{self, CreateFlags, Event, ReadFlags, WatchFlags};
use rustix::io::Errno;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryEvent {
    MovedIn(String),
    /// The last descriptor of the file was closed.
    Closed(String),
    Removed,
}

/// The kernel queues the events of both watches in one queue as they happen.
/// The order in which they are read is the order in which they happened.
///
/// The removal is watched on the parent: the directory reports its own
/// deletion only once no open file in it is left, which can be long after the
/// removal.
#[derive(Debug)]
pub struct DirectoryWatch {
    changes: OwnedFd,
    parent: i32,
    name: OsString,
}

impl DirectoryWatch {
    /// # Panics
    ///
    /// Panics where the directory or its parent cannot be watched.
    #[must_use]
    pub fn new(directory: &Path) -> Self {
        let changes = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .expect("an inotify instance");
        // The watches end with the instance.
        let _directory = inotify::add_watch(
            &changes,
            directory,
            WatchFlags::MOVED_TO | WatchFlags::CLOSE_WRITE | WatchFlags::CLOSE_NOWRITE,
        )
        .expect("the directory is watched");
        let parent = inotify::add_watch(
            &changes,
            directory.parent().expect("a directory with a parent"),
            WatchFlags::DELETE | WatchFlags::ONLYDIR,
        )
        .expect("the parent of the directory is watched");
        Self {
            changes,
            parent,
            name: directory
                .file_name()
                .expect("a directory with a name")
                .to_os_string(),
        }
    }

    /// Every event queued so far.
    ///
    /// # Panics
    ///
    /// Panics where the events cannot be read or the queue overflowed, which
    /// loses events.
    #[must_use]
    pub fn events(&self) -> Vec<DirectoryEvent> {
        let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
        let mut reader = inotify::Reader::new(&self.changes, &mut buffer);
        let mut events = Vec::new();
        loop {
            match reader.next() {
                Ok(event) => events.extend(self.directory_event(&event)),
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return events,
                Err(errno) => panic!("the events from the directory can be read: {errno}"),
            }
        }
    }

    /// `None` for the deletion of another entry of the parent, a close of the
    /// directory itself, which names no file, and the end of a watch.
    fn directory_event(&self, event: &Event<'_>) -> Option<DirectoryEvent> {
        let flags = event.events();
        assert!(
            !flags.contains(ReadFlags::QUEUE_OVERFLOW),
            "the queue of directory events overflowed"
        );
        let name = event.file_name();
        if event.wd() == self.parent {
            let removed = flags.contains(ReadFlags::DELETE)
                && name.is_some_and(|name| name.to_bytes() == self.name.as_bytes());
            return removed.then_some(DirectoryEvent::Removed);
        }
        let name = name.map(|name| name.to_string_lossy().into_owned());
        if flags.contains(ReadFlags::MOVED_TO) {
            Some(DirectoryEvent::MovedIn(
                name.expect("a file moved into the directory has a name"),
            ))
        } else if flags.intersects(ReadFlags::CLOSE_WRITE | ReadFlags::CLOSE_NOWRITE) {
            name.map(DirectoryEvent::Closed)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDir;

    #[test]
    fn the_events_arrive_in_the_order_they_happened() {
        let directory = TempDir::new("watch");
        let watch = DirectoryWatch::new(directory.path());
        let staged = directory.write("staged", "contents");
        std::fs::rename(&staged, directory.join("moved")).expect("a rename in the directory");
        drop(directory);
        assert_eq!(
            watch.events(),
            [
                DirectoryEvent::Closed("staged".to_owned()),
                DirectoryEvent::MovedIn("moved".to_owned()),
                DirectoryEvent::Removed,
            ]
        );
    }
}
