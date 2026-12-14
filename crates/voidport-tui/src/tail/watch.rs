// SPDX-License-Identifier: GPL-3.0-only

use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{
    Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError, TrySendError, channel,
    sync_channel,
};
use std::thread::JoinHandle;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::io::Errno;
use voidport_inotify::eventfd::Wake;
use voidport_inotify::{AppearanceWatch, AppearanceWatchError, EVENT_ROOM};
use voidport_session::backoff::Pauses;

use crate::event::{Retry, Shortage};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchStep {
    CreateWake,
    CreateWatch,
    AddWatch,
    ReadWatch,
    Poll,
}

#[derive(Debug, thiserror::Error)]
pub enum WatchError {
    #[error(transparent)]
    Appearance(AppearanceWatchError),
    #[error("{}", format_watch_step(path, *step))]
    File {
        path: PathBuf,
        step: WatchStep,
        #[source]
        source: Errno,
    },
}

fn format_watch_step(path: &Path, step: WatchStep) -> String {
    let path = path.display();
    match step {
        WatchStep::CreateWake => format!("cannot create wakeup descriptor for log watch on {path}"),
        WatchStep::CreateWatch => format!("cannot create inotify instance for log file {path}"),
        WatchStep::AddWatch => format!("cannot watch log file {path}"),
        WatchStep::ReadWatch => format!("cannot read inotify events for log file {path}"),
        WatchStep::Poll => format!("cannot poll log watch for {path}"),
    }
}

impl WatchError {
    #[must_use]
    pub fn shortage(&self) -> Option<Shortage> {
        match self {
            Self::Appearance(error) => Shortage::of_appearance_watch(error),
            Self::File { step, source, .. } => match step {
                WatchStep::CreateWatch => Shortage::of_inotify_init(*source),
                WatchStep::AddWatch => Shortage::of_inotify_add_watch(*source),
                WatchStep::Poll => Shortage::of_poll(*source),
                WatchStep::CreateWake | WatchStep::ReadWatch => None,
            },
        }
    }
}

#[derive(Debug)]
pub enum Report {
    Changed,
    Watching,
    Retrying(Retry<WatchError>),
    Ended(Ended),
}

#[derive(Debug, thiserror::Error)]
pub enum Ended {
    #[error(transparent)]
    Failed(WatchError),
    #[error(transparent)]
    Panicked(Panicked),
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("log watch thread for {} panicked", path.display())]
pub struct Panicked {
    pub path: PathBuf,
}

#[derive(Debug)]
pub struct LogWatch {
    path: PathBuf,
    stop: Wake,
    pausing: Option<Sender<()>>,
    pending: Receiver<()>,
    thread: Option<JoinHandle<()>>,
}

impl LogWatch {
    pub fn spawn(
        path: &Path,
        report: impl Fn(Report) -> bool + Send + 'static,
    ) -> Result<Self, WatchError> {
        let stop = Wake::new().map_err(|source| failure(path, WatchStep::CreateWake, source))?;
        let (waiting, pending) = sync_channel(1);
        let (pausing, paused) = channel();
        let watches = Watches::new(path);
        let thread = std::thread::spawn({
            let path = path.to_path_buf();
            let stop = stop.clone();
            move || {
                let thread = Thread {
                    path: &path,
                    stop: &stop,
                    paused: &paused,
                    waiting: &waiting,
                    report: &report,
                };
                let ended = match std::panic::catch_unwind(AssertUnwindSafe(|| thread.run(watches)))
                {
                    Ok(None) => return,
                    Ok(Some(error)) => Ended::Failed(error),
                    Err(_panic) => Ended::Panicked(Panicked { path: path.clone() }),
                };
                if !report(Report::Ended(ended)) {
                    tracing::debug!(path = %path.display(), "log watch ended after receiver closed");
                }
            }
        });
        Ok(Self {
            path: path.to_path_buf(),
            stop,
            pausing: Some(pausing),
            pending,
            thread: Some(thread),
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn clear(&self) {
        match self.pending.try_recv() {
            Ok(()) | Err(TryRecvError::Empty | TryRecvError::Disconnected) => {}
        }
    }

    pub fn stop(mut self) -> Result<(), Stopped> {
        self.end()
    }

    fn end(&mut self) -> Result<(), Stopped> {
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        drop(self.pausing.take());
        self.stop.signal().map_err(|source| Stopped::Wake {
            path: self.path.clone(),
            source,
        })?;
        thread.join().map_err(|_panic| {
            Stopped::Panicked(Panicked {
                path: self.path.clone(),
            })
        })
    }
}

impl Drop for LogWatch {
    fn drop(&mut self) {
        if let Err(stopped) = self.end() {
            eprintln!("{}", crate::event::describe(&stopped));
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Stopped {
    #[error(transparent)]
    Panicked(Panicked),
    #[error("cannot wake log watch thread for {}", path.display())]
    Wake {
        path: PathBuf,
        #[source]
        source: Errno,
    },
}

fn failure(path: &Path, step: WatchStep, source: Errno) -> WatchError {
    WatchError::File {
        path: path.to_path_buf(),
        step,
        source,
    }
}

struct Thread<'a> {
    path: &'a Path,
    stop: &'a Wake,
    paused: &'a Receiver<()>,
    waiting: &'a SyncSender<()>,
    report: &'a dyn Fn(Report) -> bool,
}

enum Followed {
    Ended,
    Replaced,
    Failed(WatchError),
}

impl Thread<'_> {
    fn run(&self, mut made: Result<Watches, WatchError>) -> Option<WatchError> {
        let mut pauses = Pauses::from_entropy();
        let mut tries = 0_u64;
        let mut made_again = false;
        loop {
            let error = match made {
                Ok(watches) => {
                    if tries > 0 {
                        tries = 0;
                        pauses.restart();
                        if !(self.report)(Report::Watching) {
                            return None;
                        }
                    }
                    if made_again && !self.changed() {
                        return None;
                    }
                    match self.follow(&watches) {
                        Followed::Ended => return None,
                        Followed::Replaced => {
                            made_again = true;
                            made = Watches::new(self.path);
                            continue;
                        }
                        Followed::Failed(error) => error,
                    }
                }
                Err(error) => error,
            };
            let Some(shortage) = error.shortage() else {
                return Some(error);
            };
            tries = tries.saturating_add(1);
            let drawn = pauses.draw();
            let retry = Retry {
                tries,
                cause: Arc::new(error),
                shortage,
                widest: !drawn.grew,
            };
            if !(self.report)(Report::Retrying(retry)) || !self.pause(drawn.pause.duration()) {
                return None;
            }
            made_again = true;
            made = Watches::new(self.path);
        }
    }

    fn follow(&self, watches: &Watches) -> Followed {
        loop {
            let mut descriptors: Vec<PollFd<'_>> = std::iter::once(self.stop.as_fd())
                .chain(watches.descriptors())
                .map(|descriptor| PollFd::from_borrowed_fd(descriptor, PollFlags::IN))
                .collect();
            match poll(&mut descriptors, None) {
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(source) => {
                    return Followed::Failed(failure(self.path, WatchStep::Poll, source));
                }
            }
            let stopped = descriptors
                .first()
                .is_some_and(|stop| !stop.revents().is_empty());
            drop(descriptors);
            if stopped {
                return Followed::Ended;
            }
            match watches.change(self.path) {
                Ok(Change::Unchanged) => {}
                Ok(Change::Written) => {
                    if !self.changed() {
                        return Followed::Ended;
                    }
                }
                Ok(Change::Replaced) => return Followed::Replaced,
                Err(error) => return Followed::Failed(error),
            }
        }
    }

    fn changed(&self) -> bool {
        match self.waiting.try_send(()) {
            Ok(()) => (self.report)(Report::Changed),
            Err(TrySendError::Full(())) => true,
            Err(TrySendError::Disconnected(())) => false,
        }
    }

    fn pause(&self, pause: Duration) -> bool {
        matches!(
            self.paused.recv_timeout(pause),
            Err(RecvTimeoutError::Timeout)
        )
    }
}

struct Watches {
    appearing: AppearanceWatch,
    file: Option<FileWatch>,
}

impl Watches {
    fn new(path: &Path) -> Result<Self, WatchError> {
        Ok(Self {
            appearing: AppearanceWatch::new(path).map_err(WatchError::Appearance)?,
            file: FileWatch::new(path)?,
        })
    }

    fn descriptors(&self) -> impl Iterator<Item = BorrowedFd<'_>> {
        std::iter::once(self.appearing.as_fd()).chain(self.file.as_ref().map(AsFd::as_fd))
    }

    fn change(&self, path: &Path) -> Result<Change, WatchError> {
        let appeared = match self.appearing.may_have_appeared() {
            Ok(false) => Change::Unchanged,
            Ok(true) => Change::Replaced,
            Err(error) => return Err(WatchError::Appearance(error)),
        };
        let written = match &self.file {
            None => Change::Unchanged,
            Some(watch) => watch.change(path)?,
        };
        Ok(appeared.or(written))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    Unchanged,
    Written,
    Replaced,
}

impl Change {
    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Replaced, _) | (_, Self::Replaced) => Self::Replaced,
            (Self::Written, _) | (_, Self::Written) => Self::Written,
            (Self::Unchanged, Self::Unchanged) => Self::Unchanged,
        }
    }
}

struct FileWatch(OwnedFd);

impl FileWatch {
    fn new(path: &Path) -> Result<Option<Self>, WatchError> {
        let changes = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .map_err(|source| failure(path, WatchStep::CreateWatch, source))?;
        match inotify::add_watch(
            &changes,
            path,
            WatchFlags::MODIFY | WatchFlags::ATTRIB | WatchFlags::MOVE_SELF,
        ) {
            Ok(_watch) => Ok(Some(Self(changes))),
            Err(Errno::NOENT) => Ok(None),
            Err(source) => Err(failure(path, WatchStep::AddWatch, source)),
        }
    }

    fn change(&self, path: &Path) -> Result<Change, WatchError> {
        let mut buffer = [MaybeUninit::uninit(); EVENT_ROOM];
        let mut events = inotify::Reader::new(&self.0, &mut buffer);
        let mut change = Change::Unchanged;
        loop {
            match events.next() {
                Ok(event) if event.events() == ReadFlags::MODIFY => {
                    change = change.or(Change::Written);
                }
                Ok(_) => change = Change::Replaced,
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return Ok(change),
                Err(source) => return Err(failure(path, WatchStep::ReadWatch, source)),
            }
        }
    }
}

impl AsFd for FileWatch {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}
