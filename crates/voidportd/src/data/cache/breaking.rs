//! An open that the lease of another process blocks waits in the kernel until
//! that lease is given up, and the server lets it wait on a thread of its own
//! ([`super::grant`]). Nothing stops that thread before the kernel ends the
//! break, so the waits of a cache for a break share one such open at a time
//! ([`FileCache::break_ended`]).

use std::os::fd::AsFd;
use std::sync::{Arc, Weak};

use rustix::io::Errno;
use tokio::sync::watch;

use super::{Access, FileCache, open_with};
use crate::data::leases::BreakOpen;
use crate::data::unnamed::NodeFd;
use crate::host::Description;

/// How the open that waits for the break on a thread ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum OpenOutcome {
    Returned(Result<(), Errno>),
    /// The thread panicked in the open, and the panic hook reported the panic
    /// on that thread.
    Panicked,
}

/// How a wait for the break of a lease ends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BreakEnded {
    /// With the return of the open for the access of the wait, or with
    /// `EINTR` where the runtime shuts down before the open runs.
    Opened(Result<(), Errno>),
    /// No open is in flight, and the server stops, so none starts: nothing
    /// shows that the break is over.
    ServerStops,
}

/// The open for `access` that waits for the break on a thread. `ended` holds
/// how that open ended, and closes without it where the open never runs, as
/// the runtime shuts down.
#[derive(Debug)]
pub(super) struct Breaking {
    access: Access,
    pub(super) ended: watch::Receiver<Option<OpenOutcome>>,
}

/// The open for a break that a wait of the cache waits for.
enum OpenForBreak {
    /// The open in flight, and whether it is for the access of the wait.
    InFlight {
        ended: watch::Receiver<Option<OpenOutcome>>,
        own: bool,
    },
    /// The open for the access of the wait, which the cache has in flight from
    /// now on, and which runs on the thread that owns `opening`.
    Started {
        ended: watch::Receiver<Option<OpenOutcome>>,
        opening: Opening,
    },
    /// None is in flight, and the server stops, so none starts.
    Refused,
}

/// The side of [`Breaking`] that the thread owns. Once the thread is done
/// with it, also where the open never runs or panics, the cache no longer
/// has the open in flight, and only then do the waits learn how it ended, so
/// that a wait for another access that goes on starts the next open. The stop
/// of the server waits for it to be done ([`BreakOpen`]).
struct Opening {
    cache: Weak<FileCache>,
    returned: Option<Result<(), Errno>>,
    ended: watch::Sender<Option<OpenOutcome>>,
    _admitted: BreakOpen,
}

impl FileCache {
    /// Waits until an open for `access` no longer waits for the break of a
    /// lease, and ends with the return of that open. An open in flight for
    /// another access is waited for first. The open waits on a thread, which
    /// no lock of the server holds. The description it opens only shows that
    /// the break is over: kept open while the request runs again, it would
    /// block the lease that the open of the request takes on the description
    /// of the session. Ends with `EINTR` where the runtime shuts down before
    /// the open runs, and panics where the open panics. Once the server stops,
    /// no open starts, and the wait ends with [`BreakEnded::ServerStops`].
    pub(super) async fn break_ended(
        self: &Arc<Self>,
        pinned: &NodeFd,
        access: Access,
    ) -> BreakEnded {
        loop {
            let Some((mut ended, own)) = self.join_break(pinned, access) else {
                return BreakEnded::ServerStops;
            };
            let outcome = ended
                .wait_for(Option::is_some)
                .await
                .ok()
                .and_then(|outcome| *outcome);
            match outcome {
                Some(OpenOutcome::Returned(opened)) if own => return BreakEnded::Opened(opened),
                Some(OpenOutcome::Returned(_)) => {}
                Some(OpenOutcome::Panicked) => {
                    panic!("lease-break open worker panicked")
                }
                None => return BreakEnded::Opened(Err(Errno::INTR)),
            }
        }
    }

    /// How the open in flight ends, and whether that open is for `access`.
    /// Where no open is in flight, one for `access` starts outside the lock of
    /// the cache, which the thread takes as it ends. An open that finds no
    /// descriptor left evicts cache slots to make room. The thread is never
    /// joined: the waits learn how it ended, a panic included, through
    /// [`Breaking::ended`]. `None` where no open is in flight and the server
    /// stops.
    fn join_break(
        self: &Arc<Self>,
        pinned: &NodeFd,
        access: Access,
    ) -> Option<(watch::Receiver<Option<OpenOutcome>>, bool)> {
        match self.break_in_flight(access) {
            OpenForBreak::InFlight { ended, own } => Some((ended, own)),
            OpenForBreak::Started { ended, opening } => {
                let pinned = pinned.clone();
                let leases = Arc::clone(&self.leases);
                drop(tokio::task::spawn_blocking(move || {
                    let opened = leases
                        .descriptor_budget()
                        .open_making_room(|| open_with(pinned.as_fd(), access, Description::open))
                        .map(drop);
                    opening.end(opened);
                }));
                Some((ended, true))
            }
            OpenForBreak::Refused => None,
        }
    }

    /// The open in flight, or else a new one for `access`, which the cache has
    /// in flight once this returns, unless the server stops.
    fn break_in_flight(self: &Arc<Self>, access: Access) -> OpenForBreak {
        let mut state = self.locked();
        if let Some(breaking) = &state.breaking {
            return OpenForBreak::InFlight {
                ended: breaking.ended.clone(),
                own: breaking.access == access,
            };
        }
        let Some(admitted) = self.leases.admit_break_open() else {
            return OpenForBreak::Refused;
        };
        let (sender, ended) = watch::channel(None);
        state.breaking = Some(Box::new(Breaking {
            access,
            ended: ended.clone(),
        }));
        OpenForBreak::Started {
            ended,
            opening: Opening {
                cache: Arc::downgrade(self),
                returned: None,
                ended: sender,
                _admitted: admitted,
            },
        }
    }
}

impl Opening {
    fn end(mut self, returned: Result<(), Errno>) {
        self.returned = Some(returned);
    }
}

impl Drop for Opening {
    /// Without the return of the open, the thread panicked in it where it
    /// unwinds, and never ran it otherwise, as the runtime shuts down.
    fn drop(&mut self) {
        if let Some(cache) = self.cache.upgrade() {
            cache.locked().breaking = None;
        }
        let outcome = match self.returned {
            Some(returned) => OpenOutcome::Returned(returned),
            None if std::thread::panicking() => OpenOutcome::Panicked,
            None => return,
        };
        self.ended.send_modify(|ended| *ended = Some(outcome));
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::mpsc;

    use rustix::fs::{FileType, Mode, OFlags};
    use voidport_test_host::TempDir;

    use super::*;
    use crate::data::descriptor_budget::DescriptorBudget;
    use crate::data::leases::{Coverage, LeaseThread};
    use crate::data::recall::Recalls;
    use crate::data::rig::{pinned_file, pinned_path};
    use crate::data::tests::pending;

    const READING: Access = Access {
        read: true,
        write: false,
    };

    const WRITING: Access = Access {
        read: false,
        write: true,
    };

    /// The access and the outcome of the open in flight for a break.
    fn open_in_flight(cache: &FileCache) -> (Access, watch::Receiver<Option<OpenOutcome>>) {
        let state = cache.locked();
        let Some(breaking) = &state.breaking else {
            panic!("an open waits for the break");
        };
        (breaking.access, breaking.ended.clone())
    }

    /// A FIFO, whose open for reading waits in the kernel until a writer has
    /// it open, as an open waits for the break of a lease, and whose open for
    /// reading and writing waits for nothing.
    fn fifo(scratch: &TempDir) -> PathBuf {
        let path = scratch.join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            path.as_path(),
            FileType::Fifo,
            Mode::from_bits_truncate(0o600),
            0,
        )
        .expect("the FIFO is made");
        path
    }

    /// The runtime has one thread for blocking work, which a task of the test
    /// holds once the open for reading returned, so the open for writing that
    /// the second wait starts stays in flight until the test releases it.
    #[test]
    fn a_wait_for_another_access_waits_for_the_open_in_flight_and_then_opens_for_its_own() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .expect("the runtime starts");
        runtime.block_on(async {
            let leases =
                LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
                    .expect("the lease thread starts");
            let scratch = TempDir::new("break-other-access");
            let path = fifo(&scratch);
            let (pinned, identity) = pinned_path(&path);
            let cache = FileCache::new(
                1,
                identity,
                Coverage::HostLease,
                &Recalls::new(),
                leases.leases(),
            );

            let mut read_wait = Box::pin(cache.break_ended(&pinned, READING));
            assert!(
                pending(&mut read_wait).await,
                "the open for reading waits for a writer"
            );
            let (in_flight, read_open) = open_in_flight(&cache);
            assert_eq!(in_flight, READING);
            let mut write_wait = Box::pin(cache.break_ended(&pinned, WRITING));
            assert!(
                pending(&mut write_wait).await,
                "the wait for writing waits for the open for reading"
            );
            let (in_flight, joined) = open_in_flight(&cache);
            assert_eq!(in_flight, READING, "no open for writing started");
            assert!(joined.same_channel(&read_open), "one open is in flight");

            let writer =
                rustix::fs::open(&path, OFlags::RDWR, Mode::empty()).expect("the FIFO opens");
            assert_eq!(read_wait.await, BreakEnded::Opened(Ok(())));
            let (release, released) = mpsc::channel::<()>();
            let holding = tokio::task::spawn_blocking(move || released.recv());
            assert!(
                pending(&mut write_wait).await,
                "the open for writing waits for the thread"
            );
            let (in_flight, write_open) = open_in_flight(&cache);
            assert_eq!(in_flight, WRITING, "the wait for writing opens for it");
            assert!(!write_open.same_channel(&read_open));

            release.send(()).expect("the holding task waits");
            assert_eq!(holding.await.expect("the holding task returns"), Ok(()));
            assert_eq!(write_wait.await, BreakEnded::Opened(Ok(())));
            assert!(
                cache.locked().breaking.is_none(),
                "no open is left in flight"
            );
            drop(writer);
        });
    }

    #[tokio::test]
    async fn the_stop_waits_for_the_open_for_a_break_in_flight_and_starts_no_other() {
        let leases =
            LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
                .expect("the lease thread starts");
        let scratch = TempDir::new("break-open-stop");
        let path = fifo(&scratch);
        let (pinned, identity) = pinned_path(&path);
        let cache = FileCache::new(
            1,
            identity,
            Coverage::HostLease,
            &Recalls::new(),
            leases.leases(),
        );
        let mut read_wait = Box::pin(cache.break_ended(&pinned, READING));
        assert!(
            pending(&mut read_wait).await,
            "the open for reading waits for a writer"
        );

        let mut stopping = Box::pin(leases.leases().recall_all());
        assert!(
            pending(&mut stopping).await,
            "the stop waits for the open in flight"
        );
        let writer = rustix::fs::open(&path, OFlags::RDWR, Mode::empty()).expect("the FIFO opens");
        assert_eq!(read_wait.await, BreakEnded::Opened(Ok(())));
        stopping.await;

        assert_eq!(
            cache.break_ended(&pinned, WRITING).await,
            BreakEnded::ServerStops
        );
        assert!(
            cache.locked().breaking.is_none(),
            "no open starts once the server stops"
        );
        let request = cache.wait_for_break(&pinned, WRITING);
        assert!(
            pending(&mut Box::pin(request.ended())).await,
            "the request waits until the drain cancels it"
        );
        drop(writer);
    }

    /// An open that panics, as a bug of the server in the open would.
    fn open_that_panics() -> Result<(), Errno> {
        panic!("the open panics");
    }

    /// The wait would otherwise fail with `EINTR`, as for a runtime that shuts
    /// down, and the tries for the lease would wait again for the break.
    #[tokio::test]
    async fn a_panic_of_the_open_for_a_break_panics_the_waits_for_it() {
        let leases =
            LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
                .expect("the lease thread starts");
        let scratch = TempDir::new("break-open-panics");
        let (pinned, identity) = pinned_file(&scratch, "file");
        let cache = FileCache::new(
            1,
            identity,
            Coverage::HostLease,
            &Recalls::new(),
            leases.leases(),
        );
        let OpenForBreak::Started { opening, .. } = cache.break_in_flight(READING) else {
            panic!("no open is in flight yet");
        };
        let mut waiting = Box::pin({
            let cache = Arc::clone(&cache);
            async move { cache.break_ended(&pinned, READING).await }
        });
        assert!(
            pending(&mut waiting).await,
            "the wait joins the open in flight"
        );

        let opened = tokio::task::spawn_blocking(move || opening.end(open_that_panics()));
        assert!(opened.await.is_err_and(|failed| failed.is_panic()));
        let waited = tokio::spawn(waiting).await;
        assert!(
            waited.is_err_and(|failed| failed.is_panic()),
            "the wait panics instead of failing with EINTR"
        );
        assert!(
            cache.locked().breaking.is_none(),
            "no open is left in flight"
        );
    }
}
