use std::os::fd::BorrowedFd;
use std::sync::{Arc, Weak};

use rustix::fs::OFlags;
use rustix::io::Errno;

use super::contend::Tries;
use crate::data::leases::{Coverage, LeaseFile, Registered, Watched};
use crate::data::recall::OpenRecall;
use crate::host::Description;
use crate::host::lease::{self, Kind};

#[derive(Debug, Default)]
pub(super) enum Lease {
    #[default]
    Closed,
    /// The handles of the session read and write through `kept`, which no
    /// lease covers.
    Open(Kept),
    /// `covered` is set once a request on a handle opened under the lease showed
    /// that the guest kernel finished that open, and with it the drop of the
    /// pages it read before the lease.
    Held { file: LeaseFile, covered: bool },
    Recalling {
        file: LeaseFile,
        recall: OpenRecall,
        then: Then,
    },
    /// Every request of the session that reads or writes the file waits until
    /// the lease is gained again on a description opened with the access of
    /// `kept`, or no handle caches the pages any more. `claimed` is set while
    /// the session claims the lease against the other sessions of the file
    /// ([`super::contend`]). `watch` reports the changes of the file, or holds
    /// the error that the requests through the handles that cache the pages
    /// fail with once nothing would bring the lease, until the server stops:
    /// they then wait until the plane drains and cancels them. `retrying`
    /// tries the lease again since the last change.
    Waiting {
        kept: Kept,
        claimed: bool,
        watch: Result<Watched, Errno>,
        retrying: Option<Tries>,
    },
    /// A read through an uncached handle that fills the page cache of the
    /// guest waits for the lease on `kept`, which another opener blocks.
    /// `claimed` and `retrying` as for [`Self::Waiting`]. `watch` reports the
    /// changes of the file, or holds the error that the waiting reads fail
    /// with once nothing would bring the lease.
    Wanted {
        kept: Kept,
        claimed: bool,
        watch: Result<Watched, Errno>,
        retrying: Option<Tries>,
    },
}

/// What the guest keeps of an immutable file while the session has no lease
/// on a description of it: the pages it cached under the last one, which stay
/// true until a session of the server writes the file, and which only a
/// recall of the server takes back. Registered so that the stop of the server
/// recalls them.
#[derive(Debug)]
pub(super) enum Remains {
    /// `covered` as for [`Lease::Held`].
    Pages {
        covered: bool,
        registered: Registered,
    },
    /// Registered until the recall ends. The recall is boxed because it is
    /// rare, so a cache without a recall does not spend memory on it. The box
    /// is allocated infallibly, as the spawn of the deadline task for the
    /// recall is, so a refusal aborts the process.
    Recalling {
        recall: Box<OpenRecall>,
        _registered: Registered,
    },
    /// A recall of the pages went unanswered, and the change it was sent for
    /// went on. The guest may keep pages from before the change, which the
    /// next lease does not cover, and which no later recall would reach
    /// sooner than that.
    Unanswered,
}

#[derive(Debug)]
pub(super) enum Then {
    /// Another opener broke the lease, and the cached handles wait for that
    /// opener, whose changes the watch reports. With no watch, their requests
    /// fail.
    Break(Option<Watched>),
    /// An open of the session reads or writes the file in a way its description
    /// does not, the budget needs the slot or has none for the lease once the
    /// handles of the session are closed, or those handles are closed while
    /// another cache of the file waits. Cached handles wait meanwhile.
    Release,
    Settle,
}

/// The description a session reads and writes the file through while it has
/// no lease.
#[derive(Debug)]
pub(super) enum Kept {
    Open(Arc<Description>),
    /// Closed, so that it blocks no lease that another session of the server
    /// claims. The description lives on only while the locks of the session or
    /// a request still use it, and the next request opens it again with
    /// `access`.
    Closed {
        access: OFlags,
        description: Weak<Description>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pages {
    /// Across opens: the lease is held, and the guest kernel finished an open
    /// under it.
    Kept,
    /// For the lifetime of the handle, under the lease: the guest kernel drops
    /// the pages it read before at this open.
    Taken,
    /// Not at all: no lease shows that nobody else writes the file.
    Uncached,
}

impl Lease {
    /// In every other state, a writer may be about to change the file.
    pub(super) fn reads_ahead(&self) -> bool {
        matches!(self, Self::Held { .. })
    }

    pub(super) fn description(&self) -> Option<&Arc<Description>> {
        match self {
            Self::Open(kept) | Self::Wanted { kept, .. } => kept.open(),
            Self::Held { file, .. } | Self::Recalling { file, .. } => Some(file.description()),
            Self::Waiting { .. } | Self::Closed => None,
        }
    }

    pub(super) fn access(&self) -> Option<OFlags> {
        match self {
            Self::Open(kept) | Self::Waiting { kept, .. } | Self::Wanted { kept, .. } => {
                Some(kept.access())
            }
            Self::Held { file, .. } | Self::Recalling { file, .. } => {
                Some(file.description().access())
            }
            Self::Closed => None,
        }
    }

    pub(super) fn leased(&self) -> Option<Kind> {
        match self {
            Self::Held { file, .. } | Self::Recalling { file, .. } => Some(file.kind()),
            _ => None,
        }
    }

    /// The kind of the description the session has open, if any.
    pub(super) fn holds(&self) -> Option<Kind> {
        match self {
            Self::Open(kept) | Self::Waiting { kept, .. } | Self::Wanted { kept, .. } => kept
                .open()
                .map(|description| Kind::of(description.access())),
            Self::Held { file, .. } | Self::Recalling { file, .. } => Some(file.kind()),
            Self::Closed => None,
        }
    }

    pub(super) fn claimed(&self) -> Option<Kind> {
        match self {
            Self::Waiting {
                kept,
                claimed: true,
                ..
            }
            | Self::Wanted {
                kept,
                claimed: true,
                ..
            } => Some(kept.kind()),
            _ => None,
        }
    }

    pub(super) fn waits(&self) -> bool {
        matches!(self, Self::Waiting { .. } | Self::Wanted { .. })
    }

    /// The session waits for the lease, and a change of the file can still
    /// bring it.
    pub(super) fn waits_for_change(&self) -> bool {
        matches!(
            self,
            Self::Waiting { watch: Ok(_), .. } | Self::Wanted { watch: Ok(_), .. }
        )
    }

    /// The requests that wait for the lease stop waiting for it and fail with
    /// `failure`: the reads that fill the page cache ([`Self::Wanted`]), and the
    /// requests of the handles that cache the pages ([`Self::Waiting`]), while
    /// those of the other handles go on once no handle caches them.
    pub(super) fn give_up_waiting(&mut self, failure: Errno) {
        match self {
            Self::Waiting { watch, claimed, .. } | Self::Wanted { watch, claimed, .. } => {
                *watch = Err(failure);
                *claimed = false;
            }
            Self::Closed | Self::Open(_) | Self::Held { .. } | Self::Recalling { .. } => {}
        }
    }

    /// While the lease is lost to another opener, an open caches no pages: a
    /// handle that cached them would make the cached handles wait for as long
    /// as it is open, and that opener may itself wait for a request of the
    /// handle.
    pub(super) fn pages(&self, cached: usize, widen: bool) -> Pages {
        match self {
            Self::Held { covered: true, .. } => Pages::Kept,
            Self::Held { covered: false, .. } => Pages::Taken,
            Self::Recalling {
                then: Then::Settle, ..
            } if cached > 0 => Pages::Taken,
            Self::Recalling {
                then: Then::Release,
                ..
            }
            | Self::Waiting { .. }
                if cached > 0 && widen =>
            {
                Pages::Taken
            }
            _ => Pages::Uncached,
        }
    }

    /// Ends the wait for the lease, with its watch.
    pub(super) fn unwant(&mut self) {
        match std::mem::take(self) {
            Self::Wanted { kept, .. } => *self = Self::Open(kept),
            lease => *self = lease,
        }
    }

    /// Aborts the tries that `retrying` in `Self::Waiting` records, and ends
    /// the claim that they made.
    pub(super) fn stop_retrying(&mut self) {
        if let Self::Waiting {
            retrying, claimed, ..
        } = self
        {
            *retrying = None;
            *claimed = false;
        }
    }

    /// No handle caches the pages any more, so the requests of the session go
    /// on through `kept`.
    pub(super) fn stop_waiting(&mut self) {
        match std::mem::take(self) {
            Self::Waiting { kept, .. } => *self = Self::Open(kept),
            lease => *self = lease,
        }
    }

    pub(super) fn after(
        file: LeaseFile,
        coverage: Coverage,
        then: Then,
        replied: bool,
        (handles, cached): (usize, usize),
        watch: impl FnOnce(BorrowedFd<'_>, Kind) -> Option<Watched>,
    ) -> Self {
        let watched = match then {
            Then::Settle if replied => {
                return Self::Held {
                    file,
                    covered: true,
                };
            }
            Then::Break(watched) => Some(watched),
            Then::Settle | Then::Release => None,
        };
        if coverage == Coverage::HostLease {
            lease::give_up(file.fd());
        }
        if cached == 0 {
            let description = file.into_description();
            return if handles > 0 {
                Self::Open(Kept::Open(description))
            } else {
                Self::Closed
            };
        }
        let watch = watched
            .unwrap_or_else(|| watch(file.fd(), file.kind()))
            .ok_or(Errno::IO);
        let description = file.into_description();
        Self::Waiting {
            kept: Kept::Open(description),
            claimed: false,
            watch,
            retrying: None,
        }
    }
}

impl Kept {
    pub(super) fn access(&self) -> OFlags {
        match self {
            Self::Open(description) => description.access(),
            Self::Closed { access, .. } => *access,
        }
    }

    pub(super) fn kind(&self) -> Kind {
        Kind::of(self.access())
    }

    /// The description, also while a request or the locks of the session use
    /// it after it was closed.
    pub(super) fn description(&self) -> Option<Arc<Description>> {
        match self {
            Self::Open(description) => Some(Arc::clone(description)),
            Self::Closed { description, .. } => description.upgrade(),
        }
    }

    pub(super) fn open(&self) -> Option<&Arc<Description>> {
        match self {
            Self::Open(description) => Some(description),
            Self::Closed { .. } => None,
        }
    }

    /// The description stored here would block a lease of another session.
    pub(super) fn close(&mut self) {
        if let Self::Open(description) = self {
            *self = Self::Closed {
                access: description.access(),
                description: Arc::downgrade(description),
            };
        }
    }
}
