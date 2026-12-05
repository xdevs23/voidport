use std::os::fd::BorrowedFd;
use std::sync::Arc;

use rustix::io::Errno;
use voidport_proto::ops::recall::Grants;

use super::lease::{Lease, Then};
use super::{FileCache, State};
use crate::data::leases::{Breakable, LeaseFile, Watched};
use crate::data::recall::{OpenRecall, RecallHolder, Recalls};
use crate::host::lease::{self as host_lease, Kind};

impl FileCache {
    pub(super) fn recall(self: &Arc<Self>, state: &mut State, then: Then) {
        match std::mem::take(&mut state.lease) {
            Lease::Held { file, .. } => self.recall_on(state, file, then),
            lease => state.lease = lease,
        }
    }

    pub(super) fn recall_on(self: &Arc<Self>, state: &mut State, file: LeaseFile, then: Then) {
        let recall = OpenRecall::send(
            &self.recalls,
            &self.leases,
            self,
            self.node_id,
            Grants::PAGES,
        );
        state.lease = Lease::Recalling { file, recall, then };
        self.changed.notify_waiters();
    }

    /// Nothing bounds the pages the guest caches without a window, so a held
    /// lease is recalled and given up, and the waiting requests fail, since a
    /// page they use could be stale the moment after.
    pub fn release(self: &Arc<Self>) {
        let mut state = self.locked();
        match &mut state.lease {
            Lease::Held { .. } => self.recall(&mut state, Then::Break(None)),
            Lease::Recalling { then, .. } if !matches!(then, Then::Release) => {
                *then = Then::Break(None);
            }
            Lease::Waiting { .. } | Lease::Wanted { .. } => state.lease.give_up_waiting(Errno::IO),
            Lease::Closed | Lease::Open(_) | Lease::Recalling { .. } => {}
        }
        drop(state);
        self.changed.notify_waiters();
    }

    pub fn relinquish(&self) {
        let mut state = self.locked();
        let counts = (state.handles, state.cached);
        let given_up = |file| Lease::after(file, Then::Break(None), true, counts, |_, _| None);
        state.lease = match std::mem::take(&mut state.lease) {
            Lease::Held { file, .. } | Lease::Recalling { file, .. } => given_up(file),
            mut lease => {
                lease.give_up_waiting(Errno::IO);
                lease
            }
        };
        drop(state);
        self.changed.notify_waiters();
    }

    #[must_use]
    pub fn leased(&self) -> bool {
        matches!(
            self.locked().lease,
            Lease::Held { .. } | Lease::Recalling { .. }
        )
    }

    /// The watch of the changes of the file that bring a given-up lease back
    /// to the cached handles. None once the server stops and takes no lease
    /// any more: the requests through those handles then wait until the plane
    /// drains and cancels them ([`super::Postponed::ended`]).
    fn watch_for_retake(self: &Arc<Self>, fd: BorrowedFd<'_>, kind: Kind) -> Option<Watched> {
        if self.leases.is_stopping() {
            return None;
        }
        self.leases.watch(fd, self, kind)
    }
}

impl RecallHolder for FileCache {
    /// The recall closes only once the lease it ends is given up, so the stop,
    /// which waits for the recalls to close ([`Recalls::answered`]), finds the
    /// lease given up.
    fn settle(self: Arc<Self>, recall: u64, replied: bool) -> bool {
        let mut state = self.locked();
        let open = match std::mem::take(&mut state.lease) {
            Lease::Recalling {
                file,
                recall: open,
                then,
            } if open.is(recall) => {
                state.lease = Lease::after(
                    file,
                    then,
                    replied,
                    (state.handles, state.cached),
                    |fd, kind| self.watch_for_retake(fd, kind),
                );
                open
            }
            lease => {
                state.lease = lease;
                return false;
            }
        };
        drop(state);
        drop(open);
        self.changed.notify_waiters();
        true
    }
}

impl Breakable for FileCache {
    fn broken(self: Arc<Self>) {
        let mut state = self.locked();
        let file = match &state.lease {
            Lease::Held { file, .. } => file,
            Lease::Recalling { file, then, .. } if !matches!(then, Then::Break(_)) => file,
            _ => return,
        };
        if !host_lease::is_broken(file.fd(), file.kind()) {
            return;
        }
        let watch = self.leases.watch(file.fd(), &self, file.kind());
        if let Lease::Recalling { then, .. } = &mut state.lease {
            *then = Then::Break(watch);
        } else {
            self.recall(&mut state, Then::Break(watch));
        }
    }

    fn held(&self) -> bool {
        self.leased()
    }

    /// A lease that a recall would settle is given up after it instead. Once
    /// given up, the cached handles wait for a lease that no longer comes,
    /// until the plane drains.
    fn recall_for_stop(self: Arc<Self>) -> Arc<Recalls> {
        let mut state = self.locked();
        match &mut state.lease {
            Lease::Held { .. } => self.recall(&mut state, Then::Release),
            Lease::Recalling { then, .. } if matches!(then, Then::Settle) => *then = Then::Release,
            Lease::Closed
            | Lease::Open(_)
            | Lease::Recalling { .. }
            | Lease::Waiting { .. }
            | Lease::Wanted { .. } => {}
        }
        drop(state);
        Arc::clone(&self.recalls)
    }
}
