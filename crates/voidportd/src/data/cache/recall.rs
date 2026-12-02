use std::sync::{Arc, Weak};

use rustix::io::Errno;
use tokio::time::Instant;

use super::lease::{Lease, OpenRecall, Then};
use super::{FileCache, State};
use crate::data::leases::LeaseFile;
use crate::host::lease as host_lease;

impl FileCache {
    pub(super) fn recall(self: &Arc<Self>, state: &mut State, then: Then) {
        match std::mem::take(&mut state.lease) {
            Lease::Held { file, .. } => self.recall_on(state, file, then),
            lease => state.lease = lease,
        }
    }

    pub(super) fn recall_on(self: &Arc<Self>, state: &mut State, file: LeaseFile, then: Then) {
        let passed = Instant::from_std(self.recalls.window_passed());
        let sender: Weak<Self> = Arc::downgrade(self);
        let id = self.recalls.send(self.node_id, sender);
        let cache = Arc::downgrade(self);
        let deadline = self.leases.spawn(async move {
            tokio::time::sleep_until(passed).await;
            if let Some(cache) = cache.upgrade() {
                cache.expired(id);
            }
        });
        state.lease = Lease::Recalling {
            file,
            recall: OpenRecall {
                id,
                _deadline: deadline,
            },
            then,
        };
        self.changed.notify_waiters();
    }

    pub fn recalled(self: &Arc<Self>, recall: u64) {
        let mut state = self.locked();
        self.settle(&mut state, recall, true);
    }

    fn expired(self: &Arc<Self>, recall: u64) {
        let mut state = self.locked();
        if self.settle(&mut state, recall, false) {
            tracing::warn!(
                node_id = self.node_id,
                "the guest did not reply to a recall within the window granted to it, so the lease went on without it"
            );
        }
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
            Lease::Held { file, .. } => given_up(file),
            Lease::Recalling { file, recall, .. } => {
                recall.close(&self.recalls);
                given_up(file)
            }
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

    fn settle(self: &Arc<Self>, state: &mut State, recall: u64, replied: bool) -> bool {
        match std::mem::take(&mut state.lease) {
            Lease::Recalling {
                file,
                recall: open,
                then,
            } if open.id == recall => {
                open.close(&self.recalls);
                state.lease = Lease::after(
                    file,
                    then,
                    replied,
                    (state.handles, state.cached),
                    |fd, kind| self.leases.watch(fd, self, kind),
                );
            }
            lease => {
                state.lease = lease;
                return false;
            }
        }
        self.changed.notify_waiters();
        true
    }

    pub(crate) fn broken(self: &Arc<Self>) {
        let mut state = self.locked();
        let file = match &state.lease {
            Lease::Held { file, .. } => file,
            Lease::Recalling { file, then, .. } if !matches!(then, Then::Break(_)) => file,
            _ => return,
        };
        if !host_lease::is_broken(file.fd(), file.kind()) {
            return;
        }
        let watch = self.leases.watch(file.fd(), self, file.kind());
        if let Lease::Recalling { then, .. } = &mut state.lease {
            *then = Then::Break(watch);
        } else {
            self.recall(&mut state, Then::Break(watch));
        }
    }

    /// The reads that wait for [`Lease::Wanted`] try again, and fail unless
    /// the file can be watched again.
    pub(crate) fn unwatched(&self) {
        let mut state = self.locked();
        match &mut state.lease {
            Lease::Recalling {
                then: Then::Break(watch),
                ..
            } => *watch = None,
            lease => lease.give_up_waiting(Errno::IO),
        }
        drop(state);
        self.changed.notify_waiters();
    }
}
