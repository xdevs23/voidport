use std::os::fd::BorrowedFd;
use std::sync::Arc;

use rustix::io::Errno;
use voidport_proto::ops::recall::Grants;

use super::lease::{Lease, Remains, Then};
use super::{FileCache, State};
use crate::data::leases::{Breakable, Coverage, LeaseFile, Registered, Watched};
use crate::data::recall::{Covers, Lapsable, OpenRecall, RecallHolder, Recalls};
use crate::host::lease::{self as host_lease, Kind};

impl FileCache {
    pub(super) fn recall(self: &Arc<Self>, state: &mut State, then: Then) {
        match std::mem::take(&mut state.lease) {
            Lease::Held { file, .. } => self.recall_on(state, file, then),
            lease => state.lease = lease,
        }
    }

    pub(super) fn recall_on(self: &Arc<Self>, state: &mut State, file: LeaseFile, then: Then) {
        let recall = self.send_recall();
        state.lease = Lease::Recalling { file, recall, then };
        self.changed.notify_waiters();
    }

    /// Recalls the pages the guest keeps of an immutable file without a
    /// lease.
    pub(super) fn recall_remains(self: &Arc<Self>, state: &mut State, registered: Registered) {
        let recall = self.send_recall();
        state.remains = Some(Remains::Recalling {
            recall: Box::new(recall),
            _registered: registered,
        });
        self.changed.notify_waiters();
    }

    fn send_recall(self: &Arc<Self>) -> OpenRecall {
        OpenRecall::send(
            &self.recalls,
            &self.leases,
            self,
            self.node_id,
            Covers::Grants(Grants::PAGES),
        )
    }

    /// Recalls the pages the guest keeps of an immutable file without a
    /// lease, if any.
    fn recall_kept_remains(self: &Arc<Self>, state: &mut State) {
        match state.remains.take() {
            Some(Remains::Pages { registered, .. }) => self.recall_remains(state, registered),
            remains => state.remains = remains,
        }
    }

    /// The rules that made the node immutable were replaced, and the node
    /// gave up its key to a node under the rules now. Its pages are recalled,
    /// with a lease or without, and the cache takes no lease any more, since
    /// nothing would recall one at a change of the host.
    pub fn retire(self: &Arc<Self>) {
        let mut state = self.locked();
        state.refused = true;
        if matches!(state.lease, Lease::Held { .. }) {
            self.recall(&mut state, Then::Release);
        }
        self.recall_kept_remains(&mut state);
    }

    /// Nothing bounds the pages the guest caches without a window, so a held
    /// lease is recalled and given up, and the waiting requests fail, since a
    /// page they use could be stale the moment after.
    pub fn release(self: &Arc<Self>) {
        let mut state = self.locked();
        self.recall_kept_remains(&mut state);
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
        state.remains = None;
        let counts = (state.handles, state.cached);
        let given_up = |file| {
            Lease::after(
                file,
                self.coverage,
                Then::Break(None),
                true,
                counts,
                |_, _| None,
            )
        };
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

    /// Whether the session holds a lease, or the guest keeps the pages of an
    /// immutable file without one.
    #[must_use]
    pub fn leased(&self) -> bool {
        let state = self.locked();
        matches!(
            state.remains,
            Some(Remains::Pages { .. } | Remains::Recalling { .. })
        ) || matches!(state.lease, Lease::Held { .. } | Lease::Recalling { .. })
    }

    /// Ends the lease on `file` after a recall, as `then` directs. For an
    /// immutable file, an unanswered recall records `Remains::Unanswered`, so
    /// the next open drops the pages.
    fn end_recalled(
        self: &Arc<Self>,
        state: &mut State,
        file: LeaseFile,
        then: Then,
        replied: bool,
    ) {
        if self.coverage == Coverage::Immutable && !replied {
            state.remains = Some(Remains::Unanswered);
        }
        state.lease = Lease::after(
            file,
            self.coverage,
            then,
            replied,
            (state.handles, state.cached),
            |fd, kind| self.watch_for_retake(fd, kind),
        );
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
    fn settle(self: Arc<Self>, recall: u64, replied: bool) {
        let mut state = self.locked();
        if let Some(Remains::Recalling { recall: open, .. }) = &state.remains
            && open.is(recall)
        {
            // A recall without a reply may leave the pages in place, which
            // the next open drops.
            state.remains = (!replied).then_some(Remains::Unanswered);
            drop(state);
            self.changed.notify_waiters();
            return;
        }
        let open = match std::mem::take(&mut state.lease) {
            Lease::Recalling {
                file,
                recall: open,
                then,
            } if open.is(recall) => {
                self.end_recalled(&mut state, file, then, replied);
                open
            }
            lease => {
                state.lease = lease;
                return;
            }
        };
        drop(state);
        drop(open);
        self.changed.notify_waiters();
    }
}

impl Breakable for FileCache {
    /// The host places no lease for an immutable node, so it breaks none.
    fn broken(self: Arc<Self>) {
        if self.coverage == Coverage::Immutable {
            return;
        }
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
        self.recall_kept_remains(&mut state);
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

impl Lapsable for FileCache {
    /// Ends the lease and `Remains` as an unanswered recall ends them. Clears
    /// the claim, closes the description and aborts the tries in
    /// `Lease::Waiting`, and ends `Lease::Wanted`, which fails the waiting
    /// reads. `super::grant::CacheWait::ended` fails the requests through
    /// cached handles while the session is lapsed. For requests through
    /// uncached handles, the tries restart and wait for `Until::Deliverable`.
    fn lapsed(self: Arc<Self>) {
        let mut state = self.locked();
        if state.remains.take().is_some() {
            state.remains = Some(Remains::Unanswered);
        }
        match std::mem::take(&mut state.lease) {
            Lease::Held { file, .. } => self.end_recalled(&mut state, file, Then::Release, false),
            Lease::Recalling { file, then, .. } => self.end_recalled(&mut state, file, then, false),
            Lease::Waiting {
                mut kept, watch, ..
            } => {
                kept.close();
                state.lease = Lease::Waiting {
                    kept,
                    claimed: false,
                    watch,
                    retrying: None,
                };
            }
            mut lease => {
                lease.unwant();
                state.lease = lease;
            }
        }
        if state.waiters > 0 {
            self.try_for_lease(&mut state);
        }
        drop(state);
        self.changed.notify_waiters();
    }
}
