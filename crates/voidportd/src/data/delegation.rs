//! A guest caches the attributes of a node, and the names in a directory, only
//! while the server has a read delegation of the host inode
//! ([`host_lease::delegate`]): the kernel breaks it before anyone changes what
//! it covers, and the server recalls what it granted under it
//! ([`crate::data::recall`]) and gives it up once the guest replied, or once
//! the window granted to the guest has surely passed.
//!
//! The changes the server makes for a guest break its delegations as those of
//! any other process do, so such a change waits until the guest has dropped
//! what it cached.

use std::os::fd::BorrowedFd;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_proto::ops::recall::Grants;

use crate::data::descriptor_budget::{AskedBack, IdleLease, LeaseHolder, OpenFailed};
use crate::data::leases::{
    Breakable, LeaseFile, LeaseNotPlaced, Leases, MountChange, Watched, Watcher,
};
use crate::data::recall::{Delivery, OpenRecall, RecallHolder, Recalls};
use crate::host::Description;
use crate::host::FileKind;
use crate::host::attr::NodeIdentity;
use crate::host::lease::{self as host_lease, Kind, LeaseError};

#[derive(Debug)]
pub struct Delegation {
    node_id: u64,
    identity: NodeIdentity,
    recalls: Arc<Recalls>,
    leases: Arc<Leases>,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
enum State {
    #[default]
    Free,
    /// The host never delegates the inode: it belongs to another account, or
    /// its filesystem has no leases.
    Refused,
    /// A host process has the file open for writing. The delegation is tried
    /// again once the watch reports a change.
    Blocked {
        _watch: Watched,
    },
    Held {
        file: LeaseFile,
        granted: Grants,
    },
    Recalling {
        file: LeaseFile,
        recall: OpenRecall,
        _mounts: Option<Arc<MountChange>>,
    },
}

impl Delegation {
    #[must_use]
    pub fn new(
        node_id: u64,
        identity: NodeIdentity,
        recalls: &Arc<Recalls>,
        leases: &Arc<Leases>,
    ) -> Arc<Self> {
        let delegation = Arc::new(Self {
            node_id,
            identity,
            recalls: Arc::clone(recalls),
            leases: Arc::clone(leases),
            state: Mutex::default(),
        });
        leases.join_delegations(identity, &delegation);
        delegation
    }

    /// Takes the delegation of the inode behind `pinned` unless it is held,
    /// and returns whether it is held. A guest whose recalls cannot be
    /// delivered gets none, and neither does a file that a session of the
    /// server has open for writing, nor any file once the server stops.
    pub fn acquire(self: &Arc<Self>, pinned: BorrowedFd<'_>) -> bool {
        let (held, asked) = {
            let mut state = self.locked();
            match *state {
                State::Held { .. } => return true,
                State::Free => {}
                State::Refused | State::Blocked { .. } | State::Recalling { .. } => return false,
            }
            if self.recalls.delivery() != Delivery::Possible
                || self.leases.is_stopping()
                || self.leases.written(self.identity)
            {
                return false;
            }
            let asked = self.delegate(&mut state, pinned);
            (matches!(*state, State::Held { .. }), asked)
        };
        asked.give_back();
        held
    }

    /// Returns the lease that a full budget reclaims for the slot, or that a
    /// host out of descriptors asks back for the open. The caller gives it
    /// back outside the lock. An open that finds no descriptor left evicts
    /// node slots to make room.
    fn delegate(self: &Arc<Self>, state: &mut State, pinned: BorrowedFd<'_>) -> AskedBack {
        let slot = match self.leases.delegation_slot(self) {
            Ok(slot) => slot,
            Err(asked) => return asked,
        };
        let budget = self.leases.descriptor_budget();
        let opened = budget.open_closing_node_slots(|| {
            Description::open(pinned, OFlags::RDONLY | OFlags::NONBLOCK)
        });
        let description = match opened {
            Ok(description) => description,
            Err(OpenFailed { asked, .. }) => return asked,
        };
        // Nothing waits for a delegation, so the budget may reclaim it at any
        // time.
        slot.idle(IdleLease::Ungranted);
        let file = LeaseFile::new(&self.leases, description, Some(slot), self);
        let mut placed = self.leases.delegate(file.fd());
        let mut watch = None;
        // A directory is busy while a lookup in it runs, and nothing reports
        // the end of that, so it is tried again at the next request.
        if placed == Err(LeaseNotPlaced::Host(LeaseError::Blocked))
            && self.identity.kind == FileKind::Regular
        {
            // A writer that closes before the watch is set reports nothing,
            // so the delegation is tried once more after.
            watch = self.leases.watch(pinned, self, Kind::Read);
            if watch.is_some() {
                placed = self.leases.delegate(file.fd());
            }
        }
        *state = match (placed, watch) {
            (Ok(()), _) => State::Held {
                file,
                granted: Grants::NONE,
            },
            (Err(LeaseNotPlaced::Host(LeaseError::Blocked)), Some(watch)) => {
                State::Blocked { _watch: watch }
            }
            (
                Err(LeaseNotPlaced::Host(LeaseError::Unavailable(
                    errno @ (Errno::ACCESS | Errno::INVAL),
                ))),
                _,
            ) => {
                tracing::debug!(
                    node_id = self.node_id,
                    %errno,
                    "the host does not delegate the inode of a node, so the guest caches nothing of it"
                );
                State::Refused
            }
            (Err(_), _) => State::Free,
        };
        AskedBack::NOTHING
    }

    /// Records that the guest is granted `grants` under the delegation where
    /// it is held and `current` returns true, and returns whether it did.
    /// `current` runs under the lock that a recall takes.
    pub fn record_grant(&self, grants: Grants, current: impl FnOnce() -> bool) -> bool {
        let mut state = self.locked();
        let State::Held { file, granted } = &mut *state else {
            return false;
        };
        if !current() {
            return false;
        }
        *granted |= grants;
        if let Some(slot) = file.slot() {
            slot.idle(IdleLease::Granted);
        }
        true
    }

    #[must_use]
    pub fn is_held(&self) -> bool {
        matches!(*self.locked(), State::Held { .. })
    }

    /// Recalls what the guest was granted, and gives the delegation up once
    /// the guest replied.
    pub fn recall(self: &Arc<Self>) {
        let mut state = self.locked();
        self.recall_held(&mut state, None);
    }

    /// Recalls what the guest was granted, which the change may have made
    /// untrue.
    pub fn mounts_changed(self: &Arc<Self>, change: &Arc<MountChange>) {
        let mut state = self.locked();
        if let State::Held { granted, .. } = &*state
            && !granted.is_empty()
        {
            self.recall_held(&mut state, Some(Arc::clone(change)));
        }
    }

    fn recall_held(self: &Arc<Self>, state: &mut State, mounts: Option<Arc<MountChange>>) {
        match std::mem::take(state) {
            State::Held { file, granted } if granted.is_empty() => {
                host_lease::undelegate(file.fd());
            }
            State::Held { file, granted } => {
                let recall =
                    OpenRecall::send(&self.recalls, &self.leases, self, self.node_id, granted);
                *state = State::Recalling {
                    file,
                    recall,
                    _mounts: mounts,
                };
            }
            other => *state = other,
        }
    }

    /// The guest dropped everything it cached, so the delegation is given up
    /// without a recall.
    pub fn relinquish(&self) {
        let mut state = self.locked();
        match std::mem::take(&mut *state) {
            State::Held { file, .. } | State::Recalling { file, .. } => {
                host_lease::undelegate(file.fd());
            }
            other => *state = other,
        }
    }

    fn unblock(&self) {
        let mut state = self.locked();
        if let State::Blocked { .. } = *state {
            *state = State::Free;
        }
    }

    fn locked(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl RecallHolder for Delegation {
    fn settle(self: Arc<Self>, recall: u64, _replied: bool) -> bool {
        let mut state = self.locked();
        match std::mem::take(&mut *state) {
            State::Recalling {
                file, recall: open, ..
            } if open.is(recall) => {
                host_lease::undelegate(file.fd());
                true
            }
            other => {
                *state = other;
                false
            }
        }
    }
}

impl Breakable for Delegation {
    fn broken(self: Arc<Self>) {
        let mut state = self.locked();
        if let State::Held { file, .. } = &*state
            && host_lease::is_undelegated(file.fd())
        {
            self.recall_held(&mut state, None);
        }
    }

    fn held(&self) -> bool {
        matches!(*self.locked(), State::Held { .. } | State::Recalling { .. })
    }

    fn recall_for_stop(self: Arc<Self>) -> Arc<Recalls> {
        self.recall();
        Arc::clone(&self.recalls)
    }
}

impl LeaseHolder for Delegation {
    fn give_back(self: Arc<Self>) {
        self.recall();
    }
}

impl Watcher for Delegation {
    fn opener_changed(self: Arc<Self>) {
        self.unblock();
    }

    fn unwatched(&self) {
        self.unblock();
    }
}

impl Drop for Delegation {
    fn drop(&mut self) {
        self.leases.leave_delegations(self.identity);
    }
}

/// Grants `grants` under every one of `delegations`, or under none: each must
/// be held, and `current` must return true when each records the grant.
pub fn grant_under(
    delegations: &[&Arc<Delegation>],
    grants: Grants,
    current: impl Fn() -> bool,
) -> Grants {
    let granted = delegations.iter().all(|delegation| delegation.is_held())
        && delegations
            .iter()
            .all(|delegation| delegation.record_grant(grants, &current));
    if granted { grants } else { Grants::NONE }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::time::Duration;

    use voidport_proto::ops::recall::Recall;
    use voidport_test_host::TempDir;

    use super::*;
    use crate::data::descriptor_budget::DescriptorBudget;
    use crate::data::leases::LeaseThread;
    use crate::data::rig::{pinned_file, renew_window, sent_recall};
    use crate::data::subscribe::NotificationQueue;
    use crate::data::tests::pending;
    use crate::data::unnamed::NodeFd;

    struct Rig {
        thread: LeaseThread,
        _scratch: TempDir,
        queue: Arc<NotificationQueue>,
        recalls: Arc<Recalls>,
        pinned: NodeFd,
        identity: NodeIdentity,
        delegation: Arc<Delegation>,
    }

    async fn rig(name: &str, renewed: bool) -> Rig {
        let thread =
            LeaseThread::start(DescriptorBudget::new(4), tokio::runtime::Handle::current())
                .expect("the lease thread starts");
        let scratch = TempDir::new(name);
        let (pinned, identity) = pinned_file(&scratch, "file");
        let queue = NotificationQueue::new();
        let recalls = Recalls::new();
        recalls.route(Some(&queue));
        if renewed {
            renew_window(&recalls, Duration::from_secs(60)).await;
        }
        let delegation = Delegation::new(1, identity, &recalls, thread.leases());
        Rig {
            thread,
            _scratch: scratch,
            queue,
            recalls,
            pinned,
            identity,
            delegation,
        }
    }

    impl Rig {
        /// The state of a delegation the kernel granted, which the bookkeeping
        /// reads from the kernel only at a break.
        fn held(&self, delegation: &Arc<Delegation>) {
            let slot = delegation
                .leases
                .delegation_slot(delegation)
                .expect("a slot");
            let description =
                Description::open(self.pinned.as_fd(), OFlags::RDONLY).expect("readable");
            let file = LeaseFile::new(&delegation.leases, description, Some(slot), delegation);
            *delegation.locked() = State::Held {
                file,
                granted: Grants::NONE,
            };
        }

        async fn recall_sent(&self) -> Recall {
            sent_recall(&self.recalls, &self.queue).await
        }

        async fn sent_nothing(&self) -> bool {
            pending(&mut Box::pin(self.queue.next())).await
        }
    }

    #[tokio::test]
    async fn a_recall_covers_what_was_granted_and_the_reply_gives_the_delegation_up() {
        let rig = rig("delegation-recall", true).await;
        rig.held(&rig.delegation);
        assert!(rig.delegation.record_grant(Grants::ATTRIBUTES, || true));
        assert!(rig.delegation.record_grant(Grants::NAMES, || true));

        rig.delegation.recall();
        let recall = rig.recall_sent().await;
        assert_eq!(recall.node_id.get(), 1);
        assert_eq!(
            Grants::from_wire(recall.covers),
            Grants::ATTRIBUTES | Grants::NAMES,
            "the recall covers everything granted"
        );
        assert!(
            !rig.delegation.record_grant(Grants::ATTRIBUTES, || true),
            "nothing is granted while the recall runs"
        );
        let id = recall.recall.get();
        rig.recalls.replied(id + 1);
        assert!(rig.delegation.held(), "another recall is not this one");
        rig.recalls.replied(id);
        assert!(!rig.delegation.held(), "the reply gives the delegation up");
    }

    #[tokio::test]
    async fn a_delegation_nothing_was_granted_under_is_given_up_without_a_recall() {
        let rig = rig("delegation-ungranted", true).await;
        rig.held(&rig.delegation);
        assert!(
            !rig.delegation.record_grant(Grants::ATTRIBUTES, || false),
            "a grant read under a namespace replaced since is not made"
        );
        rig.delegation.recall();
        assert!(!rig.delegation.held());
        assert!(rig.sent_nothing().await, "no recall is sent");
    }

    #[tokio::test]
    async fn a_name_is_granted_under_both_delegations_or_under_neither() {
        let rig = rig("delegation-both", true).await;
        let directory = Delegation::new(2, rig.identity, &rig.recalls, rig.thread.leases());
        rig.held(&rig.delegation);
        assert_eq!(
            grant_under(&[&directory, &rig.delegation], Grants::NAMES, || true),
            Grants::NONE,
            "the directory is not delegated"
        );
        rig.delegation.recall();
        assert!(
            rig.sent_nothing().await,
            "the entry recorded no grant, so nothing is recalled"
        );

        rig.held(&rig.delegation);
        rig.held(&directory);
        assert_eq!(
            grant_under(&[&directory, &rig.delegation], Grants::NAMES, || false),
            Grants::NONE,
            "the namespace was replaced since the read"
        );
        assert_eq!(
            grant_under(&[&directory, &rig.delegation], Grants::NAMES, || true),
            Grants::NAMES
        );
        directory.recall();
        assert_eq!(rig.recall_sent().await.node_id.get(), 2);
    }

    #[tokio::test]
    async fn a_relinquished_delegation_is_given_up_and_its_recall_closed() {
        let rig = rig("delegation-relinquish", true).await;
        rig.held(&rig.delegation);
        assert!(rig.delegation.record_grant(Grants::ATTRIBUTES, || true));
        rig.delegation.relinquish();
        assert!(!rig.delegation.held());
        assert!(rig.sent_nothing().await, "no recall is sent");

        rig.held(&rig.delegation);
        assert!(rig.delegation.record_grant(Grants::ATTRIBUTES, || true));
        rig.delegation.recall();
        let _recall = rig.recall_sent().await;
        rig.delegation.relinquish();
        assert!(!rig.delegation.held());
        let mut renewal = Box::pin(renew_window(&rig.recalls, Duration::from_secs(60)));
        assert!(
            !pending(&mut renewal).await,
            "a renewal waits for no open recall"
        );
    }

    #[tokio::test]
    async fn a_guest_whose_recalls_cannot_be_delivered_gets_no_delegation() {
        let rig = rig("delegation-unrenewed", false).await;
        assert!(!rig.delegation.acquire(rig.pinned.as_fd()));
        assert!(
            matches!(*rig.delegation.locked(), State::Free),
            "no delegation is tried before the first renewal"
        );
        assert!(!rig.delegation.record_grant(Grants::ATTRIBUTES, || true));
    }

    #[tokio::test]
    async fn a_change_of_the_records_recalls_the_grants_of_the_file_in_every_session() {
        let rig = rig("delegation-records", true).await;
        let other = Delegation::new(2, rig.identity, &rig.recalls, rig.thread.leases());
        for delegation in [&rig.delegation, &other] {
            rig.held(delegation);
            assert!(delegation.record_grant(Grants::ATTRIBUTES, || true));
        }

        rig.thread.leases().recall_delegations(rig.identity);
        let recalled = [rig.recall_sent().await, rig.recall_sent().await];
        let mut nodes = recalled.map(|recall| recall.node_id.get());
        nodes.sort_unstable();
        assert_eq!(nodes, [1, 2]);
    }

    #[tokio::test]
    async fn a_change_of_the_mounts_recalls_every_grant_and_holds_off_new_ones() {
        let rig = rig("delegation-mounts", true).await;
        let leases = rig.thread.leases();
        rig.held(&rig.delegation);
        let seen = leases.mount_changes();
        assert!(rig.delegation.record_grant(Grants::NAMES, || true));

        leases.mounts_changed();
        assert!(!leases.mounts_settled(seen), "the table changed");
        let recall = rig.recall_sent().await;
        assert_eq!(Grants::from_wire(recall.covers), Grants::NAMES);
        let seen = leases.mount_changes();
        assert!(
            !leases.mounts_settled(seen),
            "nothing is granted while the recall is open"
        );
        rig.recalls.replied(recall.recall.get());
        assert!(leases.mounts_settled(seen), "the guest replied");
    }
}
