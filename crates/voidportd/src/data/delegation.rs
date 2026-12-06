//! A guest caches the attributes of a node, and the names in a directory, only
//! while the server has a read delegation of the host inode
//! ([`host_lease::delegate`]): the kernel breaks it before anyone changes what
//! it covers, and the server recalls what it granted under it
//! ([`crate::data::recall`]) and gives it up once the guest replied, or once
//! the window granted to the guest has surely passed.
//!
//! The changes the server makes for a guest break its delegations as those of
//! any other process do, so such a change waits until the guest has dropped
//! what it cached. A session gives up its own delegation of a directory before
//! it changes an entry in it, where only names of entries that are no
//! directories are granted under it ([`Delegation::give_way_to_own_change`]),
//! so its own change does not wait for the recall that the change would send
//! to the guest that asked for it.
//!
//! A grant is recorded only under the holding of the delegation it was read
//! under ([`Holding`]): one read before the delegation was given up and taken
//! again may show what changed in between.

use std::os::fd::BorrowedFd;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustix::fs::OFlags;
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
    guarded: Mutex<Guarded>,
}

#[derive(Debug, Default)]
struct Guarded {
    state: State,
    /// How many times the delegation was taken, which numbers each
    /// [`Holding`].
    takes: u64,
    /// How many changes of the session to what the delegation covers run,
    /// during which it is not taken again.
    own_changes: usize,
}

/// One holding of a delegation, from the take that [`Delegation::acquire`]
/// returned it for until the delegation is given up.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Holding(u64);

/// What a reply grants the guest under a delegation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Grant {
    /// The attributes of the node.
    Attributes,
    /// The name of an entry of the directory. The kernel breaks the delegation
    /// of the entry before it renames, unlinks or replaces the entry, but not
    /// for an entry that is a directory (`vfs_rmdir` and `vfs_rename` of
    /// `fs/namei.c`), where only the break of the directory covers the name.
    EntryName { of_a_directory: bool },
    /// The name of the node in its directory.
    OwnName,
}

impl Grant {
    fn grants(self) -> Grants {
        match self {
            Self::Attributes => Grants::ATTRIBUTES,
            Self::EntryName { .. } | Self::OwnName => Grants::NAMES,
        }
    }
}

/// A change of the session to what a delegation covers, which is running
/// until the value is dropped.
#[derive(Debug)]
pub struct OwnChange(Arc<Delegation>);

impl Drop for OwnChange {
    fn drop(&mut self) {
        self.0.locked().own_changes -= 1;
    }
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
    Blocked { _watch: Watched },
    /// `holding` numbers this holding. `directory_names` is set once the name
    /// of an entry that is a directory was granted under it.
    Held {
        file: LeaseFile,
        granted: Grants,
        directory_names: bool,
        holding: Holding,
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
            guarded: Mutex::default(),
        });
        leases.join_delegations(identity, &delegation);
        delegation
    }

    /// Takes the delegation of the inode behind `pinned` unless it is held,
    /// and returns the holding it is held in. A guest whose recalls cannot be
    /// delivered gets none, and neither does a file that a session of the
    /// server has open for writing, nor any file once the server stops, nor a
    /// directory the session is changing.
    pub fn acquire(self: &Arc<Self>, pinned: BorrowedFd<'_>) -> Option<Holding> {
        let (held, asked) = {
            let mut guarded = self.locked();
            match guarded.state {
                State::Held { holding, .. } => return Some(holding),
                State::Free => {}
                State::Refused | State::Blocked { .. } | State::Recalling { .. } => return None,
            }
            if guarded.own_changes > 0
                || self.recalls.delivery() != Delivery::Possible
                || self.leases.is_stopping()
                || self.leases.written(self.identity)
            {
                return None;
            }
            guarded.takes += 1;
            let holding = Holding(guarded.takes);
            let asked = self.delegate(&mut guarded.state, pinned, holding);
            let held = matches!(guarded.state, State::Held { .. }).then_some(holding);
            (held, asked)
        };
        asked.give_back();
        held
    }

    /// Returns the lease that a full budget reclaims for the slot, or that a
    /// host out of descriptors asks back for the open. The caller gives it
    /// back outside the lock. An open that finds no descriptor left evicts
    /// node slots to make room.
    fn delegate(
        self: &Arc<Self>,
        state: &mut State,
        pinned: BorrowedFd<'_>,
        holding: Holding,
    ) -> AskedBack {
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
            (Ok(()), _) => State::held(file, holding),
            (Err(LeaseNotPlaced::Host(LeaseError::Blocked)), Some(watch)) => {
                State::Blocked { _watch: watch }
            }
            (Err(LeaseNotPlaced::Host(refused @ LeaseError::Unavailable(errno))), _)
                if refused.refuses_the_inode() =>
            {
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

    /// Records that the guest is granted `grant` under the delegation where it
    /// is still held in `holding`, which the grant was read under, and
    /// `current` returns true, and returns whether it did. `current` runs
    /// under the lock that a recall takes.
    pub fn record_grant(
        &self,
        holding: Holding,
        grant: Grant,
        current: impl FnOnce() -> bool,
    ) -> bool {
        let mut guarded = self.locked();
        let State::Held {
            file,
            granted,
            directory_names,
            holding: held,
        } = &mut guarded.state
        else {
            return false;
        };
        if *held != holding || !current() {
            return false;
        }
        *granted |= grant.grants();
        *directory_names |= grant
            == Grant::EntryName {
                of_a_directory: true,
            };
        if let Some(slot) = file.slot() {
            slot.idle(IdleLease::Granted);
        }
        true
    }

    /// Recalls what the guest was granted, and gives the delegation up once
    /// the guest replied.
    pub fn recall(self: &Arc<Self>) {
        let mut guarded = self.locked();
        self.recall_held(&mut guarded.state, None);
    }

    /// Recalls what the guest was granted, which the change may have made
    /// untrue.
    pub fn mounts_changed(self: &Arc<Self>, change: &Arc<MountChange>) {
        let mut guarded = self.locked();
        if let State::Held { granted, .. } = &guarded.state
            && !granted.is_empty()
        {
            self.recall_held(&mut guarded.state, Some(Arc::clone(change)));
        }
    }

    fn recall_held(self: &Arc<Self>, state: &mut State, mounts: Option<Arc<MountChange>>) {
        match std::mem::take(state) {
            State::Held { file, granted, .. } if granted.is_empty() => {
                host_lease::undelegate(file.fd());
            }
            State::Held { file, granted, .. } => {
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

    /// Gives the delegation up without a recall before the session changes an
    /// entry of the directory, where nothing granted under it turns untrue:
    /// only names of entries that are no directories were granted under it,
    /// and each of them is granted under the delegation of its entry too,
    /// which the kernel breaks before the entry is renamed, unlinked or
    /// replaced. Any other grant stays covered: the delegation stays, and the
    /// change breaks it as any other one does. The delegation is not taken
    /// again until the change, which runs until the returned value is dropped,
    /// has ended.
    pub fn give_way_to_own_change(self: &Arc<Self>) -> OwnChange {
        let mut guarded = self.locked();
        guarded.own_changes += 1;
        if let State::Held {
            granted,
            directory_names: false,
            ..
        } = &guarded.state
            && Grants::NAMES.contains(*granted)
            && let State::Held { file, .. } = std::mem::take(&mut guarded.state)
        {
            host_lease::undelegate(file.fd());
        }
        drop(guarded);
        OwnChange(Arc::clone(self))
    }

    /// The guest dropped everything it cached, so the delegation is given up
    /// without a recall.
    pub fn relinquish(&self) {
        let mut guarded = self.locked();
        match std::mem::take(&mut guarded.state) {
            State::Held { file, .. } | State::Recalling { file, .. } => {
                host_lease::undelegate(file.fd());
            }
            other => guarded.state = other,
        }
    }

    fn unblock(&self) {
        let mut guarded = self.locked();
        if let State::Blocked { .. } = guarded.state {
            guarded.state = State::Free;
        }
    }

    fn locked(&self) -> MutexGuard<'_, Guarded> {
        self.guarded.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    fn held(file: LeaseFile, holding: Holding) -> Self {
        Self::Held {
            file,
            granted: Grants::NONE,
            directory_names: false,
            holding,
        }
    }
}

impl RecallHolder for Delegation {
    fn settle(self: Arc<Self>, recall: u64, _replied: bool) -> bool {
        let mut guarded = self.locked();
        match std::mem::take(&mut guarded.state) {
            State::Recalling {
                file, recall: open, ..
            } if open.is(recall) => {
                host_lease::undelegate(file.fd());
                true
            }
            other => {
                guarded.state = other;
                false
            }
        }
    }
}

impl Breakable for Delegation {
    fn broken(self: Arc<Self>) {
        let mut guarded = self.locked();
        if let State::Held { file, .. } = &guarded.state
            && host_lease::is_undelegated(file.fd())
        {
            self.recall_held(&mut guarded.state, None);
        }
    }

    fn held(&self) -> bool {
        matches!(
            self.locked().state,
            State::Held { .. } | State::Recalling { .. }
        )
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

/// A grant to record under a delegation, in the holding it was read under.
pub struct Under<'a> {
    pub delegation: &'a Arc<Delegation>,
    pub holding: Holding,
    pub grant: Grant,
}

/// Records each grant under its delegation, or none: each delegation must
/// still be held in the holding its grant was read under, and `current` must
/// return true when each records its grant. Returns whether they were made.
pub fn grant_under(grants: &[Under<'_>], current: impl Fn() -> bool) -> bool {
    grants.iter().all(Under::still_held)
        && grants.iter().all(|under| {
            under
                .delegation
                .record_grant(under.holding, under.grant, &current)
        })
}

impl Under<'_> {
    fn still_held(&self) -> bool {
        matches!(
            self.delegation.locked().state,
            State::Held { holding, .. } if holding == self.holding
        )
    }
}

#[cfg(test)]
mod tests;
