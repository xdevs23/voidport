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
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rustix::fs::OFlags;
use tokio::sync::Notify;
use voidport_memory::{FallibleBox, Refused};
use voidport_proto::ops::recall::Grants;

use crate::data::descriptor_budget::{AskedBack, IdleLease, LeaseHolder, OpenFailed};
use crate::data::leases::{
    Breakable, Coverage, LeaseFile, LeaseNotPlaced, Leases, MountChange, Registered, Watched,
    Watcher,
};
use crate::data::recall::{
    Covers, Delivery, Lapsable, LapseRegistration, OpenRecall, RecallHolder, Recalls,
};
use crate::host::Description;
use crate::host::FileKind;
use crate::host::attr::NodeIdentity;
use crate::host::lease::{self as host_lease, Kind, LeaseError};

#[derive(Debug)]
pub struct Delegation {
    node_id: u64,
    identity: NodeIdentity,
    coverage: Coverage,
    recalls: Arc<Recalls>,
    leases: Arc<Leases>,
    guarded: Mutex<Guarded>,
    /// Signalled when a recall of the delegation ends.
    recall_ended: Notify,
    _lapse: LapseRegistration,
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
    /// The rules that made the node immutable were replaced, so the
    /// delegation is never taken again ([`Delegation::retire`]).
    retired: bool,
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
    /// That the directory has no entry of a name, which an entry made under
    /// the name breaks the delegation of the directory for.
    Absence,
}

impl Grant {
    fn grants(self) -> Grants {
        match self {
            Self::Attributes => Grants::ATTRIBUTES,
            Self::EntryName { .. } | Self::OwnName | Self::Absence => Grants::NAMES,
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
    /// again once the watch reports a change. The watch is boxed because the
    /// state is rare, so a delegation in another state does not spend memory
    /// on the watch. Where the host refuses the box, the delegation is set
    /// free, to be tried at the next request.
    Blocked { _watch: FallibleBox<Watched> },
    /// Held or recalling. Boxed because the state is rare, so a delegation in
    /// another state does not spend memory on it. One box is used for both
    /// phases, so a recall does not allocate. Where the host refuses the box,
    /// the delegation is set free.
    Delegated(FallibleBox<Delegated>),
}

#[derive(Debug)]
struct Delegated {
    placed: Placed,
    phase: Phase,
}

#[derive(Debug)]
enum Phase {
    /// `holding` numbers this holding. `directory_names` is set once the name
    /// of an entry that is a directory was granted under it.
    Held {
        granted: Grants,
        directory_names: bool,
        holding: Holding,
    },
    Recalling {
        recall: OpenRecall,
        _mounts: Option<Arc<MountChange>>,
    },
}

/// What a held delegation is placed on.
#[derive(Debug)]
enum Placed {
    /// The description the host delegation is placed on.
    Host(LeaseFile),
    /// Nothing on the host: the delegation of an immutable node, registered
    /// so that the stop of the server recalls it.
    Server { _registered: Registered },
}

impl Delegation {
    #[must_use]
    pub fn new(
        node_id: u64,
        identity: NodeIdentity,
        coverage: Coverage,
        recalls: &Arc<Recalls>,
        leases: &Arc<Leases>,
    ) -> Arc<Self> {
        let delegation = Arc::new_cyclic(|delegation: &Weak<Self>| Self {
            node_id,
            identity,
            coverage,
            recalls: Arc::clone(recalls),
            leases: Arc::clone(leases),
            guarded: Mutex::default(),
            recall_ended: Notify::new(),
            _lapse: recalls.register(delegation.clone()),
        });
        leases.join_delegations(identity, &delegation);
        delegation
    }

    /// Takes the delegation of the inode behind `pinned` unless it is held,
    /// and returns the holding it is held in. A guest whose recalls cannot be
    /// delivered gets none, and neither does a file that a session of the
    /// server has open for writing, nor any file once the server stops, nor a
    /// directory the session is changing, nor an entry looked up in the
    /// directory `parent` while a change of the server runs in it. An
    /// immutable delegation is placed under the same rules, nowhere on the
    /// host.
    ///
    /// A change in a directory counts a writer on the directory and on the
    /// entry it found at its name, but another mount or a host process may
    /// put another entry there before the syscall of the change breaks the
    /// delegation of whatever entry is there. The writer on `parent` keeps
    /// such an entry from getting a delegation placed during that break.
    pub fn acquire(
        self: &Arc<Self>,
        pinned: BorrowedFd<'_>,
        parent: Option<NodeIdentity>,
    ) -> Option<Holding> {
        let (held, asked) = {
            let mut guarded = self.locked();
            match &guarded.state {
                State::Delegated(delegated) => return delegated.holding(),
                State::Free => {}
                State::Refused | State::Blocked { .. } => return None,
            }
            if guarded.own_changes > 0
                || guarded.retired
                || self.recalls.delivery() != Delivery::Possible
                || self.leases.is_stopping()
                || self.changed(parent)
            {
                return None;
            }
            guarded.takes += 1;
            let holding = Holding(guarded.takes);
            let asked = self.place(&mut guarded.state, pinned, holding, parent);
            let held = guarded.state.holding();
            (held, asked)
        };
        asked.give_back();
        held
    }

    /// Places the delegation in `holding` after [`Self::acquire`] found no
    /// change of the server to the file or in `parent`, and gives it up again
    /// where one was counted since. Returns what [`Self::delegate`] returns.
    fn place(
        self: &Arc<Self>,
        state: &mut State,
        pinned: BorrowedFd<'_>,
        holding: Holding,
        parent: Option<NodeIdentity>,
    ) -> AskedBack {
        let asked = match self.coverage {
            Coverage::HostLease => self.delegate(state, pinned, holding),
            Coverage::Immutable => {
                if let Ok(registered) = self.leases.place_unplaced(self) {
                    *state = State::held(
                        Placed::Server {
                            _registered: registered,
                        },
                        holding,
                    );
                }
                AskedBack::NOTHING
            }
        };
        // A change of the server counts its writer before it reaches the
        // host, so one counted since `acquire` checked may already wait in
        // `__break_lease` (`fs/locks.c`) for an earlier delegation of the
        // inode. That wait never breaks a delegation placed after it began,
        // nor times it out, so the change would wait for this one forever.
        // The counts are read again under the locks the change is counted
        // under: a delegation placed before the change was counted is broken
        // by it as any other, and one placed after is given up here, which
        // wakes the change. A change in `parent` counts its writer on `parent`
        // and may break this delegation where it reaches an entry that took
        // the name of the one it counted, so its count gives the delegation
        // up as well. An immutable delegation is given up the same way, so
        // none is held while a change of the server runs.
        if state.holding().is_some() && self.changed(parent) {
            give_up(state);
        }
        asked
    }

    /// Whether a change of the server to the file, or in its directory
    /// `parent`, is counted.
    fn changed(&self, parent: Option<NodeIdentity>) -> bool {
        self.leases.written(self.identity)
            || parent.is_some_and(|parent| self.leases.written(parent))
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
        let host_file = Arc::clone(&description);
        let file = LeaseFile::new(&self.leases, description, Some(slot), self);
        // Boxed before the host places anything, so a refused box does not
        // require giving up a delegation.
        let Ok(delegated) = Delegated::held(Placed::Host(file), holding) else {
            return AskedBack::NOTHING;
        };
        let mut placed = self.leases.delegate(host_file.fd());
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
                placed = self.leases.delegate(host_file.fd());
            }
        }
        *state = match (placed, watch) {
            (Ok(()), _) => State::Delegated(delegated),
            (Err(LeaseNotPlaced::Host(LeaseError::Blocked)), Some(watch)) => {
                FallibleBox::try_new(watch)
                    .map_or(State::Free, |watch| State::Blocked { _watch: watch })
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
        let State::Delegated(delegated) = &mut guarded.state else {
            return false;
        };
        let Delegated {
            placed,
            phase:
                Phase::Held {
                    granted,
                    directory_names,
                    holding: held,
                },
        } = &mut **delegated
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
        if let Placed::Host(file) = placed
            && let Some(slot) = file.slot()
        {
            slot.idle(IdleLease::Granted);
        }
        true
    }

    /// Whether the delegation is placed nowhere on the host, so no change of
    /// the host breaks it and the server recalls it itself.
    #[must_use]
    pub fn is_immutable(&self) -> bool {
        self.coverage == Coverage::Immutable
    }

    /// The rules that made the node immutable were replaced, and the node
    /// gave up its key to a node under the rules now. What the guest was
    /// granted is recalled, and nothing is granted under the delegation any
    /// more, since it is placed nowhere a change of the host would break.
    pub fn retire(self: &Arc<Self>) {
        let mut guarded = self.locked();
        guarded.retired = true;
        self.recall_held(&mut guarded.state, None);
    }

    /// Recalls what the guest was granted, and gives the delegation up once
    /// the guest replied.
    pub fn recall(self: &Arc<Self>) {
        let mut guarded = self.locked();
        self.recall_held(&mut guarded.state, None);
    }

    /// Whether a recall of what the guest was granted runs.
    #[must_use]
    pub fn recalling(&self) -> bool {
        matches!(
            &self.locked().state,
            State::Delegated(delegated) if matches!(delegated.phase, Phase::Recalling { .. })
        )
    }

    /// Returns once no recall of the delegation runs.
    pub async fn recall_settled(&self) {
        loop {
            let ended = self.recall_ended.notified();
            if !self.recalling() {
                return;
            }
            ended.await;
        }
    }

    /// Recalls what the guest was granted, which the change may have made
    /// untrue.
    pub fn mounts_changed(self: &Arc<Self>, change: &Arc<MountChange>) {
        let mut guarded = self.locked();
        if let State::Delegated(delegated) = &guarded.state
            && let Phase::Held { granted, .. } = delegated.phase
            && !granted.is_empty()
        {
            self.recall_held(&mut guarded.state, Some(Arc::clone(change)));
        }
    }

    fn recall_held(self: &Arc<Self>, state: &mut State, mounts: Option<Arc<MountChange>>) {
        let State::Delegated(delegated) = state else {
            return;
        };
        let Phase::Held { granted, .. } = delegated.phase else {
            return;
        };
        if granted.is_empty() {
            give_up(state);
            return;
        }
        let recall = OpenRecall::send(
            &self.recalls,
            &self.leases,
            self,
            self.node_id,
            Covers::Grants(granted),
        );
        delegated.phase = Phase::Recalling {
            recall,
            _mounts: mounts,
        };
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
        if let State::Delegated(delegated) = &guarded.state
            && let Phase::Held {
                granted,
                directory_names: false,
                ..
            } = delegated.phase
            && Grants::NAMES.contains(granted)
        {
            give_up(&mut guarded.state);
        }
        drop(guarded);
        OwnChange(Arc::clone(self))
    }

    /// The guest dropped everything it cached, so the delegation is given up
    /// without a recall.
    pub fn relinquish(&self) {
        let mut guarded = self.locked();
        match std::mem::take(&mut guarded.state) {
            State::Delegated(delegated) => {
                let recalling = matches!(delegated.phase, Phase::Recalling { .. });
                undelegate(&delegated);
                if recalling {
                    self.recall_ended.notify_waiters();
                }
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
    /// A delegation held on `placed`, or a free one where the host refuses
    /// the box, which drops `placed`.
    fn held(placed: Placed, holding: Holding) -> Self {
        Delegated::held(placed, holding).map_or(Self::Free, Self::Delegated)
    }

    /// The holding of a held delegation, `None` in any other state.
    fn holding(&self) -> Option<Holding> {
        match self {
            Self::Delegated(delegated) => delegated.holding(),
            Self::Free | Self::Refused | Self::Blocked { .. } => None,
        }
    }
}

impl Delegated {
    /// # Errors
    ///
    /// [`Refused`] when the host refuses the box, which drops `placed`.
    fn held(placed: Placed, holding: Holding) -> Result<FallibleBox<Self>, Refused> {
        FallibleBox::try_new(Self {
            placed,
            phase: Phase::Held {
                granted: Grants::NONE,
                directory_names: false,
                holding,
            },
        })
    }

    fn holding(&self) -> Option<Holding> {
        match self.phase {
            Phase::Held { holding, .. } => Some(holding),
            Phase::Recalling { .. } => None,
        }
    }

    /// Whether the open recall is `recall`.
    fn recalls(&self, recall: u64) -> bool {
        matches!(&self.phase, Phase::Recalling { recall: open, .. } if open.is(recall))
    }
}

impl RecallHolder for Delegation {
    fn settle(self: Arc<Self>, recall: u64, _replied: bool) {
        let mut guarded = self.locked();
        match std::mem::take(&mut guarded.state) {
            State::Delegated(delegated) if delegated.recalls(recall) => {
                undelegate(&delegated);
                self.recall_ended.notify_waiters();
            }
            other => guarded.state = other,
        }
    }
}

impl Breakable for Delegation {
    fn broken(self: Arc<Self>) {
        let mut guarded = self.locked();
        if let State::Delegated(delegated) = &guarded.state
            && let Delegated {
                placed: Placed::Host(file),
                phase: Phase::Held { .. },
            } = &**delegated
            && host_lease::is_undelegated(file.fd())
        {
            self.recall_held(&mut guarded.state, None);
        }
    }

    fn held(&self) -> bool {
        matches!(self.locked().state, State::Delegated(_))
    }

    fn recall_for_stop(self: Arc<Self>) -> Arc<Recalls> {
        self.recall();
        Arc::clone(&self.recalls)
    }
}

impl Lapsable for Delegation {
    fn lapsed(self: Arc<Self>) {
        self.relinquish();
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

/// Gives up the host delegation placed on a description. Dropping
/// `delegated` unregisters either kind of placement.
fn undelegate(delegated: &Delegated) {
    if let Placed::Host(file) = &delegated.placed {
        host_lease::undelegate(file.fd());
    }
}

/// Gives up a held or recalling delegation without a recall, which leaves the
/// delegation free.
fn give_up(state: &mut State) {
    match std::mem::take(state) {
        State::Delegated(delegated) => undelegate(&delegated),
        other => *state = other,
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
        self.delegation.locked().state.holding() == Some(self.holding)
    }
}

#[cfg(test)]
mod tests;
