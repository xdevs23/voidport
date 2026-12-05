//! A descriptor of a node outlives the eviction of its slot while an operation
//! or an open handle uses it. Where the file has lost its last name meanwhile,
//! that descriptor is the one way left to the file, so a holder that lets go of
//! it reads the link count first and hands it over instead of closing it. A
//! task woken by the hand-over passes it to the sessions that asked for removed
//! names, and their nodes of the file store it. Each such descriptor is counted
//! until it closes.
//!
//! The descriptors handed over wait in a queue of the budget that links them
//! through themselves, so a holder that lets go allocates nothing and never
//! waits.

use std::fmt;
use std::ops::Deref;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rustix::io::Errno;
use tokio::sync::Notify;
use voidport_proto::ops::handshake::RemovedNames;

use crate::data::descriptor_budget::{AnnounceRoomOnDrop, DescriptorBudget};
use crate::host::attr::{HostAttr, NodeIdentity};

/// What decides when a descriptor closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Owner {
    /// The slot of its node, or the operation that opened it.
    Cached,
    /// Its holders, since the budget evicted it from its slot.
    Evicted,
    /// A removal through a mount, until the removal shows whether the file has
    /// a name left.
    Removing,
    /// The nodes of its file, which has no name left.
    Unnamed,
}

#[derive(Debug)]
struct Descriptor {
    fd: OwnedFd,
    /// Declared after `fd`, so `fd` has closed when the room is announced.
    /// `None` for a detached descriptor, which the budget never counted.
    _room: Option<AnnounceRoomOnDrop>,
    /// A [`Owner`]. Atomic, so a holder that lets go takes no lock.
    owner: AtomicU8,
    /// Weak, since a descriptor handed over waits in a queue of the budget.
    /// Empty for a descriptor that closes once let go of: a detached one, and
    /// a cached one of a session that did not ask for removed names.
    budget: Weak<DescriptorBudget>,
    /// Set while the descriptor waits in the queue of the budget.
    queued: Mutex<Option<Queued>>,
}

/// A descriptor waiting to be handed over: the file it is open on, and the
/// descriptor handed over after it.
struct Queued {
    file: NodeIdentity,
    next: Option<Arc<Descriptor>>,
}

/// Leaves out the descriptors queued behind, which would print the rest of
/// the queue.
impl fmt::Debug for Queued {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Queued")
            .field("file", &self.file)
            .finish_non_exhaustive()
    }
}

impl Descriptor {
    fn owned_by(&self, owner: Owner) -> bool {
        self.owner.load(Ordering::Acquire) == owner as u8
    }

    /// Whether `from` owned the descriptor. Of callers that pass it on at once,
    /// one sees it.
    fn pass(&self, from: Owner, to: Owner) -> bool {
        self.owner
            .compare_exchange(from as u8, to as u8, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn become_unnamed(&self, from: Owner) -> bool {
        let passed = self.pass(from, Owner::Unnamed);
        if passed && let Some(budget) = self.budget.upgrade() {
            budget.count_unnamed_opened();
        }
        passed
    }

    /// Ignores poisoning: the link is replaced whole.
    fn queued(&self) -> MutexGuard<'_, Option<Queued>> {
        self.queued.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        if *self.owner.get_mut() == Owner::Unnamed as u8
            && let Some(budget) = self.budget.upgrade()
        {
            budget.count_unnamed_closed();
        }
    }
}

/// The descriptors handed over and not yet passed on, oldest first.
#[derive(Debug, Default)]
pub(crate) struct HandOverQueue {
    ends: Mutex<Ends>,
    handed: Notify,
}

#[derive(Debug, Default)]
struct Ends {
    first: Option<Arc<Descriptor>>,
    last: Option<Arc<Descriptor>>,
    /// Set once the receiving end is gone: nothing passes a descriptor on
    /// any more.
    closed: bool,
}

impl HandOverQueue {
    /// Allocates nothing: the descriptor is its own link. Once the receiving
    /// end is gone, the descriptor is not queued, so it closes as its last
    /// holder lets go of it.
    fn push(&self, descriptor: &Arc<Descriptor>, file: NodeIdentity) {
        let mut ends = self.ends();
        if ends.closed {
            return;
        }
        *descriptor.queued() = Some(Queued { file, next: None });
        match ends.last.replace(Arc::clone(descriptor)) {
            Some(last) => {
                if let Some(queued) = last.queued().as_mut() {
                    queued.next = Some(Arc::clone(descriptor));
                }
            }
            None => ends.first = Some(Arc::clone(descriptor)),
        }
        drop(ends);
        self.handed.notify_one();
    }

    fn pop(&self) -> Option<Unnamed> {
        let mut ends = self.ends();
        let first = ends.first.take()?;
        let (next, file) = match first.queued().take() {
            Some(Queued { file, next }) => (next, Some(file)),
            None => (None, None),
        };
        ends.first = next;
        if ends.first.is_none() {
            ends.last = None;
        }
        drop(ends);
        file.map(|file| Unnamed {
            fd: NodeFd(first),
            file,
        })
    }

    /// Closes the descriptors queued, outside the lock, and every one handed
    /// over from then on.
    fn close(&self) {
        let queued = std::mem::replace(
            &mut *self.ends(),
            Ends {
                first: None,
                last: None,
                closed: true,
            },
        );
        drop(queued);
    }

    /// Ignores poisoning: both ends are replaced whole.
    fn ends(&self) -> MutexGuard<'_, Ends> {
        self.ends.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Ends {
    /// One descriptor at a time: dropping the first would otherwise drop the
    /// whole queue behind it recursively, one stack frame per descriptor.
    fn drop(&mut self) {
        self.last = None;
        while let Some(first) = self.first.take() {
            self.first = first.queued().take().and_then(|queued| queued.next);
        }
    }
}

/// The receiving end of the queue of the descriptors handed over.
#[derive(Debug)]
pub struct HandedOver(Arc<HandOverQueue>);

impl HandedOver {
    pub(crate) fn of(queue: &Arc<HandOverQueue>) -> Self {
        Self(Arc::clone(queue))
    }

    /// The next descriptor handed over, in the order the holders let go of
    /// them. A hand-over that comes between a take that finds the queue empty
    /// and the wait leaves a permit, which ends the wait at once.
    pub async fn next(&self) -> Unnamed {
        loop {
            if let Some(unnamed) = self.take() {
                return unnamed;
            }
            self.0.handed.notified().await;
        }
    }

    /// `None` while no descriptor waits.
    #[must_use]
    pub fn take(&self) -> Option<Unnamed> {
        self.0.pop()
    }
}

impl Drop for HandedOver {
    /// The task that passes the descriptors on has ended, at shutdown or
    /// with the sessions gone, so none of them reaches a node any more.
    fn drop(&mut self) {
        self.0.close();
    }
}

/// A descriptor of a node, shared by its slot and everything that uses it.
#[derive(Clone, Debug)]
pub struct NodeFd(Arc<Descriptor>);

/// The slot of an evicted node: the descriptor, while a holder still has it.
#[derive(Debug)]
pub struct EvictedFd(Weak<Descriptor>);

impl NodeFd {
    /// A descriptor that belongs to no node, such as a directory an operation
    /// opened for itself.
    #[must_use]
    pub fn detached(fd: OwnedFd) -> Self {
        Self::kept(fd, None, Owner::Cached, Weak::new())
    }

    pub(crate) fn cached(
        fd: OwnedFd,
        budget: &Arc<DescriptorBudget>,
        removed_names: RemovedNames,
    ) -> Self {
        let hand_over_to = match removed_names {
            RemovedNames::Ignored => Weak::new(),
            RemovedNames::Asked => Arc::downgrade(budget),
        };
        Self::kept(
            fd,
            Some(budget.announce_room_on_drop()),
            Owner::Cached,
            hand_over_to,
        )
    }

    /// The entry a removal through a mount takes a name of, opened before the
    /// removal. Eviction leaves it open until [`Self::remove_name`] returns.
    pub(crate) fn removing(fd: OwnedFd, budget: &Arc<DescriptorBudget>) -> Self {
        Self::kept(
            fd,
            Some(budget.announce_room_on_drop()),
            Owner::Removing,
            Arc::downgrade(budget),
        )
    }

    fn kept(
        fd: OwnedFd,
        room: Option<AnnounceRoomOnDrop>,
        owner: Owner,
        budget: Weak<DescriptorBudget>,
    ) -> Self {
        Self(Arc::new(Descriptor {
            fd,
            _room: room,
            owner: AtomicU8::new(owner as u8),
            budget,
            queued: Mutex::new(None),
        }))
    }

    /// A descriptor that a removal or the nodes of an unnamed file own stays
    /// theirs.
    pub(crate) fn evict(&self) -> EvictedFd {
        let _owned_by_a_removal_or_unnamed_otherwise = self.0.pass(Owner::Cached, Owner::Evicted);
        EvictedFd(Arc::downgrade(&self.0))
    }

    /// Runs `remove`, which takes a name of the file of this entry. Where the
    /// file has no name left, the descriptor is the one of the unnamed file
    /// from then on.
    ///
    /// # Errors
    ///
    /// The errno of `remove`.
    pub(crate) fn remove_name(
        self,
        remove: impl FnOnce() -> Result<(), Errno>,
    ) -> Result<Option<Arc<Unnamed>>, Errno> {
        let removed = remove();
        if removed.is_ok()
            && let Some(file) = unnamed_file(&self.0.fd)
            && self.0.become_unnamed(Owner::Removing)
        {
            return Ok(Some(Arc::new(Unnamed { fd: self, file })));
        }
        let _only_its_removal_ends_it = self.0.pass(Owner::Removing, Owner::Cached);
        removed.map(|()| None)
    }

    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl EvictedFd {
    /// The descriptor, cached again. A descriptor handed over meanwhile stays
    /// the one of the unnamed file.
    pub(crate) fn take_back(&self) -> Option<NodeFd> {
        let fd = NodeFd(self.0.upgrade()?);
        let _handed_over_otherwise = fd.0.pass(Owner::Evicted, Owner::Cached);
        Some(fd)
    }

    pub(crate) fn is_open(&self) -> bool {
        self.0.strong_count() > 0
    }
}

impl Deref for NodeFd {
    type Target = OwnedFd;

    fn deref(&self) -> &OwnedFd {
        &self.0.fd
    }
}

impl AsFd for NodeFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.fd.as_fd()
    }
}

impl Drop for NodeFd {
    /// Runs outside every lock of the budget and of the node tables, since the
    /// stat is a host syscall. Every holder of an evicted descriptor reads the
    /// link count, so the last one needs no count of the others.
    fn drop(&mut self) {
        if !self.0.owned_by(Owner::Evicted) {
            return;
        }
        let Some(budget) = self.0.budget.upgrade() else {
            return;
        };
        if let Some(file) = unnamed_file(&self.0.fd)
            && self.0.become_unnamed(Owner::Evicted)
        {
            budget.hand_over_queue().push(&self.0, file);
        }
    }
}

/// The descriptor of a file without a name, which every node of the file that
/// adopts it shares.
#[derive(Debug)]
pub struct Unnamed {
    fd: NodeFd,
    file: NodeIdentity,
}

impl Unnamed {
    #[must_use]
    pub fn file(&self) -> NodeIdentity {
        self.file
    }

    #[must_use]
    pub fn descriptor(&self) -> NodeFd {
        self.fd.clone()
    }
}

/// The identity of the file `fd` is open on, where the file has no name left.
fn unnamed_file(fd: &OwnedFd) -> Option<NodeIdentity> {
    match HostAttr::of(fd.as_fd()) {
        Ok(attr) if attr.has_no_name() => Some(attr.node_identity()),
        Ok(_) => None,
        Err(errno) => {
            tracing::warn!(
                %errno,
                "the link count of a node descriptor could not be read, so it closes as one of a file with a name"
            );
            None
        }
    }
}
