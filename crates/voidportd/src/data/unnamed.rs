//! A descriptor of a node outlives the eviction of its slot while an operation
//! or an open handle uses it. Where the file has lost its last name meanwhile,
//! that descriptor is the one way left to the file, so a holder that lets go of
//! it reads the link count first and hands it over instead of closing it. A
//! task woken by the hand-over passes it to the sessions that asked for removed
//! names, and their nodes of the file store it. Each such descriptor is counted
//! until it closes.

use std::ops::Deref;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Weak};

use rustix::io::Errno;
use tokio::sync::mpsc;
use voidport_proto::ops::handshake::RemovedNames;

use crate::data::descriptor_budget::DescriptorBudget;
use crate::host::attr::{HostAttr, NodeIdentity};

/// The descriptors handed over, in the order their holders let go of them.
pub type HandedOver = mpsc::UnboundedReceiver<Arc<Unnamed>>;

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
    /// A [`Owner`]. Atomic, so a holder that lets go takes no lock.
    owner: AtomicU8,
    /// Weak, since a descriptor handed over waits in a channel of the budget.
    /// Empty for a descriptor that closes once let go of: a detached one, and
    /// a cached one of a session that did not ask for removed names.
    budget: Weak<DescriptorBudget>,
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
        Self::kept(fd, Owner::Cached, Weak::new())
    }

    pub(crate) fn cached(
        fd: OwnedFd,
        budget: &Arc<DescriptorBudget>,
        removed_names: RemovedNames,
    ) -> Self {
        let budget = match removed_names {
            RemovedNames::Ignored => Weak::new(),
            RemovedNames::Asked => Arc::downgrade(budget),
        };
        Self::kept(fd, Owner::Cached, budget)
    }

    /// The entry a removal through a mount takes a name of, opened before the
    /// removal. Eviction leaves it open until [`Self::remove_name`] returns.
    pub(crate) fn removing(fd: OwnedFd, budget: &Arc<DescriptorBudget>) -> Self {
        Self::kept(fd, Owner::Removing, Arc::downgrade(budget))
    }

    fn kept(fd: OwnedFd, owner: Owner, budget: Weak<DescriptorBudget>) -> Self {
        Self(Arc::new(Descriptor {
            fd,
            owner: AtomicU8::new(owner as u8),
            budget,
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

    #[cfg(test)]
    pub(crate) fn watched(&self) -> EvictedFd {
        EvictedFd(Arc::downgrade(&self.0))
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
            budget.hand_over(Arc::new(Unnamed {
                fd: self.clone(),
                file,
            }));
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
