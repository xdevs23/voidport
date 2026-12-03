// SPDX-License-Identifier: GPL-2.0

//! The inodes of a mount by node, so that what the mount caches of a node, or
//! of every node, can be dropped outside a call of the VFS on the inode.

use core::ptr::NonNull;

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::{new_condvar, new_mutex, CondVar, Mutex};

use crate::task::{current_killable, FatalSignalsOnly};

/// An inode is keyed by its node and the address of its inode, since a node can
/// have a second inode while the first one is evicted.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct InodeKey {
    node_id: u64,
    inode: InodeAddress,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct InodeAddress(usize);

impl InodeKey {
    fn of(node_id: u64, inode: *mut bindings::inode) -> Self {
        Self {
            node_id,
            inode: InodeAddress(inode.addr()),
        }
    }

    /// The smallest key after this one, or `None` when no key follows.
    pub(crate) fn successor(self) -> Option<Self> {
        match self.inode.0.checked_add(1) {
            Some(address) => Some(Self {
                node_id: self.node_id,
                inode: InodeAddress(address),
            }),
            None => self.node_id.checked_add(1).map(|node_id| Self {
                node_id,
                inode: InodeAddress(0),
            }),
        }
    }
}

/// Which inodes a walk of the registry visits.
#[derive(Clone, Copy)]
pub(crate) enum Scope {
    Every,
    Node(u64),
}

impl Scope {
    /// Where a walk of the inodes of the scope starts.
    pub(crate) fn first(self) -> InodeKey {
        let node_id = match self {
            Self::Every => 0,
            Self::Node(node_id) => node_id,
        };
        InodeKey {
            node_id,
            inode: InodeAddress(0),
        }
    }

    fn contains(self, key: InodeKey) -> bool {
        match self {
            Self::Every => true,
            Self::Node(node_id) => key.node_id == node_id,
        }
    }
}

/// An inode of the registry.
struct RegisteredInode(NonNull<bindings::inode>);

// SAFETY: the inode is used only under the lock of the registry, while its
// entry shows it live: the eviction of the inode removes the entry before the
// inode is freed.
unsafe impl Send for RegisteredInode {}

struct State {
    inodes: RBTree<InodeKey, RegisteredInode>,
    /// How many inodes a [`Grabbed`] references.
    grabbed: usize,
    closed: bool,
}

#[pin_data]
pub(crate) struct Inodes {
    #[pin]
    state: Mutex<State>,
    #[pin]
    released: CondVar,
}

impl Inodes {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            state <- new_mutex!(State {
                inodes: RBTree::new(),
                grabbed: 0,
                closed: false,
            }, "voidport::inodes"),
            released <- new_condvar!("voidport::inodes_released"),
        })
    }

    /// Records `inode`, the inode of `node_id`, which its eviction forgets
    /// with [`Self::forget`].
    pub(crate) fn admit(&self, node_id: u64, inode: *mut bindings::inode) -> Result {
        let inode = NonNull::new(inode).ok_or(EINVAL)?;
        let key = InodeKey::of(node_id, inode.as_ptr());
        let entry = RBTreeNode::new(key, RegisteredInode(inode), GFP_KERNEL)?;
        let replaced = self.state.lock().inodes.insert(entry);
        drop(replaced);
        Ok(())
    }

    pub(crate) fn forget(&self, node_id: u64, inode: *mut bindings::inode) {
        self.state
            .lock()
            .inodes
            .remove(&InodeKey::of(node_id, inode));
    }

    /// Calls `visit` on every inode of `scope`, under the lock of the
    /// registry, which keeps each inode live for the call.
    pub(crate) fn each(&self, scope: Scope, mut visit: impl FnMut(*mut bindings::inode)) {
        let state = &mut *self.state.lock();
        let mut from = scope.first();
        while let Some(cursor) = state.inodes.cursor_lower_bound(&from) {
            let (&key, inode) = cursor.current();
            if !scope.contains(key) {
                break;
            }
            visit(inode.0.as_ptr());
            let Some(next) = key.successor() else {
                break;
            };
            from = next;
        }
    }

    /// The first inode of `scope` from `from` on that has cached pages, with
    /// a reference. An inode being evicted is skipped, since its eviction
    /// drops its pages. `None` once the mount closed.
    pub(crate) fn grab_from(&self, scope: Scope, mut from: InodeKey) -> Option<Grabbed<'_>> {
        let mut state = self.state.lock();
        if state.closed {
            return None;
        }
        loop {
            let cursor = state.inodes.cursor_lower_bound(&from)?;
            let (&key, inode) = cursor.current();
            if !scope.contains(key) {
                return None;
            }
            let inode = inode.0.as_ptr();
            // SAFETY: the entry shows the inode live, and its mapping lives
            // as long. A page added after this read is added after the fills
            // of the file were stopped, so it shows the file as the server
            // has it.
            let cached =
                unsafe { core::ptr::read_volatile(&raw const (*(*inode).i_mapping).nrpages) };
            if cached != 0 {
                // SAFETY: the entry shows the inode live, and `igrab`
                // references only an inode that is not being freed.
                if let Some(grabbed) = NonNull::new(unsafe { bindings::igrab(inode) }) {
                    state.grabbed += 1;
                    return Some(Grabbed {
                        inodes: self,
                        key,
                        inode: grabbed,
                    });
                }
            }
            from = key.successor()?;
        }
    }

    /// Stops every walk, and waits until no inode is referenced by one, so
    /// that the superblock can evict every inode. A walk can reference an
    /// inode while it waits for a server that stopped answering, so a fatal
    /// signal to a task that can receive one runs `end_server_waits`, which
    /// fails those waits, and the wait goes on until the walks have given
    /// their inodes back.
    pub(crate) fn close(&self, end_server_waits: impl FnOnce()) {
        let mut state = self.state.lock();
        state.closed = true;
        if current_killable().is_some() {
            let _signals = FatalSignalsOnly::enter();
            while state.grabbed != 0 {
                if self.released.wait_interruptible(&mut state) {
                    drop(state);
                    end_server_waits();
                    state = self.state.lock();
                    break;
                }
            }
        }
        while state.grabbed != 0 {
            self.released.wait(&mut state);
        }
    }
}

/// An inode of [`Inodes`] with a reference, which is given back on drop.
pub(crate) struct Grabbed<'a> {
    inodes: &'a Inodes,
    key: InodeKey,
    inode: NonNull<bindings::inode>,
}

impl Grabbed<'_> {
    pub(crate) fn key(&self) -> InodeKey {
        self.key
    }

    pub(crate) fn drop_pages(&self) -> Result {
        // SAFETY: the reference keeps the inode and its mapping live.
        to_result(unsafe { bindings::invalidate_inode_pages2((*self.inode.as_ptr()).i_mapping) })
    }
}

impl Drop for Grabbed<'_> {
    fn drop(&mut self) {
        // SAFETY: gives back the reference `grab_from` took.
        unsafe { bindings::iput(self.inode.as_ptr()) };
        let mut state = self.inodes.state.lock();
        state.grabbed -= 1;
        drop(state);
        self.inodes.released.notify_all();
    }
}
