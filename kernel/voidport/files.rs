// SPDX-License-Identifier: GPL-2.0

//! The regular file inodes of a mount by node, so that the pages of a file,
//! or of every file, can be dropped outside a call of the VFS on the file.

use core::ptr::NonNull;

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::{new_condvar, new_mutex, CondVar, Mutex};

/// A file is keyed by its node and the address of its inode, since a node can
/// have a second inode while the first one is evicted.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FileKey {
    node_id: u64,
    inode: InodeAddress,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct InodeAddress(usize);

impl FileKey {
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

/// Which files a walk of the registry visits.
#[derive(Clone, Copy)]
pub(crate) enum Scope {
    Every,
    Node(u64),
}

impl Scope {
    /// Where a walk of the files of the scope starts.
    pub(crate) fn first(self) -> FileKey {
        let node_id = match self {
            Self::Every => 0,
            Self::Node(node_id) => node_id,
        };
        FileKey {
            node_id,
            inode: InodeAddress(0),
        }
    }

    fn contains(self, key: FileKey) -> bool {
        match self {
            Self::Every => true,
            Self::Node(node_id) => key.node_id == node_id,
        }
    }
}

/// An inode of the registry.
struct RegularInode(NonNull<bindings::inode>);

// SAFETY: the inode is used only under the lock of the registry, while its
// entry shows it live: the eviction of the inode removes the entry before the
// inode is freed.
unsafe impl Send for RegularInode {}

struct State {
    inodes: RBTree<FileKey, RegularInode>,
    /// How many inodes a [`Grabbed`] references.
    grabbed: usize,
    closed: bool,
}

#[pin_data]
pub(crate) struct Files {
    #[pin]
    state: Mutex<State>,
    #[pin]
    released: CondVar,
}

impl Files {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            state <- new_mutex!(State {
                inodes: RBTree::new(),
                grabbed: 0,
                closed: false,
            }, "voidport::files"),
            released <- new_condvar!("voidport::files_released"),
        })
    }

    /// Records `inode`, the regular file inode of `node_id`, which its
    /// eviction forgets with [`Self::forget`].
    pub(crate) fn admit(&self, node_id: u64, inode: *mut bindings::inode) -> Result {
        let inode = NonNull::new(inode).ok_or(EINVAL)?;
        let key = FileKey::of(node_id, inode.as_ptr());
        let entry = RBTreeNode::new(key, RegularInode(inode), GFP_KERNEL)?;
        let replaced = self.state.lock().inodes.insert(entry);
        drop(replaced);
        Ok(())
    }

    pub(crate) fn forget(&self, node_id: u64, inode: *mut bindings::inode) {
        self.state
            .lock()
            .inodes
            .remove(&FileKey::of(node_id, inode));
    }

    /// Calls `visit` on every inode of `scope`, under the lock of the
    /// registry, which keeps each inode live for the call.
    pub(crate) fn each(&self, scope: Scope, mut visit: impl FnMut(*mut bindings::inode)) {
        let state = self.state.lock();
        for (key, inode) in state.inodes.iter() {
            if scope.contains(*key) {
                visit(inode.0.as_ptr());
            }
        }
    }

    /// The first inode of `scope` from `from` on that has cached pages, with
    /// a reference. An inode being evicted is skipped, since its eviction
    /// drops its pages. `None` once the mount closed.
    pub(crate) fn grab_from(&self, scope: Scope, mut from: FileKey) -> Option<Grabbed<'_>> {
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
                        files: self,
                        key,
                        inode: grabbed,
                    });
                }
            }
            from = key.successor()?;
        }
    }

    /// Stops every walk, and waits until no inode is referenced by one, so
    /// that the superblock can evict every inode.
    pub(crate) fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        while state.grabbed != 0 {
            self.released.wait(&mut state);
        }
    }
}

/// An inode of [`Files`] with a reference, which is given back on drop.
pub(crate) struct Grabbed<'a> {
    files: &'a Files,
    key: FileKey,
    inode: NonNull<bindings::inode>,
}

impl Grabbed<'_> {
    pub(crate) fn key(&self) -> FileKey {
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
        let mut state = self.files.state.lock();
        state.grabbed -= 1;
        drop(state);
        self.files.released.notify_all();
    }
}
