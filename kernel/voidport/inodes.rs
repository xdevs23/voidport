// SPDX-License-Identifier: GPL-2.0

use core::ptr::NonNull;

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::{new_mutex, Mutex};
use voidport_transport::task::current_killable;

use crate::killable_condvar::KillableCondVar;
use crate::node::VoidportInode;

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

#[derive(Clone, Copy)]
pub(crate) enum Scope {
    Every,
    Node(u64),
}

impl Scope {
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

struct RegisteredInode(NonNull<bindings::inode>);

// SAFETY: the inode is used only under the lock of the registry, while its
// entry shows it live: the eviction of the inode removes the entry before the
// inode is freed.
unsafe impl Send for RegisteredInode {}

struct State {
    inodes: RBTree<InodeKey, RegisteredInode>,
    grabbed: usize,
    closed: bool,
}

#[pin_data]
pub(crate) struct Inodes {
    #[pin]
    state: Mutex<State>,
    #[pin]
    released: KillableCondVar,
}

impl Inodes {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            state <- new_mutex!(State {
                inodes: RBTree::new(),
                grabbed: 0,
                closed: false,
            }, "voidport::inodes"),
            released <- KillableCondVar::new(
                kernel::optional_name!("voidport::inodes_released"),
                kernel::static_lock_class!(),
            ),
        })
    }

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

    pub(crate) fn each(&self, scope: Scope, visit: impl FnMut(VoidportInode<'_>)) {
        self.visit_or_empty(scope, visit, || {});
    }

    pub(crate) fn visit_or_empty(
        &self,
        scope: Scope,
        mut visit: impl FnMut(VoidportInode<'_>),
        on_empty: impl FnOnce(),
    ) {
        let mut from = scope.first();
        let mut on_empty = Some(on_empty);
        let mut visited = false;
        while let Some(grabbed) = self.grab_matching(
            scope,
            from,
            |_| true,
            || {
                if !visited {
                    if let Some(run) = on_empty.take() {
                        run();
                    }
                }
            },
        ) {
            visited = true;
            // SAFETY: `admit` only registers initialised voidport inodes of
            // this mount, and `grabbed` holds a reference for this call.
            visit(unsafe { VoidportInode::from_raw(grabbed.inode.as_ptr()) });
            let key = grabbed.key;
            drop(grabbed);
            let Some(next) = key.successor() else {
                break;
            };
            from = next;
        }
    }

    pub(crate) fn grab_from(&self, scope: Scope, from: InodeKey) -> Option<Grabbed<'_>> {
        self.grab_matching(
            scope,
            from,
            |inode| {
                // SAFETY: the entry shows the inode live, and its mapping lives
                // as long. A page added after this read is added after the fills
                // of the file were stopped, so it shows the file as the server
                // has it.
                unsafe { core::ptr::read_volatile(&raw const (*(*inode).i_mapping).nrpages) != 0 }
            },
            || {},
        )
    }

    fn grab_matching(
        &self,
        scope: Scope,
        mut from: InodeKey,
        mut matches: impl FnMut(*mut bindings::inode) -> bool,
        on_none: impl FnOnce(),
    ) -> Option<Grabbed<'_>> {
        let mut state = self.state.lock();
        if state.closed {
            on_none();
            return None;
        }
        loop {
            let Some(cursor) = state.inodes.cursor_lower_bound(&from) else {
                on_none();
                return None;
            };
            let (&key, inode) = cursor.current();
            if !scope.contains(key) {
                on_none();
                return None;
            }
            let inode = inode.0.as_ptr();
            if matches(inode) {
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
            let Some(next) = key.successor() else {
                on_none();
                return None;
            };
            from = next;
        }
    }

    pub(crate) fn close(&self, end_server_waits: impl FnOnce()) {
        let mut state = self.state.lock();
        state.closed = true;
        if current_killable().is_some() {
            while state.grabbed != 0 {
                match self.released.wait_killable(state) {
                    Ok(guard) => state = guard,
                    Err(_) => {
                        end_server_waits();
                        state = self.state.lock();
                        break;
                    }
                }
            }
        }
        while state.grabbed != 0 {
            state = self.released.wait(state);
        }
    }
}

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
