// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::atomic::Relaxed;
use voidport_proto::ops::recall::Grants;
use voidport_transport::wire::Caller;

use super::{Node, VoidportInode, ROOT_NODE_ID};
use crate::attr::ValidatedAttr;
use crate::grants::kept::AttrSnapshot;
use crate::inode::Inode;
use crate::inode_kind::SupportedKind;
use crate::{aops, file_ops, inode_ops};

pub(crate) struct NewInode {
    raw: *mut bindings::inode,
}

impl NewInode {
    /// # Safety
    ///
    /// `raw` must be a freshly allocated `I_NEW` voidport inode returned by
    /// `iget5_locked` whose `i_private` was installed by `set`.
    unsafe fn from_raw(raw: *mut bindings::inode) -> Self {
        Self { raw }
    }

    fn as_inode(&self) -> VoidportInode<'_> {
        // SAFETY: `self` exclusively owns this `I_NEW` inode whose `i_private`
        // was installed by `set` and whose superblock is live.
        unsafe { VoidportInode::from_raw(self.raw) }
    }

    fn init(
        &mut self,
        attr: &ValidatedAttr,
        sent_at: u64,
        attr_grant: Option<(Grants, AttrSnapshot)>,
    ) -> Result {
        let inode = self.as_inode();
        let raw = inode.raw();
        let shown = inode.show_attr(attr, sent_at)?;
        // SAFETY: `self` exclusively holds this `I_NEW` inode until `unlock`.
        unsafe {
            (*raw).i_flags |= bindings::S_NOATIME | bindings::S_NOCMTIME;
            inode.vfs().uncache_acls();
            wire_type(raw, attr.kind);
        }
        inode.mount().inodes().admit(inode.id(), raw)?;
        inode.keep_attr(shown, attr_grant, true);
        inode.node().admit();
        Ok(())
    }

    fn unlock(self) -> *mut bindings::inode {
        let raw = self.raw;
        core::mem::forget(self);
        // SAFETY: `self` exclusively owns this `I_NEW` inode, now fully set up.
        unsafe { bindings::unlock_new_inode(raw) };
        raw
    }
}

impl Drop for NewInode {
    fn drop(&mut self) {
        // SAFETY: undoes the get and marks the inode bad, the standard failure
        // for a fresh inode that could not be initialised. Its lookup count is
        // still zero: the reply's admission stays with the caller to give back.
        unsafe { bindings::iget_failed(self.raw) };
    }
}

struct Key {
    node_id: u64,
    generation: u64,
    storage: Option<Pin<KBox<Node>>>,
}

unsafe extern "C" fn test(inode: *mut bindings::inode, data: *mut c_void) -> c_int {
    // SAFETY: the key outlives `iget5_locked`; `set` publishes private state
    // before the inode is hashed, and `free` frees it only after hash removal.
    unsafe {
        let key = &*data.cast::<Key>();
        c_int::from(VoidportInode::from_raw(inode).matches_entry(key.node_id, key.generation))
    }
}

unsafe extern "C" fn set(inode: *mut bindings::inode, data: *mut c_void) -> c_int {
    // SAFETY: `iget5_locked` supplies its exclusive fresh inode and our live key.
    unsafe {
        let key = &mut *data.cast::<Key>();
        let Some(storage) = key.storage.take() else {
            return EIO.to_errno();
        };
        (*inode).i_private = KBox::into_raw(Pin::into_inner_unchecked(storage)).cast::<c_void>();
    }
    0
}

/// # Safety
///
/// `sb` must be a live voidport superblock.
pub(crate) unsafe fn iget(
    sb: *mut bindings::super_block,
    node_id: u64,
    generation: u64,
    session_generation: u64,
    attr: &ValidatedAttr,
    sent_at: u64,
    attr_grant: Option<(Grants, AttrSnapshot)>,
) -> Result<*mut bindings::inode> {
    let _scope = voidport_transport::task::NoFsScope::enter();
    let mut key = Key {
        node_id,
        generation,
        storage: Some(KBox::pin_init(
            Node::new(node_id, generation, session_generation, attr.kind),
            GFP_KERNEL,
        )?),
    };
    let hash = node_id ^ generation.rotate_left(32);
    // SAFETY: `sb` is a live superblock; the callbacks publish and compare the
    // complete identity, and the key outlives the call.
    let raw = unsafe {
        bindings::iget5_locked(
            sb,
            hash,
            Some(test),
            Some(set),
            core::ptr::from_mut(&mut key).cast::<c_void>(),
        )
    };
    if raw.is_null() {
        return Err(ENOMEM);
    }
    // SAFETY: `iget5_locked` returned a valid, referenced inode.
    if unsafe { Inode::from_raw(raw) }.is_new() {
        // SAFETY: `raw` is the fresh `I_NEW` inode whose `i_private` `set` installed.
        let mut new_inode = unsafe { NewInode::from_raw(raw) };
        new_inode.init(attr, sent_at, attr_grant)?;
        return Ok(new_inode.unlock());
    }
    // SAFETY: `iget5_locked` waited for initialisation, which may have failed.
    if unsafe { bindings::is_bad_inode(raw) || (*raw).i_private.is_null() } {
        // SAFETY: return the reference `iget5_locked` supplied; no admission moved.
        unsafe { bindings::iput(raw) };
        return Err(EIO);
    }
    // SAFETY: `raw` is a live, initialised, referenced voidport inode.
    let inode = unsafe { VoidportInode::from_raw(raw) };
    let shown = match inode.show_attr(attr, sent_at) {
        Ok(shown) => shown,
        Err(error) => {
            // SAFETY: return the reference `iget5_locked` supplied.
            unsafe { bindings::iput(raw) };
            return Err(error);
        }
    };
    inode.keep_attr(shown, attr_grant, false);
    inode.node().admit();
    Ok(raw)
}

/// # Safety
///
/// `inode` must be a fresh inode this task exclusively holds, with its mode
/// and device number set.
unsafe fn wire_type(inode: *mut bindings::inode, kind: SupportedKind) {
    // SAFETY: the caller holds the fresh inode exclusively; the operation
    // tables are `'static`.
    unsafe {
        match kind {
            SupportedKind::Directory => {
                (*inode).i_op = inode_ops::DIR_INODE_OPS.get();
                (*inode).__bindgen_anon_3.i_fop = file_ops::DIR_FILE_OPS.get();
            }
            SupportedKind::Symlink => {
                (*inode).i_op = inode_ops::SYMLINK_INODE_OPS.get();
            }
            SupportedKind::Regular => {
                (*inode).i_op = inode_ops::FILE_INODE_OPS.get();
                (*inode).__bindgen_anon_3.i_fop = file_ops::FILE_FILE_OPS.get();
                (*(*inode).i_mapping).a_ops = aops::DATA_AOPS.get();
            }
            SupportedKind::Fifo
            | SupportedKind::Socket
            | SupportedKind::CharDevice
            | SupportedKind::BlockDevice => {
                (*inode).i_op = inode_ops::SPECIAL_INODE_OPS.get();
                bindings::init_special_inode(inode, (*inode).i_mode, (*inode).i_rdev);
            }
        }
    }
}

/// # Safety
///
/// `inode` must be a voidport inode being evicted, past any final page
/// truncation.
pub(crate) unsafe fn evict(inode: *mut bindings::inode) {
    // SAFETY: the evict path passes a live inode this filesystem owns.
    unsafe {
        crate::dax::evicting(inode);
        bindings::truncate_inode_pages_final((*inode).i_mapping);
        bindings::clear_inode(inode);
        if (*inode).i_private.is_null() {
            return;
        }
        let inode = VoidportInode::from_raw(inode);
        let node = inode.node();
        let mount = inode.mount();
        mount.inodes().forget(node.node_id, inode.raw());
        node.writers.clear();
        node.xattrs.clear();
        node.flushes.clear();
        let outstanding = node.lookup.load(Relaxed);
        if outstanding > 0 && node.node_id != ROOT_NODE_ID {
            mount
                .session()
                .forget(Caller::current(), node.node_id, outstanding);
        }
    }
}

/// # Safety
///
/// `inode` must be an unhashed inode whose RCU grace period has elapsed.
pub(crate) unsafe extern "C" fn free(inode: *mut bindings::inode) {
    // SAFETY: the VFS invokes `free_inode` after an RCU grace period, so no
    // lock-free RCU reader still accesses `i_private`. Allocation failures can
    // reach this callback without private data.
    unsafe {
        let private = (*inode).i_private;
        if !private.is_null() {
            (*inode).i_private = core::ptr::null_mut();
            drop(KBox::from_raw(private.cast::<Node>()));
        }
        bindings::free_inode_nonrcu(inode);
    }
}
