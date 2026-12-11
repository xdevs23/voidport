// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::atomic::{Acquire, Atomic, Full, Relaxed, Release};
use kernel::sync::barrier::smp_mb;
use kernel::sync::Arc;
use voidport_proto::ops::recall::Grants;

use super::FillGate;
use crate::inodes::{Inodes, Scope};
use crate::vfs::dentry_time;

pub(crate) struct Kept {
    gate: Arc<FillGate>,
    attributes: Atomic<u64>,
    attributes_since: Atomic<u64>,
    names: Atomic<c_ulong>,
    keeps_by_node_name: bool,
}

impl Kept {
    pub(super) fn new(gate: Arc<FillGate>, keeps_by_node_name: bool) -> Self {
        Self {
            gate,
            attributes: Atomic::new(NOT_KEPT + 1),
            attributes_since: Atomic::new(NOT_KEPT + 1),
            names: Atomic::new(UNSTAMPED + 1),
            keeps_by_node_name,
        }
    }

    pub(crate) fn keeps_attributes(&self, kept: &KeptAttributes) -> bool {
        self.gate.window_holds() && {
            let stamp = kept.0.load(Relaxed);
            stamp != NOT_KEPT && stamp >= self.attributes_since.load(Relaxed)
        }
    }

    pub(crate) fn attributes_epoch(&self) -> u64 {
        self.attributes.load(Acquire)
    }

    pub(crate) fn keep_attributes(&self, kept: &KeptAttributes, grants: Grants, epoch: u64) {
        if !grants.contains(Grants::ATTRIBUTES) {
            return;
        }
        kept.0.store(epoch, Relaxed);
        smp_mb(Full);
        if self.attributes.load(Relaxed) != epoch {
            let _replaced = kept.0.cmpxchg(epoch, NOT_KEPT, Relaxed);
        }
    }

    /// # Safety
    ///
    /// `dentry` is a live dentry of the mount.
    pub(crate) unsafe fn keeps_name(&self, dentry: *mut bindings::dentry) -> bool {
        // SAFETY: the caller promises a live dentry; `read_volatile` matches
        // `READ_ONCE` during RCU walk, and `free_inode` frees `i_private` after RCU.
        unsafe {
            let epoch = dentry_time(dentry).load(Relaxed);
            if !self.epoch_holds(epoch) {
                return false;
            }
            let inode = core::ptr::read_volatile(&raw const (*dentry).d_inode);
            inode.is_null()
                || (!core::ptr::read_volatile(&raw const (*inode).i_private).is_null()
                    && self.names_node_at(crate::node::kept_name(inode), epoch))
        }
    }

    pub(crate) fn epoch_holds(&self, epoch: c_ulong) -> bool {
        self.gate.window_holds() && epoch == self.names.load(Relaxed)
    }

    pub(crate) fn names_node_at(&self, named: &KeptName, epoch: c_ulong) -> bool {
        named.0.load(Relaxed) == epoch && self.epoch_holds(epoch)
    }

    pub(crate) fn names_epoch(&self) -> c_ulong {
        self.names.load(Acquire)
    }

    pub(crate) fn drop_inode_attributes(&self, kept: &KeptAttributes) {
        self.attributes.fetch_add(1, Full);
        kept.clear();
    }

    pub(super) fn drop_attributes(&self, inodes: &Inodes, scope: Scope) {
        self.attributes.fetch_add(1, Full);
        inodes.each(scope, |inode| {
            // SAFETY: `each` passes live inodes of the registry.
            unsafe { crate::node::kept_attributes(inode) }.clear()
        });
    }

    pub(super) fn expire_names(&self) {
        self.names.fetch_add(1, Full);
    }

    pub(super) fn keeps_by_node_name(&self) -> bool {
        self.keeps_by_node_name
    }

    pub(super) fn session_ended(&self) {
        let ended = self.attributes.fetch_add(1, Full) + 1;
        self.attributes_since.store(ended, Release);
        self.expire_names();
    }
}

pub(crate) struct KeptName(Atomic<c_ulong>);

impl KeptName {
    pub(crate) fn new() -> Self {
        Self(Atomic::new(UNSTAMPED))
    }
}

pub(crate) struct KeptAttributes(Atomic<u64>);

impl KeptAttributes {
    pub(crate) fn new() -> Self {
        Self(Atomic::new(NOT_KEPT))
    }

    pub(crate) fn clear(&self) {
        self.0.store(NOT_KEPT, Relaxed);
    }
}

const NOT_KEPT: u64 = 0;
const UNSTAMPED: c_ulong = 0;

/// # Safety
///
/// `dentry` is a live dentry of a voidport mount, whose inode, where it has
/// one, is initialised.
pub(crate) unsafe fn stamp_name(dentry: *mut bindings::dentry, grants: Grants, epoch: c_ulong) {
    let stamp = if grants.contains(Grants::NAMES) {
        epoch
    } else {
        UNSTAMPED
    };
    // SAFETY: the caller promises a live dentry.
    let (time, inode) = unsafe { (dentry_time(dentry), (*dentry).d_inode) };
    time.store(stamp, Relaxed);
    if !inode.is_null() {
        // SAFETY: the caller promises that the inode of the dentry is
        // initialised, and the dentry keeps it live.
        unsafe { crate::node::kept_name(inode) }
            .0
            .store(stamp, Relaxed);
    }
}

/// # Safety
///
/// As [`stamp_name`].
pub(crate) unsafe fn keep_no_name(dentry: *mut bindings::dentry) {
    // SAFETY: the caller upholds the contract of this function.
    unsafe { dentry_time(dentry) }.store(UNSTAMPED, Relaxed);
}

/// # Safety
///
/// `inode` is a live, initialised voidport inode.
pub(crate) unsafe fn keep_no_node_name(inode: *mut bindings::inode) {
    // SAFETY: the caller upholds the contract of this function.
    unsafe { crate::node::kept_name(inode) }
        .0
        .store(UNSTAMPED, Relaxed);
}
