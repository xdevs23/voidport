// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::atomic::{Acquire, Atomic, Full, Relaxed, Release};
use kernel::sync::barrier::smp_mb;
use kernel::sync::Arc;
use voidport_proto::ops::recall::Grants;

use super::FillGate;
use crate::inodes::{Inodes, Scope};
use crate::node::{Change, VoidportInode};
use crate::vfs::dentry_time;

const NOT_KEPT: u64 = 0;
const INITIAL_SEQ: u64 = 1;
const UNSTAMPED: c_ulong = 0;

#[derive(Clone, Copy)]
pub(crate) struct AttrSnapshot {
    session: u64,
    target: AttrTarget,
}

#[derive(Clone, Copy)]
enum AttrTarget {
    KnownNode(u64),
    Uncached { uncached_recall: u64 },
}

pub(crate) struct Kept {
    gate: Arc<FillGate>,
    session_epoch: Atomic<u64>,
    uncached_node_recall: Atomic<u64>,
    names: Atomic<c_ulong>,
    keeps_by_node_name: bool,
}

impl Kept {
    pub(super) fn new(gate: Arc<FillGate>, keeps_by_node_name: bool) -> Self {
        Self {
            gate,
            session_epoch: Atomic::new(INITIAL_SEQ),
            uncached_node_recall: Atomic::new(INITIAL_SEQ),
            names: Atomic::new(UNSTAMPED + 1),
            keeps_by_node_name,
        }
    }

    pub(crate) fn keeps_attributes(&self, kept: &KeptAttributes) -> bool {
        if !self.gate.window_holds() {
            return false;
        }
        let kept_seq = kept.kept_seq.load(Acquire);
        if kept_seq == NOT_KEPT {
            return false;
        }
        let kept_session = kept.kept_session.load(Relaxed);
        kept_seq == kept.seq.load(Relaxed) && kept_session == self.session_epoch.load(Relaxed)
    }

    pub(crate) fn attr_snapshot_for_node(&self, kept: &KeptAttributes) -> AttrSnapshot {
        AttrSnapshot {
            session: self.session_epoch.load(Acquire),
            target: AttrTarget::KnownNode(kept.seq.load(Acquire)),
        }
    }

    pub(crate) fn attr_snapshot_for_lookup(&self) -> AttrSnapshot {
        AttrSnapshot {
            session: self.session_epoch.load(Acquire),
            target: AttrTarget::Uncached {
                uncached_recall: self.uncached_node_recall.load(Acquire),
            },
        }
    }

    pub(crate) fn keep_attributes(
        &self,
        kept: &KeptAttributes,
        grants: Grants,
        snapshot: AttrSnapshot,
        is_new: bool,
    ) {
        if !grants.contains(Grants::ATTRIBUTES) {
            return;
        }
        let expected_seq = match snapshot.target {
            AttrTarget::KnownNode(node_seq) => node_seq,
            AttrTarget::Uncached { .. } if is_new => INITIAL_SEQ,
            AttrTarget::Uncached { .. } => return,
        };
        if self.session_epoch.load(Relaxed) != snapshot.session
            || kept.seq.load(Relaxed) != expected_seq
        {
            return;
        }
        kept.kept_session.store(snapshot.session, Relaxed);
        kept.kept_seq.store(expected_seq, Release);
        smp_mb(Full);
        let session_ok = self.session_epoch.load(Relaxed) == snapshot.session;
        let seq_ok = kept.seq.load(Relaxed) == expected_seq;
        let uncached_ok = match snapshot.target {
            AttrTarget::KnownNode(_) => true,
            AttrTarget::Uncached { uncached_recall } => {
                self.uncached_node_recall.load(Relaxed) == uncached_recall
            }
        };
        if !(session_ok && seq_ok && uncached_ok) {
            match kept.kept_seq.cmpxchg(expected_seq, NOT_KEPT, Relaxed) {
                Ok(_) | Err(_) => {}
            }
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
                    && self.names_node_at(VoidportInode::from_raw(inode).node().kept_name(), epoch))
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

    pub(super) fn drop_attributes(&self, inodes: &Inodes, scope: Scope) {
        match scope {
            Scope::Every => {
                self.session_epoch.fetch_add(1, Full);
            }
            Scope::Node(_) => {
                inodes.visit_or_empty(
                    scope,
                    |inode| inode.apply_change(Change::Attributes),
                    || {
                        self.uncached_node_recall.fetch_add(1, Full);
                    },
                );
            }
        }
    }

    pub(super) fn expire_names(&self) {
        self.names.fetch_add(1, Full);
    }

    pub(super) fn keeps_by_node_name(&self) -> bool {
        self.keeps_by_node_name
    }

    pub(super) fn session_ended(&self) {
        self.session_epoch.fetch_add(1, Full);
        self.expire_names();
    }
}

pub(crate) struct KeptName(Atomic<c_ulong>);

impl KeptName {
    pub(crate) fn new() -> Self {
        Self(Atomic::new(UNSTAMPED))
    }

    pub(crate) fn clear(&self) {
        self.0.store(UNSTAMPED, Relaxed);
    }

    fn set(&self, stamp: c_ulong) {
        self.0.store(stamp, Relaxed);
    }
}

pub(crate) struct KeptAttributes {
    seq: Atomic<u64>,
    kept_seq: Atomic<u64>,
    kept_session: Atomic<u64>,
}

impl KeptAttributes {
    pub(crate) fn new() -> Self {
        Self {
            seq: Atomic::new(INITIAL_SEQ),
            kept_seq: Atomic::new(NOT_KEPT),
            kept_session: Atomic::new(NOT_KEPT),
        }
    }

    pub(crate) fn invalidate(&self) {
        self.seq.fetch_add(1, Full);
        self.kept_seq.store(NOT_KEPT, Relaxed);
    }
}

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
        unsafe { VoidportInode::from_raw(inode) }
            .node()
            .kept_name()
            .set(stamp);
    }
}

/// # Safety
///
/// As [`stamp_name`].
pub(crate) unsafe fn keep_no_name(dentry: *mut bindings::dentry) {
    // SAFETY: the caller upholds the contract of this function.
    unsafe { dentry_time(dentry) }.store(UNSTAMPED, Relaxed);
}
