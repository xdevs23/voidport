// SPDX-License-Identifier: GPL-2.0

//! The attributes of an inode from a getattr reply, and a name from a lookup
//! reply, are cached only where the server granted them, within the window of
//! the leases, and a recall drops them before it is replied to. Nothing waits
//! for that reply, since the server grants nothing while it recalls. A reply
//! to a request sent before a drop caches nothing: the request reads an epoch
//! of [`Kept`] before it is sent, and the drop raises it. A recall of names
//! makes every name of the mount stale, as the FUSE client does, since a name
//! is granted under the delegations of both its directory and its entry, and
//! the recall covers only one of them.

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::atomic::{Acquire, Atomic, Full, Relaxed, Release};
use kernel::sync::barrier::smp_mb;
use kernel::sync::Arc;
use voidport_proto::ops::recall::Grants;

use super::FillGate;
use crate::inodes::{Inodes, Scope};
use crate::vfs::dentry_time;

/// The epochs that stop a reply crossing a drop from being cached.
pub(crate) struct Kept {
    gate: Arc<FillGate>,
    /// Raised before a recall or a lapse drops kept attributes, and at the
    /// end of a session.
    attributes: Atomic<u64>,
    /// The epoch of the attributes from which they are kept: what a getattr
    /// sent before the end of the last session read is not.
    attributes_since: Atomic<u64>,
    /// A name is kept while its dentry is stamped with this epoch, which a
    /// recall of names, a lapse and the end of a session raise.
    names: Atomic<c_ulong>,
    /// Whether the mount keeps what it read of a node under the grant of the
    /// name of the node, where every recall raises [`Self::names`].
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

    /// The window is read first: an epoch read before it could predate a
    /// lapse and the window of a later session.
    pub(crate) fn keeps_attributes(&self, kept: &KeptAttributes) -> bool {
        self.gate.window_holds() && {
            let stamp = kept.0.load(Relaxed);
            stamp != NOT_KEPT && stamp >= self.attributes_since.load(Relaxed)
        }
    }

    /// The epoch a getattr reads before it is sent, for
    /// [`Self::keep_attributes`].
    pub(crate) fn attributes_epoch(&self) -> u64 {
        self.attributes.load(Acquire)
    }

    /// Keeps the attributes of a reply that grants `grants` to a getattr sent
    /// at `epoch`, unless a drop came since.
    pub(crate) fn keep_attributes(&self, kept: &KeptAttributes, grants: Grants, epoch: u64) {
        if !grants.contains(Grants::ATTRIBUTES) {
            return;
        }
        kept.0.store(epoch, Relaxed);
        // Orders the stamp before the read of the epoch, as a drop raises the
        // epoch before it clears the stamps.
        smp_mb(Full);
        if self.attributes.load(Relaxed) != epoch {
            let _replaced = kept.0.cmpxchg(epoch, NOT_KEPT, Relaxed);
        }
    }

    /// Does not sleep, so the lock-free walk phase can call it.
    ///
    /// # Safety
    ///
    /// `dentry` is a live dentry of the mount.
    pub(crate) unsafe fn keeps_name(&self, dentry: *mut bindings::dentry) -> bool {
        // SAFETY: the caller promises a live dentry.
        self.epoch_holds(unsafe { dentry_time(dentry) }.load(Relaxed))
    }

    /// Whether what a request read at the names epoch `epoch`
    /// ([`Self::names_epoch`]) still holds: no recall of names, no lapse and
    /// no end of a session came since. The window is read first, as in
    /// [`Self::keeps_attributes`].
    pub(crate) fn epoch_holds(&self, epoch: c_ulong) -> bool {
        self.gate.window_holds() && epoch == self.names.load(Relaxed)
    }

    /// Whether the reply that granted the name of the node `named` came at
    /// the names epoch `epoch`, which still holds. The delegation of the node
    /// was held from that reply on, so what a request sent at `epoch` read of
    /// the node is true until the epoch changes.
    ///
    /// Every recall raises the epoch on a mount that keeps by this
    /// ([`Self::keeps_by_node_name`]). A recall that cleared only the stamp of
    /// the node would let a later lookup stamp it again with the same epoch,
    /// and what a request read before the recall would hold again.
    pub(crate) fn names_node_at(&self, named: &KeptName, epoch: c_ulong) -> bool {
        named.0.load(Relaxed) == epoch && self.epoch_holds(epoch)
    }

    /// The epoch a lookup reads before it is sent, for [`stamp_name`].
    pub(crate) fn names_epoch(&self) -> c_ulong {
        self.names.load(Acquire)
    }

    pub(super) fn drop_attributes(&self, inodes: &Inodes, scope: Scope) {
        // Raised before the stamps are cleared, as a keep stamps before it
        // reads the epoch.
        self.attributes.fetch_add(1, Full);
        inodes.each(scope, |inode| {
            // SAFETY: `each` passes live inodes of the registry.
            unsafe { crate::node::kept_attributes(inode) }
                .0
                .store(NOT_KEPT, Relaxed)
        });
    }

    pub(super) fn expire_names(&self) {
        self.names.fetch_add(1, Full);
    }

    /// Whether every recall, whatever it covers, raises the names epoch, so
    /// that it drops what the mount keeps under the grant of the name of a
    /// node ([`Self::names_node_at`]).
    pub(super) fn keeps_by_node_name(&self) -> bool {
        self.keeps_by_node_name
    }

    /// What a session granted holds only while it serves: once it ends,
    /// neither the attributes nor the names it granted are kept. The window
    /// of a session ended without one stays open
    /// ([`voidport_session::window::Validity::session_ended`]), so the
    /// epochs are what ends them.
    pub(super) fn session_ended(&self) {
        let ended = self.attributes.fetch_add(1, Full) + 1;
        self.attributes_since.store(ended, Release);
        self.expire_names();
    }
}

/// The names epoch at which a reply last granted the name of a node, or
/// [`UNSTAMPED`].
pub(crate) struct KeptName(Atomic<c_ulong>);

impl KeptName {
    pub(crate) fn new() -> Self {
        Self(Atomic::new(UNSTAMPED))
    }
}

/// The epoch of the attributes read before the getattr that granted them, or
/// [`NOT_KEPT`].
pub(crate) struct KeptAttributes(Atomic<u64>);

impl KeptAttributes {
    pub(crate) fn new() -> Self {
        Self(Atomic::new(NOT_KEPT))
    }
}

// The epochs start above these stamps and only grow.
const NOT_KEPT: u64 = 0;
const UNSTAMPED: c_ulong = 0;

/// Stamps `dentry`, and the node of a positive one, with `epoch`, read before
/// the lookup whose reply grants `grants` was sent, where the reply grants the
/// name, and as caching no name otherwise.
///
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
