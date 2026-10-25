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
use kernel::sync::atomic::{Acquire, Atomic, Full, Relaxed};
use kernel::sync::Arc;
use voidport_proto::ops::recall::Grants;

use super::FillGate;
use crate::inodes::{Inodes, Scope};
use crate::vfs::dentry_time;

/// The epochs that stop a reply crossing a drop from being cached.
pub(crate) struct Kept {
    gate: Arc<FillGate>,
    /// Raised before a recall or a lapse drops kept attributes.
    attributes: Atomic<u64>,
    /// A name is kept while its dentry is stamped with this epoch, which a
    /// recall of names and a lapse raise.
    names: Atomic<c_ulong>,
}

impl Kept {
    pub(super) fn new(gate: Arc<FillGate>) -> Self {
        Self {
            gate,
            attributes: Atomic::new(NOT_KEPT + 1),
            names: Atomic::new(UNSTAMPED + 1),
        }
    }

    pub(crate) fn keeps_attributes(&self, kept: &KeptAttributes) -> bool {
        kept.0.load(Relaxed) != NOT_KEPT && self.gate.window_holds()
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
        crate::compat::smp_full_barrier();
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
        let stamp = unsafe { dentry_time(dentry) }.load(Relaxed);
        stamp == self.names.load(Relaxed) && self.gate.window_holds()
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

/// Stamps `dentry` with `epoch`, read before the lookup whose reply grants
/// `grants` was sent, where the reply grants the name, and as caching no name
/// otherwise.
///
/// # Safety
///
/// `dentry` is a live dentry of a voidport mount.
pub(crate) unsafe fn stamp_name(dentry: *mut bindings::dentry, grants: Grants, epoch: c_ulong) {
    let stamp = if grants.contains(Grants::NAMES) {
        epoch
    } else {
        UNSTAMPED
    };
    // SAFETY: the caller promises a live dentry.
    unsafe { dentry_time(dentry) }.store(stamp, Relaxed);
}

/// # Safety
///
/// As [`stamp_name`].
pub(crate) unsafe fn keep_no_name(dentry: *mut bindings::dentry) {
    // SAFETY: the caller upholds the contract of this function.
    unsafe { dentry_time(dentry) }.store(UNSTAMPED, Relaxed);
}
