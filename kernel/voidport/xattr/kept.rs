// SPDX-License-Identifier: GPL-2.0

//! An immutable mount keeps the extended attributes of an inode: the list of
//! their names once the session listed them, and the value of a listed name
//! once the session read it. A name the list does not have is absent, which
//! takes neither a request nor memory, so what is kept of an inode is at most
//! what the host has of it. overlayfs reads the attributes of a lower layer at
//! every lookup, and asks for names that are absent from most files.
//!
//! What is kept holds while the name of the node granted at the names epoch it
//! was read at does ([`Kept::names_node_at`]): the delegation of the node was
//! held from that grant on, a change of the host to the attributes recalls it,
//! and every recall on the mount raises the names epoch. The memory is taken outside the lock, charged to the memory group of
//! the task that read the attributes.

use kernel::prelude::*;
use kernel::sync::{new_mutex, Mutex};

use crate::grants::kept::{Kept, KeptName};

/// The attributes kept of one node.
#[pin_data]
pub(crate) struct KeptXattrs {
    #[pin]
    listed: Mutex<Option<KBox<Listed>>>,
}

/// The names of the attributes of a node, listed at the names epoch `epoch`.
pub(crate) struct Listed {
    epoch: c_ulong,
    /// Each name followed by a NUL, as `listxattr(2)` returns them.
    names: KVVec<u8>,
    /// The value of each name of `names`, in the same order, once read.
    values: KVec<Option<KVVec<u8>>>,
}

impl Listed {
    /// The names `names`, each followed by a NUL, listed at the names epoch
    /// `epoch`.
    pub(crate) fn new(epoch: c_ulong, names: &[u8]) -> Result<KBox<Self>> {
        let count = names.iter().filter(|&&byte| byte == 0).count();
        let mut values = KVec::with_capacity(count, GFP_KERNEL_ACCOUNT)?;
        for _ in 0..count {
            values.push(None, GFP_KERNEL_ACCOUNT)?;
        }
        Ok(KBox::new(
            Self {
                epoch,
                names: accounted(names)?,
                values,
            },
            GFP_KERNEL_ACCOUNT,
        )?)
    }

    fn position(&self, name: &[u8]) -> Option<usize> {
        self.names
            .split(|&byte| byte == 0)
            .take(self.values.len())
            .position(|listed| listed == name)
    }
}

/// A copy of `bytes` charged to the memory group of the current task.
pub(crate) fn accounted(bytes: &[u8]) -> Result<KVVec<u8>> {
    let mut copy = KVVec::with_capacity(bytes.len(), GFP_KERNEL_ACCOUNT)?;
    copy.extend_from_slice(bytes, GFP_KERNEL_ACCOUNT)?;
    Ok(copy)
}

/// What the mount keeps of one attribute.
pub(crate) enum Found<R> {
    /// The value, answered by the closure.
    Value(R),
    /// The list does not name it.
    Absent,
    /// The list names it at the names epoch `epoch`, and its value is not
    /// read yet.
    Unread { epoch: c_ulong },
    /// No list holds.
    Unlisted,
}

impl KeptXattrs {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            listed <- new_mutex!(None, "voidport::kept_xattrs"),
        })
    }

    /// Runs `names` on the kept list, each name followed by a NUL, where one
    /// holds.
    pub(crate) fn with_names<R>(
        &self,
        kept: &Kept,
        named: &KeptName,
        names: impl FnOnce(&[u8]) -> R,
    ) -> Option<R> {
        let listed = self.listed.lock();
        let listed = listed
            .as_deref()
            .filter(|listed| kept.names_node_at(named, listed.epoch))?;
        Some(names(&listed.names))
    }

    /// What is kept of the attribute `name`, its value answered by `value`.
    pub(crate) fn find<R>(
        &self,
        kept: &Kept,
        named: &KeptName,
        name: &[u8],
        value: impl FnOnce(&[u8]) -> R,
    ) -> Found<R> {
        let listed = self.listed.lock();
        let Some(listed) = listed
            .as_deref()
            .filter(|listed| kept.names_node_at(named, listed.epoch))
        else {
            return Found::Unlisted;
        };
        let Some(position) = listed.position(name) else {
            return Found::Absent;
        };
        match listed.values.get(position) {
            Some(Some(kept_value)) => Found::Value(value(kept_value)),
            _ => Found::Unread {
                epoch: listed.epoch,
            },
        }
    }

    /// Keeps `listed`, unless the names it was listed at no longer hold.
    pub(crate) fn keep_list(&self, kept: &Kept, named: &KeptName, listed: KBox<Listed>) {
        if !kept.names_node_at(named, listed.epoch) {
            return;
        }
        let replaced = self.listed.lock().replace(listed);
        drop(replaced);
    }

    /// Keeps `value` as the value of the listed attribute `name`, read at the
    /// names epoch `epoch`, where the list of that epoch is still kept.
    pub(crate) fn keep_value(
        &self,
        kept: &Kept,
        named: &KeptName,
        epoch: c_ulong,
        name: &[u8],
        value: KVVec<u8>,
    ) {
        let mut listed = self.listed.lock();
        let Some(listed) = listed
            .as_deref_mut()
            .filter(|listed| listed.epoch == epoch && kept.names_node_at(named, epoch))
        else {
            return;
        };
        if let Some(slot) = listed
            .position(name)
            .and_then(|position| listed.values.get_mut(position))
        {
            *slot = Some(value);
        }
    }
}
