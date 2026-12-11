// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::{new_mutex, Mutex};

use crate::grants::kept::{Kept, KeptName};

#[pin_data]
pub(crate) struct KeptXattrs {
    #[pin]
    listed: Mutex<Option<KBox<Listed>>>,
}

pub(crate) struct Listed {
    epoch: c_ulong,
    names: KVVec<u8>,
    values: KVec<Option<KVVec<u8>>>,
}

impl Listed {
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

pub(crate) fn accounted(bytes: &[u8]) -> Result<KVVec<u8>> {
    let mut copy = KVVec::with_capacity(bytes.len(), GFP_KERNEL_ACCOUNT)?;
    copy.extend_from_slice(bytes, GFP_KERNEL_ACCOUNT)?;
    Ok(copy)
}

pub(crate) enum Found<R> {
    Value(R),
    Absent,
    Unread { epoch: c_ulong },
    Unlisted,
}

impl KeptXattrs {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            listed <- new_mutex!(None, "voidport::kept_xattrs"),
        })
    }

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

    pub(crate) fn clear(&self) {
        let dropped = self.listed.lock().take();
        drop(dropped);
    }

    pub(crate) fn keep_list(&self, kept: &Kept, named: &KeptName, listed: KBox<Listed>) {
        if !kept.names_node_at(named, listed.epoch) {
            return;
        }
        let replaced = self.listed.lock().replace(listed);
        drop(replaced);
    }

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
