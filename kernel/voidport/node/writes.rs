// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;

use super::{raise, UncachedInvalidation, VoidportInode};
use crate::rwsem::{Exclusive, InodeLock, InvalidateLock};

#[derive(Clone, Copy)]
pub(crate) enum WriteExtent {
    WholeFile,
    Bytes {
        offset: u64,
        len: u64,
    },
}

#[must_use]
pub(crate) struct SessionWrite<'a> {
    inode: VoidportInode<'a>,
    extent: WriteExtent,
}

impl<'a> SessionWrite<'a> {
    pub(crate) fn start(inode: VoidportInode<'a>, extent: WriteExtent) -> Self {
        let write = Self { inode, extent };
        write.end_streams();
        write
    }

    fn end_streams(&self) {
        self.inode.streams().write(self.extent);
    }

    pub(crate) fn applied(self) -> u64 {
        let count = self.inode.mount().count_write();
        raise(&self.inode.node().written_at, count);
        count
    }

    pub(crate) fn applied_with_size(self, size: Option<bindings::loff_t>) {
        let node = self.inode.node();
        let attr = node.attr_lock.lock();
        let count = self.inode.mount().count_write();
        raise(&node.written_at, count);
        if let Some(size) = size {
            self.inode.vfs().set_size(size);
        }
        drop(attr);
    }

    fn resized(
        self,
        size: bindings::loff_t,
        _inode_lock: &InodeLock<'a, Exclusive>,
        invalidate: &InvalidateLock<'a, Exclusive>,
    ) -> u64 {
        let old_size = self.inode.size();
        let kind = match (u64::try_from(old_size), u64::try_from(size)) {
            (Ok(old), Ok(new)) if old != new => {
                let page = PAGE_SIZE as u64;
                let low = old.min(new);
                let high = old.max(new);
                let start = bindings::loff_t::try_from(low - low % page).ok();
                let end = high
                    .checked_next_multiple_of(page)
                    .and_then(|end| bindings::loff_t::try_from(end - 1).ok())
                    .unwrap_or(-1);
                match start {
                    Some(start) => UncachedInvalidation::Pages { start, end },
                    None => UncachedInvalidation::GenerationOnly,
                }
            }
            _ => UncachedInvalidation::GenerationOnly,
        };
        invalidate.invalidate_uncached(kind);
        // SAFETY: `self.inode` is a live voidport inode, and the caller holds
        // both its inode lock and its invalidate lock exclusively.
        unsafe { bindings::truncate_setsize(self.inode.raw(), size) };
        self.applied()
    }
}

impl Drop for SessionWrite<'_> {
    fn drop(&mut self) {
        self.end_streams();
    }
}

#[must_use]
pub(crate) struct Truncation<'i, 'l> {
    write: SessionWrite<'i>,
    inode_lock: &'l InodeLock<'i, Exclusive>,
    invalidate_lock: &'l InvalidateLock<'i, Exclusive>,
    new_size: bindings::loff_t,
}

impl<'i, 'l> Truncation<'i, 'l> {
    pub(crate) fn begin(
        inode_lock: &'l InodeLock<'i, Exclusive>,
        invalidate_lock: &'l InvalidateLock<'i, Exclusive>,
        new_size: bindings::loff_t,
    ) -> Result<Self> {
        let inode = inode_lock.inode();
        if !invalidate_lock.same_inode(inode) {
            return Err(EINVAL);
        }
        let size = u64::try_from(new_size).map_err(|_| EINVAL)?;
        inode.write_back_all()?;
        crate::dax::truncating(invalidate_lock, size)?;
        let write = SessionWrite::start(inode, WriteExtent::WholeFile);
        Ok(Self {
            write,
            inode_lock,
            invalidate_lock,
            new_size,
        })
    }

    pub(crate) fn commit(self) -> u64 {
        self.write
            .resized(self.new_size, self.inode_lock, self.invalidate_lock)
    }
}
