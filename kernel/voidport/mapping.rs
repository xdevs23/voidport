// SPDX-License-Identifier: GPL-2.0

use core::ops::Range;

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::atomic::{Atomic, Relaxed};
use kernel::types::Opaque;

use crate::vfs::generated;

#[derive(Clone, Copy)]
pub(crate) enum PrivateCopies {
    Keep,
    Remove,
}

impl PrivateCopies {
    fn even_cows(self) -> c_int {
        match self {
            Self::Keep => 0,
            Self::Remove => 1,
        }
    }
}

#[derive(Clone, Copy)]
#[repr(u32)]
pub(crate) enum Tag {
    Dirty = 0,
    Writeback = 1,
}

#[repr(transparent)]
pub(crate) struct Mapping(Opaque<bindings::address_space>);

impl Mapping {
    /// # Safety
    ///
    /// `mapping` is live for `'a`.
    pub(crate) unsafe fn from_raw<'a>(mapping: *mut bindings::address_space) -> &'a Self {
        // SAFETY: `mapping` is live for `'a`, as the caller ensures, and
        // `Self` wraps it transparently.
        unsafe { &*mapping.cast() }
    }

    pub(crate) fn as_ptr(&self) -> *mut bindings::address_space {
        self.0.get()
    }

    pub(crate) fn is_tagged(&self, tag: Tag) -> bool {
        // SAFETY: the mapping is live. The xarray changes its flags under its
        // lock, and `xa_marked` reads them without it, as this does.
        let flags =
            unsafe { Atomic::from_ptr(&raw mut (*self.as_ptr()).i_pages.xa_flags) }.load(Relaxed);
        flags & 1 << bindings::___GFP_LAST_BIT << tag as u32 != 0
    }

    pub(crate) fn has_pages(&self) -> bool {
        // SAFETY: the mapping is live, and the kernel changes the count under
        // the lock of the xarray, which this read does not take.
        unsafe { Atomic::from_ptr(&raw mut (*self.as_ptr()).nrpages) }.load(Relaxed) != 0
    }

    pub(crate) fn gfp_mask(&self) -> bindings::gfp_t {
        // SAFETY: the mapping is live, and the kernel changes the mask with
        // `WRITE_ONCE`.
        unsafe { Atomic::from_ptr(&raw mut (*self.as_ptr()).gfp_mask) }.load(Relaxed)
    }

    pub(crate) fn set_error(&self, error: Error) {
        let mapping = self.as_ptr();
        let errno = error.to_errno();
        let flag = if error == ENOSPC {
            bindings::mapping_flags_AS_ENOSPC
        } else {
            bindings::mapping_flags_AS_EIO
        };
        // SAFETY: the mapping is live, and the inode of a mapping outlives
        // it.
        unsafe {
            bindings::__filemap_set_wb_err(mapping, errno);
            let host = (*mapping).host;
            if !host.is_null() {
                bindings::errseq_set(&raw mut (*(*host).i_sb).s_wb_err, errno);
            }
            bindings::set_bit(flag as usize, &raw mut (*mapping).flags);
        }
    }

    pub(crate) fn unmap_range(&self, range: Range<u64>, copies: PrivateCopies) {
        if range.is_empty() {
            return;
        }
        let (Ok(start), Ok(len)) = (
            bindings::loff_t::try_from(range.start),
            bindings::loff_t::try_from(range.end - range.start),
        ) else {
            return;
        };
        // SAFETY: the mapping lives for `&self`, and `len > 0` unmaps only
        // `[start, start + len)` (length 0 would unmap to the end of the file).
        unsafe { generated::unmap_mapping_range(self.as_ptr(), start, len, copies.even_cows()) };
    }

    pub(crate) fn unmap_from(&self, start: u64, copies: PrivateCopies) {
        let Ok(start) = bindings::loff_t::try_from(start) else {
            return;
        };
        // SAFETY: the mapping lives for `&self`, and length 0 unmaps `[start, EOF)`.
        unsafe { generated::unmap_mapping_range(self.as_ptr(), start, 0, copies.even_cows()) };
    }

    pub(crate) fn unmap_all(&self, old_size: u64, new_size: u64) {
        if new_size < old_size {
            if let Some(copies_from) = new_size.checked_next_multiple_of(PAGE_SIZE as u64) {
                self.unmap_range(0..copies_from, PrivateCopies::Keep);
                self.unmap_from(copies_from, PrivateCopies::Remove);
                return;
            }
        }
        self.unmap_from(0, PrivateCopies::Keep);
    }

    pub(crate) fn unmap_pages(&self, start: bindings::loff_t, end: bindings::loff_t) {
        let Ok(start) = u64::try_from(start) else {
            return;
        };
        match u64::try_from(end).ok().and_then(|end| end.checked_add(1)) {
            Some(end) => self.unmap_range(start..end, PrivateCopies::Keep),
            None => self.unmap_from(start, PrivateCopies::Keep),
        }
    }
}
