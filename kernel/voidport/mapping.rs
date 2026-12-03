// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::atomic::{Atomic, Relaxed};
use kernel::types::Opaque;

/// The tags of the folios of a page cache, the marks 0 and 1 of its xarray.
#[derive(Clone, Copy)]
#[repr(u32)]
pub(crate) enum Tag {
    Dirty = 0,
    Writeback = 1,
}

/// The page cache of a file.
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

    /// Whether a folio of the page cache has `tag`.
    pub(crate) fn is_tagged(&self, tag: Tag) -> bool {
        // SAFETY: the mapping is live. The xarray changes its flags under its
        // lock, and `xa_marked` reads them without it, as this does.
        let flags =
            unsafe { Atomic::from_ptr(&raw mut (*self.as_ptr()).i_pages.xa_flags) }.load(Relaxed);
        // The marks follow the allocation flags in the flags of an xarray.
        flags & 1 << bindings::___GFP_LAST_BIT << tag as u32 != 0
    }

    /// Whether the page cache has a page, as `mapping_empty` reads it.
    pub(crate) fn has_pages(&self) -> bool {
        // SAFETY: the mapping is live, and the kernel changes the count under
        // the lock of the xarray, which this read does not take.
        unsafe { Atomic::from_ptr(&raw mut (*self.as_ptr()).nrpages) }.load(Relaxed) != 0
    }

    /// Whether a shared mapping that may write maps the file, as
    /// `mapping_writably_mapped` reads it.
    pub(crate) fn has_writable_shared_maps(&self) -> bool {
        // SAFETY: the mapping is live, and the kernel changes the count only
        // through atomic operations.
        unsafe { Atomic::from_ptr(&raw mut (*self.as_ptr()).i_mmap_writable.counter) }.load(Relaxed)
            > 0
    }

    /// The allocation flags of the folios of the page cache, as
    /// `mapping_gfp_mask` reads them.
    pub(crate) fn gfp_mask(&self) -> bindings::gfp_t {
        // SAFETY: the mapping is live, and the kernel changes the mask with
        // `WRITE_ONCE`.
        unsafe { Atomic::from_ptr(&raw mut (*self.as_ptr()).gfp_mask) }.load(Relaxed)
    }

    /// Records `error` of a writeback of the page cache for the next fsync of
    /// its file and of its filesystem.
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
}
