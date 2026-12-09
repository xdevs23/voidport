// SPDX-License-Identifier: GPL-2.0
//! The pages of a folio, and references that stop the pages from being
//! freed, as the inline functions of `linux/mm.h` take and give them back.

use core::sync::atomic::{AtomicBool, Ordering};

use kernel::bindings;
use kernel::sync::atomic::{Atomic, Full, Relaxed};

use crate::compound_head::{masked_head, tail_head};

/// The shift that leaves the type of a page in the top byte of its
/// `page_type`, as `folio_test_slab` and the other type tests of
/// `linux/page-flags.h` read it.
const PAGE_TYPE_SHIFT: u32 = 24;

/// How close to overflow a count of references may come before `folio_get`
/// stops the kernel, `folio_ref_zero_or_close_to_overflow` of `linux/mm.h`.
const REF_OVERFLOW_MARGIN: u32 = 127;

/// The page `index` of `folio`.
///
/// # Safety
///
/// `folio` is in memory and has more than `index` pages.
pub unsafe fn folio_page(folio: *mut bindings::folio, index: usize) -> *mut bindings::page {
    // SAFETY: the first page of a folio is its first member, and the other
    // pages follow it in the memory map, which has the ones the caller asks
    // for.
    unsafe { (&raw mut (*folio).__bindgen_anon_1.page).add(index) }
}

/// The folio that contains `page`, as `page_folio` finds it.
///
/// Where the kernel optimizes the memory map of huge pages, the tail pages of
/// a huge page share page structures, so the word of a tail page encodes the
/// head page as a mask over the address of the tail page. Linux 7.3 enables
/// the mask with `CONFIG_HUGETLB_PAGE_OPTIMIZE_VMEMMAP`, and Linux 7.4 with
/// `CONFIG_VMEMMAP_OPTIMIZATION`, which `CONFIG_ZONE_DEVICE` also selects.
///
/// # Safety
///
/// `page` is in memory.
pub unsafe fn page_folio(page: *mut bindings::page) -> *mut bindings::folio {
    // SAFETY: `page` is in memory, as the caller ensures.
    let word = unsafe { &raw mut (*page).__bindgen_anon_1.__bindgen_anon_3.compound_info };
    // SAFETY: the kernel changes the word only with single stores.
    let word = unsafe { Atomic::from_ptr(word) }.load(Relaxed);
    let has_mask = cfg!(any(
        CONFIG_VMEMMAP_OPTIMIZATION,
        CONFIG_HUGETLB_PAGE_OPTIMIZE_VMEMMAP
    )) && size_of::<bindings::page>().is_power_of_two();
    if has_mask {
        page.map_addr(|address| masked_head(address, word)).cast()
    } else {
        tail_head(word).map_or(page.cast(), core::ptr::with_exposed_provenance_mut)
    }
}

/// The flags of `page`.
///
/// # Safety
///
/// `page` is in memory for `'a`.
pub unsafe fn page_flags<'a>(page: *mut bindings::page) -> &'a Atomic<usize> {
    // SAFETY: `page` is in memory for `'a`, as the caller ensures. The kernel
    // changes the flags of a page that others can see with atomic bit
    // operations only.
    unsafe { Atomic::from_ptr(&raw mut (*page).flags.f) }
}

/// Whether `page` has `flag`.
///
/// # Safety
///
/// `page` is in memory.
pub unsafe fn test_flag(page: *mut bindings::page, flag: bindings::pageflags) -> bool {
    // SAFETY: `page` is in memory, as the caller ensures.
    unsafe { page_flags(page) }.load(Relaxed) & 1 << flag != 0
}

/// `VM_BUG_ON_PAGE` and `VM_BUG_ON_FOLIO`: stops the kernel when `broken` is
/// true, on kernels that check the memory management with `CONFIG_DEBUG_VM`,
/// and reports `page` with the text of `condition`.
///
/// # Safety
///
/// `page` is in memory.
pub unsafe fn vm_bug_on(
    page: *mut bindings::page,
    broken: impl FnOnce() -> bool,
    condition: &core::ffi::CStr,
) {
    if cfg!(CONFIG_DEBUG_VM) && broken() {
        // SAFETY: `page` is in memory, as the caller ensures, and `condition`
        // ends with a NUL.
        unsafe {
            bindings::dump_page(page, condition.as_ptr().cast());
            bindings::BUG()
        }
    }
}

/// Whether the kernel counts the references to the folio of the head page
/// `head`. The kernel does not count references to a slab or large kmalloc
/// page.
///
/// # Safety
///
/// `head` is in memory.
unsafe fn is_counted(head: *mut bindings::page) -> bool {
    // SAFETY: `head` is in memory, as the caller ensures. The kernel reads
    // the type without a lock while it may change.
    let page_type =
        unsafe { Atomic::from_ptr(&raw mut (*head).__bindgen_anon_2.page_type) }.load(Relaxed);
    let kind = page_type >> PAGE_TYPE_SHIFT;
    kind != bindings::pagetype_PGTY_slab && kind != bindings::pagetype_PGTY_large_kmalloc
}

/// The count of references of the folio of the head page `head`.
///
/// # Safety
///
/// `head` is in memory for as long as `'a`.
unsafe fn refcount<'a>(head: *mut bindings::page) -> &'a Atomic<i32> {
    // SAFETY: `head` is in memory for `'a`, as the caller ensures, and the
    // kernel changes the count only atomically.
    unsafe { Atomic::from_ptr(&raw mut (*head)._refcount.counter) }
}

/// Gives back a reference to `folio`, and frees it with the last one, as
/// `folio_put` does.
///
/// # Safety
///
/// The caller has a reference to `folio`, which it gives back.
pub unsafe fn put_folio(folio: *mut bindings::folio) {
    // SAFETY: the reference of the caller stops the folio from being freed,
    // and the folio starts with its head page.
    let head = unsafe { folio_page(folio, 0) };
    // SAFETY: as above.
    let count = unsafe { refcount(head) };
    // SAFETY: as above.
    unsafe {
        vm_bug_on(
            head,
            || count.load(Relaxed) == 0,
            c"VM_BUG_ON_PAGE(page_ref_count(page) == 0)",
        );
    }
    let last = count.fetch_add(-1, Full) == 1;
    #[cfg(CONFIG_DEBUG_PAGE_REF)]
    {
        // SAFETY: as above.
        unsafe { bindings::__page_ref_mod_and_test(head, -1, kernel::ffi::c_int::from(last)) };
    }
    if last {
        // SAFETY: this drops the last reference to the folio.
        unsafe { bindings::__folio_put(folio) };
    }
}

/// A reference to the folio of a page, given back when it is dropped. The
/// kernel does not count references to a page of a slab or of a large
/// kmalloc, so for such a page the value does not count one either, as
/// `get_page` and `put_page` do.
pub(crate) struct PageRef {
    folio: *mut bindings::folio,
    counted: bool,
}

impl PageRef {
    /// # Safety
    ///
    /// `page` is in memory, and the kernel counts its references.
    pub(crate) unsafe fn new(page: *mut bindings::page) -> Self {
        // SAFETY: `page` is in memory, as the caller ensures, and so is the
        // folio it belongs to.
        unsafe { Self::of_folio(page_folio(page)) }
    }

    /// # Safety
    ///
    /// `folio` is in memory, and the kernel counts its references.
    pub(crate) unsafe fn of_folio(folio: *mut bindings::folio) -> Self {
        // SAFETY: `folio` is in memory, as the caller ensures, and starts
        // with its head page.
        let head = unsafe { folio_page(folio, 0) };
        // SAFETY: as above.
        if !unsafe { is_counted(head) } {
            // The warning macro of the kernel crate needs assembly that an
            // out-of-tree build lacks, so this warns once as `WARN_ON_ONCE`.
            static WARNED: AtomicBool = AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::Relaxed) {
                // SAFETY: a warning needs no context.
                unsafe { bindings::WARN_ON(true) };
            }
            return Self {
                folio,
                counted: false,
            };
        }
        // SAFETY: as above.
        let count = unsafe { refcount(head) };
        // SAFETY: as above.
        unsafe {
            vm_bug_on(
                head,
                || {
                    count
                        .load(Relaxed)
                        .cast_unsigned()
                        .wrapping_add(REF_OVERFLOW_MARGIN)
                        <= REF_OVERFLOW_MARGIN
                },
                c"VM_BUG_ON_FOLIO(folio_ref_zero_or_close_to_overflow(folio))",
            );
        }
        count.add(1, Relaxed);
        #[cfg(CONFIG_DEBUG_PAGE_REF)]
        {
            // SAFETY: as above.
            unsafe { bindings::__page_ref_mod(head, 1) };
        }
        Self {
            folio,
            counted: true,
        }
    }
}

impl Drop for PageRef {
    fn drop(&mut self) {
        if self.counted {
            // SAFETY: this value has a reference to the folio, which it gives
            // back.
            unsafe { put_folio(self.folio) };
        }
    }
}
