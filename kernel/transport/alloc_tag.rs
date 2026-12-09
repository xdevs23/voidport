// SPDX-License-Identifier: GPL-2.0
//! Allocation tags, under which `/proc/allocinfo` counts the memory that one
//! call site of the module allocates.

use core::ffi::CStr;

use kernel::bindings;
use kernel::types::Opaque;

/// Whether `key` is enabled, as `static_key_enabled` tests it. The kernel
/// crate tests a key with a branch patched in assembly, which an out-of-tree
/// build lacks, and `static_key_enabled` reads the count of the key.
///
/// # Safety
///
/// `key` is a static key of the kernel.
#[cfg(CONFIG_MEM_ALLOC_PROFILING)]
unsafe fn static_key_enabled(key: *mut bindings::static_key) -> bool {
    use kernel::sync::atomic::{Atomic, Relaxed};

    // SAFETY: the key is a static of the kernel, as the caller ensures, and
    // the kernel changes the count only atomically.
    unsafe { Atomic::from_ptr(&raw mut (*key).enabled.counter) }.load(Relaxed) > 0
}

/// The allocation tag of one call site, under which `/proc/allocinfo` counts
/// the memory allocated there.
#[repr(transparent)]
pub(crate) struct AllocTag(Opaque<bindings::alloc_tag>);

// SAFETY: only the module loader writes to the tag, while it loads and unloads
// the module.
unsafe impl Sync for AllocTag {}

impl AllocTag {
    /// The tag of the call site in `function` at `line` of `file`, as
    /// `DEFINE_ALLOC_TAG` defines it in a module. The module loader allocates
    /// the counters. `file` ends with a NUL.
    pub(crate) const fn new(function: &'static CStr, file: &'static str, line: u32) -> Self {
        Self(Opaque::new(bindings::alloc_tag {
            ct: bindings::codetag {
                flags: 0,
                lineno: line,
                modname: c"voidport".as_ptr().cast(),
                function: function.as_ptr().cast(),
                filename: file.as_ptr().cast(),
            },
            counters: core::ptr::null_mut(),
        }))
    }
}

/// The allocation tag of the call site, in the section of the module that the
/// module loader registers, as `DEFINE_ALLOC_TAG` defines it.
macro_rules! alloc_tag {
    ($function:literal) => {{
        #[used]
        #[link_section = "alloc_tags"]
        static TAG: $crate::alloc_tag::AllocTag =
            $crate::alloc_tag::AllocTag::new($function, concat!(file!(), "\0"), line!());
        &TAG
    }};
}
pub(crate) use alloc_tag;

/// Runs `allocate` with `tag` as the allocation tag of the current task while
/// allocation profiling is on, as `alloc_hooks` does, so that the kernel
/// counts the memory allocated by `allocate` for the call site of `tag`.
#[cfg(CONFIG_MEM_ALLOC_PROFILING)]
pub(crate) fn alloc_hooks<T>(tag: &'static AllocTag, allocate: impl FnOnce() -> T) -> T {
    // SAFETY: the key is a static of the kernel.
    if !unsafe { static_key_enabled(&raw mut bindings::mem_alloc_profiling_key.key) } {
        return allocate();
    }
    let tag = tag.0.get();
    // SAFETY: the current task is live while it runs, and only the task
    // itself changes its allocation tag.
    let current = unsafe { &raw mut (*kernel::task::Task::current_raw()).alloc_tag };
    // SAFETY: as above.
    let saved = unsafe { current.replace(tag) };
    let allocated = allocate();
    if cfg!(CONFIG_MEM_ALLOC_PROFILING_DEBUG) {
        // SAFETY: as above, and a warning needs no context.
        unsafe { bindings::WARN_ON(current.read() != tag) };
    }
    // SAFETY: as above.
    unsafe { current.write(saved) };
    allocated
}

/// Runs `allocate`, on a kernel that does not count allocations by call site.
#[cfg(not(CONFIG_MEM_ALLOC_PROFILING))]
pub(crate) fn alloc_hooks<T>(_tag: &'static AllocTag, allocate: impl FnOnce() -> T) -> T {
    allocate()
}
