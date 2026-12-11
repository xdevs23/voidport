// SPDX-License-Identifier: GPL-2.0

use core::ffi::CStr;

use kernel::bindings;
use kernel::types::Opaque;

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

#[repr(transparent)]
pub(crate) struct AllocTag(Opaque<bindings::alloc_tag>);

// SAFETY: only the module loader writes to the tag, while it loads and unloads
// the module.
unsafe impl Sync for AllocTag {}

impl AllocTag {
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

#[cfg(not(CONFIG_MEM_ALLOC_PROFILING))]
pub(crate) fn alloc_hooks<T>(_tag: &'static AllocTag, allocate: impl FnOnce() -> T) -> T {
    allocate()
}
