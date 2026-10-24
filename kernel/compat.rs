// SPDX-License-Identifier: GPL-2.0

//! The differences between the supported kernel versions.

#[cfg(not(voidport_legacy_kernel))]
use crate::compound_head::masked_head;
use crate::compound_head::tail_head;

/// The older duration API constructs microseconds only. Round upward so the
/// attempt never expires prematurely.
pub fn delta_from_nanos(nanos: i64) -> kernel::time::Delta {
    #[cfg(voidport_legacy_kernel)]
    {
        kernel::time::Delta::from_micros(nanos / 1000 + i64::from(nanos % 1000 != 0))
    }
    #[cfg(not(voidport_legacy_kernel))]
    {
        kernel::time::Delta::from_nanos(nanos)
    }
}

/// Borrow a C string through the kernel version's character type.
pub fn kernel_cstr(text: &core::ffi::CStr) -> &kernel::prelude::CStr {
    // SAFETY: both APIs view the same NUL-terminated bytes, with the lifetime
    // of the original borrow. The cast accommodates the older unsigned C char.
    unsafe { kernel::prelude::CStr::from_bytes_with_nul_unchecked(text.to_bytes_with_nul()) }
}

// Longterm's atomic API has fetch_add but no fetch_sub. Unsigned addition
// wraps, so adding the representation of -1 decrements on both kernel APIs.
/// Subtract one using the atomic operations shared by supported kernels.
pub fn decrement(counter: &kernel::sync::atomic::Atomic<u64>) {
    counter.fetch_add(u64::MAX, kernel::sync::atomic::Relaxed);
}

/// A full memory barrier between the processors. Kernel 7.3 takes the
/// ordering of a barrier as an argument.
pub fn smp_full_barrier() {
    #[cfg(voidport_typed_barriers)]
    kernel::sync::barrier::smp_mb(kernel::sync::barrier::Full);
    #[cfg(not(voidport_typed_barriers))]
    kernel::sync::barrier::smp_mb();
}

/// A write memory barrier between the processors.
pub fn smp_write_barrier() {
    #[cfg(voidport_typed_barriers)]
    kernel::sync::barrier::smp_mb(kernel::sync::barrier::Write);
    #[cfg(not(voidport_typed_barriers))]
    kernel::sync::barrier::smp_wmb();
}

/// The folio at `index` of `mapping`, an error pointer where there is none,
/// looked up as `flags` ask and allocated with `gfp`. Kernels after 6.18
/// export the lookup with a memory policy, which `__filemap_get_folio` leaves
/// empty.
///
/// # Safety
///
/// `mapping` is live.
pub unsafe fn filemap_get_folio(
    mapping: *mut kernel::bindings::address_space,
    index: kernel::ffi::c_ulong,
    flags: kernel::bindings::fgf_t,
    gfp: kernel::bindings::gfp_t,
) -> *mut kernel::bindings::folio {
    #[cfg(voidport_legacy_kernel)]
    {
        // SAFETY: the promise of the caller holds.
        unsafe { kernel::bindings::__filemap_get_folio(mapping, index, flags, gfp) }
    }
    #[cfg(not(voidport_legacy_kernel))]
    {
        let policy = core::ptr::null_mut();
        // SAFETY: the promise of the caller holds.
        unsafe { kernel::bindings::__filemap_get_folio_mpol(mapping, index, flags, gfp, policy) }
    }
}

/// Makes the bytes this task wrote into `folio` visible to the instruction
/// cache. The headers of x86 leave `ARCH_IMPLEMENTS_FLUSH_DCACHE_PAGE` unset,
/// so their `flush_dcache_folio` is the empty generic one.
///
/// # Safety
///
/// `folio` is live.
#[cfg(CONFIG_X86)]
pub unsafe fn flush_dcache_folio(_folio: *mut kernel::bindings::folio) {}

/// Makes the bytes this task wrote into `folio` visible to the instruction
/// cache.
///
/// # Safety
///
/// `folio` is live.
#[cfg(not(CONFIG_X86))]
pub unsafe fn flush_dcache_folio(folio: *mut kernel::bindings::folio) {
    // SAFETY: `folio` is live, as the caller ensures.
    unsafe { kernel::bindings::flush_dcache_folio(folio) };
}

/// The kernel shows inode numbers and indexes the inode cache with this type.
#[cfg(voidport_legacy_kernel)]
pub type InodeNumber = kernel::ffi::c_ulong;
/// The kernel shows inode numbers and indexes the inode cache with this type.
#[cfg(not(voidport_legacy_kernel))]
pub type InodeNumber = u64;

/// The inode number `ino` as the kernel shows it, or `None` where it is wider
/// than the kernel shows.
pub fn inode_number(ino: u64) -> Option<InodeNumber> {
    #[cfg(voidport_legacy_kernel)]
    {
        InodeNumber::try_from(ino).ok()
    }
    #[cfg(not(voidport_legacy_kernel))]
    {
        Some(ino)
    }
}

/// The index of `identity` in the inode cache. Where the index is narrower than
/// the identity, the bits above its width are folded into it, and the inode
/// cache compares the whole identity.
pub fn inode_hash(identity: u64) -> InodeNumber {
    #[cfg(voidport_legacy_kernel)]
    {
        let above = identity.checked_shr(InodeNumber::BITS).unwrap_or(0);
        let index_bits = u64::MAX >> (u64::BITS - InodeNumber::BITS);
        // The mask leaves only the bits of the index, so the conversion never
        // fails.
        InodeNumber::try_from((identity ^ above) & index_bits).unwrap_or(InodeNumber::MAX)
    }
    #[cfg(not(voidport_legacy_kernel))]
    {
        identity
    }
}

/// Whether a new mapping may share its pages with the file.
///
/// # Safety
///
/// `desc` is the live description of a new mapping.
pub unsafe fn maps_shared(desc: *const kernel::bindings::vm_area_desc) -> bool {
    #[cfg(voidport_legacy_kernel)]
    {
        // SAFETY: the promise of the caller holds.
        let flags = unsafe { (*desc).vm_flags };
        flags & kernel::bindings::VM_MAYSHARE as kernel::bindings::vm_flags_t != 0
    }
    // The binding of `VM_MAYSHARE` of these kernels has the value of
    // `VM_MAYEXEC`. The first word of the flag bitmap has the bits of the one
    // flag word of the older kernels.
    #[cfg(not(voidport_legacy_kernel))]
    {
        // SAFETY: the promise of the caller holds.
        let flags = unsafe { (*desc).vma_flags.__vma_flags[0] };
        flags >> kernel::bindings::VMA_MAYSHARE_BIT & 1 != 0
    }
}

/// Remove the smallest entry using the available mutable cursor API.
pub fn pop_first<K: Ord, V>(
    tree: &mut kernel::rbtree::RBTree<K, V>,
) -> Option<kernel::rbtree::RBTreeNode<K, V>> {
    #[cfg(voidport_legacy_kernel)]
    let cursor = tree.cursor_front()?;
    #[cfg(not(voidport_legacy_kernel))]
    let cursor = tree.cursor_front_mut()?;
    Some(cursor.remove_current().1)
}

/// The create inode operation of a filesystem that has atomic_open.
pub trait Create {
    /// Creates the regular file `dentry` of `mode` in `dir`, which fails if
    /// the name exists.
    ///
    /// # Safety
    ///
    /// The arguments are the ones the VFS passes to the create inode
    /// operation.
    unsafe fn create(
        idmap: *mut kernel::bindings::mnt_idmap,
        dir: *mut kernel::bindings::inode,
        dentry: *mut kernel::bindings::dentry,
        mode: kernel::bindings::umode_t,
    ) -> core::ffi::c_int;
}

/// The create inode operation of `C` with the arguments of the kernel.
///
/// Kernels before 7.3 also pass whether the create is exclusive. Their VFS
/// passes true to a filesystem that has atomic_open, and 7.3 drops the
/// argument because every create is exclusive.
///
/// # Safety
///
/// The arguments are the ones the VFS passes to the create inode operation.
pub unsafe extern "C" fn create<C: Create>(
    idmap: *mut kernel::bindings::mnt_idmap,
    dir: *mut kernel::bindings::inode,
    dentry: *mut kernel::bindings::dentry,
    mode: kernel::bindings::umode_t,
    #[cfg(not(voidport_exclusive_create))] _exclusive: bool,
) -> core::ffi::c_int {
    // SAFETY: the caller passes the arguments of the create inode operation.
    unsafe { C::create(idmap, dir, dentry, mode) }
}

/// Runs `f` with the root of init, PID 1, as the root of the current task.
/// Kernel 7.3 starts kernel threads in an empty root and lends them the root
/// of init with its `scoped_with_init_fs` scope. On older kernels, kernel
/// threads share the root of init.
pub fn with_init_root<T>(f: impl FnOnce() -> T) -> T {
    #[cfg(voidport_userspace_init_fs)]
    let _scope = InitFsScope::enter();
    f()
}

/// The filesystem context of init, lent to the current task until the value
/// is dropped. It cannot be moved to another task.
#[cfg(voidport_userspace_init_fs)]
pub(crate) struct InitFsScope {
    saved: *mut kernel::bindings::fs_struct,
    _task: kernel::types::NotThreadSafe,
}

#[cfg(voidport_userspace_init_fs)]
impl InitFsScope {
    fn enter() -> Self {
        let fs = filesystem_context();
        // SAFETY: the current task is live while it runs, and only the task
        // itself replaces its filesystem context.
        let saved = unsafe { *fs };
        // SAFETY: as above. The context of init lives as long as the kernel.
        unsafe { core::ptr::write_volatile(fs, voidport_bindings::userspace_init_fs.cast()) };
        Self {
            saved,
            _task: kernel::types::NotThreadSafe,
        }
    }
}

#[cfg(voidport_userspace_init_fs)]
impl Drop for InitFsScope {
    fn drop(&mut self) {
        // SAFETY: NotThreadSafe confines the drop to the task that entered
        // the scope, whose own context `saved` is, and only the task itself
        // replaces its filesystem context.
        unsafe { core::ptr::write_volatile(filesystem_context(), self.saved) };
    }
}

/// The field of the current task that points to its filesystem context.
#[cfg(voidport_userspace_init_fs)]
fn filesystem_context() -> *mut *mut kernel::bindings::fs_struct {
    // SAFETY: the current task is live while it runs.
    unsafe { &raw mut (*kernel::task::Task::current_raw()).fs }
}

#[cfg(voidport_legacy_kernel)]
/// Socket address argument type accepted by kernel_connect.
pub type SocketAddress = kernel::bindings::sockaddr;
#[cfg(not(voidport_legacy_kernel))]
/// Socket address argument type accepted by kernel_connect.
pub type SocketAddress = kernel::bindings::sockaddr_unsized;

/// The word of a tail page that leads to its head page, which longterm names
/// `compound_head`.
///
/// # Safety
///
/// `page` is in memory.
unsafe fn compound_word(page: *mut kernel::bindings::page) -> usize {
    #[cfg(voidport_legacy_kernel)]
    // SAFETY: `page` is in memory, as the caller ensures.
    let word = unsafe { &raw mut (*page).__bindgen_anon_1.__bindgen_anon_3.compound_head };
    #[cfg(not(voidport_legacy_kernel))]
    // SAFETY: `page` is in memory, as the caller ensures.
    let word = unsafe { &raw mut (*page).__bindgen_anon_1.__bindgen_anon_3.compound_info };
    // SAFETY: the kernel changes the word only with single stores.
    unsafe { kernel::sync::atomic::Atomic::from_ptr(word) }.load(kernel::sync::atomic::Relaxed)
}

/// The folio that `page` belongs to, as `page_folio` finds it.
///
/// Where HugeTLB vmemmap optimization is built in, the tail pages of a huge
/// page share their page structures. In longterm, a head page whose
/// structures are shared that way is a fake head, which points to the real
/// head in the page after it. Later kernels encode the head of such a tail
/// page as a mask over its address.
///
/// # Safety
///
/// `page` is in memory.
pub unsafe fn page_folio(page: *mut kernel::bindings::page) -> *mut kernel::bindings::folio {
    // SAFETY: `page` is in memory, as the caller ensures.
    let word = unsafe { compound_word(page) };
    #[cfg(voidport_legacy_kernel)]
    {
        if let Some(head) = tail_head(word) {
            return core::ptr::with_exposed_provenance_mut(head);
        }
        #[cfg(CONFIG_HUGETLB_PAGE_OPTIMIZE_VMEMMAP)]
        // SAFETY: `page` is in memory, as the caller ensures.
        if let Some(head) = unsafe { fake_head_folio(page) } {
            return head;
        }
        page.cast()
    }
    #[cfg(not(voidport_legacy_kernel))]
    {
        let has_mask = cfg!(CONFIG_HUGETLB_PAGE_OPTIMIZE_VMEMMAP)
            && size_of::<kernel::bindings::page>().is_power_of_two();
        if has_mask {
            page.map_addr(|address| masked_head(address, word)).cast()
        } else {
            tail_head(word).map_or(page.cast(), core::ptr::with_exposed_provenance_mut)
        }
    }
}

/// The real head of `page` if it is a fake head.
///
/// # Safety
///
/// `page` is in memory.
#[cfg(all(voidport_legacy_kernel, CONFIG_HUGETLB_PAGE_OPTIMIZE_VMEMMAP))]
unsafe fn fake_head_folio(
    page: *mut kernel::bindings::page,
) -> Option<*mut kernel::bindings::folio> {
    use kernel::bindings;

    // SAFETY: the key is a static of the kernel.
    let optimized =
        unsafe { static_key_enabled(&raw mut bindings::hugetlb_optimize_vmemmap_key.key) };
    if !optimized || !page.addr().is_multiple_of(kernel::page::PAGE_SIZE) {
        return None;
    }
    // SAFETY: `page` is in memory, as the caller ensures.
    if !unsafe { crate::pages::test_flag(page, bindings::pageflags_PG_head) } {
        return None;
    }
    // SAFETY: a head page is followed by the first of its tail pages.
    let word = unsafe { compound_word(page.add(1)) };
    tail_head(word).map(core::ptr::with_exposed_provenance_mut)
}

/// Whether `key` is enabled, as `static_key_enabled` tests it. The kernel
/// crate tests a key with a branch patched in assembly, which an out-of-tree
/// build lacks, and the count of the key is what `static_key_enabled` reads.
///
/// # Safety
///
/// `key` is a static key of the kernel.
#[cfg(any(
    CONFIG_MEM_ALLOC_PROFILING,
    all(voidport_legacy_kernel, CONFIG_HUGETLB_PAGE_OPTIMIZE_VMEMMAP)
))]
unsafe fn static_key_enabled(key: *mut kernel::bindings::static_key) -> bool {
    // SAFETY: the key is a static of the kernel, as the caller ensures, whose
    // count changes only atomically.
    unsafe { kernel::sync::atomic::Atomic::from_ptr(&raw mut (*key).enabled.counter) }
        .load(kernel::sync::atomic::Relaxed)
        > 0
}

/// The allocation tag of one call site, under which `/proc/allocinfo` counts
/// the memory allocated there.
#[repr(transparent)]
pub(crate) struct AllocTag(kernel::types::Opaque<kernel::bindings::alloc_tag>);

// SAFETY: only the module loader writes to the tag, while it loads and unloads
// the module.
unsafe impl Sync for AllocTag {}

impl AllocTag {
    /// The tag of the call site in `function` at `line` of `file`, as
    /// `DEFINE_ALLOC_TAG` defines it in a module, whose loader allocates the
    /// counters. `file` ends with a NUL.
    pub(crate) const fn new(
        function: &'static core::ffi::CStr,
        file: &'static str,
        line: u32,
    ) -> Self {
        Self(kernel::types::Opaque::new(kernel::bindings::alloc_tag {
            ct: kernel::bindings::codetag {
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
        static TAG: $crate::compat::AllocTag =
            $crate::compat::AllocTag::new($function, concat!(file!(), "\0"), line!());
        &TAG
    }};
}
pub(crate) use alloc_tag;

/// Runs `allocate` with `tag` as the allocation tag of the current task while
/// allocation profiling is on, as `alloc_hooks` does, so that the memory
/// allocated by `allocate` is counted for the call site of `tag`.
#[cfg(CONFIG_MEM_ALLOC_PROFILING)]
pub(crate) fn alloc_hooks<T>(tag: &'static AllocTag, allocate: impl FnOnce() -> T) -> T {
    use kernel::bindings;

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
