// SPDX-License-Identifier: GPL-2.0

//! The differences between the supported kernel versions.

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
