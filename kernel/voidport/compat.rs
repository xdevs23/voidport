// SPDX-License-Identifier: GPL-2.0

//! The differences between the supported kernels in the VFS and the page
//! cache.

pub(crate) use voidport_transport::compat::{
    decrement, kernel_cstr, smp_full_barrier, smp_write_barrier,
};

use kernel::bindings;
use kernel::prelude::*;

use crate::vfs::generated;

/// The folio at `index` of `mapping`, an error pointer where there is none,
/// looked up as `flags` ask and allocated with `gfp`. Kernels after 6.18
/// export the lookup with a memory policy, which `__filemap_get_folio` leaves
/// empty.
///
/// # Safety
///
/// `mapping` is live.
pub(crate) unsafe fn filemap_get_folio(
    mapping: *mut bindings::address_space,
    index: c_ulong,
    flags: bindings::fgf_t,
    gfp: bindings::gfp_t,
) -> *mut bindings::folio {
    #[cfg(voidport_legacy_kernel)]
    {
        // SAFETY: the caller upholds the contract of this function.
        unsafe { bindings::__filemap_get_folio(mapping, index, flags, gfp) }
    }
    #[cfg(not(voidport_legacy_kernel))]
    {
        let policy = core::ptr::null_mut();
        // SAFETY: the caller upholds the contract of this function.
        unsafe { bindings::__filemap_get_folio_mpol(mapping, index, flags, gfp, policy) }
    }
}

/// The idmap of a mount, as the VFS passes it to inode operations and takes it
/// back. Kernels from 7.4 pass it as a pointer to a constant.
#[cfg(voidport_const_idmap)]
pub(crate) type Idmap = *const bindings::mnt_idmap;
/// The idmap of a mount, as the VFS passes it to inode operations and takes it
/// back.
#[cfg(not(voidport_const_idmap))]
pub(crate) type Idmap = *mut bindings::mnt_idmap;

/// The kernel shows inode numbers and indexes the inode cache with this type.
#[cfg(voidport_legacy_kernel)]
pub(crate) type InodeNumber = c_ulong;
/// The kernel shows inode numbers and indexes the inode cache with this type.
#[cfg(not(voidport_legacy_kernel))]
pub(crate) type InodeNumber = u64;

/// The inode number `ino` as the kernel shows it, or `None` where it is wider
/// than the kernel shows.
pub(crate) fn inode_number(ino: u64) -> Option<InodeNumber> {
    #[cfg(voidport_legacy_kernel)]
    {
        InodeNumber::try_from(ino).ok()
    }
    #[cfg(not(voidport_legacy_kernel))]
    {
        Some(ino)
    }
}

/// The inode number `ino` as a directory listing passes it on.
pub(crate) fn listed_inode_number(ino: InodeNumber) -> u64 {
    #[cfg(voidport_legacy_kernel)]
    {
        ino as u64
    }
    #[cfg(not(voidport_legacy_kernel))]
    {
        ino
    }
}

/// Whether `inode` is new and not yet unlocked, read once as
/// `inode_state_read_once` reads it.
///
/// # Safety
///
/// `inode` is live.
pub(crate) unsafe fn inode_is_new(inode: *mut bindings::inode) -> bool {
    use kernel::sync::atomic::{Atomic, Relaxed};
    #[cfg(voidport_legacy_kernel)]
    {
        // SAFETY: the caller promises a live inode. The kernel changes its
        // state under its lock, and a lockless reader reads it with
        // `READ_ONCE`, as this one does.
        let state = unsafe { Atomic::from_ptr(&raw mut (*inode).i_state) }.load(Relaxed);
        state & bindings::inode_state_flags_enum_I_NEW != 0
    }
    #[cfg(not(voidport_legacy_kernel))]
    {
        // SAFETY: the caller promises a live inode. The kernel changes its
        // state with `WRITE_ONCE`, and a lockless reader reads it with
        // `READ_ONCE`, as this one does.
        let state = unsafe { Atomic::from_ptr(&raw mut (*inode).i_state.__state) }.load(Relaxed);
        state & bindings::inode_state_flags_enum_I_NEW != 0
    }
}

/// The index of `identity` in the inode cache. Where the index is narrower than
/// the identity, the bits above its width are folded into it, and the inode
/// cache compares the whole identity.
pub(crate) fn inode_hash(identity: u64) -> InodeNumber {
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

/// Whether a mapping may share its pages with the file. The flag is set when
/// the mapping is made and never changes.
///
/// # Safety
///
/// `vma` is a live mapping.
pub(crate) unsafe fn vma_maps_shared(vma: *const bindings::vm_area_struct) -> bool {
    #[cfg(voidport_legacy_kernel)]
    {
        // SAFETY: the caller upholds the contract of this function. Both
        // members of the union are the one flag word.
        let flags = unsafe { (*vma).__bindgen_anon_2.vm_flags };
        flags & bindings::VM_MAYSHARE as bindings::vm_flags_t != 0
    }
    // The binding of `VM_MAYSHARE` of these kernels has the value of
    // `VM_MAYEXEC`. The first word of the flag bitmap has the bits of the one
    // flag word of the older kernels.
    #[cfg(not(voidport_legacy_kernel))]
    {
        // SAFETY: the caller upholds the contract of this function. Both
        // members of the union are the flag bitmap.
        let flags = unsafe { (*vma).__bindgen_anon_2.flags.__vma_flags[0] };
        flags >> bindings::VMA_MAYSHARE_BIT & 1 != 0
    }
}

/// Marks a new mapping as one of page frames without pages, as
/// `vmf_insert_pfn` requires: memory of a device, which a mapping never grows
/// over and a core dump leaves out.
///
/// # Safety
///
/// `vma` is a new mapping that `f_op->mmap` is setting up, which is not yet
/// linked into the address space, so nothing else reads its flags.
pub(crate) unsafe fn vma_set_pfnmap_flags(vma: *mut bindings::vm_area_struct) {
    #[cfg(voidport_legacy_kernel)]
    let flags =
        (bindings::VM_PFNMAP | bindings::VM_IO | bindings::VM_DONTEXPAND | bindings::VM_DONTDUMP)
            as c_ulong;
    #[cfg(not(voidport_legacy_kernel))]
    let flags = [
        bindings::VMA_PFNMAP_BIT,
        bindings::VMA_IO_BIT,
        bindings::VMA_DONTEXPAND_BIT,
        bindings::VMA_DONTDUMP_BIT,
    ]
    .into_iter()
    .fold(0, |flags: c_ulong, bit| flags | (1 << bit));
    // SAFETY: the caller upholds the contract of this function.
    unsafe { vma_set_first_flag_word(vma, flags) };
}

/// Keeps transparent huge pages out of a new mapping, as `MADV_NOHUGEPAGE`
/// does: neither khugepaged nor `MADV_COLLAPSE` collapses a range for the
/// mapping until `MADV_HUGEPAGE` allows it.
///
/// # Safety
///
/// `vma` is a new mapping that `f_op->mmap` is setting up, which is not yet
/// linked into the address space, so nothing else reads its flags.
pub(crate) unsafe fn vma_set_nohugepage(vma: *mut bindings::vm_area_struct) {
    #[cfg(voidport_legacy_kernel)]
    let flags = bindings::VM_NOHUGEPAGE as c_ulong;
    #[cfg(not(voidport_legacy_kernel))]
    let flags: c_ulong = 1 << bindings::VMA_NOHUGEPAGE_BIT;
    // SAFETY: the caller upholds the contract of this function.
    unsafe { vma_set_first_flag_word(vma, flags) };
}

/// Sets the bits of `flags` in the flags of a new mapping. The bindings of
/// the `VM_` flags of the kernels from 7.0 on do not have their values, so
/// their callers build `flags` from the numbers of the bits. The first word
/// of the flag bitmap of those kernels has the bits of the one flag word of
/// the older kernels.
///
/// # Safety
///
/// `vma` is a new mapping that `f_op->mmap` is setting up, which is not yet
/// linked into the address space, so nothing else reads its flags.
unsafe fn vma_set_first_flag_word(vma: *mut bindings::vm_area_struct, flags: c_ulong) {
    #[cfg(voidport_legacy_kernel)]
    {
        // SAFETY: the caller upholds the contract of this function. The
        // writable member of the union is the one `vm_flags_set` writes.
        unsafe { (*vma).__bindgen_anon_2.__vm_flags |= flags };
    }
    #[cfg(not(voidport_legacy_kernel))]
    {
        // SAFETY: the caller upholds the contract of this function.
        unsafe { (*vma).__bindgen_anon_2.flags.__vma_flags[0] |= flags };
    }
}

/// Remove the smallest entry using the available mutable cursor API.
pub(crate) fn pop_first<K: Ord, V>(
    tree: &mut kernel::rbtree::RBTree<K, V>,
) -> Option<kernel::rbtree::RBTreeNode<K, V>> {
    #[cfg(voidport_legacy_kernel)]
    let cursor = tree.cursor_front()?;
    #[cfg(not(voidport_legacy_kernel))]
    let cursor = tree.cursor_front_mut()?;
    Some(cursor.remove_current().1)
}

/// The create inode operation of a filesystem that has atomic_open.
pub(crate) trait Create {
    /// Creates the regular file `dentry` of `mode` in `dir`, which fails if
    /// the name exists.
    ///
    /// # Safety
    ///
    /// The arguments are the ones the VFS passes to the create inode
    /// operation.
    unsafe fn create(
        idmap: Idmap,
        dir: *mut bindings::inode,
        dentry: *mut bindings::dentry,
        mode: bindings::umode_t,
    ) -> c_int;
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
pub(crate) unsafe extern "C" fn create<C: Create>(
    idmap: Idmap,
    dir: *mut bindings::inode,
    dentry: *mut bindings::dentry,
    mode: bindings::umode_t,
    #[cfg(not(voidport_exclusive_create))] _exclusive: bool,
) -> c_int {
    // SAFETY: the caller passes the arguments of the create inode operation.
    unsafe { C::create(idmap, dir, dentry, mode) }
}

/// The value of the ACL attribute that encodes `acl`.
///
/// # Safety
///
/// `acl` is live.
pub(crate) unsafe fn posix_acl_to_xattr(acl: *const bindings::posix_acl) -> Result<KVec<u8>> {
    let namespace = &raw mut bindings::init_user_ns;
    // Longterm kernels encode into a buffer of the caller.
    #[cfg(voidport_legacy_kernel)]
    {
        // SAFETY: `acl` is live, as the caller ensures, and the encoding
        // returns only its size when it has no buffer.
        let size =
            unsafe { generated::posix_acl_to_xattr(namespace, acl, core::ptr::null_mut(), 0) };
        let mut value =
            KVec::from_elem(0u8, usize::try_from(size).map_err(|_| EINVAL)?, GFP_KERNEL)?;
        // SAFETY: as above, and the buffer has `value.len()` writable bytes,
        // the size of the encoding.
        kernel::error::to_result(unsafe {
            generated::posix_acl_to_xattr(namespace, acl, value.as_mut_ptr().cast(), value.len())
        })?;
        Ok(value)
    }
    #[cfg(not(voidport_legacy_kernel))]
    {
        let mut size = 0;
        // SAFETY: `acl` is live, as the caller ensures, and `size` is
        // writable.
        let value = unsafe {
            generated::posix_acl_to_xattr(namespace, acl, &mut size, bindings::GFP_KERNEL)
        };
        if value.is_null() {
            return Err(ENOMEM);
        }
        // SAFETY: the encoding hands over `size` initialised bytes, which it
        // allocated with kmalloc, the allocator of `KVec`.
        Ok(unsafe { KVec::from_raw_parts(value.cast(), size, size) })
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
pub(crate) unsafe fn flush_dcache_folio(_folio: *mut bindings::folio) {}

/// Makes the bytes this task wrote into `folio` visible to the instruction
/// cache.
///
/// # Safety
///
/// `folio` is live.
#[cfg(not(CONFIG_X86))]
pub(crate) unsafe fn flush_dcache_folio(folio: *mut bindings::folio) {
    // SAFETY: `folio` is live, as the caller ensures.
    unsafe { bindings::flush_dcache_folio(folio) };
}
