// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use kernel::sync::atomic::{Atomic, Relaxed};
use kernel::task::Task;
pub(crate) use voidport_vfs_bindings as generated;

use crate::inode::Inode;

/// The fields of a record lock that the server sees.
#[derive(Clone, Copy)]
pub(crate) struct RecordLock {
    pub(crate) start: bindings::loff_t,
    pub(crate) end: bindings::loff_t,
    pub(crate) owner: bindings::fl_owner_t,
    pub(crate) pid: bindings::pid_t,
    pub(crate) kind: u8,
    pub(crate) sleep: bool,
    /// Whether the caller, lockd, asks for a grant that arrives after the
    /// reply, through the `lm_grant` of its lock manager.
    pub(crate) deferred_grant: bool,
}

// A kernel with Rust randomizes no structure layout, so the generated
// `file_lock` has the layout of the kernel's.
impl RecordLock {
    /// Whether the lock command `cmd` asks for the lock that conflicts with
    /// the one it describes, as `IS_GETLK` tests.
    pub(crate) fn is_conflict_query(cmd: c_int) -> bool {
        u32::try_from(cmd) == Ok(bindings::F_GETLK)
    }

    /// # Safety
    ///
    /// `fl` is the live lock of a call of the lock operation.
    pub(crate) unsafe fn read(fl: *const bindings::file_lock) -> Self {
        let fl = fl.cast::<generated::file_lock>();
        // SAFETY: the caller promises a live lock, and the operations of a
        // lock manager live as long as its locks.
        unsafe {
            Self {
                start: (*fl).fl_start,
                end: (*fl).fl_end,
                owner: (*fl).c.flc_owner,
                pid: (*fl).c.flc_pid,
                kind: (*fl).c.flc_type,
                sleep: u64::from((*fl).c.flc_flags) & u64::from(generated::FL_SLEEP) != 0,
                deferred_grant: (*fl)
                    .fl_lmops
                    .as_ref()
                    .is_some_and(|operations| operations.lm_grant.is_some()),
            }
        }
    }

    /// Reports this lock as the one that conflicts with the test of `fl`.
    ///
    /// # Safety
    ///
    /// `fl` is the live lock of a call of the lock operation that tests for a
    /// conflict.
    pub(crate) unsafe fn report_conflict(&self, fl: *mut bindings::file_lock) {
        let fl = fl.cast::<generated::file_lock>();
        // SAFETY: the caller promises a live lock, which the test reports
        // back in.
        unsafe {
            (*fl).fl_start = self.start;
            (*fl).fl_end = self.end;
            (*fl).c.flc_pid = self.pid;
            (*fl).c.flc_type = self.kind;
        }
    }
}

/// The extended attribute handler record, which the upstream bindings do not
/// define.
pub(crate) use generated::xattr_handler;

/// The setxattr flags and the names of the ACL attributes, which the upstream
/// bindings do not define.
pub(crate) use generated::{
    ACL_TYPE_ACCESS, ACL_TYPE_DEFAULT, XATTR_CREATE, XATTR_NAME_POSIX_ACL_ACCESS,
    XATTR_NAME_POSIX_ACL_DEFAULT, XATTR_REPLACE,
};

pub(crate) type FillSuper =
    unsafe extern "C" fn(*mut bindings::super_block, *mut bindings::fs_context) -> c_int;
pub(crate) type FcOp = unsafe extern "C" fn(*mut bindings::fs_context) -> c_int;
pub(crate) type FcFree = unsafe extern "C" fn(*mut bindings::fs_context);
pub(crate) type FcParse =
    unsafe extern "C" fn(*mut bindings::fs_context, *mut bindings::fs_parameter) -> c_int;

#[repr(transparent)]
pub(crate) struct Parameter(generated::fs_parameter_spec);

impl Parameter {
    pub(crate) const fn string(name: &'static core::ffi::CStr, option: u8) -> Self {
        Self::of(name, option, Some(generated::fs_param_is_string))
    }

    /// An option whose value is bytes: a string, as `mount(2)` and
    /// `fsconfig(2)` give one, or a blob, as `fsconfig(2)` gives a value
    /// longer than its strings can be.
    pub(crate) const fn bytes(name: &'static core::ffi::CStr, option: u8) -> Self {
        Self::of(name, option, Some(param_is_bytes))
    }

    pub(crate) const fn u32(name: &'static core::ffi::CStr, option: u8) -> Self {
        Self::of(name, option, Some(generated::fs_param_is_u32))
    }

    pub(crate) const fn flag(name: &'static core::ffi::CStr, option: u8) -> Self {
        Self::of(name, option, None)
    }

    const fn of(
        name: &'static core::ffi::CStr,
        option: u8,
        type_: generated::fs_param_type,
    ) -> Self {
        Self(generated::fs_parameter_spec {
            name: name.as_ptr().cast(),
            opt: option,
            type_,
            ..pin_init::zeroed()
        })
    }
}

/// The parser's check of a [`Parameter::bytes`] value: a blob is accepted as
/// it is, and anything else goes through the kernel's check of a string. The
/// kernel has no check of its own for a blob.
///
/// # Safety
/// The kernel's parser calls it with live arguments, as it calls its own
/// checks.
unsafe extern "C" fn param_is_bytes(
    log: *mut generated::p_log,
    spec: *const generated::fs_parameter_spec,
    param: *mut generated::fs_parameter,
    result: *mut generated::fs_parse_result,
) -> c_int {
    // SAFETY: the parser hands over live arguments, which the string check
    // takes as they are.
    unsafe {
        if (*param).type_() == generated::fs_value_type_fs_value_is_blob {
            0
        } else {
            generated::fs_param_is_string(log, spec, param, result)
        }
    }
}

/// A filesystem's parameter table: its options, followed by the empty entry
/// that ends the table for the kernel's parser.
#[repr(C)]
pub(crate) struct Parameters<const N: usize> {
    options: [Parameter; N],
    end: generated::fs_parameter_spec,
}

// SAFETY: immutable descriptors and string literals, with no interior writes.
// The VFS reads these tables only. Its API predates const-qualified pointers.
unsafe impl<const N: usize> Sync for Parameters<N> {}

impl<const N: usize> Parameters<N> {
    pub(crate) const fn new(options: [Parameter; N]) -> Self {
        Self {
            options,
            end: pin_init::zeroed(),
        }
    }

    /// The table as the kernel reads it. A C layout places `end` right after
    /// the last option, and each option is the kernel's own descriptor.
    const fn as_ptr(&'static self) -> *const generated::fs_parameter_spec {
        core::ptr::from_ref(self).cast()
    }

    /// The generated and upstream parameter pointers refer to the same kernel
    /// layout.
    pub(crate) const fn as_kernel_ptr(&'static self) -> *const bindings::fs_parameter_spec {
        self.as_ptr().cast()
    }
}

struct ContextOps(kernel::types::Opaque<generated::fs_context_operations>);
// SAFETY: the callback table is constant and the VFS only reads it. Every
// context holds the filesystem's module reference for the table's lifetime.
unsafe impl Sync for ContextOps {}
static CONTEXT_OPS: ContextOps = ContextOps(kernel::types::Opaque::new(
    generated::fs_context_operations {
        // SAFETY: generated and upstream pointers name identical kernel types.
        // The callback ABIs differ only in header visibility to bindgen.
        free: Some(unsafe {
            core::mem::transmute::<FcFree, unsafe extern "C" fn(*mut generated::fs_context)>(
                crate::fs::voidport_rs_free_fs_context,
            )
        }),
        // SAFETY: identical kernel context and parameter layouts and callback ABI.
        parse_param: Some(unsafe {
            core::mem::transmute::<
                FcParse,
                unsafe extern "C" fn(
                    *mut generated::fs_context,
                    *mut generated::fs_parameter,
                ) -> c_int,
            >(crate::fs::voidport_rs_parse_param)
        }),
        // SAFETY: identical kernel context layout and callback ABI.
        get_tree: Some(unsafe {
            core::mem::transmute::<FcOp, unsafe extern "C" fn(*mut generated::fs_context) -> c_int>(
                crate::fs::voidport_rs_get_tree,
            )
        }),
        // SAFETY: identical kernel context layout and callback ABI.
        reconfigure: Some(unsafe {
            core::mem::transmute::<FcOp, unsafe extern "C" fn(*mut generated::fs_context) -> c_int>(
                crate::fs::voidport_rs_reconfigure,
            )
        }),
        ..pin_init::zeroed()
    },
));

/// # Safety
/// `fc` is the exclusively borrowed context in its initialization callback.
pub(crate) unsafe fn init_context(fc: *mut bindings::fs_context) {
    // SAFETY: the context is live and the callbacks were installed at registration.
    unsafe { (*fc.cast::<generated::fs_context>()).ops = CONTEXT_OPS.0.get() };
}

///
/// # Safety
/// Context and parameter remain live for the parser callback. Outputs are writable.
pub(crate) unsafe fn fs_parse<const N: usize>(
    fc: *mut bindings::fs_context,
    param: *mut bindings::fs_parameter,
    parameters: &'static Parameters<N>,
    value: *mut c_uint,
) -> c_int {
    let mut result: generated::fs_parse_result = pin_init::zeroed();
    // SAFETY: all storage is live and the parser table ends in its empty entry.
    unsafe {
        let option = generated::__fs_parse(
            &mut (*fc.cast::<generated::fs_context>()).log,
            parameters.as_ptr(),
            param.cast(),
            &mut result,
        );
        if option >= 0 {
            *value = *result.__bindgen_anon_1.uint_32.as_ref();
        }
        option
    }
}

/// # Safety
/// The parser accepted a string, and the parameter remains live for `'a`.
pub(crate) unsafe fn param_text<'a>(param: *const bindings::fs_parameter) -> &'a core::ffi::CStr {
    // SAFETY: the accepted string selects this union member, a NUL-terminated
    // string as long-lived as the parameter.
    unsafe {
        core::ffi::CStr::from_ptr(
            (*param.cast::<generated::fs_parameter>())
                .__bindgen_anon_1
                .string
                .cast(),
        )
    }
}

/// # Safety
/// The parser accepted the value, and the parameter remains live for `'a`.
pub(crate) unsafe fn param_bytes<'a>(param: *const bindings::fs_parameter) -> &'a [u8] {
    // SAFETY: the accepted value is a string, whose text is NUL-terminated,
    // or a blob, whose `size` bytes the union's pointer points to, each as
    // long-lived as the parameter.
    unsafe {
        let param = &*param.cast::<generated::fs_parameter>();
        if param.type_() == generated::fs_value_type_fs_value_is_blob {
            core::slice::from_raw_parts(param.__bindgen_anon_1.blob.cast::<u8>(), param.size)
        } else {
            core::ffi::CStr::from_ptr(param.__bindgen_anon_1.string.cast()).to_bytes()
        }
    }
}

/// # Safety
/// `fc` is live for this access.
pub(crate) unsafe fn fc_root(fc: *const bindings::fs_context) -> *mut bindings::dentry {
    // SAFETY: layout generated from the exact kernel headers.
    unsafe { (*fc.cast::<generated::fs_context>()).root }
}
/// # Safety
/// `fc` is live for this access.
pub(crate) unsafe fn fc_private(fc: *const bindings::fs_context) -> *mut c_void {
    // SAFETY: layout generated from the exact kernel headers.
    unsafe { (*fc.cast::<generated::fs_context>()).fs_private }
}
/// # Safety
/// `fc` is exclusively borrowed and `private` follows its callback lifetime.
pub(crate) unsafe fn fc_set_private(fc: *mut bindings::fs_context, private: *mut c_void) {
    // SAFETY: the callback owns this field.
    unsafe { (*fc.cast::<generated::fs_context>()).fs_private = private };
}
/// # Safety
/// `fc` is live for this access.
pub(crate) unsafe fn fc_source(fc: *const bindings::fs_context) -> *const c_char {
    // SAFETY: the VFS owns the source string until the callback returns.
    unsafe { (*fc.cast::<generated::fs_context>()).source }
}
/// Makes the value of `param` the source of `fc`, as the VFS does with the
/// string of its own `source` option. A blob is NUL-terminated as a string is,
/// so either can be the source.
///
/// # Safety
/// `fc` and `param` are live, `fc` has no source yet, and the parser accepted
/// `param` as a [`Parameter::bytes`] value.
pub(crate) unsafe fn fc_take_source(
    fc: *mut bindings::fs_context,
    param: *mut bindings::fs_parameter,
) {
    // SAFETY: the context takes the allocation of the value, which the VFS
    // frees with the context, and the parameter lets go of it, so the VFS
    // does not free it with the parameter.
    unsafe {
        let param = &mut *param.cast::<generated::fs_parameter>();
        (*fc.cast::<generated::fs_context>()).source = param.__bindgen_anon_1.string;
        param.__bindgen_anon_1.string = core::ptr::null_mut();
    }
}
/// The level of an error in the log of a filesystem context, which
/// `errorfc` of `linux/fs_context.h` passes to `logfc`.
const LOG_LEVEL_ERROR: c_char = b'e';

/// Logs `message` as an error of `fc`, as `errorfc` does, for the task that
/// configures the mount to read.
///
/// # Safety
/// `fc` is live for this access.
pub(crate) unsafe fn fc_error(fc: *mut bindings::fs_context, message: &core::ffi::CStr) {
    // SAFETY: the log of a live context, and a format whose one conversion
    // reads the NUL-terminated `message`.
    unsafe {
        let log = &raw const (*fc.cast::<generated::fs_context>()).log;
        generated::logfc(
            (*log).log,
            (*log).prefix,
            LOG_LEVEL_ERROR,
            c"%s".as_ptr().cast(),
            message.as_ptr(),
        );
    }
}
/// The network namespace of the task that made the context, which the context
/// has a reference to for as long as it lives.
///
/// # Safety
/// `fc` is live for this access.
pub(crate) unsafe fn fc_net(fc: *const bindings::fs_context) -> *mut bindings::net {
    // SAFETY: layout generated from the exact kernel headers.
    unsafe { (*fc.cast::<generated::fs_context>()).net_ns }
}
/// # Safety
/// `fc` is live for this access.
pub(crate) unsafe fn fc_readonly(fc: *const bindings::fs_context) -> bool {
    // SAFETY: the VFS owns the context throughout this access.
    let flags = unsafe { (*fc.cast::<generated::fs_context>()).sb_flags };
    flags & generated::SB_RDONLY != 0
}
/// Whether the reconfiguration `fc` makes a read-only superblock writable:
/// it changes the read-only flag, and clears it. A remount that leaves the
/// flag alone changes it in neither way.
///
/// # Safety
/// `fc` is live for this access.
pub(crate) unsafe fn fc_unsets_readonly(fc: *const bindings::fs_context) -> bool {
    // SAFETY: the VFS owns the context throughout this access.
    let (flags, mask) = unsafe {
        let fc = &*fc.cast::<generated::fs_context>();
        (fc.sb_flags, fc.sb_flags_mask)
    };
    mask & generated::SB_RDONLY != 0 && flags & generated::SB_RDONLY == 0
}
/// Makes the superblock that `fc` creates read-only.
///
/// # Safety
/// `fc` is live for this access, and creates a superblock.
pub(crate) unsafe fn fc_force_readonly(fc: *mut bindings::fs_context) {
    // SAFETY: the VFS owns the context throughout this access.
    unsafe { (*fc.cast::<generated::fs_context>()).sb_flags |= generated::SB_RDONLY };
}
/// # Safety
/// `sb` is live for this access.
pub(crate) unsafe fn sb_readonly(sb: *const bindings::super_block) -> bool {
    // SAFETY: the caller keeps the superblock live.
    let flags = unsafe { (*sb).s_flags };
    flags & superblock_flag(generated::SB_RDONLY) != 0
}

/// The flag `flag` of a superblock in the type of `s_flags`, which has at
/// least as many bits as the flags of the bindings.
pub(crate) const fn superblock_flag(flag: u32) -> c_ulong {
    const { assert!(c_ulong::BITS >= u32::BITS) };
    flag as c_ulong
}
/// Marks a file as one its open created, which the VFS reads to skip the
/// checks and the truncation that an open of an existing file has.
///
/// # Safety
/// `file` is the file an atomic open is opening.
pub(crate) unsafe fn set_created(file: *mut bindings::file) {
    // SAFETY: the open owns the file until it returns.
    unsafe { (*file).f_mode |= generated::FMODE_CREATED };
}
/// Whether a file opened, which makes its release run once it is closed.
///
/// # Safety
/// `file` is live for this access.
pub(crate) unsafe fn file_opened(file: *const bindings::file) -> bool {
    // SAFETY: the caller keeps the file live.
    unsafe { (*file).f_mode & generated::FMODE_OPENED != 0 }
}
/// # Safety
/// `sb` is the fresh superblock its fill owns exclusively.
pub(crate) unsafe fn sb_offer_acls(sb: *mut bindings::super_block) {
    // SAFETY: the caller owns the superblock while it is filled.
    unsafe { (*sb).s_flags |= superblock_flag(generated::SB_POSIXACL) };
}
/// The ACL that an ACL attribute value encodes, null for an empty ACL, or an
/// error pointer for a value that encodes none.
pub(crate) fn posix_acl_from_xattr(value: &[u8]) -> *mut bindings::posix_acl {
    // SAFETY: the initial user namespace, which the mount lives in, lives as
    // long as the kernel, and the value is readable for the whole call.
    unsafe {
        generated::posix_acl_from_xattr(
            &raw mut bindings::init_user_ns,
            value.as_ptr().cast(),
            value.len(),
        )
    }
}
/// The ACL attribute value that encodes `acl`.
///
/// # Safety
/// `acl` is live.
pub(crate) unsafe fn posix_acl_to_xattr(acl: *const bindings::posix_acl) -> Result<KVec<u8>> {
    let mut size = 0;
    // SAFETY: the initial user namespace lives as long as the kernel, `acl` is
    // live, as the caller ensures, and `size` is writable.
    let value = unsafe {
        generated::posix_acl_to_xattr(
            &raw mut bindings::init_user_ns,
            acl,
            &mut size,
            bindings::GFP_KERNEL,
        )
    };
    if value.is_null() {
        return Err(ENOMEM);
    }
    // SAFETY: the encoding returns `size` initialized bytes, which it
    // allocated with kmalloc, the allocator of `KVec`.
    Ok(unsafe { KVec::from_raw_parts(value.cast(), size, size) })
}
/// What storing an access ACL changes of an inode.
pub(crate) struct AccessAclUpdate {
    pub(crate) mode: bindings::umode_t,
    /// The ACL left to store, `None` where the mode expresses all of it.
    pub(crate) acl: Option<*mut bindings::posix_acl>,
}
/// The mode that storing the access ACL `acl` gives `inode`, without the
/// setgid bit unless the caller may keep it, and the ACL left to store.
///
/// # Safety
/// `idmap` is the idmap of the mount, `inode` a live inode whose inode lock
/// the caller holds, and `acl` a live ACL that the caller keeps referenced.
pub(crate) unsafe fn posix_acl_update_mode(
    idmap: crate::compat::Idmap,
    inode: *mut bindings::inode,
    mut acl: *mut bindings::posix_acl,
) -> Result<AccessAclUpdate> {
    let mut mode = 0;
    // SAFETY: the caller promises the idmap, a live locked inode and a live
    // ACL, and `mode` and `acl` are writable. The update sets `acl` to null
    // without releasing the ACL, whose reference stays with the caller.
    to_result(unsafe { generated::posix_acl_update_mode(idmap, inode, &mut mode, &mut acl) })?;
    Ok(AccessAclUpdate {
        mode,
        acl: (!acl.is_null()).then_some(acl),
    })
}
/// # Safety
/// `iocb` is live for this access.
pub(crate) unsafe fn direct(iocb: *const bindings::kiocb) -> bool {
    // SAFETY: the caller keeps the request live.
    unsafe { (*iocb).ki_flags & bindings::IOCB_DIRECT as c_int != 0 }
}
/// # Safety
/// `file` is the file being opened.
pub(crate) unsafe fn allow_direct(file: *mut bindings::file) {
    // SAFETY: the open callback owns the mode of the file it opens.
    unsafe { (*file).f_mode |= generated::FMODE_CAN_ODIRECT };
}
/// # Safety
/// Called from get_tree with a live context and a matching fill callback.
pub(crate) unsafe fn get_tree_nodev(fc: *mut bindings::fs_context, fill: FillSuper) -> c_int {
    // SAFETY: both generated context pointers represent the same kernel ABI.
    unsafe {
        generated::get_tree_nodev(
            fc.cast(),
            Some(core::mem::transmute::<
                FillSuper,
                unsafe extern "C" fn(
                    *mut bindings::super_block,
                    *mut generated::fs_context,
                ) -> c_int,
            >(fill)),
        )
    }
}

pub(crate) struct Statfs {
    pub(crate) kind: c_long,
    pub(crate) bsize: c_long,
    pub(crate) blocks: u64,
    pub(crate) bfree: u64,
    pub(crate) bavail: u64,
    pub(crate) files: u64,
    pub(crate) ffree: u64,
    pub(crate) namelen: c_long,
    pub(crate) frsize: c_long,
}

/// # Safety
/// `st` is writable output storage from the VFS statfs callback.
pub(crate) unsafe fn statfs_fill(st: *mut bindings::kstatfs, statfs: Statfs) {
    // SAFETY: the generated type is the kernel's output structure.
    let st = unsafe { &mut *st.cast::<generated::kstatfs>() };
    st.f_type = statfs.kind;
    st.f_bsize = statfs.bsize;
    st.f_blocks = statfs.blocks;
    st.f_bfree = statfs.bfree;
    st.f_bavail = statfs.bavail;
    st.f_files = statfs.files;
    st.f_ffree = statfs.ffree;
    st.f_namelen = statfs.namelen;
    st.f_frsize = statfs.frsize;
}

pub(crate) fn lookup_rcu(flags: c_uint) -> bool {
    u64::from(flags) & u64::from(generated::LOOKUP_RCU) != 0
}

pub(crate) fn status(result: Result) -> c_int {
    match result {
        Ok(()) => 0,
        Err(error) => error.to_errno(),
    }
}
pub(crate) fn length(result: Result<isize>) -> isize {
    result.unwrap_or_else(|error| error.to_errno() as isize)
}
/// Whether `dentry` is in a lookup that runs in parallel with others of its
/// directory, as `d_in_lookup` tests it.
///
/// # Safety
/// `dentry` is live for this access.
pub(crate) unsafe fn in_lookup(dentry: *const bindings::dentry) -> bool {
    // SAFETY: the caller keeps the dentry live.
    unsafe { (*dentry).d_flags & bindings::dentry_flags_DCACHE_PAR_LOOKUP != 0 }
}
/// The `d_time` of `dentry`, which belongs to the filesystem, and which every
/// access of the mount reads and writes atomically.
///
/// # Safety
/// `dentry` is live, and so is the returned reference only while it is.
pub(crate) unsafe fn dentry_time<'a>(dentry: *mut bindings::dentry) -> &'a Atomic<c_ulong> {
    // SAFETY: the caller promises a live dentry, whose field is aligned.
    unsafe { Atomic::from_ptr(&raw mut (*dentry).d_time) }
}
/// # Safety
/// The dentry is live and its name is stable for `'a`.
pub(crate) unsafe fn dentry_bytes<'a>(dentry: *const bindings::dentry) -> &'a [u8] {
    // SAFETY: the name has the lifetime the caller promises.
    unsafe { qstr_bytes(&raw const (*dentry).__bindgen_anon_1.d_name) }
}
/// # Safety
/// The qstr is live and its name is stable for `'a`.
pub(crate) unsafe fn qstr_bytes<'a>(name: *const bindings::qstr) -> &'a [u8] {
    // SAFETY: the kernel stores both hash and length in this union member, and
    // the name has the lifetime the caller promises.
    unsafe {
        let len = (*name).__bindgen_anon_1.__bindgen_anon_1.len;
        core::slice::from_raw_parts((*name).name, len as usize)
    }
}

/// Releases the lock that the fault `vmf` holds, as `release_fault_lock`
/// does.
///
/// # Safety
///
/// `vmf` is a live fault that holds the lock of its mapping, which this task
/// gives up.
pub(crate) unsafe fn release_fault_lock(vmf: *mut bindings::vm_fault) {
    // SAFETY: `vmf` is live, as the caller ensures.
    let vma = unsafe { (*vmf).__bindgen_anon_1.vma };
    // SAFETY: as above.
    if unsafe { (*vmf).flags } & bindings::fault_flag_FAULT_FLAG_VMA_LOCK != 0 {
        // SAFETY: as above, and the fault holds the lock of the area.
        unsafe { bindings::vma_end_read(vma) };
        return;
    }
    // SAFETY: as above, and the fault holds the lock of the address space.
    unsafe { bindings::mmap_read_unlock((*vma).vm_mm) };
}

/// Whether the mapping `vma` may share pages with the file. Core mm sets the
/// flag when it creates the mapping and never changes it.
///
/// # Safety
///
/// `vma` is a live mapping.
pub(crate) unsafe fn vma_maps_shared(vma: *const bindings::vm_area_struct) -> bool {
    // SAFETY: the caller upholds the contract of this function.
    unsafe { vma_test_flag_bit::<{ bindings::VMA_MAYSHARE_BIT }>(vma) }
}

/// Whether the mapping `vma` may write, at once or after `mprotect`. Core mm
/// sets the flag when it creates the mapping, and leaves it unset in a shared
/// mapping of a descriptor opened without write access. Linux 7.4 warns and
/// fails `mmap` with `EINVAL` when `f_op->mmap` clears the flag in a mapping
/// that has neither `VM_PFNMAP` nor `VM_MIXEDMAP` (`mmap_validate` in
/// `mm/vma.c`, which `mmap_file` calls), so a mapping whose faults return
/// pages cannot clear the flag.
///
/// # Safety
///
/// `vma` is a live mapping.
pub(crate) unsafe fn vma_may_write(vma: *const bindings::vm_area_struct) -> bool {
    // SAFETY: the caller upholds the contract of this function.
    unsafe { vma_test_flag_bit::<{ bindings::VMA_MAYWRITE_BIT }>(vma) }
}

/// Whether bit `BIT` of the flags of `vma` is set. The bindings of the `VM_`
/// flags do not have the right values (the binding of `VM_MAYSHARE` has the
/// value of `VM_MAYEXEC`), so callers name a flag by the number of its bit.
///
/// # Safety
///
/// `vma` is a live mapping.
unsafe fn vma_test_flag_bit<const BIT: u32>(vma: *const bindings::vm_area_struct) -> bool {
    const { assert!(BIT < c_ulong::BITS, "the bit lies past the first word") };
    // SAFETY: the caller upholds the contract of this function. Both members
    // of the union are the flag bitmap.
    let flags = unsafe { (*vma).__bindgen_anon_2.flags.__vma_flags[0] };
    flags >> BIT & 1 != 0
}

/// Marks a new mapping as a mapping of page frames without page structures,
/// as `vmf_insert_pfn` requires: memory of a device, which a mapping never
/// grows over and a core dump leaves out.
///
/// # Safety
///
/// `vma` is a new mapping that `f_op->mmap` is setting up, which is not yet
/// linked into the address space, so nothing else reads its flags.
pub(crate) unsafe fn vma_set_pfnmap_flags(vma: *mut bindings::vm_area_struct) {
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

/// Excludes a new mapping from transparent huge pages, as `MADV_NOHUGEPAGE`
/// does: neither khugepaged nor `MADV_COLLAPSE` collapses a range of the
/// mapping until `MADV_HUGEPAGE` allows it.
///
/// # Safety
///
/// `vma` is a new mapping that `f_op->mmap` is setting up, which is not yet
/// linked into the address space, so nothing else reads its flags.
pub(crate) unsafe fn vma_set_nohugepage(vma: *mut bindings::vm_area_struct) {
    let flags: c_ulong = 1 << bindings::VMA_NOHUGEPAGE_BIT;
    // SAFETY: the caller upholds the contract of this function.
    unsafe { vma_set_first_flag_word(vma, flags) };
}

/// Sets the bits of `flags` in the first word of the flags of a new mapping.
///
/// # Safety
///
/// `vma` is a new mapping that `f_op->mmap` is setting up, which is not yet
/// linked into the address space, so nothing else reads its flags.
unsafe fn vma_set_first_flag_word(vma: *mut bindings::vm_area_struct, flags: c_ulong) {
    // SAFETY: the caller upholds the contract of this function.
    unsafe { (*vma).__bindgen_anon_2.flags.__vma_flags[0] |= flags };
}

/// The umask of the current task, which a server applies to the mode of an
/// entry it creates.
pub(crate) fn current_umask() -> u32 {
    // SAFETY: the current task is live while it runs.
    let fs = unsafe { (*Task::current_raw()).fs }.cast::<generated::fs_struct>();
    // SAFETY: the filesystem context of the current task lives while the task
    // runs, and the umask system call exchanges its umask atomically.
    let umask = unsafe { Atomic::from_ptr(&raw mut (*fs).umask) }.load(Relaxed);
    umask.cast_unsigned()
}

/// Whether `iter` covers the memory of a program, as `user_backed_iter`
/// tests. An extraction from such an iterator returns pages that the caller
/// gives back with `unpin_user_page`.
///
/// # Safety
///
/// `iter` is live.
pub(crate) unsafe fn user_backed(iter: *const bindings::iov_iter) -> bool {
    // SAFETY: `iter` is live, as the caller ensures.
    let kind = u32::from(unsafe { (*iter).iter_type });
    kind == bindings::iter_type_ITER_UBUF || kind == bindings::iter_type_ITER_IOVEC
}

/// Waits until the `count` bytes that `iocb` wrote before its position are on
/// stable storage, when the write, the file or its filesystem asks for that,
/// as `generic_write_sync` does. The regular files of voidport leave out
/// `FOP_DONTCACHE`, so the VFS rejects an `RWF_DONTCACHE` write, and the
/// writeback that such a write starts is left out.
///
/// # Safety
///
/// `iocb` is a live write on an open file that ends at its position.
pub(crate) unsafe fn write_sync(iocb: *const bindings::kiocb, count: isize) -> Result<isize> {
    // SAFETY: `iocb` is live, as the caller ensures.
    let (file, flags, position) = unsafe { ((*iocb).ki_filp, (*iocb).ki_flags, (*iocb).ki_pos) };
    let flags = flags.cast_unsigned();
    // SAFETY: the mapping of an open file is live, and so is its inode.
    let inode = unsafe { Inode::from_raw((*(*file).f_mapping).host) };
    if flags & generated::IOCB_DSYNC == 0 && !inode.is_sync() {
        return Ok(count);
    }
    let start = position - bindings::loff_t::try_from(count).map_err(|_| EINVAL)?;
    let data_only = c_int::from(flags & generated::IOCB_SYNC == 0);
    // SAFETY: the file is open.
    to_result(unsafe { bindings::vfs_fsync_range(file, start, position - 1, data_only) })?;
    Ok(count)
}
