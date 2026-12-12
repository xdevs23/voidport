// SPDX-License-Identifier: GPL-2.0

pub(crate) mod kept;

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use voidport_transport::task::NoFsScope;
use voidport_transport::wire::{Caller, LIMITS};

use crate::compat::Idmap;
use crate::grants::kept::{Kept, KeptName};
use crate::node::{Change, VoidportInode};
use crate::ops::xattr::Xattr;
use crate::vfs::{
    length, posix_acl_from_xattr, posix_acl_to_xattr, posix_acl_update_mode, status, xattr_handler,
    AccessAclUpdate, ACL_TYPE_ACCESS, ACL_TYPE_DEFAULT, XATTR_NAME_POSIX_ACL_ACCESS,
    XATTR_NAME_POSIX_ACL_DEFAULT,
};
use crate::vtable::Table;
use kept::{accounted, Found, KeptXattrs, Listed};

static HANDLER: Table<xattr_handler> = Table::new(xattr_handler {
    prefix: c"".as_ptr().cast(),
    get: Some(get),
    set: Some(set),
    ..pin_init::zeroed()
});

pub(crate) static HANDLERS: Table<[*const xattr_handler; 2]> =
    Table::new([HANDLER.get(), core::ptr::null()]);

unsafe extern "C" fn get(
    _handler: *const xattr_handler,
    _dentry: *mut bindings::dentry,
    inode: *mut bindings::inode,
    name: *const c_char,
    buffer: *mut c_void,
    size: usize,
) -> c_int {
    // SAFETY: the VFS passes a live, initialised inode of this filesystem and
    // a NUL-terminated name.
    let (inode, name) = unsafe {
        (
            VoidportInode::from_raw(inode),
            core::ffi::CStr::from_ptr(name.cast()).to_bytes(),
        )
    };
    let answered = if inode.mount().keeps_xattrs() {
        // SAFETY: the VFS passes a buffer of `size` writable bytes.
        unsafe { get_kept(inode, name, buffer.cast(), size) }
    } else {
        // SAFETY: as above.
        unsafe { get_asked(inode, name, buffer.cast(), size) }
    };
    answered
        .and_then(|len| c_int::try_from(len).map_err(|_| EOVERFLOW))
        .unwrap_or_else(|error| error.to_errno())
}

/// # Safety
///
/// `buffer` must have `size` writable bytes.
unsafe fn get_asked(
    inode: VoidportInode<'_>,
    name: &[u8],
    buffer: *mut u8,
    size: usize,
) -> Result<usize> {
    let asked = u32::try_from(size).map_err(|_| E2BIG)?;
    let reply = inode
        .session()
        .getxattr(Caller::current(), inode.id(), name, asked)?;
    // SAFETY: the caller promises `size` writable bytes at `buffer`.
    unsafe { answer(reply, buffer, size) }
}

/// # Safety
///
/// `buffer` must have `size` writable bytes.
unsafe fn get_kept(
    inode: VoidportInode<'_>,
    name: &[u8],
    buffer: *mut u8,
    size: usize,
) -> Result<usize> {
    with_kept_value(
        inode,
        name,
        // SAFETY: the caller promises `size` writable bytes at `buffer`.
        |value| unsafe { copy_value(value, buffer, size) },
        // SAFETY: as above.
        || unsafe { get_asked(inode, name, buffer, size) },
    )
}

fn with_kept_value<R>(
    inode: VoidportInode<'_>,
    name: &[u8],
    mut use_value: impl FnMut(&[u8]) -> Result<R>,
    on_unlisted: impl FnOnce() -> Result<R>,
) -> Result<R> {
    let _scope = NoFsScope::enter();
    let node = inode.node();
    let (named, xattrs) = (node.kept_name(), node.kept_xattrs());
    let kept = inode.mount().kept();
    let found = match xattrs.find(kept, named, name, &mut use_value) {
        Found::Unlisted => {
            let generation = xattrs.generation();
            let epoch = kept.names_epoch();
            if kept.names_node_at(named, epoch) {
                let listed = list_whole(inode)?;
                keep_list(xattrs, kept, named, epoch, generation, &listed.bytes);
            }
            xattrs.find(kept, named, name, &mut use_value)
        }
        found => found,
    };
    match found {
        Found::Value(answered) => answered,
        Found::Absent => Err(voidport_transport::errno::enodata()),
        Found::Unread { epoch, generation } => {
            let reply = inode.session().getxattr(
                Caller::current(),
                inode.id(),
                name,
                LIMITS.xattr_size_max,
            )?;
            let answered = use_value(&reply.bytes);
            match accounted(&reply.bytes) {
                Ok(value) => xattrs.keep_value(kept, named, epoch, generation, name, value),
                Err(error) => warn_not_kept(error),
            }
            answered
        }
        Found::Unlisted => on_unlisted(),
    }
}

fn list_whole(inode: VoidportInode<'_>) -> Result<Xattr> {
    inode
        .session()
        .listxattr(Caller::current(), inode.id(), LIMITS.xattr_list_max)
}

fn keep_list(
    xattrs: &KeptXattrs,
    kept: &Kept,
    named: &KeptName,
    epoch: c_ulong,
    generation: u64,
    names: &[u8],
) {
    match Listed::new(epoch, names) {
        Ok(listed) => xattrs.keep_list(kept, named, generation, listed),
        Err(error) => warn_not_kept(error),
    }
}

fn warn_not_kept(error: Error) {
    crate::diag::warn_limited!(Cache, "extended attributes were not kept: {error:?}");
}

/// # Safety
///
/// `buffer` must have `size` writable bytes.
unsafe fn copy_value(value: &[u8], buffer: *mut u8, size: usize) -> Result<usize> {
    if size == 0 {
        return Ok(value.len());
    }
    if value.len() > size {
        return Err(ERANGE);
    }
    // SAFETY: the value is an allocation apart from the buffer, and the caller
    // promises `size` writable bytes, which is at least its length.
    unsafe { core::ptr::copy_nonoverlapping(value.as_ptr(), buffer, value.len()) };
    Ok(value.len())
}

unsafe extern "C" fn set(
    _handler: *const xattr_handler,
    _idmap: Idmap,
    _dentry: *mut bindings::dentry,
    inode: *mut bindings::inode,
    name: *const c_char,
    value: *const c_void,
    size: usize,
    flags: c_int,
) -> c_int {
    // SAFETY: the VFS passes a live, initialised inode of this filesystem, a
    // NUL-terminated name, and a value of `size` readable bytes unless null.
    let (inode, name, value) = unsafe {
        (
            VoidportInode::from_raw(inode),
            core::ffi::CStr::from_ptr(name.cast()).to_bytes(),
            (!value.is_null()).then(|| core::slice::from_raw_parts(value.cast::<u8>(), size)),
        )
    };
    status(change(inode, name, value, flags))
}

pub(crate) unsafe extern "C" fn listxattr(
    dentry: *mut bindings::dentry,
    list: *mut c_char,
    size: usize,
) -> isize {
    // SAFETY: the VFS passes a live dentry of a live, initialised inode of
    // this filesystem.
    let inode = unsafe { VoidportInode::from_raw((*dentry).d_inode) };
    let listed = if inode.mount().keeps_xattrs() {
        // SAFETY: the VFS passes a list buffer of `size` writable bytes.
        unsafe { list_kept(inode, list.cast(), size) }
    } else {
        // SAFETY: as above.
        unsafe { list_asked(inode, list.cast(), size) }
    };
    length(listed.and_then(|len| isize::try_from(len).map_err(|_| EOVERFLOW)))
}

/// # Safety
///
/// `list` must have `size` writable bytes.
unsafe fn list_asked(inode: VoidportInode<'_>, list: *mut u8, size: usize) -> Result<usize> {
    let asked = u32::try_from(size).map_err(|_| E2BIG)?;
    let reply = inode
        .session()
        .listxattr(Caller::current(), inode.id(), asked)?;
    // SAFETY: the caller promises `size` writable bytes at `list`.
    unsafe { answer(reply, list, size) }
}

/// # Safety
///
/// `list` must have `size` writable bytes.
unsafe fn list_kept(inode: VoidportInode<'_>, list: *mut u8, size: usize) -> Result<usize> {
    let _scope = NoFsScope::enter();
    let node = inode.node();
    let (named, xattrs) = (node.kept_name(), node.kept_xattrs());
    let kept = inode.mount().kept();
    // SAFETY: the caller promises `size` writable bytes at `list`.
    let copy = |names: &[u8]| unsafe { copy_value(names, list, size) };
    if let Some(answered) = xattrs.with_names(kept, named, copy) {
        return answered;
    }
    let generation = xattrs.generation();
    let epoch = kept.names_epoch();
    if !kept.names_node_at(named, epoch) {
        // SAFETY: as the caller promises.
        return unsafe { list_asked(inode, list, size) };
    }
    let listed = list_whole(inode)?;
    keep_list(xattrs, kept, named, epoch, generation, &listed.bytes);
    copy(&listed.bytes)
}

pub(crate) unsafe extern "C" fn no_inode_acl(
    _inode: *mut bindings::inode,
    _kind: c_int,
    _rcu: bool,
) -> *mut bindings::posix_acl {
    core::ptr::null_mut()
}

pub(crate) unsafe extern "C" fn get_acl(
    _idmap: Idmap,
    dentry: *mut bindings::dentry,
    kind: c_int,
) -> *mut bindings::posix_acl {
    // SAFETY: the VFS passes a live dentry of a live, initialised inode of
    // this filesystem.
    let inode = unsafe { VoidportInode::from_raw((*dentry).d_inode) };
    let parse_acl = |bytes: &[u8]| -> Result<*mut bindings::posix_acl> {
        if bytes.is_empty() {
            Ok(core::ptr::null_mut())
        } else {
            Ok(posix_acl_from_xattr(bytes))
        }
    };
    let ask = |name: &[u8]| -> Result<*mut bindings::posix_acl> {
        let reply = inode.session().getxattr(
            Caller::current(),
            inode.id(),
            name,
            LIMITS.xattr_size_max,
        )?;
        parse_acl(&reply.bytes)
    };
    let resolved = acl_name(kind).and_then(|name| {
        if inode.mount().keeps_xattrs() {
            with_kept_value(inode, name, parse_acl, || ask(name))
        } else {
            ask(name)
        }
    });
    match resolved {
        Ok(acl) => acl,
        Err(error) if error == voidport_transport::errno::enodata() => core::ptr::null_mut(),
        Err(error) => error.to_ptr(),
    }
}

pub(crate) unsafe extern "C" fn set_acl(
    idmap: Idmap,
    dentry: *mut bindings::dentry,
    acl: *mut bindings::posix_acl,
    kind: c_int,
) -> c_int {
    let _scope = NoFsScope::enter();
    // SAFETY: the VFS passes the idmap of the mount, a live dentry of a live
    // inode of this filesystem, whose inode lock it holds, and a live ACL or
    // null.
    status(unsafe { store_acl(idmap, dentry, acl, kind) })
}

/// # Safety
///
/// As [`set_acl`].
unsafe fn store_acl(
    idmap: Idmap,
    dentry: *mut bindings::dentry,
    acl: *mut bindings::posix_acl,
    kind: c_int,
) -> Result {
    // SAFETY: the caller promises a live dentry of a live, initialised inode.
    let inode = unsafe { VoidportInode::from_raw((*dentry).d_inode) };
    let name = acl_name(kind)?;
    if acl.is_null() {
        return change(inode, name, None, 0);
    }
    if name != ACCESS_ACL_NAME {
        // SAFETY: the caller promises a live ACL.
        return unsafe { change_to_acl(inode, name, acl) };
    }
    // SAFETY: `inode` is live and the caller holds its inode lock.
    let AccessAclUpdate { mode, acl } = unsafe { posix_acl_update_mode(idmap, inode.raw(), acl) }?;
    match acl {
        // SAFETY: as above.
        Some(acl) => unsafe { change_to_acl(inode, name, acl) }?,
        None => match change(inode, name, None, 0) {
            Err(error) if error == voidport_transport::errno::enodata() => {}
            removed => removed?,
        },
    }
    // SAFETY: `inode` is live and locked.
    if mode == unsafe { (*inode.raw()).i_mode } {
        return Ok(());
    }
    let mut attr = bindings::iattr {
        ia_valid: bindings::ATTR_MODE,
        ia_mode: mode,
        ..Default::default()
    };
    // SAFETY: the caller passes the idmap of the mount and a live dentry, and
    // holds the inode lock, which the setattr of this filesystem needs.
    to_result(unsafe { crate::setattr::setattr(idmap, dentry, &mut attr) })
}

/// # Safety
///
/// `acl` must be a live ACL.
unsafe fn change_to_acl(
    inode: VoidportInode<'_>,
    name: &[u8],
    acl: *const bindings::posix_acl,
) -> Result {
    // SAFETY: the caller promises a live ACL.
    let value = unsafe { posix_acl_to_xattr(acl) }?;
    change(inode, name, Some(&value), 0)
}

fn change(
    inode: VoidportInode<'_>,
    name: &[u8],
    value: Option<&[u8]>,
    flags: c_int,
) -> Result {
    let caller = Caller::current();
    let result = match value {
        Some(value) => inode
            .session()
            .setxattr(caller, inode.id(), name, value, flags),
        None => inode.session().removexattr(caller, inode.id(), name),
    };
    inode.apply_change(Change::Xattrs);
    inode.apply_change(Change::Attributes);
    result
}

/// # Safety
///
/// `buffer` must have `size` writable bytes.
unsafe fn answer(reply: Xattr, buffer: *mut u8, size: usize) -> Result<usize> {
    if size == 0 {
        return Ok(reply.size as usize);
    }
    let len = reply.bytes.len();
    if len > size {
        return Err(ERANGE);
    }
    // SAFETY: the reply is an allocation apart from the buffer, and the
    // caller promises `size` writable bytes, which is at least `len`.
    unsafe { core::ptr::copy_nonoverlapping(reply.bytes.as_ptr(), buffer, len) };
    Ok(len)
}

fn acl_name(kind: c_int) -> Result<&'static [u8]> {
    match u32::try_from(kind) {
        Ok(ACL_TYPE_ACCESS) => Ok(ACCESS_ACL_NAME),
        Ok(ACL_TYPE_DEFAULT) => Ok(DEFAULT_ACL_NAME),
        _ => Err(EINVAL),
    }
}

const ACCESS_ACL_NAME: &[u8] = without_nul(XATTR_NAME_POSIX_ACL_ACCESS);
const DEFAULT_ACL_NAME: &[u8] = without_nul(XATTR_NAME_POSIX_ACL_DEFAULT);

const fn without_nul(name: &'static [u8]) -> &'static [u8] {
    match name {
        [name @ .., 0] => name,
        _ => panic!("an attribute name of the kernel ends with a NUL"),
    }
}
