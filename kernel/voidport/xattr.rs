// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;

pub(crate) mod kept;

use crate::compat::Idmap;
use crate::grants::kept::{Kept, KeptName};
use crate::mount::Mount;
use crate::node::{inode_mount, kept_xattrs, session_and_id};
use crate::ops::xattr::Xattr;
use crate::task::NoFsScope;
use crate::vfs::{
    length, posix_acl_from_xattr, posix_acl_to_xattr, posix_acl_update_mode, status, xattr_handler,
    AccessAclUpdate, ACL_TYPE_ACCESS, ACL_TYPE_DEFAULT, XATTR_NAME_POSIX_ACL_ACCESS,
    XATTR_NAME_POSIX_ACL_DEFAULT,
};
use crate::vtable::Table;
use crate::wire::{Caller, LIMITS};
use kept::{accounted, Found, KeptXattrs, Listed};

/// The handler of every name: its prefix is empty, so the VFS hands it each
/// name whole.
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
    // SAFETY: the VFS passes a live inode of this filesystem and a
    // NUL-terminated name.
    let (mount, name) = unsafe {
        (
            inode_mount(inode),
            core::ffi::CStr::from_ptr(name.cast()).to_bytes(),
        )
    };
    let answered = if mount.keeps_xattrs() {
        // SAFETY: the VFS passes a live, initialised inode, and a buffer of
        // `size` writable bytes.
        unsafe { get_kept(mount, inode, name, buffer.cast(), size) }
    } else {
        // SAFETY: as above.
        unsafe { get_asked(inode, name, buffer.cast(), size) }
    };
    answered
        .and_then(|len| c_int::try_from(len).map_err(|_| EOVERFLOW))
        .unwrap_or_else(|error| error.to_errno())
}

/// The attribute `name` of `inode`, read of the session in the size the
/// caller asks for.
///
/// # Safety
///
/// `inode` must be a live, initialised voidport inode, and `buffer` must have
/// `size` writable bytes.
unsafe fn get_asked(
    inode: *mut bindings::inode,
    name: &[u8],
    buffer: *mut u8,
    size: usize,
) -> Result<usize> {
    // SAFETY: the caller promises a live, initialised inode.
    let (session, node_id) = unsafe { session_and_id(inode) };
    let asked = u32::try_from(size).map_err(|_| E2BIG)?;
    let reply = session.getxattr(Caller::current(), node_id, name, asked)?;
    // SAFETY: the caller promises `size` writable bytes at `buffer`.
    unsafe { answer(reply, buffer, size) }
}

/// The attribute `name` of `inode` on a mount that keeps the attributes of a
/// node whose name is granted: a name the kept list does not have is absent
/// without a request, and a listed one is read of the session once.
///
/// # Safety
///
/// As [`get_asked`].
unsafe fn get_kept(
    mount: &Mount,
    inode: *mut bindings::inode,
    name: &[u8],
    buffer: *mut u8,
    size: usize,
) -> Result<usize> {
    let _scope = NoFsScope::enter();
    // SAFETY: the caller promises a live, initialised inode.
    let (node_id, named, xattrs) = unsafe { kept_xattrs(inode) };
    let kept = mount.grants.kept();
    // SAFETY: the caller promises `size` writable bytes at `buffer`.
    let copy = |value: &[u8]| unsafe { copy_value(value, buffer, size) };
    let found = match xattrs.find(kept, named, name, copy) {
        Found::Unlisted => {
            let epoch = kept.names_epoch();
            if kept.names_node_at(named, epoch) {
                let listed = list_whole(mount, node_id)?;
                keep_list(xattrs, kept, named, epoch, &listed.bytes);
            }
            xattrs.find(kept, named, name, copy)
        }
        found => found,
    };
    match found {
        Found::Value(answered) => answered,
        Found::Absent => Err(crate::errno::enodata()),
        Found::Unread { epoch } => {
            let reply =
                mount
                    .session
                    .getxattr(Caller::current(), node_id, name, LIMITS.xattr_size_max)?;
            let answered = copy(&reply.bytes);
            match accounted(&reply.bytes) {
                Ok(value) => xattrs.keep_value(kept, named, epoch, name, value),
                Err(error) => warn_not_kept(error),
            }
            answered
        }
        // SAFETY: as the caller promises.
        Found::Unlisted => unsafe { get_asked(inode, name, buffer, size) },
    }
}

/// The names of every attribute of the node `node_id`, each followed by a NUL.
fn list_whole(mount: &Mount, node_id: u64) -> Result<Xattr> {
    mount
        .session
        .listxattr(Caller::current(), node_id, LIMITS.xattr_list_max)
}

/// Keeps `names`, listed at the names epoch `epoch`, as the list of the node
/// `named`.
fn keep_list(xattrs: &KeptXattrs, kept: &Kept, named: &KeptName, epoch: c_ulong, names: &[u8]) {
    match Listed::new(epoch, names) {
        Ok(listed) => xattrs.keep_list(kept, named, listed),
        Err(error) => warn_not_kept(error),
    }
}

/// What is not kept is asked of the session again at the next read.
fn warn_not_kept(error: Error) {
    crate::diag::warn_limited!(Cache, "extended attributes were not kept: {error:?}");
}

/// Copies a kept value or list into `buffer` as [`answer`] does a reply.
///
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
    // SAFETY: the VFS passes a NUL-terminated name, and a value of `size`
    // readable bytes unless it is null.
    let (name, value) = unsafe {
        (
            core::ffi::CStr::from_ptr(name.cast()).to_bytes(),
            (!value.is_null()).then(|| core::slice::from_raw_parts(value.cast::<u8>(), size)),
        )
    };
    // SAFETY: the VFS passes a live inode of this filesystem.
    status(unsafe { change(inode, name, value, flags) })
}

pub(crate) unsafe extern "C" fn listxattr(
    dentry: *mut bindings::dentry,
    list: *mut c_char,
    size: usize,
) -> isize {
    // SAFETY: the VFS passes a live dentry of a live inode of this
    // filesystem.
    let inode = unsafe { (*dentry).d_inode };
    // SAFETY: as above.
    let mount = unsafe { inode_mount(inode) };
    let listed = if mount.keeps_xattrs() {
        // SAFETY: as above, and the VFS passes a list buffer of `size`
        // writable bytes.
        unsafe { list_kept(mount, inode, list.cast(), size) }
    } else {
        // SAFETY: as above.
        unsafe { list_asked(inode, list.cast(), size) }
    };
    length(listed.and_then(|len| isize::try_from(len).map_err(|_| EOVERFLOW)))
}

/// The names of the attributes of `inode`, listed by the session in the size
/// the caller asks for.
///
/// # Safety
///
/// `inode` must be a live, initialised voidport inode, and `list` must have
/// `size` writable bytes.
unsafe fn list_asked(inode: *mut bindings::inode, list: *mut u8, size: usize) -> Result<usize> {
    // SAFETY: the caller promises a live, initialised inode.
    let (session, node_id) = unsafe { session_and_id(inode) };
    let asked = u32::try_from(size).map_err(|_| E2BIG)?;
    let reply = session.listxattr(Caller::current(), node_id, asked)?;
    // SAFETY: the caller promises `size` writable bytes at `list`.
    unsafe { answer(reply, list, size) }
}

/// The names of the attributes of `inode`, from the list kept of it, which a
/// mount that keeps the attributes of a node whose name is granted lists once.
///
/// # Safety
///
/// As [`list_asked`].
unsafe fn list_kept(
    mount: &Mount,
    inode: *mut bindings::inode,
    list: *mut u8,
    size: usize,
) -> Result<usize> {
    let _scope = NoFsScope::enter();
    // SAFETY: the caller promises a live, initialised inode.
    let (node_id, named, xattrs) = unsafe { kept_xattrs(inode) };
    let kept = mount.grants.kept();
    // SAFETY: the caller promises `size` writable bytes at `list`.
    let copy = |names: &[u8]| unsafe { copy_value(names, list, size) };
    if let Some(answered) = xattrs.with_names(kept, named, copy) {
        return answered;
    }
    let epoch = kept.names_epoch();
    if !kept.names_node_at(named, epoch) {
        // SAFETY: as the caller promises.
        return unsafe { list_asked(inode, list, size) };
    }
    let listed = list_whole(mount, node_id)?;
    keep_list(xattrs, kept, named, epoch, &listed.bytes);
    copy(&listed.bytes)
}

/// Returns no ACL to the permission checks of the VFS, so they use the mode
/// bits. No inode has an ACL cached, so the VFS calls this on every check,
/// the lock-free path walk included.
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
    // SAFETY: the VFS passes a live dentry of a live inode of this
    // filesystem.
    let (session, node_id) = unsafe { session_and_id((*dentry).d_inode) };
    let value = acl_name(kind)
        .and_then(|name| session.getxattr(Caller::current(), node_id, name, LIMITS.xattr_size_max));
    match value {
        // An absent attribute and an empty one both set no ACL.
        Ok(Xattr { bytes, .. }) if !bytes.is_empty() => posix_acl_from_xattr(&bytes),
        Ok(_) => core::ptr::null_mut(),
        Err(error) if error == crate::errno::enodata() => core::ptr::null_mut(),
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

/// Stores `acl` as the ACL of `kind` of the inode of `dentry`. An access ACL
/// changes the mode of the inode as `posix_acl_update_mode` decides, which
/// also clears the setgid bit for a caller outside the group of the file.
///
/// # Safety
///
/// As [`set_acl`].
unsafe fn store_acl(
    idmap: Idmap,
    dentry: *mut bindings::dentry,
    acl: *mut bindings::posix_acl,
    kind: c_int,
) -> Result {
    // SAFETY: the caller promises a live dentry of a live inode.
    let inode = unsafe { (*dentry).d_inode };
    let name = acl_name(kind)?;
    if acl.is_null() {
        // SAFETY: as above.
        return unsafe { change(inode, name, None, 0) };
    }
    if name != ACCESS_ACL_NAME {
        // SAFETY: as above, and the caller promises a live ACL.
        return unsafe { change_to_acl(inode, name, acl) };
    }
    // SAFETY: as above, and the caller holds the inode lock.
    let AccessAclUpdate { mode, acl } = unsafe { posix_acl_update_mode(idmap, inode, acl) }?;
    match acl {
        // SAFETY: as above.
        Some(acl) => unsafe { change_to_acl(inode, name, acl) }?,
        // SAFETY: as above.
        None => match unsafe { change(inode, name, None, 0) } {
            Err(error) if error == crate::errno::enodata() => {}
            removed => removed?,
        },
    }
    // SAFETY: as above.
    if mode == unsafe { (*inode).i_mode } {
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
/// `inode` must be a live, initialised voidport inode, and `acl` a live ACL.
unsafe fn change_to_acl(
    inode: *mut bindings::inode,
    name: &[u8],
    acl: *const bindings::posix_acl,
) -> Result {
    // SAFETY: the caller promises a live ACL.
    let value = unsafe { posix_acl_to_xattr(acl) }?;
    // SAFETY: the caller promises a live, initialised inode.
    unsafe { change(inode, name, Some(&value), 0) }
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
unsafe fn change(
    inode: *mut bindings::inode,
    name: &[u8],
    value: Option<&[u8]>,
    flags: c_int,
) -> Result {
    // SAFETY: the caller promises a live, initialised inode.
    let (session, node_id) = unsafe { session_and_id(inode) };
    let caller = Caller::current();
    match value {
        Some(value) => session.setxattr(caller, node_id, name, value, flags),
        None => session.removexattr(caller, node_id, name),
    }
}

/// Copies a reply into the buffer of the caller and returns how many bytes it
/// copied, or returns the full size when the caller asked for the size.
///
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

/// The name of the attribute that stores the ACL of `kind`.
fn acl_name(kind: c_int) -> Result<&'static [u8]> {
    match u32::try_from(kind) {
        Ok(ACL_TYPE_ACCESS) => Ok(ACCESS_ACL_NAME),
        Ok(ACL_TYPE_DEFAULT) => Ok(DEFAULT_ACL_NAME),
        _ => Err(EINVAL),
    }
}

/// The names of the ACL attributes without the NUL that ends them in C.
const ACCESS_ACL_NAME: &[u8] = without_nul(XATTR_NAME_POSIX_ACL_ACCESS);
const DEFAULT_ACL_NAME: &[u8] = without_nul(XATTR_NAME_POSIX_ACL_DEFAULT);

const fn without_nul(name: &'static [u8]) -> &'static [u8] {
    match name {
        [name @ .., 0] => name,
        _ => panic!("an attribute name of the kernel ends with a NUL"),
    }
}
