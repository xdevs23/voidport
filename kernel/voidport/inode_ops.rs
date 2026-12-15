// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::error::from_err_ptr;
use kernel::prelude::c_char;
use kernel::prelude::*;
use voidport_proto::ops::recall::{Granted, Grants};
use voidport_transport::wire::Caller;

use crate::compat::Idmap;
use crate::grants::kept::{stamp_name, AttrSnapshot};
use crate::namespace;
use crate::node::{iget, VoidportInode};
use crate::ops::Entry;
use crate::vfs::dentry_bytes;
use crate::vtable::Table;
use crate::xattr;

pub(crate) static DIR_INODE_OPS: Table<bindings::inode_operations> =
    Table::new(bindings::inode_operations {
        lookup: Some(lookup),
        create: Some(namespace::create),
        atomic_open: Some(namespace::atomic_open),
        mkdir: Some(namespace::mkdir),
        mknod: Some(namespace::mknod),
        symlink: Some(namespace::symlink),
        link: Some(namespace::link),
        unlink: Some(namespace::unlink),
        rmdir: Some(namespace::rmdir),
        rename: Some(namespace::rename),
        getattr: Some(getattr),
        setattr: Some(crate::setattr::setattr),
        permission: Some(permission),
        listxattr: Some(xattr::listxattr),
        get_inode_acl: Some(xattr::no_inode_acl),
        get_acl: Some(xattr::get_acl),
        set_acl: Some(xattr::set_acl),
        ..pin_init::zeroed()
    });

pub(crate) static FILE_INODE_OPS: Table<bindings::inode_operations> =
    Table::new(bindings::inode_operations {
        getattr: Some(getattr),
        setattr: Some(crate::setattr::setattr),
        permission: Some(permission),
        listxattr: Some(xattr::listxattr),
        get_inode_acl: Some(xattr::no_inode_acl),
        get_acl: Some(xattr::get_acl),
        set_acl: Some(xattr::set_acl),
        ..pin_init::zeroed()
    });

pub(crate) static SYMLINK_INODE_OPS: Table<bindings::inode_operations> =
    Table::new(bindings::inode_operations {
        get_link: Some(get_link),
        getattr: Some(getattr),
        setattr: Some(crate::setattr::setattr),
        listxattr: Some(xattr::listxattr),
        get_inode_acl: Some(xattr::no_inode_acl),
        ..pin_init::zeroed()
    });

pub(crate) static SPECIAL_INODE_OPS: Table<bindings::inode_operations> =
    Table::new(bindings::inode_operations {
        getattr: Some(getattr),
        setattr: Some(crate::setattr::setattr),
        permission: Some(permission),
        listxattr: Some(xattr::listxattr),
        get_inode_acl: Some(xattr::no_inode_acl),
        get_acl: Some(xattr::get_acl),
        set_acl: Some(xattr::set_acl),
        ..pin_init::zeroed()
    });

pub(crate) unsafe extern "C" fn lookup(
    dir: *mut bindings::inode,
    dentry: *mut bindings::dentry,
    _flags: c_uint,
) -> *mut bindings::dentry {
    // SAFETY: the VFS passes a live, initialised directory inode and a dentry
    // to fill.
    let result = unsafe { resolve(VoidportInode::from_raw(dir), dentry) };
    match result {
        Ok(Resolved {
            inode,
            grants,
            epoch,
        }) => {
            // SAFETY: `inode` is a referenced inode for the resolved name (or
            // null for a negative result); `d_splice_alias` consumes the
            // reference and attaches the dentry.
            let alias = unsafe { bindings::d_splice_alias(inode, dentry) };
            let named = if alias.is_null() { dentry } else { alias };
            if from_err_ptr(named).is_ok() {
                // SAFETY: the attached dentry is live, and its inode, where it
                // has one, initialised.
                unsafe { stamp_name(named, grants, epoch) };
            }
            alias
        }
        Err(error) => Error::from_errno(error.to_errno()).to_ptr(),
    }
}

struct Resolved {
    inode: *mut bindings::inode,
    grants: Grants,
    epoch: c_ulong,
}

/// # Safety
///
/// `dentry` is the live dentry being resolved in `dir`.
unsafe fn resolve(dir: VoidportInode<'_>, dentry: *mut bindings::dentry) -> Result<Resolved> {
    let caller = Caller::current();
    let mount = dir.mount();
    let kept = mount.kept();
    let epoch = kept.names_epoch();
    let attr_snapshot = kept.attr_snapshot_for_lookup();
    let sent_at = mount.writes();
    // SAFETY: `dentry` is live, and its name is stable while it is resolved.
    let name = unsafe { dentry_bytes(dentry) };
    match dir.session().lookup(caller, dir.id(), name) {
        Ok(Granted {
            value: Some(entry),
            grants,
        }) => Ok(Resolved {
            inode: inode_of(dir, &entry, sent_at, caller, Some((grants, attr_snapshot)))?,
            grants,
            epoch,
        }),
        Ok(Granted {
            value: None,
            grants,
        }) => Ok(Resolved {
            inode: core::ptr::null_mut(),
            grants,
            epoch,
        }),
        Err(error) if error == ENOENT => Ok(Resolved {
            inode: core::ptr::null_mut(),
            grants: Grants::NONE,
            epoch,
        }),
        Err(error) => Err(error),
    }
}

pub(crate) fn inode_of(
    dir: VoidportInode<'_>,
    entry: &Entry,
    sent_at: u64,
    caller: Caller,
    attr_grant: Option<(Grants, AttrSnapshot)>,
) -> Result<*mut bindings::inode> {
    let node_id = entry.node_id.get();
    // SAFETY: `dir`'s superblock is a live voidport superblock.
    unsafe {
        iget(
            (*dir.raw()).i_sb,
            node_id,
            entry.generation,
            entry.session_generation,
            &entry.attr,
            sent_at,
            attr_grant,
        )
    }
    .inspect_err(|_| {
        dir.session()
            .forget_in(entry.session_generation, caller, node_id, 1)
    })
}

unsafe extern "C" fn permission(idmap: Idmap, inode: *mut bindings::inode, mask: c_int) -> c_int {
    const MODE_RIGHTS: c_int =
        (bindings::MAY_READ | bindings::MAY_WRITE | bindings::MAY_EXEC) as c_int;
    if mask & MODE_RIGHTS == 0 {
        return 0;
    }
    // SAFETY: the VFS passes a live, initialised inode of this filesystem whose
    // private state stays valid across RCU grace periods.
    let v_inode = unsafe { VoidportInode::from_raw(inode) };
    if mask & bindings::MAY_NOT_BLOCK as c_int != 0 {
        let kept = v_inode
            .mount()
            .kept()
            .keeps_attributes(v_inode.node().kept_attributes());
        if !kept {
            return ECHILD.to_errno();
        }
        // SAFETY: the inode's attributes are current and `mask` includes
        // `MAY_NOT_BLOCK`, so `generic_permission` runs without blocking and
        // returns `-ECHILD` if a blocking check is needed.
        return unsafe { bindings::generic_permission(idmap, inode, mask) };
    }
    if let Err(error) = v_inode.refresh(Caller::current()) {
        return error.to_errno();
    }
    // SAFETY: the kernel's own check over the fields the refresh made current.
    unsafe { bindings::generic_permission(idmap, inode, mask) }
}

unsafe extern "C" fn get_link(
    dentry: *mut bindings::dentry,
    inode: *mut bindings::inode,
    callback: *mut bindings::delayed_call,
) -> *const c_char {
    if dentry.is_null() {
        return Error::from_errno(ECHILD.to_errno()).to_ptr();
    }
    // SAFETY: `inode` is a live, initialised symlink inode of this filesystem.
    let inode = unsafe { VoidportInode::from_raw(inode) };
    match inode.session().readlink(Caller::current(), inode.id()) {
        Ok(target) => match link_buffer(target) {
            Ok(buffer) => {
                let ptr = buffer.link();
                // SAFETY: `callback` is the delayed call the walk will run to
                // free the link; `free_link` frees the boxed buffer, whose
                // raw pointer we hand it.
                unsafe {
                    (*callback).fn_ = Some(free_link);
                    (*callback).arg = KBox::into_raw(buffer).cast::<c_void>();
                }
                ptr.cast::<c_char>()
            }
            Err(error) => Error::from_errno(error.to_errno()).to_ptr(),
        },
        Err(error) => Error::from_errno(error.to_errno()).to_ptr(),
    }
}

struct Link(KVec<u8>);

impl Link {
    fn link(&self) -> *const u8 {
        self.0.as_ptr()
    }
}

fn link_buffer(target: KVec<u8>) -> Result<KBox<Link>> {
    let _scope = voidport_transport::task::NoFsScope::enter();
    let mut target = target;
    target.push(0, GFP_KERNEL)?;
    Ok(KBox::new(Link(target), GFP_KERNEL)?)
}

unsafe extern "C" fn free_link(arg: *mut c_void) {
    // SAFETY: `arg` is the `Link` box `get_link` handed the delayed call.
    drop(unsafe { KBox::from_raw(arg.cast::<Link>()) });
}

unsafe extern "C" fn getattr(
    idmap: Idmap,
    path: *const bindings::path,
    stat: *mut bindings::kstat,
    request_mask: u32,
    flags: c_uint,
) -> c_int {
    // SAFETY: the VFS passes a live path whose dentry names a live, initialised
    // inode of this filesystem.
    let inode = unsafe { VoidportInode::from_raw((*(*path).dentry).d_inode) };
    if flags & bindings::AT_STATX_DONT_SYNC == 0 {
        if let Err(error) = inode.refresh(Caller::current()) {
            return error.to_errno();
        }
    }
    // SAFETY: `inode` is live and its attributes are current; fill the stat.
    unsafe { bindings::generic_fillattr(idmap, request_mask, inode.raw(), stat) };
    0
}
