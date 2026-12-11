// SPDX-License-Identifier: GPL-2.0

use core::ffi::CStr;

use kernel::bindings;
use kernel::error::{from_err_ptr, to_result};
use kernel::prelude::*;
use voidport_session::metadata;

use crate::cleanup::Closing;
use crate::compat::Idmap;
use crate::grants::kept::{keep_no_name, keep_no_node_name};
use crate::handle::{attach, detach, ServerHandle};
use crate::inode_kind::SupportedKind;
use crate::inode_ops::{inode_of, lookup};
use crate::node::{
    drop_kept_attributes, id_of, inode_mount, kind_of, mark_pages_leased, session_and_id,
};
use crate::ops::namespace::rename_flags;
use crate::ops::Entry;
use crate::session::Session;
use crate::task::NoFsScope;
use crate::vfs::{dentry_bytes, file_opened, in_lookup, set_created, status};
use crate::wire::Caller;

struct Directory {
    _scope: NoFsScope,
    inode: *mut bindings::inode,
    session: &'static Session,
    node_id: u64,
    caller: Caller,
    sent_at: u64,
}

impl Directory {
    /// # Safety
    ///
    /// `inode` is a live directory inode of a live voidport superblock.
    unsafe fn new(inode: *mut bindings::inode) -> Self {
        // SAFETY: the caller promises a live voidport inode.
        let (session, node_id) = unsafe { session_and_id(inode) };
        Self {
            _scope: NoFsScope::enter(),
            inode,
            session,
            node_id,
            caller: Caller::current(),
            // SAFETY: as above.
            sent_at: unsafe { inode_mount(inode) }.writes(),
        }
    }

    /// # Safety
    ///
    /// `dentry` is a negative dentry of this directory whose name is stable.
    unsafe fn instantiate(
        &self,
        dentry: *mut bindings::dentry,
        entry: &Entry,
        kind: SupportedKind,
    ) -> Result<*mut bindings::dentry> {
        // SAFETY: `self.inode` is a live, initialized directory inode, and
        // `dentry` is a live dentry of it.
        unsafe {
            drop_kept_attributes(self.inode);
            keep_no_name(dentry);
        }
        if SupportedKind::of_mode(entry.attr.mode.get()) != Some(kind) {
            self.session.forget(self.caller, entry.node_id.get(), 1);
            return Err(EIO);
        }
        // SAFETY: the directory is live, and the dentry is negative until the
        // splice, which moves the reference of the inode to the dentry.
        unsafe {
            let inode = inode_of(self.inode, entry, self.sent_at, self.caller, None)?;
            bindings::d_drop(dentry);
            from_err_ptr(bindings::d_splice_alias(inode, dentry))
        }
    }

    /// # Safety
    ///
    /// As [`Self::instantiate`].
    unsafe fn instantiate_name(
        &self,
        dentry: *mut bindings::dentry,
        entry: &Entry,
        kind: SupportedKind,
    ) -> Result {
        // SAFETY: the promises of the caller hold.
        let alias = unsafe { self.instantiate(dentry, entry, kind) }?;
        if !alias.is_null() {
            // SAFETY: the splice returned the alias with a reference.
            unsafe { bindings::dput(alias) };
        }
        Ok(())
    }
}

pub(crate) unsafe extern "C" fn atomic_open(
    dir: *mut bindings::inode,
    dentry: *mut bindings::dentry,
    file: *mut bindings::file,
    flags: c_uint,
    mode: bindings::umode_t,
) -> c_int {
    // SAFETY: the VFS passes a live dentry.
    let lookup_pending = unsafe { in_lookup(dentry) };
    let mut skipped_lookup = lookup_pending && flags & bindings::O_CREAT != 0;
    let mut resolve = lookup_pending && !skipped_lookup;
    loop {
        let mut alias = core::ptr::null_mut();
        if resolve {
            // SAFETY: the VFS passes a live directory, and the dentry is in
            // lookup or unhashed.
            alias = unsafe { lookup(dir, dentry, 0) };
            if let Err(error) = from_err_ptr(alias) {
                return error.to_errno();
            }
        }
        // SAFETY: the dentry is live.
        let positive = unsafe { !(*dentry).d_inode.is_null() };
        if flags & bindings::O_CREAT == 0 || !alias.is_null() || positive {
            // SAFETY: the reference of the alias, if any, passes to the open.
            return unsafe { bindings::finish_no_open(file, alias) };
        }
        // SAFETY: the VFS passes a live directory, a negative dentry of it
        // whose name cannot change while the directory is locked, and the
        // file it opens.
        match unsafe { create_open(dir, dentry, file, flags, mode) } {
            Err(error) if error == EEXIST && flags & bindings::O_EXCL == 0 => {
                // SAFETY: the dentry is live and negative, and the lookup
                // that follows hashes it again.
                unsafe { bindings::d_drop(dentry) };
                resolve = true;
                skipped_lookup = false;
            }
            Err(error)
                if skipped_lookup && (error == EROFS || error == EACCES || error == EXDEV) =>
            {
                // SAFETY: the dentry is still in lookup; resolve it so an
                // existing name opens or reports EEXIST.
                let alias = unsafe { lookup(dir, dentry, 0) };
                if let Err(lookup_error) = from_err_ptr(alias) {
                    return lookup_error.to_errno();
                }
                // SAFETY: the dentry is live.
                if !alias.is_null() || unsafe { !(*dentry).d_inode.is_null() } {
                    // SAFETY: the reference of the alias, if any, passes to
                    // the open.
                    return unsafe { bindings::finish_no_open(file, alias) };
                }
                return error.to_errno();
            }
            created => return status(created),
        }
    }
}

/// # Safety
///
/// As [`atomic_open`], with `dentry` negative.
unsafe fn create_open(
    dir: *mut bindings::inode,
    dentry: *mut bindings::dentry,
    file: *mut bindings::file,
    flags: c_uint,
    mode: bindings::umode_t,
) -> Result {
    // SAFETY: the promises of the caller hold.
    let (dir, mount) = unsafe { (Directory::new(dir), inode_mount(dir)) };
    let lease_epoch = mount.grants.gate().epoch();
    // SAFETY: as above.
    let name = unsafe { dentry_bytes(dentry) };
    let created = dir.session.create(
        dir.caller,
        dir.node_id,
        name,
        flags | bindings::O_EXCL,
        mode.into(),
    )?;
    // SAFETY: the open owns the file being opened.
    let handle = unsafe { ServerHandle::of_file(mount, file, flags, created.opened) };
    let leased = handle.leased();
    // SAFETY: as above.
    unsafe { dir.instantiate_name(dentry, &created.entry, SupportedKind::Regular) }?;
    // SAFETY: the open owns the file until it returns, and the dentry is
    // positive now, with the inode the file opens. The release of a file that
    // did not open never runs, so the handle goes back here.
    unsafe {
        let inode = (*dentry).d_inode;
        attach(inode, file, handle)?;
        if leased {
            mark_pages_leased(inode, lease_epoch);
        }
        set_created(file);
        let result = to_result(bindings::finish_open(file, dentry, Some(opened)));
        if result.is_err() && !file_opened(file) {
            detach(inode, file);
        }
        result
    }
}

unsafe extern "C" fn opened(_inode: *mut bindings::inode, file: *mut bindings::file) -> c_int {
    // SAFETY: the VFS passes the file being opened, before it checks
    // `O_DIRECT` against the mode of the file.
    unsafe { crate::vfs::allow_direct(file) };
    0
}

/// # Safety
///
/// The arguments are the ones the VFS passes to the create inode operation.
pub(crate) unsafe extern "C" fn create(
    _idmap: Idmap,
    dir: *mut bindings::inode,
    dentry: *mut bindings::dentry,
    mode: bindings::umode_t,
) -> c_int {
    let flags = bindings::O_CREAT | bindings::O_EXCL;
    // SAFETY: the VFS passes a live directory and a negative dentry of it,
    // whose name cannot change while the directory is locked.
    let (dir, name) = unsafe { (Directory::new(dir), dentry_bytes(dentry)) };
    let created = dir
        .session
        .create(dir.caller, dir.node_id, name, flags, mode.into())
        .map_err(Error::from)
        .inspect(|created| {
            dir.session.release(
                dir.caller,
                created.opened.handle,
                Closing {
                    flags,
                    lock_owner: None,
                },
            )
        });
    // SAFETY: as above.
    status(created.and_then(|created| unsafe {
        dir.instantiate_name(dentry, &created.entry, SupportedKind::Regular)
    }))
}

pub(crate) unsafe extern "C" fn mkdir(
    _idmap: Idmap,
    dir: *mut bindings::inode,
    dentry: *mut bindings::dentry,
    mode: bindings::umode_t,
) -> *mut bindings::dentry {
    // SAFETY: the VFS passes a live directory and a negative dentry of it,
    // whose name cannot change while the directory is locked.
    let (dir, name) = unsafe { (Directory::new(dir), dentry_bytes(dentry)) };
    dir.session
        .mkdir(dir.caller, dir.node_id, name, mode.into())
        // SAFETY: as above.
        .and_then(|entry| unsafe { dir.instantiate(dentry, &entry, SupportedKind::Directory) })
        .unwrap_or_else(|error| error.to_ptr())
}

pub(crate) unsafe extern "C" fn mknod(
    _idmap: Idmap,
    dir: *mut bindings::inode,
    dentry: *mut bindings::dentry,
    mode: bindings::umode_t,
    _device: bindings::dev_t,
) -> c_int {
    let mode = u32::from(mode);
    let Some(kind) = metadata::mknod_kind(mode).and_then(SupportedKind::of_entry_type) else {
        return EPERM.to_errno();
    };
    // SAFETY: the VFS passes a live directory and a negative dentry of it,
    // whose name cannot change while the directory is locked.
    let (dir, name) = unsafe { (Directory::new(dir), dentry_bytes(dentry)) };
    status(
        dir.session
            .mknod(dir.caller, dir.node_id, name, mode)
            // SAFETY: as above.
            .and_then(|entry| unsafe { dir.instantiate_name(dentry, &entry, kind) }),
    )
}

pub(crate) unsafe extern "C" fn symlink(
    _idmap: Idmap,
    dir: *mut bindings::inode,
    dentry: *mut bindings::dentry,
    target: *const c_char,
) -> c_int {
    // SAFETY: the VFS passes a live directory, a negative dentry of it whose
    // name cannot change while the directory is locked, and a NUL-terminated
    // target.
    let (dir, name, target) = unsafe {
        (
            Directory::new(dir),
            dentry_bytes(dentry),
            CStr::from_ptr(target.cast()).to_bytes(),
        )
    };
    status(
        dir.session
            .symlink(dir.caller, dir.node_id, name, target)
            // SAFETY: as above.
            .and_then(|entry| unsafe {
                dir.instantiate_name(dentry, &entry, SupportedKind::Symlink)
            }),
    )
}

pub(crate) unsafe extern "C" fn link(
    old: *mut bindings::dentry,
    dir: *mut bindings::inode,
    new: *mut bindings::dentry,
) -> c_int {
    // SAFETY: the VFS passes a positive dentry, a live directory and a
    // negative dentry of it, whose name cannot change while the directory is
    // locked.
    let (dir, name, inode) = unsafe { (Directory::new(dir), dentry_bytes(new), (*old).d_inode) };
    // SAFETY: the inode of a positive dentry is live.
    let (target, kind) = unsafe { (id_of(inode), kind_of(inode)) };
    status(
        dir.session
            .link(dir.caller, dir.node_id, target, name)
            // SAFETY: as above. The reply shows the new count of names when it
            // describes the same node, and the server shows it otherwise.
            .and_then(|entry| unsafe {
                drop_kept_attributes(inode);
                keep_no_node_name(inode);
                dir.instantiate_name(new, &entry, kind)
            }),
    )
}

pub(crate) unsafe extern "C" fn unlink(
    dir: *mut bindings::inode,
    dentry: *mut bindings::dentry,
) -> c_int {
    // SAFETY: the VFS passes a live directory and a positive dentry of it,
    // whose name cannot change while the directory is locked.
    unsafe { remove(dir, dentry, Session::unlink) }
}

pub(crate) unsafe extern "C" fn rmdir(
    dir: *mut bindings::inode,
    dentry: *mut bindings::dentry,
) -> c_int {
    // SAFETY: as in unlink.
    unsafe { remove(dir, dentry, Session::rmdir) }
}

/// # Safety
///
/// `dir` is a live directory inode of a live voidport superblock, and
/// `dentry` a positive dentry of it whose name is stable.
unsafe fn remove(
    dir: *mut bindings::inode,
    dentry: *mut bindings::dentry,
    request: fn(&Session, Caller, u64, &[u8]) -> Result,
) -> c_int {
    // SAFETY: the promises of the caller hold.
    let (dir, name) = unsafe { (Directory::new(dir), dentry_bytes(dentry)) };
    // SAFETY: as above.
    status(
        request(dir.session, dir.caller, dir.node_id, name).map(|()| unsafe {
            drop_kept_attributes(dir.inode);
            keep_no_name(dentry);
            unlinked((*dentry).d_inode);
        }),
    )
}

pub(crate) unsafe extern "C" fn rename(
    _idmap: Idmap,
    old_dir: *mut bindings::inode,
    old: *mut bindings::dentry,
    new_dir: *mut bindings::inode,
    new: *mut bindings::dentry,
    flags: c_uint,
) -> c_int {
    // SAFETY: the VFS passes two live directories and a dentry of each, whose
    // names cannot change while the rename lock is held.
    let (dir, name, new_parent, new_name) = unsafe {
        (
            Directory::new(old_dir),
            dentry_bytes(old),
            id_of(new_dir),
            dentry_bytes(new),
        )
    };
    let renamed = rename_flags(flags).and_then(|wire| {
        dir.session
            .rename(dir.caller, dir.node_id, name, new_parent, new_name, wire)
    });
    // SAFETY: as above. The dentry `old` is positive, and so is `new` when it
    // has an inode, which an exchange swaps and any other rename replaces.
    status(renamed.map(|()| unsafe {
        drop_kept_attributes(old_dir);
        if new_dir != old_dir {
            drop_kept_attributes(new_dir);
        }
        keep_no_name(old);
        keep_no_name(new);
        for inode in [(*old).d_inode, (*new).d_inode] {
            if !inode.is_null() {
                drop_kept_attributes(inode);
                keep_no_node_name(inode);
            }
        }
        let replaced = (*new).d_inode;
        if !replaced.is_null() && flags & bindings::RENAME_EXCHANGE == 0 {
            unlinked(replaced);
        }
    }))
}

/// # Safety
///
/// `inode` is a live, initialized voidport inode.
unsafe fn unlinked(inode: *mut bindings::inode) {
    // SAFETY: the caller promises a live inode. The count of names comes from
    // the server, and the kernel warns when it would drop below zero.
    unsafe {
        drop_kept_attributes(inode);
        keep_no_node_name(inode);
        if kind_of(inode) == SupportedKind::Directory {
            bindings::clear_nlink(inode);
        } else if (*inode).__bindgen_anon_1.i_nlink > 0 {
            bindings::drop_nlink(inode);
        }
    }
}
