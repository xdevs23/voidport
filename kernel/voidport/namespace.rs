// SPDX-License-Identifier: GPL-2.0

use core::ffi::CStr;

use kernel::bindings;
use kernel::error::{from_err_ptr, to_result};
use kernel::prelude::*;
use voidport_session::metadata;
use voidport_transport::task::NoFsScope;
use voidport_transport::wire::Caller;

use crate::cleanup::Closing;
use crate::compat::Idmap;
use crate::grants::kept::keep_no_name;
use crate::handle::{attach, detach, ServerHandle};
use crate::inode_kind::SupportedKind;
use crate::inode_ops::{inode_of, lookup};
use crate::node::{Change, VoidportInode};
use crate::ops::namespace::rename_flags;
use crate::ops::Entry;
use crate::session::Session;
use crate::vfs::{dentry_bytes, file_opened, in_lookup, set_created, status};

struct Directory<'a> {
    _scope: NoFsScope,
    inode: VoidportInode<'a>,
    caller: Caller,
    sent_at: u64,
}

impl<'a> Directory<'a> {
    fn new(inode: VoidportInode<'a>) -> Self {
        Self {
            _scope: NoFsScope::enter(),
            inode,
            caller: Caller::current(),
            sent_at: inode.mount().writes(),
        }
    }

    fn session(&self) -> &'a Session {
        self.inode.session()
    }

    fn id(&self) -> u64 {
        self.inode.id()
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
        self.inode.apply_change(Change::Attributes);
        // SAFETY: `dentry` is a live dentry of this directory.
        unsafe { keep_no_name(dentry) };
        if entry.attr.kind != kind {
            self.session().forget_in(
                entry.session_generation,
                self.caller,
                entry.node_id.get(),
                1,
            );
            return Err(EIO);
        }
        let inode = inode_of(self.inode, entry, self.sent_at, self.caller, None)?;
        // SAFETY: `dentry` is negative until the splice, which moves the
        // reference of `inode` to the dentry.
        unsafe {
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
        match unsafe { create_open(VoidportInode::from_raw(dir), dentry, file, flags, mode) } {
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
    dir_inode: VoidportInode<'_>,
    dentry: *mut bindings::dentry,
    file: *mut bindings::file,
    flags: c_uint,
    mode: bindings::umode_t,
) -> Result {
    let dir = Directory::new(dir_inode);
    let mount = dir_inode.mount();
    let lease_epoch = mount.gate().epoch();
    // SAFETY: the caller promises a live negative dentry of `dir_inode`.
    let name = unsafe { dentry_bytes(dentry) };
    let created = dir.session().create(
        dir.caller,
        dir.id(),
        name,
        flags | bindings::O_EXCL,
        mode.into(),
    )?;
    // SAFETY: the open owns the file being opened.
    let handle = unsafe {
        ServerHandle::of_file(
            mount,
            file,
            created.entry.node_id.get(),
            flags,
            created.opened,
        )
    };
    let leased = handle.leased();
    // SAFETY: as above.
    unsafe { dir.instantiate_name(dentry, &created.entry, SupportedKind::Regular) }?;
    // SAFETY: the open owns the file until it returns, and the dentry is
    // positive now, with the initialised inode the file opens. The release of a
    // file that did not open never runs, so the handle goes back here.
    unsafe {
        let inode = VoidportInode::from_raw((*dentry).d_inode);
        attach(inode, file, handle)?;
        if leased {
            inode.mark_pages_leased(lease_epoch);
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
    // SAFETY: the VFS passes a live, initialised directory and a negative
    // dentry of it, whose name cannot change while the directory is locked.
    let (dir, name) = unsafe {
        (
            Directory::new(VoidportInode::from_raw(dir)),
            dentry_bytes(dentry),
        )
    };
    let created = dir
        .session()
        .create(dir.caller, dir.id(), name, flags, mode.into())
        .map_err(Error::from)
        .inspect(|created| {
            dir.session().release(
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
    // SAFETY: the VFS passes a live, initialised directory and a negative
    // dentry of it, whose name cannot change while the directory is locked.
    let (dir, name) = unsafe {
        (
            Directory::new(VoidportInode::from_raw(dir)),
            dentry_bytes(dentry),
        )
    };
    dir.session()
        .mkdir(dir.caller, dir.id(), name, mode.into())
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
    // SAFETY: the VFS passes a live, initialised directory and a negative
    // dentry of it, whose name cannot change while the directory is locked.
    let (dir, name) = unsafe {
        (
            Directory::new(VoidportInode::from_raw(dir)),
            dentry_bytes(dentry),
        )
    };
    status(
        dir.session()
            .mknod(dir.caller, dir.id(), name, mode)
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
    // SAFETY: the VFS passes a live, initialised directory, a negative dentry
    // of it whose name cannot change while the directory is locked, and a
    // NUL-terminated target.
    let (dir, name, target) = unsafe {
        (
            Directory::new(VoidportInode::from_raw(dir)),
            dentry_bytes(dentry),
            CStr::from_ptr(target.cast()).to_bytes(),
        )
    };
    status(
        dir.session()
            .symlink(dir.caller, dir.id(), name, target)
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
    // SAFETY: the VFS passes a positive dentry, a live, initialised directory,
    // and a negative dentry of it, whose name cannot change while the directory
    // is locked.
    let (dir, name, inode) = unsafe {
        (
            Directory::new(VoidportInode::from_raw(dir)),
            dentry_bytes(new),
            VoidportInode::from_raw((*old).d_inode),
        )
    };
    status(
        dir.session()
            .link(dir.caller, dir.id(), inode.id(), name)
            .and_then(|entry| {
                inode.apply_change(Change::Attributes);
                inode.apply_change(Change::Name);
                // SAFETY: `new` is a live negative dentry of `dir`.
                unsafe { dir.instantiate_name(new, &entry, inode.kind()) }
            }),
    )
}

pub(crate) unsafe extern "C" fn unlink(
    dir: *mut bindings::inode,
    dentry: *mut bindings::dentry,
) -> c_int {
    // SAFETY: the VFS passes a live, initialised directory and a positive
    // dentry of it, whose name cannot change while the directory is locked.
    unsafe { remove(VoidportInode::from_raw(dir), dentry, Session::unlink) }
}

pub(crate) unsafe extern "C" fn rmdir(
    dir: *mut bindings::inode,
    dentry: *mut bindings::dentry,
) -> c_int {
    // SAFETY: as in unlink.
    unsafe { remove(VoidportInode::from_raw(dir), dentry, Session::rmdir) }
}

/// # Safety
///
/// `dentry` is a live positive dentry of `dir_inode` whose name is stable.
unsafe fn remove(
    dir_inode: VoidportInode<'_>,
    dentry: *mut bindings::dentry,
    request: fn(&Session, Caller, u64, &[u8]) -> Result,
) -> c_int {
    let dir = Directory::new(dir_inode);
    // SAFETY: `dentry` is live with a stable name.
    let name = unsafe { dentry_bytes(dentry) };
    status(
        request(dir.session(), dir.caller, dir.id(), name).map(|()| {
            dir_inode.apply_change(Change::Attributes);
            // SAFETY: `dentry` is a live positive dentry of `dir_inode`.
            unsafe {
                keep_no_name(dentry);
                unlinked(VoidportInode::from_raw((*dentry).d_inode));
            }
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
    // SAFETY: the VFS passes two live, initialised directories and a dentry of
    // each, whose names cannot change while the rename lock is held.
    let (old_dir, new_dir, name, new_name) = unsafe {
        (
            VoidportInode::from_raw(old_dir),
            VoidportInode::from_raw(new_dir),
            dentry_bytes(old),
            dentry_bytes(new),
        )
    };
    let dir = Directory::new(old_dir);
    let renamed = rename_flags(flags).and_then(|wire| {
        dir.session()
            .rename(dir.caller, dir.id(), name, new_dir.id(), new_name, wire)
    });
    status(renamed.map(|()| {
        old_dir.apply_change(Change::Attributes);
        if new_dir.raw() != old_dir.raw() {
            new_dir.apply_change(Change::Attributes);
        }
        // SAFETY: `old` is positive and `new` has an initialised inode when
        // non-null; both dentries are live.
        unsafe {
            keep_no_name(old);
            keep_no_name(new);
            for raw in [(*old).d_inode, (*new).d_inode] {
                if !raw.is_null() {
                    let inode = VoidportInode::from_raw(raw);
                    inode.apply_change(Change::Attributes);
                    inode.apply_change(Change::Name);
                }
            }
            let replaced = (*new).d_inode;
            if !replaced.is_null() && flags & bindings::RENAME_EXCHANGE == 0 {
                unlinked(VoidportInode::from_raw(replaced));
            }
        }
    }))
}

fn unlinked(inode: VoidportInode<'_>) {
    inode.apply_change(Change::Attributes);
    inode.apply_change(Change::Name);
    let raw = inode.raw();
    // SAFETY: `raw` is a live voidport inode. The count of names comes from
    // the server, and the kernel warns when it would drop below zero.
    unsafe {
        if inode.kind() == SupportedKind::Directory {
            bindings::clear_nlink(raw);
        } else if (*raw).__bindgen_anon_1.i_nlink > 0 {
            bindings::drop_nlink(raw);
        }
    }
}
