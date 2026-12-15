// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::error::to_result;
use kernel::page::{PAGE_SHIFT, PAGE_SIZE};
use kernel::prelude::*;
use voidport_proto::ops::recall::{Granted, Grants};
use voidport_transport::wire::Caller;

use crate::grants::kept::{keep_no_name, stamp_name};
use crate::mount::{Mount, MountRef};
use crate::node::{evict as evict_node, iget, VoidportInode, ROOT_NODE_ID};
use crate::vfs::{lookup_rcu, qstr_bytes, statfs_fill, Statfs};
use crate::vtable::Table;

const VOIDPORT_MAGIC: c_ulong = 0x766f_6964;

static SUPER_OPS: Table<bindings::super_operations> = Table::new(bindings::super_operations {
    statfs: Some(statfs),
    evict_inode: Some(evict_inode),
    free_inode: Some(crate::node::free),
    put_super: Some(put_super),
    umount_begin: Some(umount_begin),
    ..pin_init::zeroed()
});

static DENTRY_OPS: Table<bindings::dentry_operations> = Table::new(bindings::dentry_operations {
    d_revalidate: Some(d_revalidate),
    d_init: Some(d_init),
    ..pin_init::zeroed()
});

pub(crate) unsafe extern "C" fn fill_super(
    sb: *mut bindings::super_block,
    fc: *mut bindings::fs_context,
) -> c_int {
    // SAFETY: `fc`'s private data is the mount `Context`, whose session
    // `get_tree` opened.
    let mount = unsafe {
        let context = &mut *(crate::vfs::fc_private(fc).cast::<crate::fs::Context>());
        match context.mount.take() {
            Some(mount) => mount,
            None => return EINVAL.to_errno(),
        }
    };
    match build(sb, mount) {
        Ok(()) => 0,
        Err(error) => {
            // SAFETY: `sb` is the superblock this fill owns exclusively.
            unsafe { teardown(sb) };
            error.to_errno()
        }
    }
}

fn build(sb: *mut bindings::super_block, mount: KBox<Mount>) -> Result {
    let _scope = voidport_transport::task::NoFsScope::enter();
    // SAFETY: `sb` is the fresh superblock this fill owns exclusively.
    unsafe {
        (*sb).s_fs_info = KBox::into_raw(mount).cast::<c_void>();
        (*sb).s_magic = VOIDPORT_MAGIC;
        (*sb).s_op = SUPER_OPS.get();
        (*sb).s_blocksize = PAGE_SIZE as c_ulong;
        (*sb).s_blocksize_bits = PAGE_SHIFT as u8;
        (*sb).s_maxbytes = bindings::loff_t::MAX;
        (*sb).s_time_gran = 1;
        (*sb).s_xattr = crate::xattr::HANDLERS.get().cast();
        crate::vfs::sb_offer_acls(sb);
        bindings::set_default_d_op(sb, DENTRY_OPS.get());
    }
    // SAFETY: as above.
    to_result(unsafe { bindings::super_setup_bdi(sb) })?;

    // SAFETY: `sb` has its `s_fs_info` set for the duration of `build`.
    let mount = unsafe { MountRef::from_sb(sb) };
    mount.start()?;

    let attr_snapshot = mount.kept().attr_snapshot_for_lookup();
    let sent_at = mount.writes();
    let granted = mount
        .session()
        .getattr(Caller::current(), ROOT_NODE_ID, None)?;
    let session_generation = mount
        .session()
        .serving_generation()
        .unwrap_or(voidport_session::reconnect::FIRST_GENERATION);
    // SAFETY: `sb` is live with its `s_fs_info` set, so `iget` can refresh.
    let root = unsafe {
        iget(
            sb,
            ROOT_NODE_ID,
            0,
            session_generation,
            &granted.value,
            sent_at,
            Some((granted.grants, attr_snapshot)),
        )?
    };
    // SAFETY: `root` is the referenced root inode; `d_make_root` consumes the
    // reference and returns the root dentry, or null on failure.
    let root_dentry = unsafe { bindings::d_make_root(root) };
    if root_dentry.is_null() {
        return Err(ENOMEM);
    }
    // SAFETY: `sb` is the fresh superblock; it takes the root dentry.
    unsafe { (*sb).s_root = root_dentry };
    Ok(())
}

unsafe extern "C" fn statfs(dentry: *mut bindings::dentry, buf: *mut bindings::kstatfs) -> c_int {
    // SAFETY: the VFS passes a live dentry naming a live, initialised inode.
    let inode = unsafe { VoidportInode::from_raw((*dentry).d_inode) };
    let stat = match inode.session().statfs(Caller::current(), inode.id()) {
        Ok(stat) => stat,
        Err(error) => return error.to_errno(),
    };
    let (Ok(bsize), Ok(namelen), Ok(frsize)) = (
        c_long::try_from(stat.bsize.get()),
        c_long::try_from(stat.namelen.get()),
        c_long::try_from(stat.frsize.get()),
    ) else {
        return EOVERFLOW.to_errno();
    };
    // SAFETY: `buf` is the live statistics buffer to fill.
    unsafe {
        statfs_fill(
            buf,
            Statfs {
                kind: VOIDPORT_MAGIC as c_long,
                bsize,
                blocks: stat.blocks.get(),
                bfree: stat.bfree.get(),
                bavail: stat.bavail.get(),
                files: stat.files.get(),
                ffree: stat.ffree.get(),
                namelen,
                frsize,
            },
        );
    }
    0
}

unsafe extern "C" fn evict_inode(inode: *mut bindings::inode) {
    // SAFETY: the evict path passes a live inode this filesystem owns.
    unsafe { evict_node(inode) };
}

pub(crate) unsafe extern "C" fn kill_sb(sb: *mut bindings::super_block) {
    // SAFETY: the VFS passes the superblock it takes down, with its
    // `s_umount` held, whose `s_fs_info` is the mount `build` stored, or null
    // when the fill did not get that far or failed and took the mount down.
    unsafe {
        if !(*sb).s_fs_info.is_null() {
            MountRef::from_sb(sb).stop_for_kill();
        }
        bindings::kill_anon_super(sb);
    }
}

unsafe extern "C" fn umount_begin(sb: *mut bindings::super_block) {
    // SAFETY: the VFS passes a mounted superblock, whose `s_fs_info` is the
    // mount `build` stored.
    unsafe { MountRef::from_sb(sb) }.begin_close();
}

unsafe extern "C" fn put_super(sb: *mut bindings::super_block) {
    // SAFETY: `sb` is the superblock being destroyed.
    unsafe { teardown(sb) };
}

/// # Safety
///
/// `sb` must be a voidport superblock no other task is serving requests
/// through: the one being destroyed, or the one whose fill failed.
unsafe fn teardown(sb: *mut bindings::super_block) {
    // SAFETY: `sb`'s `s_fs_info` is the mount `build` stored, or null if it
    // never got that far; this reclaims it once.
    unsafe {
        let raw = (*sb).s_fs_info.cast::<Mount>();
        if raw.is_null() {
            return;
        }
        (*sb).s_fs_info = core::ptr::null_mut();
        KBox::into_inner(KBox::from_raw(raw)).teardown();
    }
}

unsafe extern "C" fn d_init(dentry: *mut bindings::dentry) -> c_int {
    // SAFETY: the VFS passes the dentry it allocates.
    unsafe { keep_no_name(dentry) };
    0
}

unsafe extern "C" fn d_revalidate(
    dir: *mut bindings::inode,
    name: *const bindings::qstr,
    dentry: *mut bindings::dentry,
    flags: c_uint,
) -> c_int {
    // SAFETY: `dir` is a live, initialised parent inode of a voidport mount.
    let dir = unsafe { VoidportInode::from_raw(dir) };
    let mount = dir.mount();
    let kept = mount.kept();
    // SAFETY: `dentry` is live. The check does not sleep, so the lock-free
    // walk phase takes a kept name too.
    if unsafe { kept.keeps_name(dentry) } {
        return 1;
    }
    if lookup_rcu(flags) {
        return ECHILD.to_errno();
    }
    // SAFETY: `dentry` is live; a positive one names an initialised inode, a
    // negative one has none.
    let raw_inode = unsafe { (*dentry).d_inode };
    // SAFETY: when non-null, the dentry holds a live, initialised voidport inode.
    let existing = (!raw_inode.is_null()).then(|| unsafe { VoidportInode::from_raw(raw_inode) });
    let session = mount.session();

    // SAFETY: `name` is the live qstr the walk is resolving, stable for the
    // call.
    let bytes = unsafe { qstr_bytes(name) };
    let caller = Caller::current();
    let epoch = kept.names_epoch();
    let attr_snapshot =
        existing.map(|inode| kept.attr_snapshot_for_node(inode.node().kept_attributes()));
    let sent_at = mount.writes();
    match session.lookup(caller, dir.id(), bytes) {
        Ok(Granted {
            value: Some(entry),
            grants,
        }) => {
            session.forget_in(entry.session_generation, caller, entry.node_id.get(), 1);
            let Some(inode) =
                existing.filter(|inode| inode.matches_entry(entry.node_id.get(), entry.generation))
            else {
                return 0;
            };
            match inode.show_attr(&entry.attr, sent_at) {
                Ok(shown) => {
                    inode.keep_attr(shown, attr_snapshot.map(|s| (grants, s)), false);
                    // SAFETY: `dentry` is live, and has the initialised inode.
                    unsafe { stamp_name(dentry, grants, epoch) };
                    1
                }
                Err(error) => error.to_errno(),
            }
        }
        Ok(Granted {
            value: None,
            grants,
        }) if existing.is_none() => {
            // SAFETY: `dentry` is live, and negative.
            unsafe { stamp_name(dentry, grants, epoch) };
            1
        }
        Err(error) if error == ENOENT && existing.is_none() => {
            // SAFETY: `dentry` is live, and negative.
            unsafe { stamp_name(dentry, Grants::NONE, epoch) };
            1
        }
        Ok(Granted { value: None, .. }) | Err(_) => 0,
    }
}
