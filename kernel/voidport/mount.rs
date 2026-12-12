// SPDX-License-Identifier: GPL-2.0

use core::ops::Deref;

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::Arc;
use kernel::sync::atomic::{Acquire, Atomic, Relaxed, Release};
use voidport_transport::handshake::Server;

use crate::dax::{DaxMount, DaxWindow};
use crate::grants::kept::Kept;
use crate::grants::{FillGate, MountCache};
use crate::inodes::Inodes;
use crate::session::Session;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Options {
    pub(crate) server: Server,
    pub(crate) mask_privileged: bool,
    pub(crate) direct_io: bool,
    pub(crate) immutable: bool,
}

#[repr(transparent)]
#[derive(Clone, Copy)]
pub(crate) struct MountRef<'a>(&'a Mount);

impl<'a> MountRef<'a> {
    /// # Safety
    ///
    /// `sb` must be a live voidport superblock for `'a`, whose `s_fs_info` was
    /// set by `fill_super` and has not yet been cleared.
    pub(crate) unsafe fn from_sb(sb: *mut bindings::super_block) -> Self {
        // SAFETY: the caller promises `sb` is a live voidport superblock for `'a`.
        Self(unsafe { &*((*sb).s_fs_info as *const Mount) })
    }

    pub(crate) fn as_ref(self) -> &'a Mount {
        self.0
    }
}

impl Deref for MountRef<'_> {
    type Target = Mount;

    fn deref(&self) -> &Mount {
        self.0
    }
}

pub(crate) struct Mount {
    session: Arc<Session>,
    inodes: Arc<Inodes>,
    grants: Arc<MountCache>,
    dax: Option<DaxWindow>,
    options: Options,
    writes: Atomic<u64>,
    lock_key: bindings::siphash_key_t,
    description_lock_owners: Atomic<u64>,
    dir_budget_pages: Atomic<usize>,
}

#[derive(Clone, Copy)]
#[repr(u64)]
enum LockOwnerKind {
    Process = 0,
    Description = 1,
}

impl Mount {
    pub(crate) fn new(session: Arc<Session>, options: Options) -> Result<Self> {
        let inodes = Arc::pin_init(Inodes::new(), GFP_KERNEL)?;
        let gate = Arc::pin_init(FillGate::new(), GFP_KERNEL)?;
        let dax = session
            .shm_window()
            .map(|window| DaxWindow::new(session.clone(), window, gate.clone()))
            .transpose()?;
        let dax_mount = dax.as_ref().map(|window| window.mount().clone());
        Ok(Self {
            grants: MountCache::new(gate, inodes.clone(), dax_mount, options.immutable)?,
            session,
            inodes,
            dax,
            options,
            writes: Atomic::new(0),
            description_lock_owners: Atomic::new(0),
            dir_budget_pages: Atomic::new(1),
            // SAFETY: calls into the kernel's random source, which needs no
            // context.
            lock_key: unsafe {
                bindings::siphash_key_t {
                    key: [bindings::get_random_u64(), bindings::get_random_u64()],
                }
            },
        })
    }

    pub(crate) fn session(&self) -> &Session {
        &self.session
    }

    pub(crate) fn shared_session(&self) -> Arc<Session> {
        self.session.clone()
    }

    pub(crate) fn inodes(&self) -> &Inodes {
        &self.inodes
    }

    pub(crate) fn gate(&self) -> &FillGate {
        self.grants.gate()
    }

    pub(crate) fn kept(&self) -> &Kept {
        self.grants.kept()
    }

    pub(crate) fn may_fill_since(&self, node_id: u64, epoch: u64) -> bool {
        self.grants.gate().may_fill_since(node_id, epoch)
    }

    pub(crate) fn start(&self) -> Result {
        self.session.start_reading()?;
        self.session.start_cleanup()?;
        self.grants.start(&self.session)
    }

    pub(crate) fn stop_for_kill(&self) {
        self.session.stop_reconnecting();
        self.inodes.close(|| self.session.begin_close());
    }

    pub(crate) fn begin_close(&self) {
        self.session.begin_close();
    }

    pub(crate) fn teardown(self) {
        if let Some(dax) = self.dax() {
            dax.unmount();
        }
        self.session.close();
        drop(self);
    }

    pub(crate) fn options(&self) -> Options {
        self.options
    }

    pub(crate) fn mask_privileged(&self) -> bool {
        self.options.mask_privileged
    }

    pub(crate) fn direct_io(&self) -> bool {
        self.options.direct_io
    }

    pub(crate) fn keeps_xattrs(&self) -> bool {
        self.options.immutable
    }

    pub(crate) fn dax(&self) -> Option<&Arc<DaxMount>> {
        self.dax.as_ref().map(DaxWindow::mount)
    }

    pub(crate) fn writes(&self) -> u64 {
        self.writes.load(Acquire)
    }

    pub(crate) fn count_write(&self) -> u64 {
        self.writes.fetch_add(1, Release) + 1
    }

    pub(crate) fn count_event(&self) -> u64 {
        self.count_write()
    }

    pub(crate) fn lock_owner(&self, owner: bindings::fl_owner_t) -> u64 {
        self.hash_lock_owner(LockOwnerKind::Process, owner as usize as u64)
    }

    pub(crate) fn description_lock_owner(&self) -> u64 {
        let order = self.description_lock_owners.fetch_add(1, Relaxed);
        self.hash_lock_owner(LockOwnerKind::Description, order)
    }

    pub(crate) fn dir_budget_pages(&self) -> usize {
        self.dir_budget_pages.load(Relaxed)
    }

    pub(crate) fn note_dir_budget(&self, pages: usize, grew: bool, reply_bytes: usize) {
        let pages = pages.max(1);
        if grew {
            self.dir_budget_pages.store(pages, Relaxed);
        } else if pages > 1 && reply_bytes < (pages / 2).saturating_mul(PAGE_SIZE) {
            self.dir_budget_pages.store(pages / 2, Relaxed);
        }
    }

    fn hash_lock_owner(&self, kind: LockOwnerKind, value: u64) -> u64 {
        // SAFETY: hashing reads only the key and the values.
        unsafe { bindings::siphash_2u64(kind as u64, value, &self.lock_key) }
    }
}
