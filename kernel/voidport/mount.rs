// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::atomic::{Acquire, Atomic, Relaxed, Release};
use kernel::sync::Arc;

use crate::dax::{DaxMount, DaxWindow};
use crate::grants::{FillGate, MountCache};
use crate::handshake::Server;
use crate::inodes::Inodes;
use crate::session::Session;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Options {
    pub(crate) server: Server,
    pub(crate) mask_privileged: bool,
    pub(crate) direct_io: bool,
    pub(crate) immutable: bool,
}

pub(crate) struct Mount {
    pub(crate) session: Arc<Session>,
    pub(crate) inodes: Arc<Inodes>,
    pub(crate) grants: Arc<MountCache>,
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
