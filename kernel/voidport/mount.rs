// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::atomic::{Acquire, Atomic, Release};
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
    /// Every read and write goes past the page cache, as with `O_DIRECT`.
    pub(crate) direct_io: bool,
    /// The server confirmed that nothing beneath the mount changes while
    /// its delegations are held, so the session grants the names, absences
    /// and attributes it can, and the mount keeps extended attributes under
    /// those grants.
    pub(crate) immutable: bool,
}

pub(crate) struct Mount {
    pub(crate) session: Arc<Session>,
    /// Every inode of the mount.
    pub(crate) inodes: Arc<Inodes>,
    pub(crate) grants: Arc<MountCache>,
    /// The DAX window of the device of the server, on a device with one.
    dax: Option<DaxWindow>,
    options: Options,
    /// How many writes this mount applied: the count the session core places
    /// replies with attributes by.
    writes: Atomic<u64>,
    lock_key: bindings::siphash_key_t,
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

    /// Whether the mount keeps the extended attributes of the nodes whose
    /// names are granted.
    pub(crate) fn keeps_xattrs(&self) -> bool {
        self.options.immutable
    }

    /// The DAX window of the mount, or `None` for a server behind no device
    /// with one.
    pub(crate) fn dax(&self) -> Option<&Arc<DaxMount>> {
        self.dax.as_ref().map(DaxWindow::mount)
    }

    /// A caller reads it before it sends a request whose reply includes
    /// attributes.
    pub(crate) fn writes(&self) -> u64 {
        self.writes.load(Acquire)
    }

    pub(crate) fn count_write(&self) -> u64 {
        self.writes.fetch_add(1, Release) + 1
    }

    /// Advances the count without a write, so that a reply to a request sent
    /// after an event of the mount can be told from a reply to one sent
    /// before it. Returns the count of the event.
    pub(crate) fn count_event(&self) -> u64 {
        self.count_write()
    }

    /// A hash keyed for this mount, so no kernel address is sent to the
    /// server.
    pub(crate) fn lock_owner(&self, owner: bindings::fl_owner_t) -> u64 {
        // SAFETY: hashing reads only the key and the value.
        unsafe { bindings::siphash_1u64(owner as usize as u64, &self.lock_key) }
    }
}
