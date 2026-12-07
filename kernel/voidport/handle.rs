// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::{new_mutex, new_spinlock, Arc, ArcBorrow, Mutex, SpinLock};
use voidport_proto::ops::dax::WindowAccess;
use voidport_proto::ops::file::{LockDomain, SetlkRequest};
use voidport_session::cache::Pages;

use crate::cleanup::{Cleanup, Closing};
use crate::connection::Data;
use crate::dir::DirCursors;
use crate::mount::Mount;
use crate::ops::file::{whole_file_unlock_of, UnlockSent};
use crate::ops::{Opened, Privileged, Through, Unserved};
use crate::session::Session;
use crate::task::{current_is_kernel_thread, FatalSignalsOnly};
use crate::wire::Caller;

/// A handle that the server opened for a file. A Release gives it back once
/// it drops.
pub(crate) struct ServerHandle {
    session: &'static Session,
    caller: Caller,
    id: u64,
    flags: u32,
    pages: Pages,
    /// The session in which the server opened the handle.
    generation: u64,
    /// The wire lock owner of the open file description: the owner of the
    /// `flock(2)` lock and the `F_OFD_SETLK` locks of the description, unique
    /// within the mount.
    lock_owner: u64,
    /// The positions of the listings through an open directory, `None` for
    /// any other file.
    dir_cursors: Option<Pin<KBox<DirCursors>>>,
}

impl ServerHandle {
    /// # Safety
    ///
    /// `file` is the file being opened.
    pub(crate) unsafe fn of_file(
        mount: &'static Mount,
        file: *mut bindings::file,
        flags: u32,
        opened: Opened,
    ) -> Self {
        Self {
            session: &mount.session,
            // SAFETY: the file being opened has its credentials.
            caller: unsafe { Caller::of_file(file) },
            id: opened.handle,
            flags,
            pages: opened.pages,
            generation: opened.generation,
            lock_owner: mount.description_lock_owner(),
            dir_cursors: None,
        }
    }

    /// The handle of an open directory, with a table for the positions of
    /// its listings.
    pub(crate) fn listing_directory(mut self) -> Result<Self> {
        self.dir_cursors = Some(KBox::pin_init(DirCursors::new(), GFP_KERNEL_ACCOUNT)?);
        Ok(self)
    }

    pub(crate) fn pages(&self) -> Pages {
        self.pages
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.session.release(
            self.caller,
            self.id,
            Closing {
                flags: self.flags,
                lock_owner: Some(self.lock_owner),
            },
        );
    }
}

/// The handle of an open file description.
#[pin_data]
pub(crate) struct Handle {
    server: ServerHandle,
    /// The unlocks reserved for the locks that the description places.
    #[pin]
    description_unlocks: Mutex<DescriptionUnlocks>,
}

impl Handle {
    pub(crate) fn dir_cursors(&self) -> Option<&DirCursors> {
        self.server.dir_cursors.as_deref()
    }

    pub(crate) fn appends(&self) -> bool {
        self.server.flags & bindings::O_APPEND != 0
    }

    pub(crate) fn writes_in_place(&self) -> bool {
        matches!(
            self.server.flags & bindings::O_ACCMODE,
            bindings::O_WRONLY | bindings::O_RDWR
        ) && !self.appends()
    }

    pub(crate) fn write(
        &self,
        node_id: u64,
        offset: u64,
        data: &dyn Data,
        unserved: Unserved,
    ) -> Result<u32> {
        let through = Through {
            caller: self.server.caller,
            node_id,
            handle: self.server.id,
        };
        self.server
            .session
            .write(through, offset, data, Privileged::Keep, unserved)
    }

    pub(crate) fn id(&self) -> u64 {
        self.server.id
    }

    /// The session in which the server opened the handle.
    pub(crate) fn generation(&self) -> u64 {
        self.server.generation
    }

    /// The wire lock owner of the open file description.
    pub(crate) fn lock_owner(&self) -> u64 {
        self.server.lock_owner
    }

    /// What the server maps of the file into the DAX window through the
    /// handle: for reading through a handle that may read, and for writing
    /// as well through one that may also write. `None` for a handle that may
    /// not read, through which the server maps nothing.
    pub(crate) fn window_access(&self) -> Option<WindowAccess> {
        match self.server.flags & bindings::O_ACCMODE {
            bindings::O_RDONLY => Some(WindowAccess::Read),
            bindings::O_RDWR => Some(WindowAccess::ReadWrite),
            _ => None,
        }
    }

    pub(crate) fn pages(&self) -> Pages {
        self.server.pages
    }

    /// Whether the server leases the file, so the mount caches its pages.
    pub(crate) fn leased(&self) -> bool {
        !self.server.pages.bypasses_page_cache()
    }

    /// Reserves the unlock of every lock of the description in the lock
    /// domain of `placing`, a Setlk through `through`, unless that domain has
    /// one. The release of the description sends the unlock once a Setlk in
    /// that domain may have placed a lock
    /// ([`Handle::mark_description_lock_placed`]).
    pub(crate) fn reserve_description_unlock(
        &self,
        through: Through,
        placing: &SetlkRequest,
    ) -> Result {
        let domain = placing.domain();
        if self.description_unlocks.lock().of(domain).is_some() {
            return Ok(());
        }
        let unlock = Cleanup::lock(
            through.caller,
            through.node_id,
            whole_file_unlock_of(placing),
        )?;
        let mut unlocks = self.description_unlocks.lock();
        let reserved = unlocks.of(domain);
        if reserved.is_none() {
            *reserved = Some(unlock);
        }
        Ok(())
    }

    /// Records that a Setlk in `domain`, which the server did not answer with
    /// an error, may have placed a lock of the description, so that the
    /// release of the description sends the unlock reserved for `domain`.
    pub(crate) fn mark_description_lock_placed(&self, domain: LockDomain) {
        if let Some(unlock) = self.description_unlocks.lock().of(domain) {
            unlock.mark_placed();
        }
    }

    fn take_description_unlocks(&self) -> DescriptionUnlocks {
        core::mem::take(&mut *self.description_unlocks.lock())
    }
}

/// The reserved unlocks of the locks of an open file description, one for
/// each lock domain that the description placed a lock in.
#[derive(Default)]
struct DescriptionUnlocks {
    flock: Option<KBox<Cleanup>>,
    record: Option<KBox<Cleanup>>,
}

impl DescriptionUnlocks {
    fn of(&mut self, domain: LockDomain) -> &mut Option<KBox<Cleanup>> {
        match domain {
            LockDomain::Flock => &mut self.flock,
            LockDomain::Record => &mut self.record,
        }
    }
}

impl IntoIterator for DescriptionUnlocks {
    type Item = KBox<Cleanup>;
    type IntoIter = core::iter::Flatten<core::array::IntoIter<Option<KBox<Cleanup>>, 2>>;

    fn into_iter(self) -> Self::IntoIter {
        [self.flock, self.record].into_iter().flatten()
    }
}

/// Writeback sends the stores of shared mappings through the first handle.
#[pin_data]
pub(crate) struct Writers {
    #[pin]
    handles: SpinLock<RBTree<u64, Arc<Handle>>>,
}

impl Writers {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            handles <- new_spinlock!(RBTree::new(), "voidport::writers"),
        })
    }

    fn add(&self, handle: &Arc<Handle>) -> Result {
        let entry = RBTreeNode::new(handle.id(), handle.clone(), GFP_KERNEL)?;
        // The server gives every open its own handle, so nothing is replaced.
        let replaced = self.handles.lock().insert(entry);
        drop(replaced);
        Ok(())
    }

    pub(crate) fn first(&self) -> Option<Arc<Handle>> {
        let handles = self.handles.lock();
        let first = handles.values().next().cloned();
        first
    }

    /// The last handle stays while the mapping is `dirty`: a writeback that a
    /// fatal signal ended leaves dirty folios for a later writeback, and the
    /// eviction of the inode gives the handle back.
    fn remove(&self, id: u64, dirty: bool) {
        let removed = {
            let mut handles = self.handles.lock();
            let stays = dirty && handles.keys().nth(1).is_none();
            if stays {
                None
            } else {
                handles.remove(&id)
            }
        };
        // Giving the handle back acquires a lock that sleeps, so it waits until
        // the spinlock is released.
        drop(removed);
    }

    pub(crate) fn clear(&self) {
        let all = core::mem::take(&mut *self.handles.lock());
        drop(all);
    }
}

/// A handle that cannot be stored drops, which gives it back to the server, so
/// no handle remains open there without a file that uses it.
///
/// # Safety
///
/// `file` is the file being opened, and `inode` its live, initialised inode.
pub(crate) unsafe fn attach(
    inode: *mut bindings::inode,
    file: *mut bindings::file,
    server: ServerHandle,
) -> Result {
    let handle = Arc::pin_init(
        pin_init!(Handle {
            server,
            description_unlocks <- new_mutex!(
                DescriptionUnlocks::default(),
                "voidport::description_unlocks"
            ),
        }),
        GFP_KERNEL,
    )?;
    if handle.writes_in_place() {
        // SAFETY: the caller promises a live, initialised inode.
        unsafe { crate::node::writers(inode) }.add(&handle)?;
    }
    if handle.leased() {
        // SAFETY: as above.
        unsafe { crate::node::streams(inode) }.add_handle(handle.id());
    }
    // SAFETY: `file` is the open file; its private data contains the reference
    // to the handle until release removes it.
    unsafe { (*file).private_data = Arc::into_raw(handle).cast_mut().cast::<c_void>() };
    Ok(())
}

/// The locks of the open file description end at the release of the
/// description, before the Release of the handle, which may wait for the
/// cleanup worker or for the eviction of the inode.
///
/// # Safety
///
/// `file` is a file of the live, initialised `inode` that nothing uses any
/// more.
pub(crate) unsafe fn detach(inode: *mut bindings::inode, file: *mut bindings::file) {
    // SAFETY: the private data of the file is the reference to the handle
    // `attach` stored, or null when it stored none.
    let handle = unsafe {
        let private = (*file).private_data;
        if private.is_null() {
            return;
        }
        (*file).private_data = core::ptr::null_mut();
        Arc::from_raw(private.cast::<Handle>())
    };
    let unlocks = handle.take_description_unlocks();
    // SAFETY: the inode of the file being released is live and initialised.
    unsafe { crate::node::streams(inode) }.remove_handle(handle.id());
    if handle.writes_in_place() {
        // A failed writeback leaves its error on the mapping, for the next
        // fsync of the file.
        // SAFETY: the inode of the file being released is live and
        // initialised.
        unsafe {
            let mapping = crate::inode::Inode::from_raw(inode).mapping();
            bindings::filemap_fdatawrite(mapping.as_ptr());
            let dirty = mapping.is_tagged(crate::mapping::Tag::Dirty);
            crate::node::writers(inode).remove(handle.id(), dirty);
        }
    }
    for unlock in unlocks {
        send_unlock(&handle, unlock);
    }
}

/// Sends `unlock`, a reserved unlock of locks of the open file description of
/// `handle`, from the task that releases the description, in the session that
/// opened the handle. Once that session ended, the server ended the locks with
/// it, so the unlock never goes to a later session and never waits for one.
///
/// Only a fatal signal ends the wait for the reply of a task that a signal can
/// wake. A task that a signal cannot wake, such as an exiting one, waits until
/// the reply arrives, the connection is lost or the session ends. A kernel
/// thread, such as the worker of delayed file releases, never waits for the
/// server: it hands the unlock to the cleanup worker, as does a task whose
/// unlock got no answer while the session lasts. The cleanup worker sends the
/// unlock ahead of the Release of the handle.
fn send_unlock(handle: &Arc<Handle>, unlock: KBox<Cleanup>) {
    let Some((through, body)) = unlock.unlock_request() else {
        return;
    };
    let session = handle.server.session;
    if current_is_kernel_thread() {
        session.after_close(unlock, handle);
        return;
    }
    let sent = {
        let _signals = FatalSignalsOnly::enter();
        session.unlock_in(handle.generation(), through, body)
    };
    match sent {
        UnlockSent::Answered | UnlockSent::SessionEnded => {}
        UnlockSent::Unanswered => session.after_close(unlock, handle),
    }
}

/// # Safety
///
/// `file` must be a live file opened by this filesystem.
pub(crate) unsafe fn handle_of(file: *const bindings::file) -> Option<u64> {
    // SAFETY: the caller upholds the contract of this function.
    unsafe { file_handle(file) }.map(Handle::id)
}

/// # Safety
///
/// `file` must be a live file opened by this filesystem.
pub(crate) unsafe fn shared_handle(file: *const bindings::file) -> Option<Arc<Handle>> {
    // SAFETY: the caller promises `file` is a live voidport file; its private
    // data is the reference `attach` stored, or null before it opened.
    let private = unsafe { (*file).private_data.cast::<Handle>() };
    if private.is_null() {
        return None;
    }
    // SAFETY: the reference of the file lasts while the file is live.
    Some(unsafe { ArcBorrow::from_raw(private) }.into())
}

/// # Safety
///
/// `file` must be a live file opened by this filesystem, and outlive the
/// reference.
pub(crate) unsafe fn file_handle<'a>(file: *const bindings::file) -> Option<&'a Handle> {
    // SAFETY: the caller promises `file` is a live voidport file; its private
    // data is the reference to its handle, or null before it opened.
    unsafe { (*file).private_data.cast::<Handle>().as_ref() }
}
