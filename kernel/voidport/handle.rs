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
use crate::mapping::{Mapping, Tag};
use crate::mount::Mount;
use crate::ops::file::{whole_file_unlock_of, UnlockSent};
use crate::ops::{Opened, Privileged, Through, Unserved};
use crate::session::Session;
use crate::task::{current_is_kernel_thread, FatalSignalsOnly};
use crate::wire::Caller;

pub(crate) struct ServerHandle {
    session: &'static Session,
    caller: Caller,
    id: u64,
    flags: u32,
    pages: Pages,
    generation: u64,
    lock_owner: u64,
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

    pub(crate) fn listing_directory(mut self, budget_pages: usize) -> Result<Self> {
        self.dir_cursors = Some(KBox::pin_init(
            DirCursors::with_budget_pages(budget_pages),
            GFP_KERNEL_ACCOUNT,
        )?);
        Ok(self)
    }

    pub(crate) fn pages(&self) -> Pages {
        self.pages
    }

    pub(crate) fn leased(&self) -> bool {
        !self.pages.bypasses_page_cache()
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

#[pin_data]
pub(crate) struct Handle {
    server: ServerHandle,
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

    pub(crate) fn generation(&self) -> u64 {
        self.server.generation
    }

    pub(crate) fn lock_owner(&self) -> u64 {
        self.server.lock_owner
    }

    pub(crate) fn window_access(&self) -> Option<WindowAccess> {
        match self.server.flags & bindings::O_ACCMODE {
            bindings::O_RDONLY => Some(WindowAccess::Read),
            bindings::O_RDWR => Some(WindowAccess::ReadWrite),
            _ => None,
        }
    }

    pub(crate) fn leased(&self) -> bool {
        self.server.leased()
    }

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

    pub(crate) fn mark_description_lock_placed(&self, domain: LockDomain) {
        if let Some(unlock) = self.description_unlocks.lock().of(domain) {
            unlock.mark_placed();
        }
    }

    fn take_description_unlocks(&self) -> DescriptionUnlocks {
        core::mem::take(&mut *self.description_unlocks.lock())
    }
}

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

struct WriterSet {
    open: RBTree<u64, Arc<Handle>>,
    retained: Option<Arc<Handle>>,
}

#[pin_data]
pub(crate) struct Writers {
    #[pin]
    state: SpinLock<WriterSet>,
}

impl Writers {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            state <- new_spinlock!(
                WriterSet {
                    open: RBTree::new(),
                    retained: None,
                },
                "voidport::writers"
            ),
        })
    }

    fn add(&self, handle: &Arc<Handle>) -> Result {
        let entry = RBTreeNode::new(handle.id(), handle.clone(), GFP_KERNEL)?;
        let (replaced, retained) = {
            let mut state = self.state.lock();
            (state.open.insert(entry), state.retained.take())
        };
        drop(replaced);
        drop(retained);
        Ok(())
    }

    pub(crate) fn first(&self) -> Option<Arc<Handle>> {
        let state = self.state.lock();
        let first = state
            .open
            .values()
            .next()
            .or(state.retained.as_ref())
            .cloned();
        first
    }

    fn remove(&self, id: u64, mapping: &Mapping) {
        let released = {
            let mut state = self.state.lock();
            let removed = state.open.remove(&id);
            if state.open.is_empty() && has_pending_writeback(mapping) {
                removed.and_then(|handle| state.retained.replace(handle))
            } else {
                removed
            }
        };
        drop(released);
    }

    pub(crate) fn release_if_clean(&self, mapping: &Mapping) {
        let released = {
            let mut state = self.state.lock();
            if state.open.is_empty() && !has_pending_writeback(mapping) {
                state.retained.take()
            } else {
                None
            }
        };
        drop(released);
    }

    pub(crate) fn clear(&self) {
        let (open, retained) = {
            let mut state = self.state.lock();
            (core::mem::take(&mut state.open), state.retained.take())
        };
        drop(open);
        drop(retained);
    }
}

fn has_pending_writeback(mapping: &Mapping) -> bool {
    mapping.is_tagged(Tag::Dirty) || mapping.is_tagged(Tag::Writeback)
}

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
        // SAFETY: the inode of the file being released is live and
        // initialised.
        unsafe {
            let mapping = crate::inode::Inode::from_raw(inode).mapping();
            bindings::filemap_fdatawrite(mapping.as_ptr());
            crate::node::writers(inode).remove(handle.id(), mapping);
        }
    }
    for unlock in unlocks {
        send_unlock(&handle, unlock);
    }
}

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
