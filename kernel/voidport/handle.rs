// SPDX-License-Identifier: GPL-2.0

use core::mem::ManuallyDrop;

use kernel::bindings;
use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::{new_mutex, new_spinlock, Arc, ArcBorrow, Mutex, MutexGuard, SpinLock};
use voidport_proto::ops::dax::WindowAccess;
use voidport_proto::ops::file::{LockDomain, SetlkRequest};
use voidport_session::cache::Pages;
use voidport_transport::task::{current_is_kernel_thread, NoFsScope};
use voidport_transport::wire::Caller;

use crate::cleanup::{Cleanup, Closing};
use crate::connection::Data;
use crate::dir::DirCursors;
use crate::killable_condvar::KillableCondVar;
use crate::lock::owed::{DescriptionUnlocks, TakenUnlocks};
use crate::mapping::{Mapping, Tag};
use crate::mount::Mount;
use crate::node::{VoidportInode, ROOT_NODE_ID};
use crate::ops::file::{whole_file_unlock_of, UnlockSent};
use crate::ops::{Opened, Privileged, Through, Unserved};
use crate::session::Session;

#[derive(Clone, Copy)]
pub(crate) struct LiveBinding {
    pub(crate) generation: u64,
    pub(crate) node_id: u64,
    pub(crate) handle_id: u64,
    pub(crate) pages: Pages,
}

impl LiveBinding {
    pub(crate) fn through(self, caller: Caller) -> Through {
        Through {
            caller,
            node_id: self.node_id,
            handle: self.handle_id,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct OwnedNode {
    generation: u64,
    node_id: u64,
}

impl OwnedNode {
    pub(crate) fn node_id(self) -> u64 {
        self.node_id
    }
}

struct ReopenState {
    in_progress: bool,
    owned_node: Option<OwnedNode>,
}

struct ReopenGuard<'a>(&'a Handle);

impl ReopenGuard<'_> {
    fn finish(self, mut state: MutexGuard<'_, ReopenState>) {
        state.in_progress = false;
        drop(state);
        self.0.reopen_done.notify_all();
        core::mem::forget(self);
    }
}

impl Drop for ReopenGuard<'_> {
    fn drop(&mut self) {
        self.0.reopen.lock().in_progress = false;
        self.0.reopen_done.notify_all();
    }
}

struct GuardedNode<'a> {
    session: &'a Session,
    caller: Caller,
    node: Option<OwnedNode>,
}

impl<'a> GuardedNode<'a> {
    fn root(session: &'a Session, caller: Caller) -> Self {
        Self {
            session,
            caller,
            node: None,
        }
    }

    fn owned(session: &'a Session, generation: u64, caller: Caller, node_id: u64) -> Self {
        Self {
            session,
            caller,
            node: Some(OwnedNode {
                generation,
                node_id,
            }),
        }
    }

    fn node_id(&self) -> u64 {
        self.node.map_or(ROOT_NODE_ID, OwnedNode::node_id)
    }

    fn disarm(mut self) -> Option<OwnedNode> {
        self.node.take()
    }
}

impl Drop for GuardedNode<'_> {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() {
            self.session
                .forget_in(node.generation, self.caller, node.node_id, 1);
        }
    }
}

fn walk_and_open_immutable_in(
    inode: VoidportInode<'_>,
    path: &[u8],
    target_gen: u64,
    caller: Caller,
    flags: u32,
    fatal_only: bool,
) -> Result<Option<(Opened, Option<OwnedNode>)>> {
    let session = inode.session();
    let estale = voidport_transport::errno::estale();
    let mut current = GuardedNode::root(session, caller);
    let mut last_entry = None;
    for component in path
        .split(|&byte| byte == b'/')
        .filter(|part| !part.is_empty())
    {
        match session.lookup_in(target_gen, caller, current.node_id(), component, fatal_only) {
            Ok(None) => return Ok(None),
            Ok(Some(granted)) => match granted.value {
                Some(entry) => {
                    let next = GuardedNode::owned(session, target_gen, caller, entry.node_id.get());
                    drop(current);
                    current = next;
                    last_entry = Some(entry);
                }
                None => return Err(estale),
            },
            Err(error) if error == ENOENT => return Err(estale),
            Err(error) => return Err(error),
        }
    }
    match last_entry {
        Some(entry) => {
            // SAFETY: `inode` is live for this call, and `i_ino` does not
            // change on an immutable mount.
            let expected_ino = unsafe { (*inode.raw()).i_ino };
            if entry.attr.kind != inode.kind()
                || entry.attr.ino != expected_ino
                || entry.attr.size != inode.size()
            {
                return Err(estale);
            }
        }
        None if inode.id() != ROOT_NODE_ID => return Err(estale),
        None => {}
    }
    let open_flags = flags & !(bindings::O_CREAT | bindings::O_EXCL | bindings::O_TRUNC);
    let Some(opened) = (match session.open_handle_in(
        target_gen,
        caller,
        current.node_id(),
        open_flags,
        fatal_only,
    ) {
        Ok(opened) => opened,
        Err(error) if error == ENOENT => return Err(estale),
        Err(error) => return Err(error),
    }) else {
        return Ok(None);
    };
    Ok(Some((opened, current.disarm())))
}

/// # Safety
///
/// `file` is a live voidport file of `inode` on an immutable mount.
pub(crate) unsafe fn reopen_immutable(
    inode: VoidportInode<'_>,
    file: *const bindings::file,
    caller: Caller,
    flags: u32,
    fatal_only: bool,
) -> Result<(Opened, Option<OwnedNode>)> {
    let _scope = NoFsScope::enter();
    let session = inode.session();
    let since = session.refusals();
    // SAFETY: the caller promises `file` is a live voidport file.
    let path = unsafe { crate::vfs::file_relative_path(file) }?;
    loop {
        let pool = session.wait_connected(since, fatal_only)?;
        if let Some(opened) =
            walk_and_open_immutable_in(inode, &path, pool.generation(), caller, flags, fatal_only)?
        {
            return Ok(opened);
        }
        session.wait_replaced(&pool, fatal_only)?;
    }
}

fn release_binding(
    session: &Session,
    caller: Caller,
    flags: u32,
    lock_owner: u64,
    generation: u64,
    handle_id: u64,
) {
    session.release_in(
        generation,
        caller,
        handle_id,
        Closing {
            flags,
            lock_owner: Some(lock_owner),
        },
    );
}

fn forget_node(session: &Session, caller: Caller, node: OwnedNode) {
    session.forget_in(node.generation, caller, node.node_id, 1);
}

struct ServerParts {
    session: Arc<Session>,
    caller: Caller,
    flags: u32,
    lock_owner: u64,
    dir_cursors: Option<Pin<KBox<DirCursors>>>,
    binding: LiveBinding,
    owned_node: Option<OwnedNode>,
}

pub(crate) struct ServerHandle {
    parts: ManuallyDrop<ServerParts>,
}

impl ServerHandle {
    /// # Safety
    ///
    /// `file` is the file being opened.
    pub(crate) unsafe fn of_file(
        mount: &Mount,
        file: *mut bindings::file,
        node_id: u64,
        flags: u32,
        opened: Opened,
    ) -> Self {
        Self {
            parts: ManuallyDrop::new(ServerParts {
                session: mount.shared_session(),
                // SAFETY: the file being opened has its credentials.
                caller: unsafe { Caller::of_file(file) },
                flags,
                lock_owner: mount.description_lock_owner(),
                dir_cursors: None,
                binding: LiveBinding {
                    generation: opened.generation,
                    node_id,
                    handle_id: opened.handle,
                    pages: opened.pages,
                },
                owned_node: None,
            }),
        }
    }

    pub(crate) fn with_owned_node(mut self, owned_node: Option<OwnedNode>) -> Self {
        if let Some(node) = owned_node {
            self.parts.binding.node_id = node.node_id();
        }
        self.parts.owned_node = owned_node;
        self
    }

    pub(crate) fn listing_directory(mut self, budget_pages: usize) -> Result<Self> {
        self.parts.dir_cursors = Some(KBox::pin_init(
            DirCursors::with_budget_pages(budget_pages),
            GFP_KERNEL_ACCOUNT,
        )?);
        Ok(self)
    }

    pub(crate) fn pages(&self) -> Pages {
        self.parts.binding.pages
    }

    pub(crate) fn leased(&self) -> bool {
        !self.parts.binding.pages.bypasses_page_cache()
    }

    fn into_parts(self) -> ServerParts {
        let mut this = ManuallyDrop::new(self);
        // SAFETY: `this` is wrapped in `ManuallyDrop`, so `ServerHandle::drop`
        // will not run and `parts` is taken out once.
        unsafe { ManuallyDrop::take(&mut this.parts) }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        // SAFETY: `into_parts` suppresses `Drop`, so `self.parts` is still
        // initialized and taken out once here.
        let parts = unsafe { ManuallyDrop::take(&mut self.parts) };
        release_binding(
            &parts.session,
            parts.caller,
            parts.flags,
            parts.lock_owner,
            parts.binding.generation,
            parts.binding.handle_id,
        );
        if let Some(node) = parts.owned_node {
            forget_node(&parts.session, parts.caller, node);
        }
    }
}

#[pin_data(PinnedDrop)]
pub(crate) struct Handle {
    session: Arc<Session>,
    caller: Caller,
    flags: u32,
    lock_owner: u64,
    dir_cursors: Option<Pin<KBox<DirCursors>>>,
    #[pin]
    live: SpinLock<LiveBinding>,
    #[pin]
    reopen: Mutex<ReopenState>,
    #[pin]
    reopen_done: KillableCondVar,
    #[pin]
    description_unlocks: DescriptionUnlocks,
}

#[pin_init::pinned_drop]
impl pin_init::PinnedDrop for Handle {
    fn drop(self: Pin<&mut Self>) {
        let binding = *self.live.lock();
        let owned_node = self.reopen.lock().owned_node.take();
        release_binding(
            &self.session,
            self.caller,
            self.flags,
            self.lock_owner,
            binding.generation,
            binding.handle_id,
        );
        if let Some(node) = owned_node {
            forget_node(&self.session, self.caller, node);
        }
    }
}

impl Handle {
    pub(crate) fn dir_cursors(&self) -> Option<&DirCursors> {
        self.dir_cursors.as_deref()
    }

    pub(crate) fn appends(&self) -> bool {
        self.flags & bindings::O_APPEND != 0
    }

    pub(crate) fn writes_in_place(&self) -> bool {
        matches!(
            self.flags & bindings::O_ACCMODE,
            bindings::O_WRONLY | bindings::O_RDWR
        ) && !self.appends()
    }

    pub(crate) fn live_binding(&self) -> LiveBinding {
        *self.live.lock()
    }

    pub(crate) fn live_through(&self) -> Through {
        self.live_binding().through(self.caller)
    }

    pub(crate) fn write(&self, offset: u64, data: &dyn Data, unserved: Unserved) -> Result<u32> {
        self.session.write(
            self.live_through(),
            offset,
            data,
            Privileged::Keep,
            unserved,
            true,
        )
    }

    pub(crate) fn id(&self) -> u64 {
        self.live.lock().handle_id
    }

    pub(crate) fn pages(&self) -> Pages {
        self.live.lock().pages
    }

    /// # Safety
    ///
    /// `file` is the live voidport file of `inode` owning this handle.
    pub(crate) unsafe fn ensure_live(
        &self,
        inode: VoidportInode<'_>,
        file: *const bindings::file,
        fatal_only: bool,
    ) -> Result<LiveBinding> {
        let binding = *self.live.lock();
        if !inode.mount().options().immutable {
            return Ok(binding);
        }
        let session = inode.session();
        if session.serving_generation() == Some(binding.generation) {
            return Ok(binding);
        }
        let _scope = NoFsScope::enter();
        let mut state = self.reopen.lock();
        loop {
            let current = *self.live.lock();
            if session.serving_generation() == Some(current.generation) {
                return Ok(current);
            }
            if state.in_progress {
                state = if fatal_only {
                    self.reopen_done.wait_killable(state)?
                } else {
                    self.reopen_done.wait_interruptible(state)?
                };
                continue;
            }
            state.in_progress = true;
            drop(state);
            let guard = ReopenGuard(self);

            // SAFETY: the caller promises `file` is a live voidport file of
            // `inode` on this immutable mount.
            let (opened, owned_node) =
                unsafe { reopen_immutable(inode, file, self.caller, self.flags, fatal_only)? };
            let new_binding = LiveBinding {
                generation: opened.generation,
                node_id: owned_node.map_or(ROOT_NODE_ID, OwnedNode::node_id),
                handle_id: opened.handle,
                pages: opened.pages,
            };

            let mut state = self.reopen.lock();
            let old_binding = *self.live.lock();
            if !old_binding.pages.bypasses_page_cache() {
                inode.streams().remove_handle(old_binding.handle_id);
            }
            if !new_binding.pages.bypasses_page_cache() {
                inode.streams().add_handle(new_binding.handle_id);
            }
            *self.live.lock() = new_binding;
            let prev_owned = core::mem::replace(&mut state.owned_node, owned_node);
            guard.finish(state);

            release_binding(
                &self.session,
                self.caller,
                self.flags,
                self.lock_owner,
                old_binding.generation,
                old_binding.handle_id,
            );
            if let Some(node) = prev_owned {
                forget_node(&self.session, self.caller, node);
            }
            return Ok(new_binding);
        }
    }

    pub(crate) fn lock_owner(&self) -> u64 {
        self.lock_owner
    }

    pub(crate) fn window_access(&self) -> Option<WindowAccess> {
        match self.flags & bindings::O_ACCMODE {
            bindings::O_RDONLY => Some(WindowAccess::Read),
            bindings::O_RDWR => Some(WindowAccess::ReadWrite),
            _ => None,
        }
    }

    pub(crate) fn leased(&self) -> bool {
        !self.pages().bypasses_page_cache()
    }

    pub(crate) fn reserve_description_unlock(
        &self,
        generation: u64,
        through: Through,
        placing: &SetlkRequest,
    ) -> Result {
        self.description_unlocks
            .reserve(placing.domain(), generation, || {
                Cleanup::lock(
                    through.caller,
                    through.node_id,
                    whole_file_unlock_of(placing),
                    Some(generation),
                )
            })
    }

    pub(crate) fn mark_description_lock_placed(&self, domain: LockDomain, generation: u64) {
        self.description_unlocks.mark_placed(domain, generation);
    }

    fn take_description_unlocks(&self) -> TakenUnlocks {
        self.description_unlocks.take_all()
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
/// `file` is the file being opened on `inode`.
pub(crate) unsafe fn attach(
    inode: VoidportInode<'_>,
    file: *mut bindings::file,
    server: ServerHandle,
) -> Result {
    let handle = Arc::pin_init(
        pin_init::pin_init_scope(move || {
            let parts = server.into_parts();
            Ok(pin_init!(Handle {
                session: parts.session,
                caller: parts.caller,
                flags: parts.flags,
                lock_owner: parts.lock_owner,
                dir_cursors: parts.dir_cursors,
                live <- new_spinlock!(parts.binding, "voidport::handle_live"),
                reopen <- new_mutex!(
                    ReopenState {
                        in_progress: false,
                        owned_node: parts.owned_node,
                    },
                    "voidport::handle_reopen"
                ),
                reopen_done <- KillableCondVar::new(
                    kernel::optional_name!("voidport::handle_reopen_done"),
                    kernel::static_lock_class!(),
                ),
                description_unlocks <- DescriptionUnlocks::new(),
            }))
        }),
        GFP_KERNEL,
    )?;
    if handle.writes_in_place() {
        inode.writers().add(&handle)?;
    }
    if handle.leased() {
        inode.streams().add_handle(handle.id());
    }
    // SAFETY: `file` is the open file; its private data contains the reference
    // to the handle until release removes it.
    unsafe { (*file).private_data = Arc::into_raw(handle).cast_mut().cast::<c_void>() };
    Ok(())
}

/// # Safety
///
/// `file` is a file of `inode` that nothing uses any more.
pub(crate) unsafe fn detach(inode: VoidportInode<'_>, file: *mut bindings::file) {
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
    inode.streams().remove_handle(handle.id());
    if handle.writes_in_place() {
        let mapping = inode.mapping();
        // SAFETY: `mapping` is live for `inode`.
        unsafe { bindings::filemap_fdatawrite(mapping.as_ptr()) };
        inode.writers().remove(handle.id(), mapping);
    }
    for unlock in unlocks {
        send_unlock(&handle, unlock);
    }
}

fn send_unlock(handle: &Arc<Handle>, unlock: KBox<Cleanup>) {
    let Some((generation, through, body)) = unlock.unlock_request() else {
        return;
    };
    let session = &handle.session;
    if current_is_kernel_thread() {
        session.after_close(unlock, handle);
        return;
    }
    match session.unlock_in(generation, through, body) {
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
