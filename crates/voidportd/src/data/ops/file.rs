use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Arc, Weak};

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_control::HostDirectIo;
use voidport_memory::Promise;
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::message::Request;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::file::{
    FileLock, FlushRequest, FlushResponse, FsyncRequest, FsyncResponse, GetlkRequest,
    GetlkResponse, LockDomain, OpenRequest, OpenResponse, ReleaseRequest, ReleaseResponse,
    SetlkRequest, SetlkResponse, fsync_flags, lock_type, open_flags, release_flags, setlk_flags,
};
use voidport_proto::ops::recall::{
    RecalledRequest, RecalledResponse, RelinquishRequest, RelinquishResponse,
};
use zerocopy::byteorder::little_endian::{U32, U64};

use super::{Context, OpResult, Reply};
use crate::data::cache::{Grant, Pages, Unserved};
use crate::data::descriptor_budget::AskedBack;
use crate::data::handle::{Backing, DirHandle, DirectoryFlocks, FileHandle, Handle};
use crate::data::locks::{
    Blocked, FileFlocks, FileLocks, HostGrant, HostLockWaiters, Leaving, LockRequester, LockRoom,
    Placed, Released, WaitingThread, Wanted,
};
use crate::data::node::Node;
use crate::data::session::{Link, Session};
use crate::data::unnamed::NodeFd;
use crate::host::lock::{Conflict, FlockMode, Interrupt, LockKind, LockRange};
use crate::host::open::reopen;
use crate::host::{Description, Io};

mod create;

pub use create::{Created, PendingCreate, create, finish_create};

/// `O_CREAT`, `O_EXCL`, `O_NOFOLLOW`, `O_DIRECTORY` and `O_PATH` are dropped,
/// because the server has already resolved the node under containment.
///
/// `O_APPEND` survives: the host descriptor carrying the flag places the
/// appends of a guest at the true end of the file, so removing it would turn
/// concurrent appends from two mounts into silent overwrites.
fn open_flags(raw: u32, posture: HostDirectIo) -> OFlags {
    let requested = OFlags::from_bits_truncate(raw);
    let allowed = OFlags::RDONLY
        | OFlags::WRONLY
        | OFlags::RDWR
        | OFlags::APPEND
        | OFlags::TRUNC
        | OFlags::NONBLOCK
        | OFlags::DSYNC
        | OFlags::SYNC
        | OFlags::NOATIME;
    let direct = match posture {
        HostDirectIo::Cached => OFlags::empty(),
        HostDirectIo::Passthrough => requested & OFlags::DIRECT,
        HostDirectIo::Always => OFlags::DIRECT,
    };
    (requested & allowed) | direct
}

fn writes(flags: OFlags) -> bool {
    flags.contains(OFlags::WRONLY) || flags.contains(OFlags::RDWR) || flags.contains(OFlags::TRUNC)
}

/// Permission is checked exactly here, once: a graft downgraded to read-only
/// afterwards leaves this handle alone, as a local `chmod` leaves open
/// descriptors alone.
///
/// The open waits while the cache recalls the pages of a lease the open would
/// break, including a lease of its own session. Only a session that a recall
/// can contact is leased a file: one with a share subscription and an open
/// window.
pub fn open(
    context: &Context<'_>,
    request: Request<'_, OpenRequest>,
    mut place: Promise,
    mut lock_set: Promise,
) -> Result<Reply, Unserved> {
    let session = context.session;
    let node = session.node(request.head().node_id.get())?;
    let namespace = session.namespace();
    let flags = open_flags(request.body().flags.get(), namespace.direct_io());
    // Enforcement is unconditional: an open for write through a read-only node
    // is `EROFS` whether that node is a file or a directory.
    if writes(flags) {
        node.require_writable()?;
    }
    if node.is_directory() {
        let (listed, pinned) = session.open_listing(&node)?;
        let flocks = match node.identity() {
            Some(identity) => DirectoryFlocks::Host(session.locks().join(identity, &mut lock_set)?),
            None => DirectoryFlocks::Synthesized(session.synthesized_flocks().open(node.ino)),
        };
        let directory = Handle::Directory(Arc::new(DirHandle::new(listed, flocks)));
        let handle = session
            .handles()
            .insert(&mut place, node.id, directory, pinned);
        return Ok(context.reply(&OpenResponse {
            handle: U64::new(handle),
            flags: U32::ZERO,
            reserved: U32::ZERO,
        })?);
    }

    let pinned = node.descriptor(&namespace)?.ok_or(Errno::STALE)?;
    let file = handle(session, &node, &pinned, flags, &mut None, &mut lock_set)?;
    let pages = reply_flags(file.grant());
    let handle = session.handles().insert(
        &mut place,
        node.id,
        Handle::File(Arc::new(file)),
        Some(pinned),
    );
    Ok(context.reply(&OpenResponse {
        handle: U64::new(handle),
        flags: U32::new(pages),
        reserved: U32::ZERO,
    })?)
}

/// The cache stores the path descriptor while a handle is open, which lets an
/// open file work through eviction: the budget bounds what the cache stores,
/// and the reference of a handle is separate.
///
/// `created` is the descriptor a create made the file with, which the cache of
/// the file takes once it describes the file with it.
pub(super) fn handle(
    session: &Session,
    node: &Node,
    pinned: &NodeFd,
    flags: OFlags,
    created: &mut Option<OwnedFd>,
    lock_set: &mut Promise,
) -> Result<FileHandle, Unserved> {
    let locks = session
        .locks()
        .join(node.identity().ok_or(Errno::STALE)?, lock_set)?;
    let backing = match node.cache_or_make(session.recalls(), session.leases()) {
        Some(cache) => Backing::Session(cache.open(pinned, flags, &locks, created)?),
        None => Backing::Own(
            session
                .descriptor_budget()
                .open_making_room(|| Io::reopen(pinned.as_fd(), flags))?,
        ),
    };
    Ok(FileHandle::new(backing, locks, flags))
}

fn reply_flags(grant: Option<&Grant>) -> u32 {
    match grant.map(Grant::pages) {
        Some(Pages::Kept) => open_flags::KEEP_CACHE,
        Some(Pages::Uncached) => open_flags::UNCACHED,
        Some(Pages::Taken) | None => 0,
    }
}

pub fn file_of(session: &Session, handle: u64) -> Result<Arc<FileHandle>, Errno> {
    let file = session.handles().file(handle)?;
    if let Some(grant) = file.grant() {
        grant.used();
    }
    Ok(file)
}

/// Clear first, write second, which is the order a local filesystem uses. A
/// clear that cannot be carried out fails the write before a byte is written.
/// A handle that is not open for writing clears nothing: a local filesystem
/// refuses that write before it removes any privilege.
pub fn clear_privileged(
    session: &crate::data::session::Session,
    node_id: u64,
) -> Result<(), Errno> {
    let node = session.node(node_id)?;
    let namespace = session.namespace();
    let privileged = session.privileged(&namespace);
    session.strip_written(&namespace, &privileged, &node)
}

pub fn recalled(context: &Context<'_>, request: Request<'_, RecalledRequest>) -> OpResult {
    context
        .session
        .recalls()
        .replied(request.body().recall.get());
    context.reply(&RecalledResponse {
        reserved: U32::ZERO,
    })
}

pub fn relinquish(context: &Context<'_>, _request: Request<'_, RelinquishRequest>) -> OpResult {
    context.session.relinquish();
    context.reply(&RelinquishResponse {
        reserved: U32::ZERO,
    })
}

/// The lock set of the file outlives the handle while another handle on the
/// file is open, because a lock belongs to its holder for the whole file. Once
/// the last handle goes, every lock in the set is released.
///
/// `Release` removes the handle from the table before it unlocks the locks
/// placed through the handle, so a later lock request does not find the
/// handle. A request that found the handle earlier fails with `EBADF` after
/// [`Handle::release`] calls [`crate::data::locks::HandleRelease::release`],
/// unless the set recorded the lock before that call. `Release` then unlocks
/// that lock when it is the `flock(2)` lock of the handle or a record lock of
/// `lock_owner`.
pub fn release(context: &Context<'_>, request: Request<'_, ReleaseRequest>) -> OpResult {
    let body = request.body();
    let handle = body.handle.get();
    let released = context.session.handles().remove(handle);
    if let Some(released) = released {
        let unlocks = body.release_flags.get() & release_flags::UNLOCK != 0;
        released.release(handle, unlocks.then_some(body.lock_owner.get()));
    }
    context.reply(&ReleaseResponse {})
}

/// POSIX drops the record locks of a process when it closes any descriptor for
/// the file, and `flush` is where a client reports that. Nothing is synced
/// here.
pub fn flush(context: &Context<'_>, request: Request<'_, FlushRequest>) -> OpResult {
    let body = request.body();
    let file = context.session.handles().file(body.handle.get())?;
    file.locks().release_holder(body.lock_owner.get());
    context.reply(&FlushResponse {})
}

/// A directory handle syncs the host directory, as a local filesystem does: a
/// caller that syncs the directory after syncing a file asks for those entries
/// to be durable.
pub fn fsync(context: &Context<'_>, request: Request<'_, FsyncRequest>) -> Result<Reply, Unserved> {
    let body = request.body();
    let handle = body.handle.get();
    let datasync = body.flags.get() & fsync_flags::DATASYNC != 0;
    // Cloned out, so the handle table is not held across the sync.
    let found = context.session.handles().get(handle);
    match found {
        Some(Handle::File(file)) => sync(file.io()?.fd(), datasync)?,
        Some(Handle::Directory(_)) => sync_directory(context, handle, datasync)?,
        None => return Err(Errno::BADF.into()),
    }
    Ok(context.reply(&FsyncResponse {})?)
}

fn sync(fd: impl AsFd, datasync: bool) -> Result<(), Errno> {
    if datasync {
        rustix::fs::fdatasync(fd)?;
    } else {
        rustix::fs::fsync(fd)?;
    }
    Ok(())
}

/// The handle has a listing and no descriptor, and the cached `O_PATH`
/// descriptor of the node cannot be synced, so the directory is reopened for
/// the sync.
fn sync_directory(context: &Context<'_>, handle: u64, datasync: bool) -> Result<(), Errno> {
    let session = context.session;
    let node_id = session.handles().node_of(handle).ok_or(Errno::BADF)?;
    let node = session.node(node_id)?;
    let Some(pinned) = node.descriptor(&session.namespace())? else {
        return Ok(());
    };
    let directory = session
        .descriptor_budget()
        .open_making_room(|| reopen(pinned.as_fd(), OFlags::RDONLY | OFlags::DIRECTORY))?;
    sync(&directory, datasync)
}

/// A query never creates a description. The other lock holders of the session
/// are checked first, then everybody else through the description the locks of
/// the session are on, so its own locks return unlocked as POSIX requires.
/// Without a lock on the file the description of the handle is checked, which
/// has no lock either, so a guest cannot make the server spend a host
/// descriptor per invented lock holder id.
pub fn getlk(context: &Context<'_>, request: Request<'_, GetlkRequest>) -> Result<Reply, Unserved> {
    let body = request.body();
    let file = context.session.handles().file(body.handle.get())?;
    let (kind, range) = lock_request(&body.lock)?;
    let description = file.lock_description()?;
    let conflict = file
        .locks()
        .test(body.lock.owner.get(), kind, range, &description)?;
    Ok(context.reply(&GetlkResponse {
        lock: conflict_reply(&body.lock, conflict),
    })?)
}

#[derive(Debug)]
pub enum Locked {
    Answered(Reply),
    Waiting(LockWait),
    /// Nothing changed: the host failed to allocate what the lock needs.
    NeedsRoom(Wanted),
}

/// The locks of the wire lock holders of the session are on one open file
/// description per file, because locks placed through one description coalesce
/// instead of conflicting. Every handle on the file places the locks of its
/// lock holder there, because a POSIX lock belongs to its process for the whole
/// file (see [`crate::data::locks`]). A lock of a kind the access of the handle
/// does not cover fails with `EBADF`. A lock never waits for the lease that the
/// requests of the session on the file wait for, since it neither reads nor
/// writes the file ([`FileHandle::lock_description`]).
///
/// The description exists only while a lock holder has a lock through it or a
/// blocking request waits.
///
/// A conflict on a request that asked to wait becomes a [`LockWait`], which
/// waits for the lock in its way to change.
///
/// `room` is the room that an earlier run of the request asked for in
/// [`Locked::NeedsRoom`].
///
/// A `flock(2)` lock ([`LockDomain::Flock`]) goes to the `flock` set of the
/// file instead, on a regular file or a directory, whatever access the handle
/// was opened with.
pub fn setlk(
    context: &Context<'_>,
    request: Request<'_, SetlkRequest>,
    room: Option<LockRoom>,
) -> Result<Locked, Unserved> {
    let body = request.body();
    let room = room.unwrap_or_default();
    match body.domain() {
        LockDomain::Record => set_record_lock(context, body, room),
        LockDomain::Flock => set_flock(context, body, room),
    }
}

fn set_record_lock(
    context: &Context<'_>,
    body: &SetlkRequest,
    room: LockRoom,
) -> Result<Locked, Unserved> {
    let file = context.session.handles().file(body.handle.get())?;
    let (kind, range) = lock_request(&body.lock)?;
    file.permits(kind)?;
    let holder = body.lock.owner.get();
    let requester = file.lock_requester(holder);
    let placed = match kind {
        LockKind::Unlock => file.locks().unlock(requester, range, room)?,
        LockKind::Read | LockKind::Write => file.locks().place(
            requester,
            kind,
            range,
            waits(body),
            &file.lock_description()?,
            room,
        )?,
    };
    locked(context, placed, requester, waits(body), || {
        WaitedLock::Record {
            locks: Arc::downgrade(file.locks()),
            kind,
            range,
        }
    })
}

/// The holder of the lock is the handle, the open file description it is for,
/// and not the lock holder id of the request (see [`crate::data::locks`]).
///
/// A regular file lends the `flock` set the description of its handle. A
/// directory handle has none, so the set opens the directory, through the path
/// descriptor of its node: that is looked up before the set is locked, since
/// the handle table drops the sets of the handles it clears while it is
/// locked. A directory the namespace synthesizes has no path descriptor, and
/// its set opens nothing.
fn set_flock(
    context: &Context<'_>,
    body: &SetlkRequest,
    room: LockRoom,
) -> Result<Locked, Unserved> {
    let holder = body.handle.get();
    let handle = context.session.handles().get(holder);
    let handle = handle.ok_or(Errno::BADF)?;
    let flocks = handle.flocks();
    let requester = handle.lock_requester(holder);
    let Some(mode) = FlockMode::of(lock_kind(&body.lock)?) else {
        flocks.unlock(requester)?;
        return Ok(Locked::Answered(context.reply(&SetlkResponse {})?));
    };
    let wait = waits(body);
    let placed = match &handle {
        Handle::File(file) => {
            let lent = file.lock_description()?;
            flocks.place(requester, mode, wait, || Ok(lent), room)?
        }
        Handle::Directory(_) => {
            let pinned = directory_descriptor(context.session, body.handle.get())?;
            place_directory_flock(
                context.session,
                flocks,
                requester,
                mode,
                wait,
                pinned.as_ref(),
                room,
            )?
        }
    };
    locked(context, placed, requester, wait, || WaitedLock::Flock {
        flocks: Arc::downgrade(flocks),
        mode,
    })
}

/// The set opens the directory under its lock, so an open that finds no
/// descriptor left evicts node slots only. Where none is left, the idle lease
/// the budget asks back is given back once the set is unlocked, and the lock
/// is placed again.
fn place_directory_flock(
    session: &Session,
    flocks: &Arc<FileFlocks>,
    requester: LockRequester<'_>,
    mode: FlockMode,
    wait: bool,
    pinned: Option<&NodeFd>,
    mut room: LockRoom,
) -> Result<Placed, Errno> {
    loop {
        let mut asked = AskedBack::NOTHING;
        let opened = || {
            let pinned = pinned.ok_or(Errno::NOLCK)?;
            session
                .descriptor_budget()
                .open_closing_node_slots(|| {
                    Description::open(pinned.as_fd(), OFlags::RDONLY | OFlags::DIRECTORY)
                })
                .map_err(|failed| {
                    asked = failed.asked;
                    failed.errno
                })
        };
        let placed = flocks.place(requester, mode, wait, opened, std::mem::take(&mut room));
        if !asked.asks_a_lease() {
            return placed;
        }
        asked.give_back();
    }
}

fn waits(body: &SetlkRequest) -> bool {
    body.flags.get() & setlk_flags::WAIT != 0
}

/// `None` for a directory the namespace synthesizes, which has no host
/// directory.
fn directory_descriptor(session: &Session, handle: u64) -> Result<Option<NodeFd>, Errno> {
    let node_id = session.handles().node_of(handle).ok_or(Errno::BADF)?;
    session.node(node_id)?.descriptor(&session.namespace())
}

/// `blocking` is whether the request asked to wait for a lock in its way.
fn locked(
    context: &Context<'_>,
    placed: Placed,
    requester: LockRequester<'_>,
    blocking: bool,
    waited: impl FnOnce() -> WaitedLock,
) -> Result<Locked, Unserved> {
    match placed {
        Placed::Done => Ok(Locked::Answered(context.reply(&SetlkResponse {})?)),
        Placed::NeedsRoom(needed) => Ok(Locked::NeedsRoom(needed)),
        Placed::Waiting(blocked) => Ok(Locked::Waiting(LockWait {
            lock: waited(),
            holder: requester.holder,
            released: requester.released.clone(),
            blocking,
            blocked: Some(blocked),
            request_id: context.request_id,
            waiters: Arc::clone(context.session.locks().waiters()),
            interrupt: Arc::default(),
            settled: false,
        })),
    }
}

/// A lock of another holder of the session, or of another open of a
/// directory the namespace synthesizes, is waited for as a change the server
/// sends; a lock on the host is waited for in a blocking host call on a thread
/// of its own ([`HostLockWaiters`]), apart from the request pool. Whichever
/// request the host or the set grants first takes the range: POSIX guarantees
/// no order for `F_SETLKW` either.
///
/// A request that did not ask to wait becomes a wait only while requests of
/// the set that its lock would be weakened by sleep in the host, until they
/// have left; it is answered at its next try.
#[derive(Debug)]
pub struct LockWait {
    lock: WaitedLock,
    holder: u64,
    released: Released,
    /// Whether the request asked to wait for a lock in its way.
    blocking: bool,
    /// What the first try of the request met, which the wait starts with.
    blocked: Option<Blocked>,
    request_id: u64,
    waiters: Arc<HostLockWaiters>,
    /// Ends the host call the wait sleeps in once the wait is dropped.
    interrupt: Arc<Interrupt>,
    /// Tells the drop glue a cancelled wait from a finished one.
    settled: bool,
}

/// The lock a wait asks for, and the set it waits in. Weak, because the set
/// lives as long as the handles of the session on the file: a wait does not
/// preserve its locks.
#[derive(Clone, Debug)]
enum WaitedLock {
    Record {
        locks: Weak<FileLocks>,
        kind: LockKind,
        range: LockRange,
    },
    Flock {
        flocks: Weak<FileFlocks>,
        mode: FlockMode,
    },
}

impl LockWait {
    /// Every attempt is made through `link`, so the grant and the close of the
    /// connection come in one order: a close recorded first ends the wait with
    /// `None` and the lock is never taken, and a grant made first runs to its
    /// end.
    ///
    /// Dropping the returned future cancels the wait: the connection is gone, so
    /// nothing is answered, and a host call the wait sleeps in ends. A close of
    /// another descriptor of the lock holder releases its locks and leaves this
    /// wait waiting, as it does locally. The request ends with `EBADF` when the
    /// guest releases the handle that carried the request, and when the session
    /// closes the last handle on the file.
    ///
    /// A grant of the host is recorded through `link` as well, so a close
    /// recorded first gives it back. No wait holds `link`, a thread of the
    /// request pool, or a lock of the set.
    pub async fn settle(mut self, link: &Link) -> Option<Result<FixedFrame, FramingError>> {
        let mut room = None;
        let mut grant = None;
        let mut queued = None;
        let mut blocked = self.blocked.take();
        loop {
            if let Some(waited) = blocked.take()
                && let Err(error) = self.wait_on(waited, &mut grant, &mut queued).await
            {
                return Some(self.finish(Err(error)));
            }
            let attempt = link.unless_closed(|| self.retry(room.take(), grant.as_mut()))?;
            drop(grant.take());
            drop(queued.take());
            match attempt {
                Ok(Placed::Done) => return Some(self.finish(Ok(()))),
                // The loop retries at once with the room. A set that is gone
                // or a released handle fails that retry with `EBADF`.
                Ok(Placed::NeedsRoom(wanted)) => room = wanted.obtain().await,
                Ok(Placed::Waiting(waiting)) => blocked = Some(waiting),
                Err(error) => return Some(self.finish(Err(error))),
            }
        }
    }

    /// Waits on what blocked the last try. A grant of the host goes to
    /// `grant`, and a request queued ahead of sleepers stays queued in
    /// `queued`, both until the next try. Fails with `EBADF` once the set is
    /// gone or the guest released the handle that carried the request.
    ///
    /// `Release` before [`HostLockWaiters::acquire`] returns a thread fails the
    /// request with `EBADF` without starting a thread. `Release` after the
    /// thread received the host call interrupts that call and awaits the
    /// return, so dropping the returned [`HostGrant`] unlocks what the call
    /// placed before the reply and before the request leaves the set.
    async fn wait_on(
        &self,
        blocked: Blocked,
        grant: &mut Option<HostGrant>,
        queued: &mut Option<Leaving>,
    ) -> Result<(), Errno> {
        match blocked {
            Blocked::ServerLock(mut changes) => self
                .unless_released(changes.changed())
                .await?
                .map_err(|_| Errno::BADF),
            Blocked::Sleepers(mut leaving) => {
                self.unless_released(leaving.left())
                    .await?
                    .map_err(|_| Errno::BADF)?;
                *queued = Some(leaving);
                Ok(())
            }
            Blocked::HostLock(place) => {
                let thread = self
                    .unless_released(self.waiters.acquire(&self.interrupt))
                    .await??;
                let mut sleeping = std::pin::pin!(self.sleep_on_host(thread, place));
                tokio::select! {
                    biased;
                    () = self.released.released() => {}
                    slept = &mut sleeping => {
                        *grant = slept?;
                        return Ok(());
                    }
                }
                self.interrupt.cancel();
                drop(sleeping.await);
                Err(Errno::BADF)
            }
        }
    }

    /// Returns the output of `wait`, or `EBADF` after the guest released the
    /// handle that carried the request. Drops `wait` on `EBADF`.
    async fn unless_released<T>(&self, wait: impl Future<Output = T>) -> Result<T, Errno> {
        tokio::select! {
            biased;
            () = self.released.released() => Err(Errno::BADF),
            done = wait => Ok(done),
        }
    }

    /// Sends the host call to `thread` before `sleep_on_host` returns, to
    /// sleep on `place` among the sleepers of the set.
    fn sleep_on_host(
        &self,
        thread: WaitingThread,
        place: Promise,
    ) -> impl Future<Output = Result<Option<HostGrant>, Errno>> {
        let lock = self.lock.clone();
        let holder = self.holder;
        let interrupt = Arc::clone(&self.interrupt);
        let answered = thread.run(move || match lock {
            WaitedLock::Record { locks, kind, range } => locks
                .upgrade()
                .ok_or(Errno::BADF)?
                .wait_on_host(holder, kind, range, &interrupt, place),
            WaitedLock::Flock { flocks, mode } => flocks
                .upgrade()
                .ok_or(Errno::BADF)?
                .wait_on_host(holder, mode, &interrupt, place),
        });
        async move { answered.await.and_then(std::convert::identity) }
    }

    fn finish(&mut self, outcome: Result<(), Errno>) -> Result<FixedFrame, FramingError> {
        self.settled = true;
        if outcome.is_err() {
            self.abandon();
        }
        super::encode_outcome(
            self.request_id,
            Opcode::Setlk,
            outcome.map(|()| SetlkResponse {}),
        )
    }

    /// A set gone with the last handle of the session on the file returns
    /// `EBADF`, as a waiting lock whose descriptor was closed does.
    fn retry(
        &self,
        room: Option<LockRoom>,
        grant: Option<&mut HostGrant>,
    ) -> Result<Placed, Errno> {
        let room = room.unwrap_or_default();
        let requester = LockRequester {
            holder: self.holder,
            released: &self.released,
        };
        match &self.lock {
            WaitedLock::Record { locks, kind, range } => locks.upgrade().ok_or(Errno::BADF)?.retry(
                requester,
                *kind,
                *range,
                self.blocking,
                room,
                grant,
            ),
            WaitedLock::Flock { flocks, mode } => flocks.upgrade().ok_or(Errno::BADF)?.retry(
                requester,
                *mode,
                self.blocking,
                room,
                grant,
            ),
        }
    }

    fn abandon(&self) {
        match &self.lock {
            WaitedLock::Record { locks, .. } => {
                if let Some(locks) = locks.upgrade() {
                    locks.abandon(self.holder);
                }
            }
            WaitedLock::Flock { flocks, .. } => {
                if let Some(flocks) = flocks.upgrade() {
                    flocks.abandon(self.holder);
                }
            }
        }
    }
}

impl Drop for LockWait {
    /// The connection died or the request was cancelled while it was parked,
    /// which ends the wait with no reply and its host call.
    fn drop(&mut self) {
        self.interrupt.cancel();
        if !self.settled {
            self.abandon();
        }
    }
}

/// The umask of the caller is the one that applies, and the server has already
/// subtracted it. The server process has a umask of its own, which the kernel
/// would apply on top, so the mode of the created entry is set explicitly
/// afterwards.
pub(super) fn apply_mode(fd: std::os::fd::BorrowedFd<'_>, mode: u32) -> Result<(), Errno> {
    rustix::fs::chmodat(
        rustix::fs::CWD,
        crate::host::open::proc_path(fd).as_str(),
        super::dir::host_permissions(mode),
        rustix::fs::AtFlags::empty(),
    )
}

/// Run before the entry reply is built, so the reply presents the mode the guest
/// asked for. A create that delivered no privileged bits records nothing: the
/// entry is a fresh inode, so there is no record for an absent bit to delete.
///
/// `host_path` comes from the site, never its backing: a create under a
/// directory the server itself renamed ends up where the host has that
/// directory now, and a locator spelled from the older description of the
/// namespace would name nothing for the revalidating stat of a restart to find.
pub(super) fn record_created_mode(
    session: &crate::data::session::Session,
    fd: std::os::fd::BorrowedFd<'_>,
    host_path: &voidport_rules::HostBacking,
    delivered: u32,
) -> Result<(), Errno> {
    if crate::records::PrivilegedBits::of(delivered).is_empty() {
        return Ok(());
    }
    let namespace = session.namespace();
    let privileged = session.privileged(&namespace);
    let identity = crate::host::attr::HostAttr::of(fd)?.node_identity();
    let locators =
        crate::data::host_paths::HostPaths::new(crate::records::HostLocator::of(host_path));
    session.record_delivered_mode(&privileged, identity, locators, delivered);
    Ok(())
}

fn lock_kind(lock: &FileLock) -> Result<LockKind, Errno> {
    match lock.lock_type.get() {
        lock_type::READ => Ok(LockKind::Read),
        lock_type::WRITE => Ok(LockKind::Write),
        lock_type::UNLOCK => Ok(LockKind::Unlock),
        _ => Err(Errno::INVAL),
    }
}

fn lock_request(lock: &FileLock) -> Result<(LockKind, LockRange), Errno> {
    Ok((
        lock_kind(lock)?,
        LockRange::new(lock.start.get(), lock.end.get()),
    ))
}

fn conflict_reply(request: &FileLock, conflict: Option<Conflict>) -> FileLock {
    let Some(conflict) = conflict else {
        return FileLock {
            start: request.start,
            end: request.end,
            owner: request.owner,
            pid: request.pid,
            lock_type: U32::new(lock_type::UNLOCK),
        };
    };
    FileLock {
        start: U64::new(conflict.range.start),
        end: U64::new(conflict.range.end),
        owner: request.owner,
        // An OFD lock belongs to no process, and the kernel reports that with -1.
        pid: U32::new(conflict.pid.cast_unsigned()),
        lock_type: U32::new(match conflict.kind {
            LockKind::Read => lock_type::READ,
            LockKind::Write => lock_type::WRITE,
            LockKind::Unlock => lock_type::UNLOCK,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::locks::HandleRelease;
    use rustix::fs::Mode;
    use std::task::Poll;

    fn cached_flags(raw: u32) -> OFlags {
        open_flags(raw, HostDirectIo::Cached)
    }

    #[test]
    fn resolution_flags_never_survive_a_reopen() {
        let raw = OFlags::RDWR
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::NOFOLLOW
            | OFlags::DIRECTORY
            | OFlags::APPEND;
        let flags = cached_flags(raw.bits());
        assert!(flags.contains(OFlags::RDWR));
        assert!(flags.contains(OFlags::APPEND));
        assert!(!flags.contains(OFlags::CREATE));
        assert!(!flags.contains(OFlags::EXCL));
        assert!(!flags.contains(OFlags::DIRECTORY));
    }

    /// `O_APPEND` is not a resolution flag, and dropping it would cost the
    /// atomic-append guarantee, so it is asserted on its own.
    #[test]
    fn an_append_open_keeps_its_flag() {
        for access in [OFlags::WRONLY, OFlags::RDWR] {
            let flags = cached_flags((access | OFlags::APPEND).bits());
            assert!(flags.contains(OFlags::APPEND), "{access:?}");
            assert!(writes(flags), "an appending open is an open for write");
        }
        assert!(!cached_flags(OFlags::WRONLY.bits()).contains(OFlags::APPEND));
    }

    #[test]
    fn the_posture_decides_whether_the_backing_open_is_uncached() {
        let asked = (OFlags::RDWR | OFlags::DIRECT).bits();
        let plain = OFlags::RDWR.bits();

        assert!(!open_flags(asked, HostDirectIo::Cached).contains(OFlags::DIRECT));
        assert!(!open_flags(plain, HostDirectIo::Cached).contains(OFlags::DIRECT));

        assert!(open_flags(asked, HostDirectIo::Passthrough).contains(OFlags::DIRECT));
        assert!(!open_flags(plain, HostDirectIo::Passthrough).contains(OFlags::DIRECT));

        assert!(open_flags(asked, HostDirectIo::Always).contains(OFlags::DIRECT));
        assert!(open_flags(plain, HostDirectIo::Always).contains(OFlags::DIRECT));

        for posture in [
            HostDirectIo::Cached,
            HostDirectIo::Passthrough,
            HostDirectIo::Always,
        ] {
            let flags = open_flags((OFlags::RDWR | OFlags::APPEND).bits(), posture);
            assert!(flags.contains(OFlags::APPEND), "{posture}");
            assert_eq!(flags - OFlags::DIRECT, OFlags::RDWR | OFlags::APPEND);
        }
    }

    /// Linux departs from POSIX: `pwrite(2)` on a description opened `O_APPEND`
    /// ignores its offset and appends. The write path depends on it for every
    /// appending handle, so it is asserted against a real file.
    #[test]
    fn a_pwrite_through_an_appending_description_appends() {
        let scratch = voidport_test_host::TempDir::new("append");
        let path = scratch.write("log", b"0123456789");
        let fd = rustix::fs::open(
            &path,
            cached_flags((OFlags::WRONLY | OFlags::APPEND).bits()),
            Mode::empty(),
        )
        .expect("the file opens for appending");

        assert_eq!(rustix::io::pwrite(&fd, b"AB", 0).expect("writable"), 2);
        assert_eq!(rustix::io::pwrite(&fd, b"CD", 4).expect("writable"), 2);
        drop(fd);

        assert_eq!(
            std::fs::read(&path).expect("readable"),
            b"0123456789ABCD",
            "a pwrite through an appending description did not append"
        );
    }

    #[test]
    fn write_access_is_recognized_in_every_spelling() {
        assert!(writes(cached_flags(OFlags::WRONLY.bits())));
        assert!(writes(cached_flags(OFlags::RDWR.bits())));
        assert!(writes(cached_flags(
            (OFlags::RDONLY | OFlags::TRUNC).bits()
        )));
        assert!(!writes(cached_flags(OFlags::RDONLY.bits())));
    }

    #[test]
    fn a_free_range_is_reported_as_unlocked() {
        let request = FileLock {
            start: U64::new(4),
            end: U64::new(9),
            owner: U64::new(7),
            pid: U32::new(11),
            lock_type: U32::new(lock_type::WRITE),
        };
        let free = conflict_reply(&request, None);
        assert_eq!(free.lock_type.get(), lock_type::UNLOCK);
        assert_eq!(free.start.get(), 4);

        let held = conflict_reply(
            &request,
            Some(Conflict {
                kind: LockKind::Read,
                range: LockRange::new(0, 3),
                pid: -1,
            }),
        );
        assert_eq!(held.lock_type.get(), lock_type::READ);
        assert_eq!((held.start.get(), held.end.get()), (0, 3));
        assert_eq!(held.pid.get().cast_signed(), -1);
    }

    /// A host file, with the description the session locks through and the
    /// description of another opener.
    fn lockable(scratch: &voidport_test_host::TempDir) -> (Arc<Description>, OwnedFd) {
        let path = scratch.write("file", &[0u8; 64]);
        let pinned =
            rustix::fs::open(&path, OFlags::PATH, Mode::empty()).expect("the file opens by path");
        let description =
            Description::open(pinned.as_fd(), OFlags::RDWR).expect("the file reopens");
        let other_opener =
            rustix::fs::open(&path, OFlags::RDWR, Mode::empty()).expect("the file opens");
        (description, other_opener)
    }

    /// The [`LockWait`] that a waiting `Setlk` returns.
    fn lock_wait(lock: WaitedLock, requester: LockRequester<'_>, blocked: Blocked) -> LockWait {
        LockWait {
            lock,
            holder: requester.holder,
            released: requester.released.clone(),
            blocking: true,
            blocked: Some(blocked),
            request_id: 9,
            waiters: Arc::default(),
            interrupt: Arc::default(),
            settled: false,
        }
    }

    /// The status of the reply that [`LockWait::settle`] returns.
    #[track_caller]
    fn status(settled: Option<Result<FixedFrame, FramingError>>) -> i32 {
        let reply = settled
            .expect("the server replies to the request")
            .expect("the reply encodes");
        voidport_proto::frame::Frame::parse(&reply, &voidport_linux_limits::LIMITS)
            .expect("a well-framed reply")
            .status()
            .expect("a reply")
    }

    const BADF: i32 = -Errno::BADF.raw_os_error();

    /// A `flock` set of the file of `description`, where holder 1 has the
    /// exclusive lock, and the [`LockWait`] of an exclusive request of
    /// `requester`.
    fn waiting_behind_another_holder(
        description: &Arc<Description>,
        requester: LockRequester<'_>,
    ) -> (Arc<FileFlocks>, LockWait) {
        let flocks = Arc::new(FileFlocks::new(&voidport_memory::Memory::host()));
        let place = |requester, wait| {
            flocks.place(
                requester,
                FlockMode::Exclusive,
                wait,
                || Ok(Arc::clone(description)),
                LockRoom::default(),
            )
        };
        let holding = HandleRelease::default();
        assert!(
            matches!(place(holding.lock_requester(1), false), Ok(Placed::Done)),
            "free"
        );
        let Ok(Placed::Waiting(blocked)) = place(requester, true) else {
            panic!("holder 1 blocks the request");
        };
        let wait = lock_wait(
            WaitedLock::Flock {
                flocks: Arc::downgrade(&flocks),
                mode: FlockMode::Exclusive,
            },
            requester,
            blocked,
        );
        (flocks, wait)
    }

    /// A `flock` set of the file of `description`, where `other_opener` has the
    /// exclusive lock on the host, and the [`LockWait`] of an exclusive request
    /// of `requester` blocked by that host lock.
    fn waiting_on_the_host(
        description: &Arc<Description>,
        other_opener: &OwnedFd,
        requester: LockRequester<'_>,
    ) -> (Arc<FileFlocks>, LockWait) {
        crate::host::lock::set_flock(other_opener.as_fd(), FlockMode::Exclusive).expect("free");
        let flocks = Arc::new(FileFlocks::new(&voidport_memory::Memory::host()));
        let placed = flocks.place(
            requester,
            FlockMode::Exclusive,
            true,
            || Ok(Arc::clone(description)),
            LockRoom::default(),
        );
        let Ok(Placed::Waiting(blocked @ Blocked::HostLock(_))) = placed else {
            panic!("the host lock of another opener blocks the request, not {placed:?}");
        };
        let wait = lock_wait(
            WaitedLock::Flock {
                flocks: Arc::downgrade(&flocks),
                mode: FlockMode::Exclusive,
            },
            requester,
            blocked,
        );
        (flocks, wait)
    }

    /// [`Handle::release`] calls [`HandleRelease::release`] and then
    /// [`FileFlocks::release_holder`] for the handle.
    fn release_handle(handle_release: &HandleRelease, flocks: &FileFlocks, holder: u64) {
        handle_release.release();
        flocks.release_holder(holder);
    }

    /// `Release` ends a `flock` request that waits for another holder of the
    /// set while that holder still has the lock.
    #[tokio::test]
    async fn release_ends_a_flock_request_waiting_on_another_holder_with_ebadf() {
        let scratch = voidport_test_host::TempDir::new("lock-wait");
        let (description, other_opener) = lockable(&scratch);
        let handle_release = HandleRelease::default();
        let waiting = handle_release.lock_requester(2);
        let (flocks, wait) = waiting_behind_another_holder(&description, waiting);
        let link = Link::new(1);
        let mut settled = std::pin::pin!(wait.settle(&link));
        assert!(crate::data::tests::pending(&mut settled).await, "it waits");

        release_handle(&handle_release, &flocks, waiting.holder);
        assert_eq!(status(settled.await), BADF);
        assert_eq!(flocks.waiting_requests(), 0, "the request left the set");
        flocks.release_holder(1);
        crate::host::lock::set_flock(other_opener.as_fd(), FlockMode::Exclusive)
            .expect("the host file is free to `flock`");
    }

    /// `Release` interrupts the host call of a `flock` request while the host
    /// lock of another opener still blocks the request.
    #[tokio::test]
    async fn release_ends_a_flock_request_sleeping_on_the_host_with_ebadf() {
        let scratch = voidport_test_host::TempDir::new("lock-wait-host");
        let (description, other_opener) = lockable(&scratch);
        let handle_release = HandleRelease::default();
        let waiting = handle_release.lock_requester(2);
        let (flocks, wait) = waiting_on_the_host(&description, &other_opener, waiting);
        let waiters = Arc::clone(&wait.waiters);
        let link = Link::new(1);
        let mut settled = std::pin::pin!(wait.settle(&link));
        assert!(crate::data::tests::pending(&mut settled).await, "it waits");
        assert_eq!(waiters.started_threads(), 1, "the host call has a thread");

        release_handle(&handle_release, &flocks, waiting.holder);
        assert_eq!(status(settled.await), BADF);
        assert_eq!(flocks.waiting_requests(), 0, "the request left the set");
        crate::host::lock::remove_flock(other_opener.as_fd()).expect("unlocks");
        crate::host::lock::set_flock(other_opener.as_fd(), FlockMode::Exclusive)
            .expect("the host file is free to `flock`");
    }

    /// The host grants a record lock request that waits on the host lock of
    /// another opener, and the thread gives that [`HostGrant`] to the request
    /// while [`LockWait::settle`] is not polled. `Release` then still ends the
    /// request with `EBADF`, and the dropped grant unlocks the range on the
    /// host before the reply. Holder 1 keeps a lock elsewhere in the file, so
    /// the set keeps its description locked and only the grant can unlock the
    /// range.
    #[tokio::test]
    async fn release_after_the_host_granted_a_waiting_request_unlocks_the_grant() {
        let scratch = voidport_test_host::TempDir::new("lock-wait-host-granted");
        let (description, other_opener) = lockable(&scratch);
        let (requested, kept) = (LockRange::new(0, 9), LockRange::new(20, 29));
        let locks = Arc::new(FileLocks::new(&voidport_memory::Memory::host()));
        let place = |requester, range, wait| {
            locks.place(
                requester,
                LockKind::Write,
                range,
                wait,
                &description,
                LockRoom::default(),
            )
        };
        let holding = HandleRelease::default();
        assert!(
            matches!(
                place(holding.lock_requester(1), kept, false),
                Ok(Placed::Done)
            ),
            "free"
        );
        crate::host::lock::set(other_opener.as_fd(), LockKind::Write, requested).expect("free");
        let handle_release = HandleRelease::default();
        let waiting = handle_release.lock_requester(2);
        let placed = place(waiting, requested, true);
        let Ok(Placed::Waiting(blocked @ Blocked::HostLock(_))) = placed else {
            panic!("the host lock of another opener blocks the request, not {placed:?}");
        };
        let wait = lock_wait(
            WaitedLock::Record {
                locks: Arc::downgrade(&locks),
                kind: LockKind::Write,
                range: requested,
            },
            waiting,
            blocked,
        );
        let waiters = Arc::clone(&wait.waiters);
        let link = Link::new(1);
        let mut settled = std::pin::pin!(wait.settle(&link));
        assert!(crate::data::tests::pending(&mut settled).await, "it waits");
        assert_eq!(waiters.started_threads(), 1, "the host call has a thread");
        let taken = |range| crate::host::lock::test(other_opener.as_fd(), LockKind::Write, range);

        crate::host::lock::set(other_opener.as_fd(), LockKind::Unlock, requested).expect("unlocks");
        // The thread leaves after it gave its answer, and its host call either
        // placed the lock or ended, so the wait ends without the runtime.
        while waiters.left_threads() == 0 {
            std::thread::yield_now();
        }
        assert!(
            matches!(taken(requested), Ok(Some(_))),
            "the host call placed the lock"
        );
        handle_release.release();
        assert_eq!(status(settled.await), BADF);
        assert_eq!(taken(requested), Ok(None), "the grant was unlocked");
        assert!(
            matches!(taken(kept), Ok(Some(_))),
            "holder 1 keeps its lock"
        );
        assert_eq!(locks.waiting_requests(), 0, "the request left the set");
        locks.release_holder(1);
    }

    /// `Release` before the first poll of [`LockWait::settle`] ends a request
    /// that the host lock of another opener blocks, without starting a thread.
    #[tokio::test]
    async fn release_before_the_first_poll_ends_a_host_lock_request_without_starting_a_thread() {
        let scratch = voidport_test_host::TempDir::new("lock-wait-host-released");
        let (description, other_opener) = lockable(&scratch);
        let handle_release = HandleRelease::default();
        let waiting = handle_release.lock_requester(2);
        let (flocks, wait) = waiting_on_the_host(&description, &other_opener, waiting);
        let waiters = Arc::clone(&wait.waiters);

        release_handle(&handle_release, &flocks, waiting.holder);
        assert_eq!(status(wait.settle(&Link::new(1)).await), BADF);
        assert_eq!(waiters.started_threads(), 0);
        assert_eq!(flocks.waiting_requests(), 0, "the request left the set");
        crate::host::lock::remove_flock(other_opener.as_fd()).expect("unlocks");
    }

    /// Starting a thread fails while another thread runs, so
    /// [`HostLockWaiters::acquire`] waits for that thread to leave. `Release`
    /// ends the request with `EBADF` before that thread leaves.
    #[tokio::test]
    async fn release_ends_a_host_lock_request_waiting_for_a_thread_with_ebadf() {
        let scratch = voidport_test_host::TempDir::new("lock-wait-host-thread");
        let (description, other_opener) = lockable(&scratch);
        let handle_release = HandleRelease::default();
        let waiting = handle_release.lock_requester(2);
        let (flocks, wait) = waiting_on_the_host(&description, &other_opener, waiting);
        let waiters = Arc::clone(&wait.waiters);
        let (leave, leaves) = std::sync::mpsc::channel();
        let thread_list_growth = waiters.record_running_thread(leaves);
        let link = Link::new(1);
        let mut settled = std::pin::pin!(wait.settle(&link));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let refusal = crate::tests::ALLOC.refusal();
        refusal.refuse(&[thread_list_growth]);
        let first_poll = settled.as_mut().poll(&mut context);
        refusal.lift();
        assert!(first_poll.is_pending(), "it waits for the running thread");
        assert!(refusal.refused() > 0, "growing the thread list failed");

        release_handle(&handle_release, &flocks, waiting.holder);
        let Poll::Ready(settled) = settled.as_mut().poll(&mut context) else {
            panic!("`Release` ends the request");
        };
        assert_eq!(status(settled), BADF);
        assert_eq!(
            waiters.started_threads(),
            1,
            "only the recorded thread runs"
        );
        assert_eq!(flocks.waiting_requests(), 0, "the request left the set");
        drop(leave);
        waiters.close().await;
        crate::host::lock::remove_flock(other_opener.as_fd()).expect("unlocks");
    }

    /// A write request queues ahead of a read request among the sleepers and
    /// waits for that sleeper to leave ([`Blocked::Sleepers`]). `Release` ends
    /// the write request with `EBADF`, and dropping [`Leaving`] wakes the read
    /// request that waits behind the write request.
    #[tokio::test]
    async fn release_ends_a_record_request_waiting_for_sleepers_and_wakes_the_queued_read() {
        let scratch = voidport_test_host::TempDir::new("lock-wait-sleepers");
        let (description, other_opener) = lockable(&scratch);
        let host_lock = LockRange::new(5, 5);
        crate::host::lock::set(other_opener.as_fd(), LockKind::Write, host_lock).expect("free");
        let locks = Arc::new(FileLocks::new(&voidport_memory::Memory::host()));
        let reading = HandleRelease::default();
        let read = |room| {
            locks.retry(
                reading.lock_requester(2),
                LockKind::Read,
                LockRange::new(0, 9),
                true,
                room,
                None,
            )
        };
        let placed_read = locks.place(
            reading.lock_requester(2),
            LockKind::Read,
            LockRange::new(0, 9),
            true,
            &description,
            LockRoom::default(),
        );
        let Ok(Placed::Waiting(Blocked::HostLock(mut place))) = placed_read else {
            panic!("the host lock blocks the read request, not {placed_read:?}");
        };
        let sleeping = Arc::new(Interrupt::default());
        locks.enter_sleeping_read(LockRange::new(0, 9), &sleeping, &mut place);
        let handle_release = HandleRelease::default();
        let writing = handle_release.lock_requester(1);
        let placed_write = locks.place(
            writing,
            LockKind::Write,
            LockRange::new(0, 2),
            true,
            &description,
            LockRoom::default(),
        );
        let Ok(Placed::Waiting(blocked @ Blocked::Sleepers(_))) = placed_write else {
            panic!("the sleeping read request blocks the write request, not {placed_write:?}");
        };
        let wait = lock_wait(
            WaitedLock::Record {
                locks: Arc::downgrade(&locks),
                kind: LockKind::Write,
                range: LockRange::new(0, 2),
            },
            writing,
            blocked,
        );
        let link = Link::new(1);
        let mut settled = std::pin::pin!(wait.settle(&link));
        assert!(crate::data::tests::pending(&mut settled).await, "it waits");
        locks.leave_sleepers(&sleeping);
        let Ok(Placed::Waiting(Blocked::ServerLock(mut behind))) = read(LockRoom::default()) else {
            panic!("the read request waits behind the queued write request");
        };
        behind.mark_unchanged();

        handle_release.release();
        assert_eq!(status(settled.await), BADF);
        assert!(
            behind.has_changed().expect("the set is there"),
            "dropping `Leaving` wakes the read request"
        );
        assert_eq!(locks.waiting_requests(), 1, "only the read request waits");
        assert!(
            matches!(
                read(LockRoom::default()),
                Ok(Placed::Waiting(Blocked::HostLock(_)))
            ),
            "the read request sleeps on the host again"
        );
        locks.abandon(2);
        assert_eq!(locks.waiting_requests(), 0);
        assert_eq!(
            crate::host::lock::test(other_opener.as_fd(), LockKind::Write, LockRange::new(0, 2)),
            Ok(None),
            "the write request placed nothing on the host"
        );
    }

    /// Holder 1 unlocks the range of a waiting record lock request, and the
    /// retry of the request waits for the room of the record
    /// ([`Wanted::obtain`]). `Release` ends that request with `EBADF`, and the
    /// request places nothing.
    #[test]
    fn release_ends_a_record_request_waiting_for_room_with_ebadf() {
        let scratch = voidport_test_host::TempDir::new("lock-wait-room");
        let (description, other_opener) = lockable(&scratch);
        let locks = Arc::new(FileLocks::new(&voidport_memory::Memory::host()));
        let place = |requester, wait| {
            locks.place(
                requester,
                LockKind::Write,
                LockRange::whole_file(),
                wait,
                &description,
                LockRoom::default(),
            )
        };
        let holding = HandleRelease::default();
        assert!(
            matches!(place(holding.lock_requester(1), false), Ok(Placed::Done)),
            "free"
        );
        let handle_release = HandleRelease::default();
        let waiting = handle_release.lock_requester(2);
        let Ok(Placed::Waiting(blocked)) = place(waiting, true) else {
            panic!("holder 1 blocks the request");
        };
        let wait = lock_wait(
            WaitedLock::Record {
                locks: Arc::downgrade(&locks),
                kind: LockKind::Write,
                range: LockRange::whole_file(),
            },
            waiting,
            blocked,
        );
        let link = Link::new(1);
        let mut settled = std::pin::pin!(wait.settle(&link));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(settled.as_mut().poll(&mut context).is_pending(), "it waits");
        let record = std::alloc::Layout::array::<(LockKind, LockRange)>(
            crate::data::locks::ranges_after_change(0),
        )
        .expect("a record within the address space");
        let refusal = crate::tests::ALLOC.refusal();
        refusal.refuse(&[voidport_test_alloc::Allocations::Exactly(record)]);
        locks.release_holder(1);
        let retried = settled.as_mut().poll(&mut context);
        refusal.lift();
        assert!(retried.is_pending(), "the record parks");
        assert!(refusal.refused() > 0, "the allocation of the record failed");

        handle_release.release();
        let Poll::Ready(settled) = settled.as_mut().poll(&mut context) else {
            panic!("`Release` ends the request");
        };
        assert_eq!(status(settled), BADF);
        assert_eq!(locks.waiting_requests(), 0, "the request left the set");
        assert_eq!(
            crate::host::lock::test(
                other_opener.as_fd(),
                LockKind::Write,
                LockRange::whole_file()
            ),
            Ok(None),
            "the range is free on the host"
        );
    }

    #[test]
    fn a_lock_type_the_wire_does_not_define_is_invalid() {
        let lock = FileLock {
            start: U64::ZERO,
            end: U64::new(u64::MAX),
            owner: U64::ZERO,
            pid: U32::ZERO,
            lock_type: U32::new(99),
        };
        assert_eq!(lock_request(&lock).expect_err("unknown type"), Errno::INVAL);
    }
}
