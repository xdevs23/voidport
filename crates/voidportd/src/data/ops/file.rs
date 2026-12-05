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
    CreateRequest, CreateResponse, FileLock, FlushRequest, FlushResponse, FsyncRequest,
    FsyncResponse, GetlkRequest, GetlkResponse, LockDomain, OpenRequest, OpenResponse,
    ReleaseRequest, ReleaseResponse, SetlkRequest, SetlkResponse, fsync_flags, lock_type,
    open_flags, release_flags, setlk_flags,
};
use voidport_proto::ops::recall::{
    RecalledRequest, RecalledResponse, RelinquishRequest, RelinquishResponse,
};
use voidport_rules::GuestIds;
use zerocopy::byteorder::little_endian::{U32, U64};

use super::node::entry_of;
use super::{Context, OpResult, Reply, name_of};
use crate::data::cache::{Grant, Pages, Unserved};
use crate::data::descriptor_budget::AskedBack;
use crate::data::handle::{Backing, DirHandle, DirectoryFlocks, FileHandle, Handle};
use crate::data::locks::{
    Blocked, FileFlocks, FileLocks, HostGrant, HostLockWaiters, Leaving, LockRoom, Placed, Wanted,
};
use crate::data::node::{Node, NodeRoom};
use crate::data::session::{Link, Session};
use crate::data::unnamed::NodeFd;
use crate::host::lock::{Conflict, FlockMode, Interrupt, LockKind, LockRange};
use crate::host::open::{IfExists, Opened, create_or_pin, reopen};
use crate::host::{Description, Io};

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
        let (listing, pinned) = session.materialize(&node)?;
        let flocks = match node.identity() {
            Some(identity) => DirectoryFlocks::Host(session.locks().join(identity, &mut lock_set)?),
            None => DirectoryFlocks::Synthesized(session.synthesized_flocks().open(node.ino)),
        };
        let directory = Handle::Directory(Arc::new(DirHandle::new(listing, flocks)));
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
    let file = handle(session, &node, &pinned, flags, None, &mut lock_set)?;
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
pub(super) fn handle(
    session: &Session,
    node: &Node,
    pinned: &NodeFd,
    flags: OFlags,
    created: Option<OwnedFd>,
    lock_set: &mut Promise,
) -> Result<FileHandle, Unserved> {
    let locks = session
        .locks()
        .join(node.identity().ok_or(Errno::STALE)?, lock_set)?;
    let backing = match node.cache() {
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

/// The new file is opened read-write whatever the guest asked for, which is the
/// description of it used by the session; the handle reads and writes only as
/// its flags allow.
pub fn create(
    context: &Context<'_>,
    request: Request<'_, CreateRequest>,
    mut room: NodeRoom,
    mut place: Promise,
    mut lock_set: Promise,
) -> Result<Reply, Unserved> {
    let session = context.session;
    let parent = session.node(request.head().node_id.get())?;
    let name = name_of(request.name())?;
    let site = session.site(&parent, &name)?;
    let body = request.body();

    let flags = open_flags(body.flags.get(), session.namespace().direct_io());
    let mode = super::dir::permissions(body.mode.get(), body.umask.get());
    let if_exists = if OFlags::from_bits_truncate(body.flags.get()).contains(OFlags::EXCL) {
        IfExists::Refuse
    } else {
        IfExists::Open
    };
    // Whether this call created the entry decides who owns it and what its mode
    // is. A create over something that already exists opens it as an open does,
    // without changing its ownership or mode.
    let Opened { pinned, created } = create_or_pin(
        site.directory.as_fd(),
        &site.name,
        super::dir::host_permissions(mode),
        if_exists,
    )?;
    if let Some(fd) = &created {
        let caller = GuestIds::new(request.head().uid.get(), request.head().gid.get());
        session.apply_create_ownership(fd.as_fd(), caller);
        apply_mode(fd.as_fd(), mode)?;
        // Before the entry reply is built, because that reply presents the
        // recorded bits.
        record_created_mode(session, fd.as_fd(), &site.host_path, mode)?;
    }

    // The node is built from the `O_PATH` descriptor returned by
    // `create_or_pin`, so a rename that puts another file at the name in the
    // meantime changes neither the reply nor the handle.
    let resolved = session.admit_created(&site, &parent, &name, pinned, &mut room)?;
    let node_pin = resolved
        .node
        .descriptor(&session.namespace())?
        .ok_or(Errno::STALE)?;
    if created.is_none() && writes(flags) {
        resolved.node.require_writable()?;
    }
    let file = handle(
        session,
        &resolved.node,
        &node_pin,
        flags,
        created,
        &mut lock_set,
    )?;
    let pages = reply_flags(file.grant());
    // The insert is a separate statement so the lock of the handle table is
    // released with it. Written inside the reply below, the lock would be held
    // for the whole reply expression, and holding the handle table across the
    // node table would give the request path a lock order against
    // `Session::summary`.
    let handle = session.handles().insert(
        &mut place,
        resolved.node.id,
        Handle::File(Arc::new(file)),
        Some(node_pin),
    );
    Ok(context.reply(&CreateResponse {
        entry: entry_of(&resolved),
        handle: U64::new(handle),
        flags: U32::new(pages),
        reserved: U32::ZERO,
    })?)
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
pub fn release(context: &Context<'_>, request: Request<'_, ReleaseRequest>) -> OpResult {
    let body = request.body();
    let handle = body.handle.get();
    let released = context.session.handles().get(handle);
    if let Some(released) = released {
        let unlocks = body.release_flags.get() & release_flags::UNLOCK != 0;
        released.release_locks(handle, unlocks.then_some(body.lock_owner.get()));
    }
    let _known = context.session.handles().remove(handle);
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
    let placed = match kind {
        LockKind::Unlock => file.locks().unlock(holder, range, room)?,
        LockKind::Read | LockKind::Write => file.locks().place(
            holder,
            kind,
            range,
            waits(body),
            &file.lock_description()?,
            room,
        )?,
    };
    locked(context, placed, holder, waits(body), || {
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
/// the handle table drops the sets of the handles it removes while it is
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
    let Some(mode) = FlockMode::of(lock_kind(&body.lock)?) else {
        flocks.release_holder(holder);
        return Ok(Locked::Answered(context.reply(&SetlkResponse {})?));
    };
    let wait = waits(body);
    let placed = match &handle {
        Handle::File(file) => {
            let lent = file.lock_description()?;
            flocks.place(holder, mode, wait, || Ok(lent), room)?
        }
        Handle::Directory(_) => {
            let pinned = directory_descriptor(context.session, body.handle.get())?;
            place_directory_flock(
                context.session,
                flocks,
                holder,
                mode,
                wait,
                pinned.as_ref(),
                room,
            )?
        }
    };
    locked(context, placed, holder, wait, || WaitedLock::Flock {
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
    holder: u64,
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
        let placed = flocks.place(holder, mode, wait, opened, std::mem::take(&mut room));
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
    holder: u64,
    blocking: bool,
    waited: impl FnOnce() -> WaitedLock,
) -> Result<Locked, Unserved> {
    match placed {
        Placed::Done => Ok(Locked::Answered(context.reply(&SetlkResponse {})?)),
        Placed::NeedsRoom(needed) => Ok(Locked::NeedsRoom(needed)),
        Placed::Waiting(blocked) => Ok(Locked::Waiting(LockWait {
            lock: waited(),
            holder,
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
    /// wait waiting, as it does locally. The close of the last handle of the
    /// session on the file ends it with `EBADF`.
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
                // The attempt is made again at once with the room. A set that
                // is gone ends the wait in that attempt.
                Ok(Placed::NeedsRoom(wanted)) => room = wanted.obtain().await,
                Ok(Placed::Waiting(waiting)) => blocked = Some(waiting),
                Err(error) => return Some(self.finish(Err(error))),
            }
        }
    }

    /// Waits on what blocked the last try. A grant of the host goes to
    /// `grant`, and a request queued ahead of sleepers stays queued in
    /// `queued`, both until the next try. `EBADF` once the set is gone.
    async fn wait_on(
        &self,
        blocked: Blocked,
        grant: &mut Option<HostGrant>,
        queued: &mut Option<Leaving>,
    ) -> Result<(), Errno> {
        match blocked {
            Blocked::ServerLock(mut changes) => changes.changed().await.map_err(|_| Errno::BADF),
            Blocked::Sleepers(mut leaving) => {
                leaving.left().await.map_err(|_| Errno::BADF)?;
                *queued = Some(leaving);
                Ok(())
            }
            Blocked::HostLock(place) => {
                *grant = self.wait_on_host(place).await?;
                Ok(())
            }
        }
    }

    /// Sleeps in the host call on a thread of its own, on `place` among the
    /// sleepers of the set.
    async fn wait_on_host(&self, place: Promise) -> Result<Option<HostGrant>, Errno> {
        let lock = self.lock.clone();
        let holder = self.holder;
        let interrupt = Arc::clone(&self.interrupt);
        self.waiters
            .run(&self.interrupt, move || match lock {
                WaitedLock::Record { locks, kind, range } => locks
                    .upgrade()
                    .ok_or(Errno::BADF)?
                    .wait_on_host(holder, kind, range, &interrupt, place),
                WaitedLock::Flock { flocks, mode } => flocks
                    .upgrade()
                    .ok_or(Errno::BADF)?
                    .wait_on_host(holder, mode, &interrupt, place),
            })
            .await
            .and_then(std::convert::identity)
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
        match &self.lock {
            WaitedLock::Record { locks, kind, range } => locks.upgrade().ok_or(Errno::BADF)?.retry(
                self.holder,
                *kind,
                *range,
                self.blocking,
                room,
                grant,
            ),
            WaitedLock::Flock { flocks, mode } => flocks.upgrade().ok_or(Errno::BADF)?.retry(
                self.holder,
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
    use rustix::fs::Mode;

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
