//! A thread is held for a host call only, and given back before the request
//! waits for the socket. The reader reads no further request while a request of
//! this connection waits for a thread or a finished reply waits for the sink, so
//! nothing is read that cannot be served.
//!
//! The sink is the writing half of the connection behind one asynchronous lock,
//! and every write through it is made from the asynchronous side, never by a
//! pool thread. The reading half is separate from it, so the two directions
//! share no lock.
//!
//! Stopping ends the reader, the notification task, the lock waits, any request
//! waiting for a thread, a write whose data was still arriving (the pieces
//! already written are not undone), and the write of a reply in flight. Every
//! other request already read runs to its end, and the session stores its
//! reply. The connection waits for every task it started before it leaves its
//! session.

use std::collections::HashMap;
use std::io::{self, IoSlice};
use std::iter::Peekable;
use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustix::io::Errno;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, Interest};
use tokio::net::{TcpStream, UnixStream, tcp, unix};
use tokio::runtime::Handle;
use tokio::sync::{Notify, watch};
use voidport_linux_limits::LIMITS;
use voidport_memory::{Buffer, Memory, Promise, Reserved};
use voidport_proto::PROTOCOL_VERSION;
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::{FRAME_HEADER_LEN, Frame, FrameHeader, FrameKind, FrameWriter, Parsed};
use voidport_proto::length::wire_len;
use voidport_proto::message::{REQUEST_HEAD_LEN, Request, RequestHead};
use voidport_proto::opcode::{Opcode, values};
use voidport_proto::ops::connection::{CancelRequest, PingRequest, PingResponse};
use voidport_proto::ops::dir::ReaddirplusRequest;
use voidport_proto::ops::file::{ReadInto, ReadRequest, ReadResponse, WriteRequest, WriteResponse};
use voidport_proto::ops::handshake::{HelloReply, HelloRequest, Mutability, Pings};
use voidport_proto::ops::node::ReadlinkResponse;
use voidport_proto::ops::share::{ShareEntryHeader, ShareSnapshotPart};
use voidport_proto::ops::xattr::{
    GetxattrRequest, GetxattrResponse, ListxattrRequest, ListxattrResponse,
};
use voidport_proto::piece::{self, CLOSING_LEN, Closing, PIECE_LEN_LEN};
use voidport_session::replay::{self, Settle};
use voidport_tasks::Tasks;
use zerocopy::FromBytes as _;
use zerocopy::byteorder::little_endian::{U32, U64};

use super::handle::FileHandle;
use super::ops::{self, Buffers, Needed, Reply, Served};
use super::pool::Thread;
use super::server::DataPlane;
use super::session::{Kept, Left, Link, MountRoom, MountTarget, Peer, Session};
use super::subscribe::{
    Delta, NAME_REMOVED_LONGEST, SHARE_CHANGE_LONGEST, ShareUpdate, Snapshot, Wake, encode_entry,
    name_removed_frame, recall_frame,
};
use super::token::Refused;
use super::virtio::dax::ChannelDax;
use super::wire::{self, End, Ending, FileSink, FileSource, Out, ReplySink, SocketSource, Threads};
use crate::data::cache::{Postponed, Unserved};
use crate::data::node::{NodeRoom, ROOT_NODE_ID, TableRoom};
use crate::host::{FileOffset, Io, Transfer};
use crate::share::ShareEntry;

mod ahead;
mod chain;
mod listing;
mod renew;
mod settle;

#[cfg(test)]
mod delayed_create_tests;
#[cfg(test)]
mod stop_tests;

use ahead::Room;
pub use ahead::Socket;
pub(in crate::data) use chain::Channels;
use listing::list;
use renew::renew;
use settle::settle;

/// Used instead of `tokio::io::split`, whose halves share one lock: the reader
/// and the sink run in different tasks at once, and a read of the socket would
/// wait for a write to it.
pub trait DataStream: Send + 'static {
    type Reader: AsyncRead + Unpin + Send + 'static;
    type Writer: Socket;

    fn split(self) -> (Self::Reader, Self::Writer);
}

impl DataStream for TcpStream {
    type Reader = tcp::OwnedReadHalf;
    type Writer = tcp::OwnedWriteHalf;

    fn split(self) -> (Self::Reader, Self::Writer) {
        self.into_split()
    }
}

impl DataStream for UnixStream {
    type Reader = unix::OwnedReadHalf;
    type Writer = unix::OwnedWriteHalf;

    fn split(self) -> (Self::Reader, Self::Writer) {
        self.into_split()
    }
}

/// The most bytes one write call transfers on Linux, `MAX_RW_COUNT`: `INT_MAX`
/// rounded down to whole pages
/// (<https://github.com/torvalds/linux/blob/master/include/linux/fs.h>, checked
/// 2026-12-04). An
/// append the guest declares longer could not reach the host as one call, so
/// it is refused as a malformed frame is.
fn exceeds_write_call(data_len: u32) -> bool {
    let write_call_max = i32::MAX.unsigned_abs() as usize & !(rustix::param::page_size() - 1);
    data_len as usize > write_call_max
}

/// A piece of a collected append is made large enough that the whole append
/// fits in this many pieces, the most one vectored host call accepts.
const WRITE_CALL_PIECES: usize = linux_raw_sys::general::UIO_MAXIOV as usize;

/// Every error ends the connection, because a byte stream cannot recover from
/// one. The connection counts as open from the call on, before the future first
/// runs.
pub fn serve<S: DataStream>(
    stream: S,
    plane: Arc<DataPlane>,
    peer: Peer,
) -> impl Future<Output = ()> + Send {
    let open = plane.open_connections().open();
    async move {
        let transport = peer.transport;
        let address = peer.address.clone();
        if let Err(error) = converse(stream, plane, peer).await {
            tracing::debug!(%error, %transport, peer = %address, "data connection ended");
        }
        drop(open);
    }
}

async fn converse<S: DataStream>(stream: S, plane: Arc<DataPlane>, peer: Peer) -> io::Result<()> {
    let (mut reader, mut writer) = stream.split();
    let mut draining = plane.draining();
    let hello = tokio::select! {
        biased;
        // Without a session the connection has no request to answer.
        _ = draining.wait_for(|draining| *draining) => return Ok(()),
        hello = handshake(&mut reader, &plane, &peer, Some(writer.socket())) => hello?,
    };
    let (request_id, session, link, pings) = match hello {
        Hello::Accepted {
            request_id,
            session,
            link,
            pings,
        } => (request_id, session, link, pings),
        Hello::Refused { request_id, errno } => {
            if let Ok(reply) = ops::error_reply(request_id, Opcode::Hello, errno) {
                writer.write_all(&reply).await?;
                writer.flush().await?;
            }
            return Ok(());
        }
        Hello::Closed => return Ok(()),
    };

    let result = serve_connection(
        &plane,
        &session,
        &link,
        request_id,
        pings,
        &mut reader,
        writer,
    )
    .await;
    leave(&plane, &session, &link).await;
    result
}

/// The last connection of a session ends the host calls its lock requests
/// still sleep in and joins their threads: no request of the session is left
/// to wait for a lock.
async fn leave(plane: &DataPlane, session: &Arc<Session>, link: &Link) {
    // It leaves the session before its end is recorded, so a request waiting for
    // this connection to end finds the session in its final state.
    let left = session.detach(link);
    link.end();
    let ended = match left {
        Left::Ended(registration) => {
            plane.end_session(Arc::clone(session), registration);
            true
        }
        Left::Open => false,
    };
    // A connection ending is when this process frees memory, so a request
    // another connection has parked on the allocator is tried again.
    plane.memory().wake();
    if ended {
        session.locks().waiters().close().await;
    }
}

async fn serve_connection<R, W>(
    plane: &Arc<DataPlane>,
    session: &Arc<Session>,
    link: &Arc<Link>,
    request_id: u64,
    pings: Pings,
    reader: &mut R,
    mut writer: W,
) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: Socket,
{
    let reply = hello_reply(plane.memory(), request_id, link.id(), session, pings);
    let Some(reply) = unless_closed(Some(writer.socket()), reply).await? else {
        return Ok(());
    };
    let reply = reply.map_err(framing)?;
    writer.write_all(&reply).await?;
    writer.flush().await?;

    let connection = Connection::new(
        plane,
        session,
        link,
        Stream {
            writer: tokio::sync::Mutex::new(writer),
        },
        None,
    );
    let _aborted_with_the_serving = connection.tasks.aborted_on_drop();
    connection.spawn(notify(Arc::clone(&connection)));
    connection.spawn(stop_receiving_at_drain(Arc::clone(&connection)));
    let result = read_requests(&connection, reader).await;

    connection.close().await;
    result
}

enum Hello {
    Accepted {
        request_id: u64,
        session: Arc<Session>,
        link: Arc<Link>,
        pings: Pings,
    },
    Refused {
        request_id: u64,
        errno: Errno,
    },
    /// Nothing to answer: the peer went away, or its first frame was not a
    /// well-formed `Hello` and names no request to answer.
    Closed,
}

/// The declared lengths of the variable parts are checked before any buffer is
/// made for them, so a hello cannot make the server allocate more than the
/// longest path, namespace name or token it accepts.
async fn handshake<R: AsyncRead + Unpin>(
    reader: &mut R,
    plane: &DataPlane,
    peer: &Peer,
    socket: Option<BorrowedFd<'_>>,
) -> io::Result<Hello> {
    const FIXED: usize = FRAME_HEADER_LEN + REQUEST_HEAD_LEN + size_of::<HelloRequest>();
    let mut fixed = [0u8; FIXED];
    if !read_whole(reader, &mut fixed).await? {
        return Ok(Hello::Closed);
    }
    let Ok(header) = FrameHeader::parse(&fixed) else {
        return Ok(Hello::Closed);
    };
    if header.kind() != FrameKind::Request || header.opcode.get() != values::HELLO {
        return Ok(Hello::Closed);
    }
    let request_id = header.request_id.get();
    let Ok((head, rest)) = RequestHead::ref_from_prefix(&fixed[FRAME_HEADER_LEN..]) else {
        return Ok(Hello::Closed);
    };
    if head.reserved.get() != 0 {
        return Ok(Hello::Closed);
    }
    let Ok(body) = HelloRequest::read_from_bytes(rest) else {
        return Ok(Hello::Closed);
    };
    if let Err(errno) = check_hello(&body, plane) {
        return Ok(Hello::Refused { request_id, errno });
    }
    let regions = body.namespace_len.get() as usize
        + body.subpath_len.get() as usize
        + body.token_len.get() as usize;
    let bytes = plane.memory().buffer_from(&fixed, FIXED + regions, 1);
    let Some(mut bytes) = unless_closed(socket, bytes).await? else {
        return Ok(Hello::Closed);
    };
    if !read_whole(reader, &mut bytes[FIXED..]).await? {
        return Ok(Hello::Closed);
    }
    let Ok(frame) = Frame::parse(&bytes, &LIMITS) else {
        return Ok(Hello::Closed);
    };
    let Ok(request) = frame.request::<HelloRequest>() else {
        return Ok(Hello::Closed);
    };

    let joined = async {
        if body.joins() {
            join_session(plane, request.token()).await
        } else {
            mount_namespace(plane, peer, &request).await
        }
    };
    let Some(joined) = unless_closed(socket, joined).await? else {
        return Ok(Hello::Closed);
    };
    Ok(match joined {
        Ok((session, link)) => Hello::Accepted {
            request_id,
            session,
            link,
            pings: body.pings(),
        },
        Err(errno) => Hello::Refused { request_id, errno },
    })
}

/// `None` once the peer closed its end, so a connection whose client went away
/// does not stay parked on memory. A socket is watched, on a duplicate of its
/// descriptor, only once `wait` is pending.
async fn unless_closed<T>(
    socket: Option<BorrowedFd<'_>>,
    wait: impl Future<Output = T>,
) -> io::Result<Option<T>> {
    let Some(socket) = socket else {
        return Ok(Some(wait.await));
    };
    tokio::select! {
        biased;
        value = wait => Ok(Some(value)),
        closed = peer_closed(socket) => closed.map(|()| None),
    }
}

async fn peer_closed(socket: BorrowedFd<'_>) -> io::Result<()> {
    let socket = AsyncFd::with_interest(socket.try_clone_to_owned()?, Interest::READABLE)?;
    loop {
        let mut ready = socket.readable().await?;
        if ready.ready().is_read_closed() {
            return Ok(());
        }
        ready.clear_ready();
    }
}

/// Checks the fixed part of a `Hello`, before the regions it announces are
/// read.
fn check_hello(body: &HelloRequest, plane: &DataPlane) -> Result<(), Errno> {
    if body.protocol_version.get() != PROTOCOL_VERSION {
        return Err(Errno::PROTO);
    }
    if body.joins() {
        if body.namespace_len.get() != 0 || body.subpath_len.get() != 0 {
            return Err(Errno::INVAL);
        }
        if body.token_len.get() as usize > plane.signer().longest() {
            return Err(Errno::NOENT);
        }
    } else {
        if body.token_len.get() != 0 {
            return Err(Errno::INVAL);
        }
        if body.subpath_len.get() > LIMITS.path_max.saturating_sub(1) {
            return Err(Errno::NAMETOOLONG);
        }
        if body.namespace_len.get() as usize > plane.longest_namespace() {
            return Err(Errno::NOENT);
        }
    }
    // This version supports only `auth.mode: none`, which sends an empty blob.
    if body.auth_len.get() != 0 {
        return Err(Errno::INVAL);
    }
    Ok(())
}

async fn join_session(plane: &DataPlane, token: &[u8]) -> Result<(Arc<Session>, Arc<Link>), Errno> {
    let id = plane.signer().verify(token).map_err(Refused::errno)?;
    let session = plane.sessions().get(id).ok_or(Errno::NOENT)?;
    let link = session.attach(plane.memory()).await?;
    Ok((session, link))
}

async fn mount_namespace(
    plane: &DataPlane,
    peer: &Peer,
    request: &Request<'_, HelloRequest>,
) -> Result<(Arc<Session>, Arc<Link>), Errno> {
    let name = std::str::from_utf8(request.namespace())
        .ok()
        .and_then(|name| voidport_control::NamespaceName::new(name).ok())
        .ok_or(Errno::INVAL)?;
    // One snapshot read for both: a namespace deleted between two reads would
    // hand a session a store the registry no longer names.
    let Some((namespace, Some(records))) = plane.mount_of(&name) else {
        return Err(Errno::NOENT);
    };
    let subpath = parse_subpath(request.subpath())?;
    let mutability = request.body().mutability();
    let checked = Arc::clone(&namespace);
    let id = plane.sessions().next_id()?;
    let token = plane.signer().mint(id)?;
    let removed_names = request.body().removed_names();
    let tables = plane
        .memory()
        .obtain(|attempt| TableRoom::make(attempt, removed_names))
        .await;
    let identity = plane.identity();
    let root_ino = identity.ino.room(1).await;
    let session = Arc::new(Session::mount(
        id,
        token,
        peer.clone(),
        plane.registries(),
        MountTarget {
            namespace,
            records,
            subpath,
            removed_names,
            mutability,
        },
        identity,
        MountRoom { tables, root_ino },
    )?);
    // Registered before the reply is written, so a client that has its reply
    // finds the session in the registry. The registration is held only once
    // the connection is attached: a wait for memory that ends before drops it,
    // and the session leaves the registry with it.
    let registration = plane
        .sessions()
        .register(Arc::clone(&session), plane.memory())
        .await;
    // A change of the rules ends the immutable sessions registered when it is
    // published, so one published since the check ends this one here.
    if mutability == Mutability::Immutable
        && !plane
            .mount_of(&name)
            .is_some_and(|(now, _)| Arc::ptr_eq(&now, &checked))
    {
        return Err(Errno::AGAIN);
    }
    let link = session.attach(plane.memory()).await?;
    session.hold(registration);
    Ok((session, link))
}

async fn hello_reply(
    memory: &Arc<Memory>,
    request_id: u64,
    connection_id: u64,
    session: &Session,
    pings: Pings,
) -> Result<Buffer, FramingError> {
    let token = session.token().as_bytes();
    let mut buffer = memory
        .buffer(FrameWriter::response_len::<HelloReply>(token.len()), 1)
        .await;
    let mut writer = FrameWriter::response(
        &mut buffer,
        &LIMITS,
        request_id,
        &HelloReply {
            root_node_id: U64::new(ROOT_NODE_ID),
            protocol_version: U32::new(PROTOCOL_VERSION),
            flags: U32::new(
                session.removed_names().flags() | session.mutability().flags() | pings.flags(),
            ),
            connection_id: U64::new(connection_id),
            token_len: U32::new(wire_len(token.len())?),
            reserved: U32::ZERO,
        },
    )?;
    writer.payload(token)?;
    let len = writer.finish()?.len();
    buffer.truncate(len);
    Ok(buffer)
}

fn parse_subpath(raw: &[u8]) -> Result<voidport_rules::NamespacePath, Errno> {
    if raw.is_empty() {
        return Ok(voidport_rules::NamespacePath::root());
    }
    voidport_rules::NamespacePath::parse_bytes(raw).map_err(|_| Errno::INVAL)
}

/// Everything else a request does is the same on both transports, so one
/// connection handles the requests of either.
trait Replies: Send + Sync + 'static {
    type Reply<'a>: Out
    where
        Self: 'a;

    /// Where the notification task writes notifications, each flushed whole.
    type Notices<'a>: Out
    where
        Self: 'a;

    fn reply(&self, request_id: u64) -> impl Future<Output = Option<Self::Reply<'_>>> + Send;

    /// What waits for room for the next piece of `reply`.
    fn room(reply: &Self::Reply<'_>) -> io::Result<Room>;

    /// Waits until a notification can be written.
    fn notices(&self) -> impl Future<Output = Self::Notices<'_>> + Send;

    /// How many bytes the next notification written into `notices` may have,
    /// or `None` when it may have any number.
    fn notice_room(notices: &Self::Notices<'_>) -> Option<usize>;
}

/// The lock orders whole replies in the order the writers wait for it.
struct Stream<W> {
    writer: tokio::sync::Mutex<W>,
}

impl<W: AsyncWrite + Unpin + Send + 'static> Stream<W> {
    async fn lock(&self) -> Locked<'_, W> {
        Locked(self.writer.lock().await)
    }
}

impl<W: Socket> Replies for Stream<W> {
    type Reply<'a> = Locked<'a, W>;

    type Notices<'a> = Locked<'a, W>;

    async fn reply(&self, _request_id: u64) -> Option<Locked<'_, W>> {
        Some(self.lock().await)
    }

    fn room(reply: &Locked<'_, W>) -> io::Result<Room> {
        Room::of(reply.0.socket())
    }

    fn notices(&self) -> impl Future<Output = Locked<'_, W>> + Send {
        self.lock()
    }

    fn notice_room(_notices: &Locked<'_, W>) -> Option<usize> {
        None
    }
}

struct Locked<'a, W>(tokio::sync::MutexGuard<'a, W>);

impl<W: AsyncWrite + Unpin + Send> Out for Locked<'_, W> {
    async fn put_vectored(&mut self, parts: &mut [IoSlice<'_>]) -> io::Result<()> {
        wire::write_all_vectored(&mut *self.0, parts).await
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.0.flush().await
    }
}

struct Connection<P> {
    plane: Arc<DataPlane>,
    session: Arc<Session>,
    link: Arc<Link>,
    replies: P,
    /// Only a channel of a virtio device has a window to map files into.
    window: Option<ChannelDax>,
    outstanding: Mutex<HashMap<u64, bool>>,
    cancels: Notify,
    tasks: Tasks,
    waiting: Arc<Waiting>,
    /// Every host call enters it, so that a task spawned from inside one reaches
    /// it.
    runtime: Handle,
}

#[derive(Default)]
struct Waiting {
    /// A read or a listing is counted from the moment it is spawned until its
    /// first thread is granted.
    thread: AtomicUsize,
    sink: AtomicUsize,
    changed: Notify,
}

impl Waiting {
    fn for_thread(self: &Arc<Self>) -> Counted {
        Counted::new(self, |waiting| &waiting.thread)
    }

    fn for_sink(self: &Arc<Self>) -> Counted {
        Counted::new(self, |waiting| &waiting.sink)
    }
}

/// A request is counted before its task is spawned and hands the count to that
/// task, which gives it back on drop.
struct Counted {
    waiting: Arc<Waiting>,
    count: fn(&Waiting) -> &AtomicUsize,
}

impl Counted {
    fn new(waiting: &Arc<Waiting>, count: fn(&Waiting) -> &AtomicUsize) -> Self {
        let _before = count(waiting).fetch_add(1, Ordering::SeqCst);
        Self {
            waiting: Arc::clone(waiting),
            count,
        }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let _before = (self.count)(&self.waiting).fetch_sub(1, Ordering::SeqCst);
        self.waiting.changed.notify_waiters();
    }
}

struct Held<O> {
    reply: O,
    stopped: watch::Receiver<bool>,
}

impl<O: Out> Out for Held<O> {
    async fn put_vectored(&mut self, parts: &mut [IoSlice<'_>]) -> io::Result<()> {
        tokio::select! {
            biased;
            _ = self.stopped.wait_for(|stopped| *stopped) => {
                Err(io::Error::other("the connection is stopping"))
            }
            written = self.reply.put_vectored(parts) => written,
        }
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.reply.flush().await
    }
}

impl<P: Replies> Connection<P> {
    fn new(
        plane: &Arc<DataPlane>,
        session: &Arc<Session>,
        link: &Arc<Link>,
        replies: P,
        window: Option<ChannelDax>,
    ) -> Arc<Self> {
        Arc::new(Self {
            plane: Arc::clone(plane),
            session: Arc::clone(session),
            link: Arc::clone(link),
            replies,
            window,
            outstanding: Mutex::default(),
            cancels: Notify::new(),
            tasks: Tasks::new("a data connection"),
            waiting: Arc::default(),
            runtime: Handle::current(),
        })
    }

    /// Stopping first makes the close prompt: a reply in flight abandons its
    /// write, and every task waiting for a thread or for the place of its reply
    /// stops waiting. While the plane drains, the requests are answered first.
    async fn close(&self) {
        if self.plane.drains() {
            self.tasks.join().await;
        }
        self.stop();
        self.tasks.join().await;
    }

    fn stop(&self) {
        self.link.stop();
    }

    fn stopped(&self) -> watch::Receiver<bool> {
        self.link.stopped()
    }

    /// The copy is a required allocation made through the memory crate: it parks
    /// until the host gives it, and the connection stopping does not end the
    /// wait, because the reply must be kept either way.
    async fn keep_reply(&self, request_id: u64, reply: &[u8]) {
        let mut kept = self.plane.memory().buffer(reply.len(), 1).await;
        kept.copy_from_slice(reply);
        drop(self.keep_built(request_id, kept));
    }

    fn keep_built(&self, request_id: u64, reply: Buffer) -> Arc<Buffer> {
        let reply = Arc::new(reply);
        self.link
            .keep(request_id, Kept::Replied(Arc::clone(&reply)));
        reply
    }

    /// A client asking about the request would otherwise be told it never
    /// started, and send it again.
    fn unkept(&self) {
        tracing::error!(
            session = self.session.id(),
            "a reply could not be kept whole; the session ends"
        );
        self.session.end();
    }

    fn poison(&self, error: &FramingError) {
        tracing::debug!(%error, "closing a data connection on a framing error");
        self.stop();
    }

    fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        self.tasks.spawn(task);
    }

    async fn sink(&self, request_id: u64) -> Result<Held<P::Reply<'_>>, End> {
        self.held(self.replies.reply(request_id)).await
    }

    /// Where the next notification goes.
    async fn notices(&self) -> Result<Held<P::Notices<'_>>, End> {
        self.held(async { Some(self.replies.notices().await) })
            .await
    }

    async fn held<O>(&self, reply: impl Future<Output = Option<O>>) -> Result<Held<O>, End> {
        let _waiting = self.waiting.for_sink();
        let mut stopped = self.stopped();
        tokio::select! {
            biased;
            _ = stopped.wait_for(|stopped| *stopped) => Err(End::stopping()),
            reply = reply => reply
                .map(|reply| Held {
                    reply,
                    stopped: self.stopped(),
                })
                .ok_or_else(End::stopping),
        }
    }

    async fn node_room(&self) -> Result<NodeRoom, End> {
        self.unless_stopped(self.session.node_room()).await
    }

    async fn handle_place(&self) -> Result<Promise, End> {
        self.unless_stopped(self.session.handle_place()).await
    }

    async fn lock_set_place(&self) -> Result<Promise, End> {
        self.unless_stopped(self.session.lock_set_place()).await
    }

    async fn buffer(&self, len: usize, alignment: usize) -> Result<Buffer, End> {
        self.unless_stopped(self.plane.memory().buffer(len, alignment))
            .await
    }

    async fn unless_stopped<T>(&self, wanted: impl Future<Output = T>) -> Result<T, End> {
        let mut stopped = self.stopped();
        tokio::select! {
            biased;
            _ = stopped.wait_for(|stopped| *stopped) => Err(End::stopping()),
            wanted = wanted => Ok(wanted),
        }
    }

    async fn servable(&self) {
        let mut stopped = self.stopped();
        loop {
            let changed = self.waiting.changed.notified();
            if self.waiting.thread.load(Ordering::SeqCst) == 0
                && self.waiting.sink.load(Ordering::SeqCst) == 0
            {
                return;
            }
            tokio::select! {
                biased;
                _ = stopped.wait_for(|stopped| *stopped) => return,
                () = changed => {}
            }
        }
    }

    /// A `forget` retires the moment its frame is accepted, so its id is never
    /// tracked here. The room for the id parks until the host gives it.
    async fn track(
        &self,
        opcode: Opcode,
        request_id: u64,
    ) -> Result<Result<(), FramingError>, End> {
        if !opcode.has_response() {
            return Ok(Ok(()));
        }
        let tracked = self.plane.memory().obtain(|attempt| {
            let mut outstanding = self.outstanding();
            if outstanding.contains_key(&request_id) {
                return Ok(Err(FramingError::DuplicateRequestId { request_id }));
            }
            attempt.reserve(&mut *outstanding, 1)?;
            let _untracked = outstanding.insert(request_id, false);
            Ok(Ok(()))
        });
        self.unless_stopped(tracked).await
    }

    fn cancel(&self, request_id: u64) {
        if let Some(cancelled) = self.outstanding().get_mut(&request_id) {
            *cancelled = true;
            self.cancels.notify_waiters();
        }
    }

    /// A read goes on past its size while the client has not cancelled it,
    /// the plane does not drain, the lease of the session on the file is held,
    /// and the allocations of the process do not wait for memory.
    fn reads_ahead(&self, request_id: u64, file: &FileHandle) -> bool {
        self.outstanding().get(&request_id) == Some(&false)
            && !self.plane.drains()
            && file.reads_ahead()
            && self.plane.memory().parked() == 0
    }

    /// Returns once [`Self::reads_ahead`] may have turned `false`.
    async fn stops_reading_ahead(&self, request_id: u64, file: &FileHandle) {
        tokio::select! {
            () = self.cancelled(request_id) => {}
            () = file.stops_reading_ahead() => {}
        }
    }

    /// A drain of the plane cancels every request: a stop must not wait for
    /// a lock holder, a recall or a reader that may never come.
    async fn cancelled(&self, request_id: u64) {
        let mut draining = self.plane.draining();
        loop {
            let named = self.cancels.notified();
            if self.outstanding().get(&request_id) == Some(&true) {
                return;
            }
            tokio::select! {
                _ = draining.wait_for(|draining| *draining) => return,
                () = named => {}
            }
        }
    }

    fn outstanding(&self) -> MutexGuard<'_, HashMap<u64, bool>> {
        self.outstanding
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// A client may reuse an id only once it has the whole reply, so an id
    /// retires with the closing piece, or with the whole of a one-piece reply.
    /// It retires as that last write is issued and not after it returns: a
    /// client that has the reply may reuse the id at once, and a reader that
    /// saw the reuse before this retirement would end an innocent connection
    /// over a duplicate id. A write that then fails ends the connection.
    fn retire(&self, request_id: u64) {
        let _retired = self.outstanding().remove(&request_id);
    }

    async fn answer(&self, request_id: u64, reply: &[u8]) {
        let Ok(mut sink) = self.sink(request_id).await else {
            return;
        };
        self.retire(request_id);
        if sink.put(reply).await.is_err() || sink.flush().await.is_err() {
            self.stop();
        }
    }

    async fn refuse(&self, request_id: u64, opcode: Opcode, errno: Errno) {
        match ops::error_reply(request_id, opcode, errno) {
            Ok(reply) => self.answer(request_id, &reply).await,
            Err(error) => self.poison(&error),
        }
    }
}

impl<P: Replies> Threads for Connection<P> {
    async fn thread(&self) -> Result<Thread, End> {
        self.acquire(self.waiting.for_thread()).await
    }
}

impl<P: Replies> Connection<P> {
    /// A request whose reply is kept runs to its end once read, whether or not
    /// the connection stops meanwhile.
    async fn thread_for(&self, opcode: Opcode) -> Result<Thread, End> {
        if releases_leases(opcode) {
            self.recall_thread().await
        } else if keeps(opcode) {
            self.thread_to_end().await
        } else {
            self.thread().await
        }
    }

    /// It is not counted as waiting for a thread, so the reader reads on while
    /// it waits.
    async fn recall_thread(&self) -> Result<Thread, End> {
        self.unless_stopped(self.plane.recall_pool().acquire())
            .await?
            .map_err(|_| End::stopping())
    }

    /// The connection stopping does not end the wait.
    async fn thread_to_end(&self) -> Result<Thread, End> {
        let _waiting = self.waiting.for_thread();
        self.plane
            .pool()
            .acquire()
            .await
            .map_err(|_| End::stopping())
    }

    /// The count is given back once the thread is granted or the connection
    /// stops.
    async fn acquire(&self, _waiting: Counted) -> Result<Thread, End> {
        let mut stopped = self.stopped();
        tokio::select! {
            biased;
            _ = stopped.wait_for(|stopped| *stopped) => Err(End::stopping()),
            thread = self.plane.pool().acquire() => thread.map_err(|_| End::stopping()),
        }
    }
}

/// It ends at the end of the stream, on a framing error, and when the
/// connection stops for any other reason.
async fn read_requests<R, P>(connection: &Arc<Connection<P>>, reader: &mut R) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send,
    P: Replies,
{
    let mut stopped = connection.stopped();
    loop {
        let header = tokio::select! {
            biased;
            _ = stopped.wait_for(|stopped| *stopped) => return Ok(()),
            header = read_request_header(reader) => header?,
        };
        let Some(header) = header else {
            return Ok(());
        };
        if !header.opcode.is_some_and(releases_leases) {
            connection.servable().await;
            if *stopped.borrow() {
                return Ok(());
            }
        }
        let bytes = tokio::select! {
            biased;
            _ = stopped.wait_for(|stopped| *stopped) => return Ok(()),
            bytes = read_request_body(reader, &header, connection.plane.memory()) => bytes?,
        };
        if !dispatch(connection, &mut *reader, bytes).await? {
            return Ok(());
        }
    }
}

fn ahead<T>(served: Result<T, Unserved>) -> Result<Result<T, Errno>, Postponed> {
    match served {
        Ok(value) => Ok(Ok(value)),
        Err(Unserved::Failed(errno)) => Ok(Err(errno)),
        Err(Unserved::Postponed(postponed)) => Err(postponed),
    }
}

/// The handle of a read, resolved at dispatch, its offset, and where the guest
/// puts the bytes.
struct ReadThrough {
    file: Result<Arc<FileHandle>, Errno>,
    into: ReadInto,
    offset: FileOffset,
}

impl ReadThrough {
    fn io(&self) -> Result<Io, Unserved> {
        self.file
            .as_ref()
            .map_err(|errno| Unserved::Failed(*errno))?
            .reading(self.into)
    }
}

fn writing(file: &Result<Arc<FileHandle>, Errno>) -> Result<Io, Unserved> {
    file.as_ref()
        .map_err(|errno| Unserved::Failed(*errno))?
        .writing()
}

/// `None` once the connection stops first: the request never started. `EINTR`
/// once a `cancel` for the request arrives first, which ends it unapplied.
async fn until_ahead<P: Replies>(
    connection: &Connection<P>,
    request_id: u64,
    postponed: &Postponed,
) -> Option<Result<(), Errno>> {
    let mut stopped = connection.stopped();
    tokio::select! {
        biased;
        _ = stopped.wait_for(|stopped| *stopped) => None,
        () = connection.cancelled(request_id) => Some(Err(Errno::INTR)),
        ended = postponed.ended() => Some(ended),
    }
}

/// A request the cache delays again waits again. `EINTR` once a `cancel` for
/// the request arrives first, and `None` once the connection stops first.
async fn go_ahead<P: Replies>(
    connection: &Connection<P>,
    request_id: u64,
    mut postponed: Postponed,
    open: impl Fn() -> Result<Io, Unserved>,
) -> Option<Result<Io, Errno>> {
    loop {
        let ended = until_ahead(connection, request_id, &postponed).await?;
        match ahead(ended.map_err(Unserved::Failed).and_then(|()| open())) {
            Ok(io) => return Some(io),
            Err(again) => postponed = again,
        }
    }
}

/// A read that waits for the cache is not counted as waiting for a thread
/// meanwhile: the reader goes on, and the reply to a recall or a request of
/// another handle is handled.
enum Reading {
    Ahead(Result<Opened, Errno>, Counted),
    Postponed(ReadThrough, Postponed),
}

struct Opened {
    handle: Arc<FileHandle>,
    io: Io,
    offset: FileOffset,
}

fn opened(read: ReadThrough, io: Result<Io, Errno>) -> Result<Opened, Errno> {
    Ok(Opened {
        handle: read.file?,
        io: io?,
        offset: read.offset,
    })
}

impl Reading {
    fn of<P: Replies>(connection: &Connection<P>, read: ReadThrough) -> Self {
        match ahead(read.io()) {
            Ok(io) => Self::Ahead(opened(read, io), connection.waiting.for_thread()),
            Err(postponed) => Self::Postponed(read, postponed),
        }
    }

    /// `None` once the connection stops first: the read never started.
    async fn ahead<P: Replies>(
        self,
        connection: &Connection<P>,
        request_id: u64,
    ) -> Option<(Result<Opened, Errno>, Counted)> {
        match self {
            Self::Ahead(opened, waiting) => Some((opened, waiting)),
            Self::Postponed(read, postponed) => {
                let io = go_ahead(connection, request_id, postponed, || read.io()).await?;
                Some((opened(read, io), connection.waiting.for_thread()))
            }
        }
    }
}

/// A byte stream reads the data of a write from the stream and sends the data
/// of a read reply in pieces through the sink; a descriptor chain has the data
/// of a write after the frame and room for the data of a read reply in its data
/// area.
trait Source<P: Replies>: Send {
    const SPAWNS: bool;

    fn write(
        self,
        connection: &Arc<Connection<P>>,
        bytes: &[u8],
    ) -> impl Future<Output = io::Result<bool>> + Send;

    fn read(
        &self,
        connection: &Arc<Connection<P>>,
        bytes: Buffer,
        reading: Reading,
    ) -> impl Future<Output = ()> + Send + 'static;
}

impl<R, P> Source<P> for &mut R
where
    R: AsyncRead + Unpin + Send,
    P: Replies,
{
    const SPAWNS: bool = true;

    async fn write(self, connection: &Arc<Connection<P>>, bytes: &[u8]) -> io::Result<bool> {
        write(connection, self, bytes).await
    }

    fn read(
        &self,
        connection: &Arc<Connection<P>>,
        bytes: Buffer,
        reading: Reading,
    ) -> impl Future<Output = ()> + Send + 'static {
        read(Arc::clone(connection), bytes, reading)
    }
}

async fn start<P: Replies, S: Source<P>>(
    connection: &Arc<Connection<P>>,
    task: impl Future<Output = ()> + Send + 'static,
) {
    if S::SPAWNS {
        connection.spawn(task);
    } else {
        task.await;
    }
}

/// The requests of the connection start in the order they are dispatched. A
/// `forget` is recorded as read once it is applied: a forget the stop cut off
/// before it ran was never read.
async fn dispatch<P, S>(
    connection: &Arc<Connection<P>>,
    source: S,
    bytes: Buffer,
) -> io::Result<bool>
where
    P: Replies,
    S: Source<P>,
{
    let frame = Frame::parse(&bytes, &LIMITS).map_err(framing)?;
    let request_id = frame.request_id();
    let opcode = frame
        .opcode()
        .map_err(|unknown| framing(FramingError::UnknownOpcode { opcode: unknown.0 }))?;
    let Ok(tracked) = connection.track(opcode, request_id).await else {
        return Ok(false);
    };
    tracked.map_err(framing)?;
    if opcode.has_response() {
        connection.link.read(request_id, keeps(opcode));
    }
    match opcode {
        opcode if releases_leases(opcode) => {
            let answering = Arc::clone(connection);
            let task = async move {
                let Ok(thread) = answering.thread_for(opcode).await else {
                    return;
                };
                let buffers = Buffers::default();
                serve_plain(answering, bytes, buffers, thread, request_id, opcode).await;
            };
            start::<P, S>(connection, task).await;
        }
        Opcode::Write => return source.write(connection, &bytes).await,
        // A started request is counted as waiting for a thread before its task
        // exists, so a reader that waits until no request does cannot read the
        // next one before this one is counted. The handle a read gives, and the
        // directory and handle a listing gives, are resolved here, so a request
        // read after it cannot change what it works on.
        Opcode::Read => {
            let read = frame
                .request::<ReadRequest>()
                .map_err(framing)
                .map(|request| {
                    let body = request.body();
                    FileOffset::try_from(body.offset.get()).map(|offset| ReadThrough {
                        file: ops::file::file_of(&connection.session, body.handle.get()),
                        into: body.read_into(),
                        offset,
                    })
                })?;
            match read {
                Ok(read) => {
                    let task = source.read(connection, bytes, Reading::of(connection, read));
                    start::<P, S>(connection, task).await;
                }
                Err(errno) => connection.refuse(request_id, opcode, errno).await,
            }
        }
        Opcode::Readdirplus => {
            let named = frame
                .request::<ReaddirplusRequest>()
                .map_err(framing)
                .map(|request| ops::dir::listing(&connection.session, &request))?;
            let waiting = connection.waiting.for_thread();
            let task = list(Arc::clone(connection), bytes, named, waiting);
            start::<P, S>(connection, task).await;
        }
        Opcode::Forget => return forget(connection, bytes, request_id).await,
        // It ends a request of this connection, read before it, that waits, and
        // has no reply.
        Opcode::Cancel => {
            let cancel = frame.request::<CancelRequest>().map_err(framing)?;
            connection.cancel(cancel.body().request_id.get());
        }
        Opcode::Ping => {
            let _validated = frame.request::<PingRequest>().map_err(framing)?;
            let reply = FixedFrame::response(request_id, &PingResponse::new()).map_err(framing)?;
            connection.answer(request_id, &reply).await;
        }
        // They wait for another connection of the session to end, which has no
        // thread, so they wait as tasks.
        Opcode::Outcome | Opcode::Retire => {
            let task = settle(Arc::clone(connection), bytes, opcode);
            start::<P, S>(connection, task).await;
        }
        Opcode::Renew => {
            let task = renew(Arc::clone(connection), bytes);
            start::<P, S>(connection, task).await;
        }
        _ => {
            // The buffers the operation fills are made first, which may park on
            // the allocator, and then its thread is acquired; the reader waits
            // for both.
            let Ok(buffers) = buffers_for(connection, &frame).await else {
                return Ok(false);
            };
            let Ok(thread) = connection.thread_for(opcode).await else {
                return Ok(false);
            };
            let task = serve_plain(
                Arc::clone(connection),
                bytes,
                buffers,
                thread,
                request_id,
                opcode,
            );
            start::<P, S>(connection, task).await;
        }
    }
    Ok(true)
}

fn keeps(opcode: Opcode) -> bool {
    opcode.has_response() && replay::settle(opcode) == Settle::Ask
}

/// The requests that give leases up. The reader reads them without waiting
/// until it may read more ([`Connection::servable`]), and they run on the
/// recall pool, so a request that waits for a lease to be given up never holds
/// up the request that gives it up.
fn releases_leases(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::Recalled | Opcode::Relinquish)
}

async fn forget<P: Replies>(
    connection: &Arc<Connection<P>>,
    bytes: Buffer,
    request_id: u64,
) -> io::Result<bool> {
    let Ok(mut thread) = connection.thread().await else {
        return Ok(false);
    };
    let session = Arc::clone(&connection.session);
    let runtime = connection.runtime.clone();
    let served = thread
        .run(move || {
            let _runtime = runtime.enter();
            ops::serve(&session, None, &bytes, Buffers::default())
        })
        .await;
    drop(thread);
    match served {
        Ok(Ok(_)) => {
            connection.link.read(request_id, false);
            Ok(true)
        }
        Ok(Err(error)) => Err(framing(error)),
        Err(_) => {
            tracing::error!("a forget failed");
            Ok(false)
        }
    }
}

/// `Ok(None)` is end of stream on a frame boundary, or a header that stopped
/// half way, which is a client that went away mid-write and not a protocol
/// fault.
async fn read_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    memory: &Arc<Memory>,
) -> io::Result<Option<Buffer>> {
    let Some(header) = read_request_header(reader).await? else {
        return Ok(None);
    };
    read_request_body(reader, &header, memory).await.map(Some)
}

struct RequestHeader {
    bytes: [u8; FRAME_HEADER_LEN],
    opcode: Option<Opcode>,
}

async fn read_request_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<RequestHeader>> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    if !read_whole(reader, &mut header).await? {
        return Ok(None);
    }
    let parsed = FrameHeader::parse(&header).map_err(framing)?;
    if parsed.kind() != FrameKind::Request {
        return Err(framing(FramingError::UnexpectedFrameKind {
            expected: FrameKind::Request,
            found: parsed.kind(),
        }));
    }
    // A session accepts exactly one handshake, and it has been read: a second is
    // a framing error before a byte of its body is read.
    if parsed.opcode.get() == values::HELLO {
        return Err(framing(FramingError::RepeatedHandshake));
    }
    let opcode = Opcode::try_from(parsed.opcode.get()).ok();
    Ok(Some(RequestHeader {
        bytes: header,
        opcode,
    }))
}

async fn read_request_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    header: &RequestHeader,
    memory: &Arc<Memory>,
) -> io::Result<Buffer> {
    let header = &header.bytes;
    let needed = match Frame::parse_prefix(header, &LIMITS).map_err(framing)? {
        Parsed::Frame(_) => FRAME_HEADER_LEN,
        Parsed::Need(needed) => needed,
    };
    let mut bytes = memory.buffer_from(header, needed, 1).await;
    let _read = reader.read_exact(&mut bytes[FRAME_HEADER_LEN..]).await?;
    loop {
        match Frame::parse_prefix(&bytes, &LIMITS).map_err(framing)? {
            Parsed::Frame(_) => return Ok(bytes),
            Parsed::Need(needed) => {
                let have = bytes.len();
                bytes = memory.buffer_from(&bytes, needed, 1).await;
                let _read = reader.read_exact(&mut bytes[have..]).await?;
            }
        }
    }
}

async fn read_whole<R: AsyncRead + Unpin>(reader: &mut R, buffer: &mut [u8]) -> io::Result<bool> {
    match reader.read_exact(buffer).await {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

/// The reply buffers of a link target, an attribute value and an attribute name
/// list, the buffer for the name list read from the host, the place of a node
/// a request may admit, and the places of a handle and a lock set it may
/// add.
async fn buffers_for<P: Replies>(
    connection: &Connection<P>,
    frame: &Frame<'_>,
) -> Result<Buffers, End> {
    let reply = |payload| async move { connection.buffer(payload, 1).await.map(Some) };
    Ok(match frame.opcode() {
        Ok(Opcode::Readlink) => Buffers {
            reply: reply(FrameWriter::response_len::<ReadlinkResponse>(
                LIMITS.path_max as usize,
            ))
            .await?,
            ..Buffers::default()
        },
        Ok(Opcode::Getxattr) => {
            let size = frame
                .request::<GetxattrRequest>()
                .map_or(0, |request| request.body().size.get());
            Buffers {
                reply: if size == 0 {
                    None
                } else {
                    reply(FrameWriter::response_len::<GetxattrResponse>(
                        size.min(LIMITS.xattr_size_max) as usize,
                    ))
                    .await?
                },
                ..Buffers::default()
            }
        }
        Ok(Opcode::Listxattr) => {
            let size = frame
                .request::<ListxattrRequest>()
                .map_or(0, |request| request.body().size.get());
            // A stream of names has a header per name where the list from the
            // kernel has a terminator, so it is at most that many times the size
            // of the list.
            let stream = size.min(LIMITS.xattr_list_max) as usize
                * size_of::<voidport_proto::ops::xattr::XattrNameHeader>();
            Buffers {
                reply: reply(FrameWriter::response_len::<ListxattrResponse>(stream)).await?,
                list: Some(connection.buffer(LIMITS.xattr_list_max as usize, 1).await?),
                ..Buffers::default()
            }
        }
        Ok(opcode) => Buffers {
            nodes: if ops::admits_a_node(opcode) {
                Some(connection.node_room().await?)
            } else {
                None
            },
            handle: if ops::opens_a_handle(opcode) {
                Some(connection.handle_place().await?)
            } else {
                None
            },
            lock_set: if ops::joins_a_lock_set(opcode) {
                Some(connection.lock_set_place().await?)
            } else {
                None
            },
            ..Buffers::default()
        },
        Err(_) => Buffers::default(),
    })
}

/// A handler that unwinds, or that finds a framing error, stops the connection:
/// the client is waiting for an answer that can never come.
async fn serve_plain<P: Replies>(
    connection: Arc<Connection<P>>,
    mut bytes: Buffer,
    mut buffers: Buffers,
    mut thread: Thread,
    request_id: u64,
    opcode: Opcode,
) {
    // Kept until the request is served again: an open that waited to widen the
    // description of the session delays the lease until then.
    let mut waited = None;
    let mut pending_create = None;
    let served = loop {
        let session = Arc::clone(&connection.session);
        let window = connection.window.clone();
        let runtime = connection.runtime.clone();
        let handed = std::mem::take(&mut buffers);
        let finishing = pending_create.take();
        let served = thread
            .run(move || {
                let _runtime = runtime.enter();
                let served = match finishing {
                    Some(create) => {
                        ops::finish_create(&session, window.as_ref(), request_id, create, handed)
                    }
                    None => ops::serve(&session, window.as_ref(), &bytes, handed),
                };
                (served, bytes)
            })
            .await;
        drop(thread);
        // A request whose reply is stored may have run before its handler
        // failed, and it has nothing to store.
        let served = match served {
            Ok((Ok(served), served_bytes)) => {
                bytes = served_bytes;
                served
            }
            Ok((Err(_), _)) if keeps(opcode) => return connection.unkept(),
            Ok((Err(error), _)) => return connection.poison(&error),
            Err(_) => {
                tracing::error!(%opcode, "a request handler failed");
                if keeps(opcode) {
                    return connection.unkept();
                }
                return connection.stop();
            }
        };
        drop(waited.take());
        // Each wait is a future, as a lock wait is: a connection that stops
        // meanwhile ends it, and the request never started. A create whose
        // host entry exists has started, and runs to its end.
        let (ended, postponed) = match served {
            Served::Postponed(postponed) => {
                let ended = until_again(&connection, &bytes, &postponed, &mut buffers);
                (ended.await, Some(postponed))
            }
            Served::CreatePostponed(create, postponed) => {
                let ended = until_create_ahead(&connection, request_id, &postponed).await;
                if ended.is_ok() {
                    buffers = create_handle_places(&connection).await;
                    pending_create = Some(create);
                }
                (Some(ended), Some(postponed))
            }
            Served::NeedsRoom(room) => (until_room(&connection, &room, &mut buffers).await, None),
            served => break served,
        };
        if let Some(Err(errno)) = ended {
            match ops::error_reply(request_id, opcode, errno) {
                Ok(reply) => break Served::Reply(Reply::Frame(reply)),
                Err(error) => return connection.poison(&error),
            }
        }
        let again = connection.thread_for(opcode).await;
        let (Some(_), Ok(again)) = (ended, again) else {
            if pending_create.is_some() {
                connection.unkept();
            } else if keeps(opcode) {
                connection.link.keep(request_id, Kept::NotStarted);
            }
            return;
        };
        thread = again;
        waited = postponed;
    };
    deliver_served(&connection, request_id, opcode, served).await;
}

async fn deliver_served<P: Replies>(
    connection: &Arc<Connection<P>>,
    request_id: u64,
    opcode: Opcode,
    served: Served,
) {
    match served {
        Served::Reply(reply) => answer_reply(connection, request_id, opcode, reply).await,
        Served::Rebinding { rebind, reply } => {
            rebind.finish().await;
            answer_reply(connection, request_id, opcode, reply).await;
        }
        Served::Silent => {}
        Served::Subscribed(reply) => {
            // The subscription is registered, and so shown in the session list,
            // before its confirm is written. Registering it queues the snapshot,
            // which the notification task writes through the same sink on a
            // stream, so holding the sink from before the registration until the
            // confirm is flushed puts the snapshot behind the confirm. A channel
            // carries the snapshot in its listen chains, apart from the confirm.
            let Ok(mut sink) = connection.sink(request_id).await else {
                return;
            };
            // A connection that closed meanwhile is never registered, and its
            // confirm would confirm nothing.
            if !connection.session.subscribe(&connection.link) {
                return connection.stop();
            }
            connection.retire(request_id);
            if sink.put(reply.bytes()).await.is_err() || sink.flush().await.is_err() {
                connection.stop();
            }
        }
        Served::Postponed(_) | Served::CreatePostponed(..) | Served::NeedsRoom(_) => {
            unreachable!("served again above")
        }
        Served::Waiting(wait) => {
            // Dropping the wait cancels it and ends the host call it sleeps in,
            // which gives back a grant the wait has not recorded. The grant and
            // the close are ordered by the link of the connection, so a wait
            // still waiting when the close is recorded never takes the lock and
            // never started, and a lock granted before it runs to its end. A
            // cancel ends a wait that has not obtained the lock, with `EINTR`.
            let mut stopped = connection.stopped();
            let settled = tokio::select! {
                biased;
                _ = stopped.wait_for(|stopped| *stopped) => None,
                () = connection.cancelled(request_id) => {
                    Some(ops::error_reply(request_id, opcode, Errno::INTR))
                }
                settled = wait.settle(&connection.link) => settled,
            };
            let Some(settled) = settled else {
                return connection.link.keep(request_id, Kept::NotStarted);
            };
            match settled {
                Ok(reply) => {
                    connection.keep_reply(request_id, &reply).await;
                    connection.answer(request_id, &reply).await;
                }
                Err(_) => connection.unkept(),
            }
        }
    }
}

async fn answer_reply<P: Replies>(
    connection: &Connection<P>,
    request_id: u64,
    opcode: Opcode,
    reply: Reply,
) {
    if keeps(opcode) {
        connection.keep_reply(request_id, reply.bytes()).await;
    }
    connection.answer(request_id, reply.bytes()).await;
}

/// [`until_ahead`], and then the buffers of the request `bytes` for its next
/// run, since its first run used its own. `None` once the connection stops
/// first.
///
/// # Panics
///
/// When `bytes` is no frame, which the reader checked before the request ran.
async fn until_again<P: Replies>(
    connection: &Connection<P>,
    bytes: &[u8],
    postponed: &Postponed,
    buffers: &mut Buffers,
) -> Option<Result<(), Errno>> {
    let frame = Frame::parse(bytes, &LIMITS).expect("the reader parsed the frame");
    let ended = until_ahead(connection, frame.request_id(), postponed).await?;
    if ended.is_ok() {
        *buffers = buffers_for(connection, &frame).await.ok()?;
    }
    Some(ended)
}

/// The wait of a create whose host entry exists. It started, so the connection
/// stopping does not end the wait, as it does not end the run of any request
/// whose reply is kept ([`Connection::thread_to_end`]): the reply is kept for
/// a client that asks what became of the create. `EINTR` once a `cancel` for
/// the request or a drain of the plane arrives first.
async fn until_create_ahead<P: Replies>(
    connection: &Connection<P>,
    request_id: u64,
    postponed: &Postponed,
) -> Result<(), Errno> {
    tokio::select! {
        biased;
        () = connection.cancelled(request_id) => Err(Errno::INTR),
        ended = postponed.ended() => ended,
    }
}

/// The places of the handle that a create whose host entry exists opens once
/// its wait has ended. Its node was counted before the wait, so it takes no
/// place in the node table. As its wait, they are waited for to the end.
async fn create_handle_places<P: Replies>(connection: &Connection<P>) -> Buffers {
    Buffers {
        handle: Some(connection.session.handle_place().await),
        lock_set: Some(connection.session.lock_set_place().await),
        ..Buffers::default()
    }
}

/// Puts what a lock change or a directory rekey needs into `buffers` for the
/// next run of the request. `None` once the connection stops first, and the
/// request never started.
async fn until_room<P: Replies>(
    connection: &Connection<P>,
    wanted: &Needed,
    buffers: &mut Buffers,
) -> Option<Result<(), Errno>> {
    match wanted {
        Needed::Lock(wanted) => {
            buffers.lock_room = connection.unless_stopped(wanted.obtain()).await.ok()?;
        }
        Needed::Rekey(wanted) => {
            buffers.rekey = connection.unless_stopped(wanted.obtain()).await.ok()?;
        }
    }
    Some(Ok(()))
}

/// Reads the first piece before waiting for the sink of the connection, so a
/// read that waits for a pool thread does not have the sink. A read that ends
/// before a first piece releases the piece buffer and the unused thread before
/// waiting for the sink. Each later piece is read into the buffer of the piece
/// before, only after the sink has written that piece. While a read is in
/// flight, the other replies on the connection wait behind the read.
async fn read<P: Replies>(connection: Arc<Connection<P>>, bytes: Buffer, reading: Reading) {
    let Ok(frame) = Frame::parse(&bytes, &LIMITS) else {
        return connection.stop();
    };
    let request = match frame.request::<ReadRequest>() {
        Ok(request) => request,
        Err(error) => return connection.poison(&error),
    };
    let (request_id, size, flags) = (
        frame.request_id(),
        u64::from(request.body().size.get()),
        request.body().flags.get(),
    );
    let Some((opened, waiting)) = reading.ahead(&connection, request_id).await else {
        return;
    };
    let Opened { handle, io, offset } = match opened {
        Ok(opened) => opened,
        Err(errno) => return connection.refuse(request_id, Opcode::Read, errno).await,
    };
    let transfer = io.transfer();
    let Ok(buffer) = connection
        .buffer(transfer.piece_len(), transfer.memory_alignment())
        .await
    else {
        return;
    };
    let Ok(first_thread) = connection.acquire(waiting).await else {
        return;
    };
    let mut cut = |_, rest| wire::cut(transfer.piece_len(), rest, transfer.offset_alignment());
    let mut source = FileSource::new(&*connection, first_thread, io, offset);
    let mut first = wire::first_piece(&mut source, &mut [], buffer, size, &mut cut).await;
    if first.is_end() {
        first.release_end_buffer();
        source.release_first_thread();
    }
    let Ok(mut sink) = connection.sink(request_id).await else {
        return;
    };
    let room = ahead::asked(flags, offset.get(), size, transfer)
        .then(|| P::room(&sink.reply).ok())
        .flatten();
    let Ok(mut reply) = ReplySink::new::<ReadResponse>(&mut sink, request_id) else {
        return connection.stop();
    };
    let carried = wire::carry_from(&mut source, &mut [], &mut reply, first, None, cut).await;
    let wire::Carried { ending, buffer, .. } = carried;
    drop(buffer);
    let ending = match (ending, room) {
        (Ending::Delivered, Some(room)) => {
            let ahead = ahead::ReadAhead {
                connection: &connection,
                request_id,
                handle: &handle,
                transfer,
                room,
            };
            ahead.read(&mut source, &mut reply).await
        }
        (ending, _) => ending,
    };
    drop(source);
    connection.retire(request_id);
    let written = reply.finish(ending);
    if written.await.is_err() || sink.flush().await.is_err() {
        connection.stop();
    }
}

/// A write on an appending handle is collected and sent to the host as one call
/// with `RWF_APPEND`: `pwritev2(2)` appends under the inode lock, so one guest
/// append is never split by another writer. A write delayed by the cache of its
/// file is collected the same way and waits in a separate task, so the reader
/// continues to the reply to the recall.
///
/// A connection that ends in the middle of the data leaves the pieces already
/// written in the file, as a local process ended in the middle of a write
/// would. The session stores a short write of the bytes already written, or,
/// when none was, a write that never started. An append whose data was cut off
/// never reached its host call, so it never started, even when it had already
/// cleared the privileged bits of the file: clearing them again changes
/// nothing.
async fn write<R, P>(
    connection: &Arc<Connection<P>>,
    reader: &mut R,
    bytes: &[u8],
) -> io::Result<bool>
where
    R: AsyncRead + Unpin + Send,
    P: Replies,
{
    let frame = Frame::parse(bytes, &LIMITS).map_err(framing)?;
    let request = frame.request::<WriteRequest>().map_err(framing)?;
    let body = *request.body();
    let (request_id, node_id) = (frame.request_id(), request.head().node_id.get());
    let data_len = body.data_len.get();

    // The offset, the handle and the refusal of a clearing of privileged bits
    // are decided before the data is read.
    let offset = match FileOffset::try_from(body.offset.get()) {
        Ok(offset) => offset,
        Err(errno) => {
            return refuse_write(connection, reader, request_id, data_len, None, errno).await;
        }
    };
    let file = ops::file::file_of(&connection.session, body.handle.get());
    let io = ahead(writing(&file));
    let Ok(refused) = refusal(connection, &body, node_id, &io).await else {
        return Ok(false);
    };
    if let Some(errno) = refused {
        let transfer = match &io {
            Ok(Ok(io)) => Some(io.transfer()),
            _ => None,
        };
        return refuse_write(connection, reader, request_id, data_len, transfer, errno).await;
    }
    let Ok(file) = file else {
        return Ok(false);
    };
    if file.appends() && exceeds_write_call(data_len) {
        return Err(io::Error::other(format!(
            "a write of {data_len} bytes cannot reach the host as one write call"
        )));
    }
    let io = match io {
        Ok(Ok(io)) if !file.appends() => io,
        Ok(Ok(io)) => {
            let Some(data) = collect(connection, reader, data_len, io.transfer()).await? else {
                return Ok(false);
            };
            let arena_drain = connection.plane.memory().draining();
            let Ok(mut thread) = connection.thread().await else {
                return Ok(false);
            };
            let flags = file.write_flags();
            let written = thread
                .run(move || wire::write_collected(&io, &data, offset, flags))
                .await
                .unwrap_or(Err(Errno::IO));
            drop(thread);
            drop(arena_drain);
            spawn_answer(
                connection,
                request_id,
                written.map(|written| written as u64),
                None,
            );
            return Ok(true);
        }
        Ok(Err(_)) => return Ok(false),
        Err(postponed) => {
            let Some(data) = collect(connection, reader, data_len, file.transfer()).await? else {
                return Ok(false);
            };
            connection.spawn(write_postponed(
                Arc::clone(connection),
                request_id,
                file,
                postponed,
                (data, offset),
            ));
            return Ok(true);
        }
    };

    write_streamed(
        connection,
        reader,
        request_id,
        (offset, data_len),
        &file,
        io,
    )
    .await
}

async fn refuse_write<R, P>(
    connection: &Arc<Connection<P>>,
    reader: &mut R,
    request_id: u64,
    data_len: u32,
    transfer: Option<Transfer>,
    errno: Errno,
) -> io::Result<bool>
where
    R: AsyncRead + Unpin + Send,
    P: Replies,
{
    let (piece, alignment) = transfer.map_or((rustix::param::page_size(), 1), |transfer| {
        (transfer.piece_len(), transfer.memory_alignment())
    });
    let Ok(buffer) = connection.buffer(piece, alignment).await else {
        return Ok(false);
    };
    if !drain_data(connection, reader, buffer, u64::from(data_len)).await? {
        return Ok(false);
    }
    spawn_answer(connection, request_id, Err(errno), None);
    Ok(true)
}

async fn write_streamed<R, P>(
    connection: &Arc<Connection<P>>,
    reader: &mut R,
    request_id: u64,
    (offset, data_len): (FileOffset, u32),
    file: &FileHandle,
    io: Io,
) -> io::Result<bool>
where
    R: AsyncRead + Unpin + Send,
    P: Replies,
{
    let transfer = io.transfer();
    let Ok(buffer) = connection
        .buffer(transfer.piece_len(), transfer.memory_alignment())
        .await
    else {
        return Ok(false);
    };
    // Where the write spans more than one piece and the host allocates a spare
    // buffer at once, the next piece is read from the socket while the host
    // writes the piece before. A refusal does not raise the pressure signal,
    // since the write also runs one piece at a time without the spare buffer.
    let spare = (u64::from(data_len) > u64::try_from(transfer.piece_len()).unwrap_or(u64::MAX))
        .then(|| {
            connection
                .plane
                .memory()
                .spare_without_pressure(transfer.piece_len(), transfer.memory_alignment())
        })
        .flatten();
    let mut source = SocketSource::new(&mut *reader, connection.stopped());
    let mut sink = FileSink::new(&**connection, io, file.write_flags(), offset);
    let (carried, taken) = {
        let mut counting = Counting::default();
        let carried = wire::carry(
            &mut source,
            &mut [&mut counting],
            &mut sink,
            (buffer, spare),
            u64::from(data_len),
            |_, rest| wire::cut(transfer.piece_len(), rest, transfer.offset_alignment()),
        )
        .await;
        (carried, counting.bytes)
    };
    if let Ending::Failed(End::Socket(error)) = carried.ending {
        if carried.moved > 0 {
            match written_reply(request_id, Ok(carried.moved)) {
                Ok(reply) => connection.keep_reply(request_id, &reply).await,
                Err(error) => {
                    connection.unkept();
                    return Err(framing(error));
                }
            }
        }
        return Err(error);
    }
    let outcome = wire::written_or_errno(&carried);
    // The rest of the data the request declared is drained either way. A write
    // refused by the host on a later piece after earlier bytes were written
    // stores its short-write reply first, so a connection lost during the drain
    // still gets it.
    let rest = u64::from(data_len) - taken;
    let kept = if rest > 0 && carried.moved > 0 {
        match written_reply(request_id, outcome) {
            Ok(reply) => {
                connection.keep_reply(request_id, &reply).await;
                Some(reply)
            }
            Err(error) => {
                connection.unkept();
                return Err(framing(error));
            }
        }
    } else {
        None
    };
    if rest > 0 {
        let buffer = match carried.buffer {
            Some(buffer) => buffer,
            None => match connection
                .buffer(transfer.piece_len(), transfer.memory_alignment())
                .await
            {
                Ok(buffer) => buffer,
                Err(_) => return Ok(false),
            },
        };
        if !drain_data(connection, reader, buffer, rest).await? {
            return Ok(false);
        }
    } else {
        drop(carried.buffer);
    }
    spawn_answer(connection, request_id, outcome, kept);
    Ok(true)
}

/// The errno of `io` when it has none, and the errno the host returns when the
/// write asks to clear the privileged bits of the file and the host does not
/// allow that. Fails when the connection stops while waiting for the thread
/// that clears them.
async fn refusal<P: Replies>(
    connection: &Connection<P>,
    body: &WriteRequest,
    node_id: u64,
    io: &Result<Result<Io, Errno>, Postponed>,
) -> Result<Option<Errno>, End> {
    match io {
        Ok(Err(errno)) => Ok(Some(*errno)),
        _ if body.write_flags.get() & voidport_proto::ops::file::write_flags::PRIVILEGED_STRIP
            != 0 =>
        {
            let mut thread = connection.thread().await?;
            let session = Arc::clone(&connection.session);
            let cleared = thread
                .run(move || ops::file::clear_privileged(&session, node_id))
                .await
                .unwrap_or(Err(Errno::IO));
            drop(thread);
            Ok(cleared.err())
        }
        _ => Ok(None),
    }
}

/// The pieces are bytes of Arena 2, which a pressure stops from growing while
/// collected bytes drain. Once the pieces are written without a reader, the
/// write marks them as draining.
async fn collect<R, P>(
    connection: &Connection<P>,
    reader: &mut R,
    len: u32,
    transfer: Transfer,
) -> io::Result<Option<Reserved<Buffer>>>
where
    R: AsyncRead + Unpin,
    P: Replies,
{
    let mut rest = len as usize;
    let piece = transfer
        .piece_len()
        .max(rest.div_ceil(WRITE_CALL_PIECES))
        .next_multiple_of(transfer.piece_len());
    let memory = connection.plane.memory();
    let room = memory.reserved(rest.div_ceil(piece));
    let Ok(mut pieces) = connection.unless_stopped(room).await else {
        return Ok(None);
    };
    let mut stopped = connection.stopped();
    while rest > 0 {
        let drained = memory.drained(piece.min(rest), transfer.memory_alignment());
        let Ok(mut buffer) = connection.unless_stopped(drained).await else {
            return Ok(None);
        };
        tokio::select! {
            biased;
            _ = stopped.wait_for(|stopped| *stopped) => return Ok(None),
            read = reader.read_exact(&mut buffer) => { let _read = read?; }
        }
        rest -= buffer.len();
        pieces.push(buffer);
    }
    Ok(Some(pieces))
}

/// A connection that stops while it waits ends the wait, and the write never
/// started; a `cancel` for it ends the wait too, and it receives `EINTR`,
/// nothing written. Once the wait is over, the write runs to its end.
///
/// The collected bytes drain only once the wait is over: the wait ends with
/// the reply to a recall, which a reader parked at a closed Arena 2 would
/// never read.
async fn write_postponed<P: Replies>(
    connection: Arc<Connection<P>>,
    request_id: u64,
    file: Arc<FileHandle>,
    postponed: Postponed,
    (data, offset): (Reserved<Buffer>, FileOffset),
) {
    let Some(io) = go_ahead(&connection, request_id, postponed, || file.writing()).await else {
        return connection.link.keep(request_id, Kept::NotStarted);
    };
    let arena_drain = connection.plane.memory().draining();
    let Ok(mut thread) = connection.thread_to_end().await else {
        return connection.link.keep(request_id, Kept::NotStarted);
    };
    let flags = file.write_flags();
    let written = thread
        .run(move || wire::write_collected(&io?, &data, offset, flags))
        .await
        .unwrap_or(Err(Errno::IO));
    drop(thread);
    drop(arena_drain);
    spawn_answer(
        &connection,
        request_id,
        written.map(|written| written as u64),
        None,
    );
}

#[derive(Default)]
struct Counting {
    bytes: u64,
}

impl wire::Stage for Counting {
    fn pass(&mut self, piece: &[u8]) {
        self.bytes += piece.len() as u64;
    }
}

async fn drain_data<R, P>(
    connection: &Connection<P>,
    reader: &mut R,
    mut buffer: Buffer,
    mut len: u64,
) -> io::Result<bool>
where
    R: AsyncRead + Unpin,
    P: Replies,
{
    let mut stopped = connection.stopped();
    while len > 0 {
        let step = usize::try_from(len).unwrap_or(usize::MAX).min(buffer.len());
        tokio::select! {
            biased;
            _ = stopped.wait_for(|stopped| *stopped) => return Ok(false),
            read = reader.read_exact(&mut buffer[..step]) => { let _read = read?; }
        }
        len -= step as u64;
    }
    Ok(true)
}

/// `kept` is the reply when the session already stores it; otherwise the reply is
/// made from `outcome` and kept before it is answered.
fn spawn_answer<P: Replies>(
    connection: &Arc<Connection<P>>,
    request_id: u64,
    outcome: Result<u64, Errno>,
    kept: Option<FixedFrame>,
) {
    let answering = Arc::clone(connection);
    connection.spawn(async move { answer_write(&answering, request_id, outcome, kept).await });
}

async fn answer_write<P: Replies>(
    connection: &Connection<P>,
    request_id: u64,
    outcome: Result<u64, Errno>,
    kept: Option<FixedFrame>,
) {
    let reply = match kept {
        Some(reply) => reply,
        None => match written_reply(request_id, outcome) {
            Ok(reply) => {
                connection.keep_reply(request_id, &reply).await;
                reply
            }
            Err(_) => return connection.unkept(),
        },
    };
    connection.answer(request_id, &reply).await;
}

fn written_reply(request_id: u64, outcome: Result<u64, Errno>) -> Result<FixedFrame, FramingError> {
    match outcome {
        Ok(written) => ops::encode_outcome(
            request_id,
            Opcode::Write,
            Ok(WriteResponse {
                written: U32::new(
                    u32::try_from(written).map_err(|_| FramingError::LengthOverflow)?,
                ),
            }),
        ),
        Err(errno) => ops::error_reply(request_id, Opcode::Write, errno),
    }
}

/// Why a notification did not reach the client.
enum Unsent {
    /// The connection stopped while the notification waited for its sink.
    Stopping,
    /// The write failed, which ends the connection.
    Failed(io::Error),
}

/// The notifications of the session reach the queue only while this connection
/// has the subscription.
async fn notify<P: Replies>(connection: Arc<Connection<P>>) {
    let queue = Arc::clone(connection.link.queue());
    let mut stopped = connection.stopped();
    let mut draining = connection.plane.draining();
    loop {
        let wake = tokio::select! {
            biased;
            _ = stopped.wait_for(|stopped| *stopped) => return,
            _ = draining.wait_for(|draining| *draining) => return,
            wake = queue.next() => wake,
        };
        let written = match wake {
            Wake::RecallsOwed => {
                let recalls = connection.session.recalls();
                let Some(frame) = recalls
                    .take_owed(&queue)
                    .and_then(|owed| recall_frame(&owed))
                else {
                    continue;
                };
                notify_frame(&connection, &frame).await
            }
            Wake::NamesOwed => {
                let Some(removed) = connection.session.next_removed_name(&queue) else {
                    continue;
                };
                let mut frame = [0u8; NAME_REMOVED_LONGEST];
                let len = match name_removed_frame(removed.parent, &removed.name, &mut frame) {
                    Ok(len) => len,
                    Err(error) => {
                        tracing::error!(%error, "a removed name could not be encoded");
                        continue;
                    }
                };
                notify_frame(&connection, &frame[..len]).await
            }
            Wake::Shares(ShareUpdate::Snapshot(snapshot)) => {
                notify_snapshot(&connection, &snapshot).await
            }
            Wake::Shares(ShareUpdate::Delta(delta)) => notify_delta(&connection, &delta).await,
            Wake::Shares(ShareUpdate::Ended(frame)) => notify_frame(&connection, &frame).await,
        };
        match written {
            Ok(()) => {}
            Err(Unsent::Stopping) => return,
            Err(Unsent::Failed(error)) => {
                tracing::debug!(
                    %error,
                    "closing a data connection on a notification it could not write"
                );
                return connection.stop();
            }
        }
    }
}

/// A notification longer than the client takes is left out with a log.
async fn notify_frame<P: Replies>(connection: &Connection<P>, frame: &[u8]) -> Result<(), Unsent> {
    let mut sink = connection
        .notices()
        .await
        .map_err(|_stopping| Unsent::Stopping)?;
    if P::notice_room(&sink.reply).is_some_and(|room| frame.len() > room) {
        tracing::debug!(
            len = frame.len(),
            "a notification longer than the client takes is left out"
        );
        return Ok(());
    }
    sink.put(frame).await.map_err(Unsent::Failed)?;
    sink.flush().await.map_err(Unsent::Failed)
}

/// The begin, the parts with the entries, and the end.
async fn notify_snapshot<P: Replies>(
    connection: &Connection<P>,
    snapshot: &Snapshot,
) -> Result<(), Unsent> {
    if let Some(begin) = snapshot.begin() {
        notify_frame(connection, &begin).await?;
    }
    if snapshot.count() > 0 {
        let mut piece = connection
            .buffer(size_of::<ShareEntryHeader>() + LIMITS.path_max as usize, 1)
            .await
            .map_err(|_stopping| Unsent::Stopping)?;
        notify_parts(connection, snapshot, &mut piece).await?;
    }
    match Snapshot::end() {
        Some(end) => notify_frame(connection, &end).await,
        None => Ok(()),
    }
}

/// One notification per change, each written through one buffer as long as
/// the longest, which is taken only when there is a change to write.
async fn notify_delta<P: Replies>(connection: &Connection<P>, delta: &Delta) -> Result<(), Unsent> {
    let mut changes = delta.changes().peekable();
    if changes.peek().is_none() {
        return Ok(());
    }
    let mut frame = connection
        .buffer(SHARE_CHANGE_LONGEST, 1)
        .await
        .map_err(|_stopping| Unsent::Stopping)?;
    for change in changes {
        if let Some(len) = change.frame(&mut frame) {
            notify_frame(connection, &frame[..len]).await?;
        }
    }
    Ok(())
}

/// The bytes of a snapshot part besides its entries: its head and its closing
/// piece.
const PART_FRAME_LEN: usize =
    FrameWriter::notification_len::<ShareSnapshotPart>(0) + PIECE_LEN_LEN + CLOSING_LEN;

/// Each part has as many entries as the client takes in one notification, and
/// has the sink while it is written; the other writers of this connection wait
/// behind it. A client that takes any number gets every entry in one part.
async fn notify_parts<P: Replies>(
    connection: &Connection<P>,
    snapshot: &Snapshot,
    piece: &mut Buffer,
) -> Result<(), Unsent> {
    let mut entries = snapshot.entries().peekable();
    while entries.peek().is_some() {
        let mut sink = connection
            .notices()
            .await
            .map_err(|_stopping| Unsent::Stopping)?;
        let entries_room = match P::notice_room(&sink.reply) {
            None => None,
            Some(room) => {
                let Some(entries_room) = room.checked_sub(PART_FRAME_LEN) else {
                    tracing::debug!(
                        room,
                        "a snapshot part is left out, since the client takes no notification \
                         long enough for one"
                    );
                    return Ok(());
                };
                Some(entries_room)
            }
        };
        stream_part(&mut sink, entries_room, &mut entries, piece)
            .await
            .map_err(Unsent::Failed)?;
        sink.flush().await.map_err(Unsent::Failed)?;
    }
    Ok(())
}

/// A client of a unix or vsock socket then fails to send its next request and
/// sends it again after the restart, while the reader reads every request sent
/// before and then the end of the stream. A tcp peer is not told, so a request
/// it sends after this is never read.
async fn stop_receiving_at_drain<W: Socket>(connection: Arc<Connection<Stream<W>>>) {
    let mut stopped = connection.stopped();
    let mut draining = connection.plane.draining();
    tokio::select! {
        biased;
        _ = stopped.wait_for(|stopped| *stopped) => return,
        _ = draining.wait_for(|draining| *draining) => {}
    }
    let writer = connection.replies.lock().await;
    // ENOTCONN is the answer for a peer that has already gone.
    let _peer_already_gone = rustix::net::shutdown(writer.0.socket(), rustix::net::Shutdown::Read);
}

/// Streams one part of the next `entries`, one entry per piece through one
/// buffer of one entry: every one of them when `entries_room` is `None`, and
/// otherwise as many as fit in `entries_room` bytes of pieces. An entry longer
/// than that is left out with a log.
async fn stream_part<'s, O: Out>(
    sink: &mut O,
    entries_room: Option<usize>,
    entries: &mut Peekable<impl Iterator<Item = (&'s String, &'s ShareEntry)>>,
    piece: &mut Buffer,
) -> io::Result<()> {
    let mut head = [0u8; FrameWriter::notification_len::<ShareSnapshotPart>(0)];
    let head = FrameWriter::notification(&mut head, &LIMITS, &ShareSnapshotPart)
        .and_then(FrameWriter::finish)
        .map_err(framing)?;
    sink.put(head).await?;
    let mut left = entries_room;
    let mut carried = false;
    while let Some(&(path, entry)) = entries.peek() {
        let Some(len) = encode_entry(path, entry, piece) else {
            tracing::error!(path, "a share entry could not be encoded");
            let _left_out = entries.next();
            continue;
        };
        let needed = PIECE_LEN_LEN + len;
        if left.is_some_and(|left| needed > left) {
            if carried {
                break;
            }
            tracing::debug!(
                path,
                "a share entry longer than the client takes in one notification is left out"
            );
            let _left_out = entries.next();
            continue;
        }
        let length = piece::length(len).map_err(framing)?;
        sink.put_vectored(&mut [IoSlice::new(&length), IoSlice::new(&piece[..len])])
            .await?;
        left = left.map(|left| left - needed);
        carried = true;
        let _carried = entries.next();
    }
    sink.put(&Closing::done(false).encode()).await
}

fn framing(error: FramingError) -> io::Error {
    io::Error::other(error)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use voidport_proto::ops::node::{ForgetRequest, GetattrRequest};

    fn request<M: voidport_proto::message::RequestBody>(request_id: u64, body: &M) -> Vec<u8> {
        let mut buffer = [0u8; 128];
        let head = RequestHead::new(1, 0, 0, 0);
        FrameWriter::request(&mut buffer, &LIMITS, request_id, &head, body)
            .and_then(FrameWriter::finish)
            .expect("encodable")
            .to_vec()
    }

    fn getattr() -> GetattrRequest {
        GetattrRequest {
            handle: U64::ZERO,
            flags: U32::ZERO,
            reserved: U32::ZERO,
        }
    }

    async fn read_one(reader: &mut std::io::Cursor<Vec<u8>>) -> io::Result<Option<Vec<u8>>> {
        let read = read_request(reader, &voidport_memory::Memory::host()).await?;
        Ok(read.map(|bytes| bytes.to_vec()))
    }

    #[tokio::test]
    async fn the_reader_takes_exactly_one_message() {
        let mut stream = request(1, &getattr());
        let second = request(2, &getattr());
        stream.extend_from_slice(&second);
        let mut reader = std::io::Cursor::new(stream);
        assert_eq!(
            read_one(&mut reader).await.expect("readable"),
            Some(request(1, &getattr()))
        );
        let position = usize::try_from(reader.position()).expect("a position in memory");
        assert_eq!(
            &reader.get_ref()[position..],
            second.as_slice(),
            "the second message is left where it was"
        );
        assert_eq!(read_one(&mut reader).await.expect("readable"), Some(second));
        assert_eq!(read_one(&mut reader).await.expect("a clean close"), None);
    }

    /// A header that never completes is a peer that went away, and a body the
    /// header named and the peer never sent is an error, not a close.
    #[tokio::test]
    async fn a_missing_body_is_not_a_close() {
        let bytes = request(5, &getattr());
        let mut half_header = std::io::Cursor::new(bytes[..8].to_vec());
        assert_eq!(read_one(&mut half_header).await.expect("closed"), None);
        let mut half_body = std::io::Cursor::new(bytes[..bytes.len() - 1].to_vec());
        assert_eq!(
            read_one(&mut half_body)
                .await
                .expect_err("truncated")
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn a_repeated_handshake_is_refused_at_its_header() {
        let hello = FrameHeader::new(values::HELLO, 0, 9);
        let mut reader = std::io::Cursor::new(zerocopy::IntoBytes::as_bytes(&hello).to_vec());
        assert!(read_one(&mut reader).await.is_err());
        let reply = FrameHeader::new(values::LOOKUP, voidport_proto::frame::FLAG_RESPONSE, 9);
        let mut reader = std::io::Cursor::new(zerocopy::IntoBytes::as_bytes(&reply).to_vec());
        assert!(read_one(&mut reader).await.is_err());
    }

    #[test]
    fn a_forget_is_never_outstanding() {
        let outstanding = Mutex::new(HashMap::<u64, bool>::new());
        let forget = request(
            9,
            &ForgetRequest {
                nlookup: U64::new(1),
            },
        );
        let frame = Frame::parse(&forget, &LIMITS).expect("a frame");
        assert!(!frame.opcode().expect("known").has_response());
        assert!(outstanding.lock().expect("unpoisoned").is_empty());
    }

    #[test]
    fn an_empty_subpath_mounts_the_namespace_root() {
        assert_eq!(
            parse_subpath(b"").expect("valid"),
            voidport_rules::NamespacePath::root()
        );
        assert_eq!(
            parse_subpath(b"/a/b").expect("valid"),
            voidport_rules::NamespacePath::parse("/a/b").expect("valid")
        );
        assert_eq!(parse_subpath(b"a/b").expect_err("relative"), Errno::INVAL);
        assert_eq!(parse_subpath(b"/a/..").expect_err("escape"), Errno::INVAL);
    }

    /// Linux transfers up to `INT_MAX` rounded down to whole pages in one
    /// write call, whatever the page size of the host.
    #[test]
    fn one_write_call_carries_whole_pages_up_to_int_max() {
        let page = u32::try_from(rustix::param::page_size()).expect("a page fits a write");
        let most = i32::MAX.unsigned_abs() / page * page;
        assert!(!exceeds_write_call(most));
        assert!(exceeds_write_call(most + 1));
        assert!(exceeds_write_call(i32::MAX.unsigned_abs()));
        assert!(
            !exceeds_write_call(0x7fff_0000),
            "64 KiB pages carry this much"
        );
    }

    pub(crate) mod harness {
        use super::super::*;
        use std::os::fd::BorrowedFd;
        use std::path::PathBuf;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        use voidport_proto::message::{Follows, ResponseBody};
        use voidport_proto::ops::dir::RenameRequest;
        use voidport_proto::ops::file::{OpenRequest, OpenResponse};
        use voidport_proto::ops::handshake::{HelloReply, HelloRequest, Mutability, RemovedNames};
        use voidport_proto::ops::node::{LookupRequest, LookupResponse};
        use voidport_proto::piece::ClosingBody;

        use crate::control::Service;
        use crate::data::descriptor_budget::DescriptorLimit;
        use crate::data::node::Node;
        use crate::data::{SocketTransport, Transport};
        use crate::state::{Environment, load};
        use voidport_memory::PressuredMemory;
        use voidport_rules::Name;
        use voidport_test_alloc::Refusal;
        use voidport_test_host::TempDir;
        use voidport_test_server::wire::WireClient;

        pub struct Plane {
            pub scratch: TempDir,
            pub plane: Arc<DataPlane>,
        }

        /// Runs `test` alone in a child process of the test binary, on a
        /// runtime of two workers, with a refusal on every thread of the
        /// child: the plane serves requests on threads of its own, which no
        /// test can enlist. The refusal names only allocations of
        /// [`voidport_test_alloc::LARGE`] bytes or more.
        pub fn alone_refusing(test: impl AsyncFnOnce(&Refusal)) {
            voidport_test_host::alone(|| {
                let refusal = crate::tests::ALLOC.refusal();
                refusal.refuse_on_every_thread();
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("a runtime")
                    .block_on(test(&refusal));
            });
        }

        /// Runs `test` alone in a child process of the test binary, on a
        /// runtime on the thread of the test, with a refusal on that thread
        /// only. The connections of the plane run there, while its pool
        /// threads and the blocking threads of the runtime allocate as
        /// before. The refusal names allocations of any size that no other
        /// code of that thread makes while it is in place.
        pub fn alone_refusing_on_the_runtime_thread(test: impl AsyncFnOnce(&Refusal)) {
            voidport_test_host::alone_on_a_runtime(async move || {
                let refusal = crate::tests::ALLOC.refusal();
                test(&refusal).await;
            });
        }

        impl Plane {
            pub fn start(label: &str) -> Self {
                Self::with_tree_mode(label, voidport_control::ShareMode::Rw)
            }

            /// A plane whose graft `/tree` has the share mode `mode`.
            pub fn with_tree_mode(label: &str, mode: voidport_control::ShareMode) -> Self {
                let memory = PressuredMemory::with_source(Memory::host(), std::future::pending());
                let scratch = TempDir::new(label);
                let tree = scratch.directory("tree").display().to_string();
                let state = format!(
                    "[[namespaces]]\nname = \"plain\"\n\n[[namespaces.rules]]\npath = \"/tree\"\nmode = \"{mode}\"\ntarget = \"{tree}\"\n"
                );
                let state_file = scratch.write("state.toml", state.as_bytes());
                let environment = Environment::for_state_file(&state_file);
                let loaded = load(&state_file, &environment).expect("the state loads");
                let service = Arc::new(Service::new(
                    &state_file,
                    scratch.join("control.sock"),
                    environment,
                    loaded,
                    DescriptorLimit::reached(u64::MAX),
                    None,
                    Arc::clone(memory.memory()),
                ));
                let signer = crate::data::token::Signer::generated().expect("a signing key");
                let plane = DataPlane::new(&service, signer, memory).expect("the pool starts");
                Self { scratch, plane }
            }

            pub fn file(&self, name: &str, contents: &[u8]) -> PathBuf {
                self.scratch.write(&format!("tree/{name}"), contents)
            }

            /// The one session mounted on the plane.
            pub fn session(&self) -> Arc<Session> {
                let mut sessions = Vec::new();
                self.plane
                    .sessions()
                    .walk(|session| sessions.push(Arc::clone(session)));
                sessions.pop().expect("the mounted session")
            }

            /// The node of the graft `/tree` in `session`, its lookup counted.
            pub async fn tree(&self, session: &Session) -> Node {
                let root = session.node(ROOT_NODE_ID).expect("the mount root");
                let mut node_room = session.node_room().await;
                let tree = Name::new("tree").expect("a valid name");
                session
                    .granted_lookup(&root, &tree, &mut node_room)
                    .expect("the graft is looked up")
                    .value
                    .expect("the graft is there")
                    .node
            }

            pub async fn mount(&self) -> (Client, tokio::task::JoinHandle<()>) {
                let (mut client, serving) = self.connect();
                let namespace = b"plain";
                let body = HelloRequest::new(
                    wire_len(namespace.len()).expect("a short name"),
                    0,
                    RemovedNames::Ignored,
                    Mutability::Mutable,
                );
                let reply = client.call_raw(0, &body, namespace).await;
                assert_eq!(parsed(&reply.0).status().expect("a reply"), 0, "mounted");
                client.token = match parsed(&reply.0)
                    .response::<HelloReply>()
                    .expect("a hello reply")
                {
                    voidport_proto::message::ResponseOutcome::Success(reply) => {
                        reply.payload().to_vec()
                    }
                    voidport_proto::message::ResponseOutcome::Error(status) => {
                        panic!("the server answered {status}")
                    }
                };
                (client, serving)
            }

            /// Starts a connection over `transport` and counts its successful
            /// calls to the socket. Returns the client with that count and the
            /// task that serves the connection.
            pub fn serve_counted(
                &self,
                transport: SocketTransport,
            ) -> (WireClient, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
                let writes = Arc::new(AtomicUsize::new(0));
                let (guest, serving) = match transport {
                    SocketTransport::Tcp => {
                        let (guest, served) =
                            voidport_test_host::tcp::loopback_pair().expect("a tcp pair");
                        served.set_nonblocking(true).expect("nonblocking");
                        let served = TcpStream::from_std(served).expect("a tokio socket");
                        let serving = self.serve_counting(served, transport, &writes);
                        (WireClient::from(guest), serving)
                    }
                    SocketTransport::Unix => {
                        let (guest, served) =
                            std::os::unix::net::UnixStream::pair().expect("a socket pair");
                        served.set_nonblocking(true).expect("nonblocking");
                        let served = UnixStream::from_std(served).expect("a tokio socket");
                        let serving = self.serve_counting(served, transport, &writes);
                        (WireClient::from(guest), serving)
                    }
                    SocketTransport::Vsock => {
                        let (guest, served) =
                            voidport_test_host::vsock::loopback_pair().expect("a vsock pair");
                        let served = crate::data::vsock::Connection::new(&served)
                            .expect("the connection splits");
                        let serving = self.serve_counting(served, transport, &writes);
                        (WireClient::from(guest), serving)
                    }
                };
                (guest, writes, serving)
            }

            fn serve_counting<S: DataStream>(
                &self,
                stream: S,
                transport: SocketTransport,
                writes: &Arc<AtomicUsize>,
            ) -> tokio::task::JoinHandle<()> {
                tokio::spawn(serve(
                    CountedStream {
                        stream,
                        writes: Arc::clone(writes),
                    },
                    Arc::clone(&self.plane),
                    Peer::new(transport.into(), "harness"),
                ))
            }

            pub fn connect(&self) -> (Client, tokio::task::JoinHandle<()>) {
                let (client, server) = UnixStream::pair().expect("a socket pair");
                let serving = tokio::spawn(serve(
                    server,
                    Arc::clone(&self.plane),
                    Peer::new(Transport::Unix, "harness"),
                ));
                let client = Client {
                    stream: client,
                    next: 1,
                    token: Vec::new(),
                };
                (client, serving)
            }
        }

        pub fn socket_transports() -> impl Iterator<Item = SocketTransport> {
            SocketTransport::ALL.into_iter().filter(|transport| {
                *transport != SocketTransport::Vsock || voidport_test_host::vsock::preflight()
            })
        }

        struct CountedStream<S> {
            stream: S,
            writes: Arc<AtomicUsize>,
        }

        impl<S: DataStream> DataStream for CountedStream<S> {
            type Reader = S::Reader;
            type Writer = CountingWriter<S::Writer>;

            fn split(self) -> (Self::Reader, Self::Writer) {
                let (reader, writer) = self.stream.split();
                (
                    reader,
                    CountingWriter {
                        writer,
                        writes: self.writes,
                    },
                )
            }
        }

        struct CountingWriter<W> {
            writer: W,
            writes: Arc<AtomicUsize>,
        }

        impl<W: Socket> CountingWriter<W> {
            /// A write is counted before it is made, so a peer that has read
            /// the bytes of the write also sees the write counted.
            fn count<T>(
                &mut self,
                write: impl FnOnce(Pin<&mut W>) -> Poll<io::Result<T>>,
            ) -> Poll<io::Result<T>> {
                let _before = self.writes.fetch_add(1, Ordering::SeqCst);
                let written = write(Pin::new(&mut self.writer));
                if !matches!(written, Poll::Ready(Ok(_))) {
                    let _before = self.writes.fetch_sub(1, Ordering::SeqCst);
                }
                written
            }
        }

        impl<W: Socket> AsyncWrite for CountingWriter<W> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.count(|writer| writer.poll_write(cx, bytes))
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                parts: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.count(|writer| writer.poll_write_vectored(cx, parts))
            }

            fn is_write_vectored(&self) -> bool {
                self.writer.is_write_vectored()
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.writer).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.writer).poll_shutdown(cx)
            }
        }

        impl<W: Socket> Socket for CountingWriter<W> {
            fn socket(&self) -> BorrowedFd<'_> {
                self.writer.socket()
            }
        }

        pub type Reply = (Vec<u8>, Vec<u8>, Option<piece::Closing>);

        pub fn parsed(bytes: &[u8]) -> Frame<'_> {
            Frame::parse(bytes, &LIMITS).expect("a well-framed reply")
        }

        /// How many lookups of `node` the session counts, found by forgetting
        /// one at a time until the node is gone.
        pub fn lookups_of(session: &Session, node: u64) -> u64 {
            let mut counted = 0;
            while session.node(node).is_ok() {
                session.nodes().forget(node, 1);
                counted += 1;
            }
            counted
        }

        pub struct Client {
            pub stream: UnixStream,
            next: u64,
            pub token: Vec<u8>,
        }

        impl Client {
            pub fn request<M: voidport_proto::message::RequestBody>(
                &mut self,
                node_id: u64,
                body: &M,
                payload: &[u8],
            ) -> (u64, Vec<u8>) {
                let id = self.next;
                self.next += 1;
                let head = RequestHead::new(node_id, 0, 0, 0);
                let data = matches!(body.follows(), Follows::Data(_));
                let mut buffer = vec![0u8; FrameWriter::request_len::<M>(payload.len())];
                let mut writer =
                    FrameWriter::request(&mut buffer, &LIMITS, id, &head, body).expect("encodable");
                if !data {
                    writer.payload(payload).expect("fits");
                }
                let mut bytes = writer.finish().expect("whole").to_vec();
                if data {
                    bytes.extend_from_slice(payload);
                }
                (id, bytes)
            }

            pub async fn send(&mut self, bytes: &[u8]) {
                self.stream
                    .write_all(bytes)
                    .await
                    .expect("the server reads");
            }

            pub async fn reply(&mut self) -> Reply {
                let mut bytes = vec![0u8; FRAME_HEADER_LEN];
                let _read = self.stream.read_exact(&mut bytes).await.expect("a reply");
                let follows = loop {
                    let needed = match Frame::parse_prefix(&bytes, &LIMITS).expect("framed") {
                        Parsed::Frame(frame) => break frame.follows(),
                        Parsed::Need(needed) => needed,
                    };
                    let have = bytes.len();
                    bytes.resize(needed, 0);
                    let _read = self
                        .stream
                        .read_exact(&mut bytes[have..])
                        .await
                        .expect("a reply");
                };
                let mut pieces = Vec::new();
                let mut closing = None;
                if let Follows::Pieces(_) = follows {
                    loop {
                        let mut len = [0u8; 4];
                        let _read = self.stream.read_exact(&mut len).await.expect("a piece");
                        let len = piece::read_length(&len) as usize;
                        if len == 0 {
                            let mut body = [0u8; 8];
                            let _read = self.stream.read_exact(&mut body).await.expect("closing");
                            closing = Some(ClosingBody::parse(&body).expect("valid"));
                            break;
                        }
                        let start = pieces.len();
                        pieces.resize(start + len, 0);
                        let _read = self
                            .stream
                            .read_exact(&mut pieces[start..])
                            .await
                            .expect("a piece");
                    }
                }
                (bytes, pieces, closing)
            }

            pub async fn call_raw<M: voidport_proto::message::RequestBody>(
                &mut self,
                node_id: u64,
                body: &M,
                payload: &[u8],
            ) -> Reply {
                let (_, bytes) = self.request(node_id, body, payload);
                self.send(&bytes).await;
                self.reply().await
            }

            pub fn body<R: ResponseBody + Copy>(reply: &Reply) -> R {
                match parsed(&reply.0).response::<R>().expect("a valid reply") {
                    voidport_proto::message::ResponseOutcome::Success(response) => *response.body(),
                    voidport_proto::message::ResponseOutcome::Error(status) => {
                        panic!("the server answered {status}")
                    }
                }
            }

            pub async fn lookup(&mut self, parent: u64, name: &str) -> Reply {
                self.call_raw(
                    parent,
                    &LookupRequest {
                        name_len: U32::new(wire_len(name.len()).expect("a short name")),
                    },
                    name.as_bytes(),
                )
                .await
            }

            pub fn request_rename(
                &mut self,
                parent: u64,
                old: &str,
                new_parent: u64,
                new: &str,
                flags: u32,
            ) -> (u64, Vec<u8>) {
                let body = RenameRequest {
                    new_parent_node_id: U64::new(new_parent),
                    flags: U32::new(flags),
                    old_name_len: U32::new(wire_len(old.len()).expect("a short name")),
                    new_name_len: U32::new(wire_len(new.len()).expect("a short name")),
                    reserved: U32::ZERO,
                };
                let mut names = old.as_bytes().to_vec();
                names.extend_from_slice(new.as_bytes());
                self.request(parent, &body, &names)
            }

            pub async fn rename(
                &mut self,
                parent: u64,
                old: &str,
                new_parent: u64,
                new: &str,
            ) -> Reply {
                let (_, bytes) = self.request_rename(parent, old, new_parent, new, 0);
                self.send(&bytes).await;
                self.reply().await
            }

            pub async fn open(&mut self, name: &str, flags: u32) -> (u64, u64) {
                let tree = Self::body::<LookupResponse>(
                    &self
                        .call_raw(
                            ROOT_NODE_ID,
                            &LookupRequest {
                                name_len: U32::new(4),
                            },
                            b"tree",
                        )
                        .await,
                )
                .entry
                .node_id
                .get();
                let node = Self::body::<LookupResponse>(
                    &self
                        .call_raw(
                            tree,
                            &LookupRequest {
                                name_len: U32::new(wire_len(name.len()).expect("a short name")),
                            },
                            name.as_bytes(),
                        )
                        .await,
                )
                .entry
                .node_id
                .get();
                let handle = Self::body::<OpenResponse>(
                    &self
                        .call_raw(
                            node,
                            &OpenRequest {
                                flags: U32::new(flags),
                                reserved: U32::ZERO,
                            },
                            &[],
                        )
                        .await,
                )
                .handle
                .get();
                (node, handle)
            }
        }
    }

    mod host {
        use super::harness::Plane;
        use super::*;
        use crate::control::service::tests::feeds;
        use std::os::unix::fs::MetadataExt as _;
        use voidport_proto::ops::file::{ReadRequest, WriteRequest};

        const O_RDWR: u32 = 2;

        fn write(handle: u64, data_len: usize) -> WriteRequest {
            WriteRequest {
                handle: U64::new(handle),
                offset: U64::ZERO,
                data_len: U32::new(u32::try_from(data_len).expect("a short write")),
                flags: U32::ZERO,
                write_flags: U32::ZERO,
                reserved: U32::ZERO,
            }
        }

        fn read(handle: u64, size: usize) -> ReadRequest {
            ReadRequest {
                handle: U64::new(handle),
                offset: U64::ZERO,
                size: U32::new(u32::try_from(size).expect("a short read")),
                flags: U32::ZERO,
            }
        }

        fn hello_status(reply: &super::harness::Reply) -> i32 {
            super::harness::parsed(&reply.0).status().expect("a reply")
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn each_piece_of_a_read_reply_is_written_to_the_socket_with_one_write() {
            use rustix::fs::OFlags;
            use voidport_test_server::wire::ROOT;

            let plane = Plane::start("conn-read-writes");
            let file = plane.file("data.bin", b"");
            let block = usize::try_from(std::fs::metadata(&file).expect("a file").blksize())
                .expect("a block size");
            let contents: Vec<u8> = (0..=250u8).cycle().take(4 * block).collect();
            drop(plane.file("data.bin", &contents));
            let size = contents.len();
            for transport in super::harness::socket_transports() {
                let (mut guest, writes, serving) = plane.serve_counted(transport);
                let (received, written) = tokio::task::spawn_blocking(move || {
                    let _hello = guest.hello("plain", "/tree").expect("the session opens");
                    let file = guest.lookup(ROOT, "data.bin").expect("the file").node_id;
                    let handle = guest.open(file, OFlags::RDONLY).expect("the file opens");
                    let before = writes.load(Ordering::SeqCst);
                    let received = guest
                        .exchange(0, &read(handle, size), &[])
                        .expect("the file reads");
                    (received, writes.load(Ordering::SeqCst) - before)
                })
                .await
                .expect("the client ran");
                serving.await.expect("the connection ended");

                assert_eq!(received.pieces.concat(), contents, "{transport}");
                assert!(
                    received.pieces.len() > 1,
                    "{transport}: the reply has several pieces"
                );
                assert_eq!(
                    written,
                    received.pieces.len() + 2,
                    "{transport}: one system call for the head, each piece and the closing piece"
                );
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn ending_a_session_closes_every_connection_and_refuses_joins() {
            use voidport_proto::ops::handshake::HelloRequest;

            let plane = Plane::start("conn-end");
            let (first, first_serving) = plane.mount().await;
            let token = first.token.clone();
            let join = HelloRequest::join(wire_len(token.len()).expect("a short token"));
            let (mut joined, joined_serving) = plane.connect();
            let reply = joined.call_raw(0, &join, &token).await;
            assert_eq!(hello_status(&reply), 0, "joined");
            let session = plane
                .plane
                .sessions()
                .get(1)
                .expect("one session is registered");
            assert_eq!(session.open_connections(), 2);

            session.end();
            first_serving.await.expect("the first connection ended");
            joined_serving.await.expect("the joined connection ended");
            assert!(plane.plane.sessions().is_empty(), "the session is gone");
            assert_eq!(session.link(1).err(), Some(Errno::NOENT));
            let (mut late, late_serving) = plane.connect();
            let reply = late.call_raw(0, &join, &token).await;
            assert_eq!(hello_status(&reply), -Errno::NOENT.raw_os_error());
            drop((first, joined, late));
            late_serving.await.expect("the late connection ended");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_ping_is_answered() {
            use super::harness::Client;
            use voidport_proto::ops::connection::{PingRequest, PingResponse};

            let plane = Plane::start("conn-ping");
            let (mut client, _serving) = plane.mount().await;
            let ping = PingRequest::new();
            let reply = client.call_raw(0, &ping, &[]).await;
            assert_eq!(Client::body::<PingResponse>(&reply), PingResponse::new());
        }

        /// The closed request pool stands for one whose threads are all held
        /// by requests that wait for the leases to be given up.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_relinquish_is_answered_while_the_request_pool_is_closed() {
            use super::harness::Client;
            use voidport_proto::ops::recall::{RelinquishRequest, RelinquishResponse};

            let plane = Plane::start("conn-relinquish-pool-closed");
            let (mut client, _serving) = plane.mount().await;
            plane.plane.pool().close().await;
            let relinquish = RelinquishRequest {
                reserved: U32::ZERO,
            };
            let reply = client.call_raw(0, &relinquish, &[]).await;
            assert_eq!(
                Client::body::<RelinquishResponse>(&reply),
                RelinquishResponse {
                    reserved: U32::ZERO
                }
            );
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_ping_is_answered_on_a_subscribed_connection() {
            use super::harness::Client;
            use voidport_proto::ops::connection::{PingRequest, PingResponse};
            use voidport_proto::ops::subscribe::{SubscribeRequest, SubscribeResponse};

            let plane = Plane::start("conn-subscribed-ping");
            let (mut client, _serving) = plane.mount().await;
            let confirmation = client
                .call_raw(
                    0,
                    &SubscribeRequest {
                        reserved: U32::ZERO,
                    },
                    &[],
                )
                .await;
            let _confirmed = Client::body::<SubscribeResponse>(&confirmation);
            let (ping_id, ping) = client.request(0, &PingRequest::new(), &[]);
            client.send(&ping).await;
            loop {
                let reply = client.reply().await;
                let frame = super::harness::parsed(&reply.0);
                if frame.kind() == FrameKind::Response && frame.request_id() == ping_id {
                    assert_eq!(Client::body::<PingResponse>(&reply), PingResponse::new());
                    break;
                }
                assert_eq!(frame.kind(), FrameKind::Notification);
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn every_hello_reply_sets_the_ping_flag_of_its_request() {
            use super::harness::Client;
            use voidport_proto::ops::handshake::{
                HelloReply, HelloRequest, Mutability, Pings, RemovedNames, hello_flags,
            };

            let plane = Plane::start("conn-pings");
            for pings in [Pings::Unanswered, Pings::Answered] {
                let (mut opening, _opened) = plane.connect();
                let mut hello = HelloRequest::new(5, 0, RemovedNames::Ignored, Mutability::Mutable);
                hello.flags = U32::new(pings.flags());
                let reply = opening.call_raw(0, &hello, b"plain").await;
                assert_eq!(Client::body::<HelloReply>(&reply).pings(), pings);
                let token = match super::harness::parsed(&reply.0).response::<HelloReply>() {
                    Ok(voidport_proto::message::ResponseOutcome::Success(opened)) => {
                        opened.token().to_vec()
                    }
                    _ => panic!("the session opens"),
                };
                let mut join = HelloRequest::join(wire_len(token.len()).expect("a short token"));
                join.flags = U32::new(hello_flags::JOIN | pings.flags());
                let (mut joining, _joined) = plane.connect();
                let reply = joining.call_raw(0, &join, &token).await;
                assert_eq!(
                    Client::body::<HelloReply>(&reply).pings(),
                    pings,
                    "a join that does not set the flag"
                );
            }
        }

        async fn drain(queue: &crate::data::subscribe::NotificationQueue) -> usize {
            let mut taken = 0;
            loop {
                let mut next = std::pin::pin!(queue.next());
                let waiting = std::future::poll_fn(|cx| {
                    std::task::Poll::Ready(next.as_mut().poll(cx).is_pending())
                })
                .await;
                if waiting {
                    return taken;
                }
                taken += 1;
            }
        }

        /// The queue of the closed connection is never the one fed by the
        /// registry, and the subscription ends when the connection it was
        /// installed on leaves.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn subscribing_while_a_connection_closes_leaves_one_subscriber() {
            let plane = Plane::start("conn-subscribe-close");
            let (first, serving) = plane.mount().await;
            let session = plane
                .plane
                .sessions()
                .get(1)
                .expect("one session is registered");
            for round in 0..500 {
                let one = session.attach(plane.plane.memory()).await.expect("one");
                let two = session.attach(plane.plane.memory()).await.expect("two");
                let (closed, open) = if round % 2 == 0 {
                    (&one, &two)
                } else {
                    (&two, &one)
                };
                let start = std::sync::Barrier::new(3);
                std::thread::scope(|scope| {
                    for link in [&one, &two] {
                        let (start, session) = (&start, &session);
                        drop(scope.spawn(move || {
                            let _leader = start.wait();
                            let _subscribed = session.subscribe(link);
                        }));
                    }
                    drop(scope.spawn(|| {
                        let _leader = start.wait();
                        closed.stop();
                        drop(session.detach(closed));
                        closed.end();
                    }));
                });

                let subscribed = session.summary().subscribed;
                let namespaces = plane.plane.namespaces();
                assert!(
                    !feeds(&namespaces, session.id(), closed.queue()),
                    "round {round}: the registry feeds the closed connection"
                );
                assert_eq!(
                    feeds(&namespaces, session.id(), open.queue()),
                    subscribed,
                    "round {round}: the registry feeds the living connection"
                );

                // The first connection the mount opened is not closed, so only
                // the recorded subscriber ends the subscription here.
                open.stop();
                drop(session.detach(open));
                open.end();
                assert!(
                    !session.summary().subscribed,
                    "round {round}: the subscription ends with its connection"
                );
            }
            drop(first);
            serving.await.expect("the connection ended");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_subscription_on_a_closed_connection_installs_nothing() {
            let plane = Plane::start("conn-subscribe-closed");
            let (first, serving) = plane.mount().await;
            let session = plane
                .plane
                .sessions()
                .get(1)
                .expect("one session is registered");
            let closed = session
                .attach(plane.plane.memory())
                .await
                .expect("attached");
            closed.stop();
            assert!(!session.subscribe(&closed), "closed before the step");
            assert!(!session.summary().subscribed);
            assert_eq!(drain(closed.queue()).await, 0, "no snapshot was queued");
            drop(session.detach(&closed));
            closed.end();
            drop(first);
            serving.await.expect("the connection ended");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_connection_ending_mid_reply_abandons_it() {
            let plane = Plane::start("conn-stop-reply");
            let large = vec![b'l'; 8 * 1024 * 1024];
            drop(plane.file("large.bin", &large));
            let (mut client, serving) = plane.mount().await;
            let (node, handle) = client.open("large.bin", O_RDWR).await;
            let (_, bytes) = client.request(node, &read(handle, large.len()), &[]);
            client.send(&bytes).await;
            // The reader sees the end of the stream while the reply is stuck
            // on a socket nobody reads.
            client.stream.shutdown().await.expect("shut down");
            serving.await.expect("the connection ended");
            drop(client);
        }

        /// A read acquires the sink of the connection only after reading the
        /// first piece. While a reply stuck on an unread socket has the sink,
        /// the next read still reads from the host, and only the reply to the
        /// next read is delayed.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_read_reads_its_first_piece_while_another_reply_holds_the_sink() {
            use rustix::event::{PollFd, PollFlags, poll};
            use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
            use std::mem::MaybeUninit;

            let plane = Plane::start("conn-first-piece");
            let large = vec![b'l'; 8 * 1024 * 1024];
            drop(plane.file("large.bin", &large));
            let watched = plane.file("watched.bin", b"watched");
            let (mut client, serving) = plane.mount().await;
            let (large_node, large_handle) = client.open("large.bin", O_RDWR).await;
            let (watched_node, watched_handle) = client.open("watched.bin", O_RDWR).await;
            let accesses = inotify::init(CreateFlags::CLOEXEC).expect("an inotify instance");
            let watch = inotify::add_watch(&accesses, &watched, WatchFlags::ACCESS)
                .expect("the file is watched");

            let (_, stuck) = client.request(large_node, &read(large_handle, large.len()), &[]);
            client.send(&stuck).await;
            let socket = rustix::io::dup(&client.stream).expect("a second descriptor");
            let arrived = tokio::task::spawn_blocking(move || {
                let mut queued = [PollFd::new(&socket, PollFlags::IN)];
                while poll(&mut queued, None) == Err(Errno::INTR) {}
                queued[0].revents()
            })
            .await
            .expect("the socket is polled");
            assert!(
                arrived.contains(PollFlags::IN),
                "the large reply holds the sink"
            );
            let (_, next) = client.request(watched_node, &read(watched_handle, 7), &[]);
            client.send(&next).await;
            let read_by_the_host = tokio::task::spawn_blocking(move || {
                let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
                let mut reader = inotify::Reader::new(&accesses, &mut buffer);
                loop {
                    match reader.next() {
                        Ok(event) => {
                            break event.wd() == watch
                                && event.events().contains(ReadFlags::ACCESS);
                        }
                        Err(Errno::INTR) => {}
                        Err(errno) => panic!("the watch ended: {errno}"),
                    }
                }
            })
            .await
            .expect("the watch is read");
            assert!(
                read_by_the_host,
                "the host read ran while the sink was held"
            );

            let stuck_reply = client.reply().await;
            assert!(large.starts_with(&stuck_reply.1));
            assert_eq!(client.reply().await.1, b"watched");
            drop(client);
            serving.await.expect("the connection ended");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_connection_ending_mid_data_ends_without_the_rest() {
            let plane = Plane::start("conn-stop-data");
            let target = plane.file("target.bin", b"");
            let block = usize::try_from(std::fs::metadata(&target).expect("stat").blksize())
                .expect("a block size");
            let (mut client, serving) = plane.mount().await;
            let (node, handle) = client.open("target.bin", O_RDWR).await;
            let data = vec![b'd'; 2 * block];
            let (_, bytes) = client.request(node, &write(handle, data.len()), &data);
            let frame = bytes.len() - data.len();
            client.send(&bytes[..frame + block]).await;
            client.stream.shutdown().await.expect("shut down");
            serving.await.expect("the connection ended");
            assert_eq!(std::fs::read(&target).expect("host bytes"), data[..block]);
        }
    }

    mod ahead {
        use super::harness::Plane;
        use super::*;
        use std::os::fd::AsFd as _;
        use std::os::unix::fs::MetadataExt as _;
        use std::task::Poll;

        use rustix::fs::OFlags;
        use voidport_memory::Refused;
        use voidport_proto::ops::file::open_flags::UNCACHED;
        use voidport_test_server::grants_leases;
        use voidport_test_server::wire::{ROOT, WireClient};

        use crate::data::Transport;

        /// The test opens a file larger than the send buffer of a unix
        /// connection and two pieces, under a lease, on a connection that the
        /// plane handles. The unread bytes of a unix connection count against
        /// the send buffer of the server end, so the file cannot be read to its
        /// end while the client reads nothing.
        struct Leased {
            plane: Plane,
            guest: WireClient,
            handle: u64,
            size: u32,
            contents: Vec<u8>,
            serving: tokio::task::JoinHandle<()>,
        }

        impl Leased {
            async fn open(label: &str) -> Self {
                let plane = Plane::start(label);
                let block = plane.file("block", b"");
                assert!(
                    grants_leases(block.parent().expect("the scratch directory")),
                    "the filesystem of the scratch grants a lease"
                );

                let (near, far) = std::os::unix::net::UnixStream::pair().expect("a socket pair");
                let buffered = rustix::net::sockopt::socket_send_buffer_size(far.as_fd())
                    .expect("the send buffer size");
                let piece = std::fs::metadata(&block).expect("a file").blksize();
                let piece = usize::try_from(piece).expect("a block size");
                let contents: Vec<u8> = (0..=250u8).cycle().take(2 * (buffered + piece)).collect();
                let _file = plane.file("data.bin", &contents);
                far.set_nonblocking(true).expect("nonblocking");
                let far = UnixStream::from_std(far).expect("a tokio socket");
                let serving = tokio::spawn(serve(
                    far,
                    Arc::clone(&plane.plane),
                    Peer::new(Transport::Unix, "harness"),
                ));

                let (guest, handle) = tokio::task::spawn_blocking(move || {
                    let mut guest = WireClient::from(near);
                    let _hello = guest.hello("plain", "/tree").expect("the session opens");
                    guest.lease_files();
                    let file = guest.lookup(ROOT, "data.bin").expect("the file").node_id;
                    let (handle, flags) = guest
                        .open_replying(file, OFlags::RDONLY)
                        .expect("the file opens");
                    assert_eq!(flags & UNCACHED, 0, "the session leases the file");
                    (guest, handle)
                })
                .await
                .expect("the client ran");
                Self {
                    plane,
                    guest,
                    handle,
                    size: u32::try_from(piece).expect("a block size"),
                    contents,
                    serving,
                }
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_parked_allocation_stops_a_read_ahead_that_waits_for_the_socket() {
            let Leased {
                plane,
                mut guest,
                handle,
                size,
                contents,
                serving,
            } = Leased::open("conn-ahead-parked").await;
            let (mut guest, read) = tokio::task::spawn_blocking(move || {
                let read = guest.read_ahead(handle, 0, size);
                (guest, read)
            })
            .await
            .expect("the client ran");

            let memory = Arc::clone(plane.plane.memory());
            let mut parked = std::pin::pin!(memory.obtain(|_| Err::<(), _>(Refused)));
            let waits =
                std::future::poll_fn(|cx| Poll::Ready(parked.as_mut().poll(cx).is_pending())).await;
            assert!(waits, "the allocation is refused and parks");

            let received = tokio::task::spawn_blocking(move || {
                guest.receive_message().expect("the server replies")
            })
            .await
            .expect("the client ran");
            assert_eq!(received.parsed().request_id(), read);
            let closing = received.closing.expect("a closing piece");
            let data = received.pieces.concat();
            assert_eq!(closing, Closing::done(false));
            assert!(data.len() < contents.len(), "the stream stopped");
            assert_eq!(data, contents[..data.len()]);
            serving.await.expect("the connection ended");
        }

        /// The client stops reading at the first piece past the size, so the
        /// stream fills the socket, and reads on once pressure was raised.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_pressure_stops_a_read_ahead_waiting_for_the_socket_then_the_next_streams() {
            let Leased {
                plane,
                mut guest,
                handle,
                size,
                contents,
                serving,
            } = Leased::open("conn-ahead-pressed").await;
            let asked = usize::try_from(size).expect("a block size");
            let (streams, streaming) = tokio::sync::oneshot::channel();
            let (pressed, waits_for_pressure) = tokio::sync::oneshot::channel();
            let reading = tokio::task::spawn_blocking(move || {
                let read = guest.read_ahead(handle, 0, size);
                let mut moved = 0;
                let mut handshake = Some((streams, waits_for_pressure));
                let received = guest
                    .receive_message_observed(|piece| {
                        moved += piece.len();
                        if moved <= asked {
                            return;
                        }
                        if let Some((streams, waits_for_pressure)) = handshake.take() {
                            streams.send(()).expect("the test waits for the stream");
                            waits_for_pressure
                                .blocking_recv()
                                .expect("pressure is raised");
                        }
                    })
                    .expect("the server replies");
                (guest, read, received)
            });

            streaming.await.expect("the server streams past the size");
            let memory = plane.plane.memory();
            assert_eq!(memory.parked(), 0, "nothing is parked");
            memory.press();
            pressed.send(()).expect("the client waits");
            let (mut guest, read, received) = reading.await.expect("the client ran");
            assert_eq!(received.parsed().request_id(), read);
            let data = received.pieces.concat();
            assert_eq!(received.closing, Some(Closing::done(false)));
            assert!(data.len() < contents.len(), "the stream stopped");
            assert_eq!(data, contents[..data.len()]);

            let (read, received) = tokio::task::spawn_blocking(move || {
                let read = guest.read_ahead(handle, 0, size);
                (read, guest.receive_message().expect("the server replies"))
            })
            .await
            .expect("the client ran");
            assert_eq!(received.parsed().request_id(), read);
            assert_eq!(
                received.closing,
                Some(Closing::done(true)),
                "streamed to the end"
            );
            assert_eq!(received.pieces.concat(), contents);
            serving.await.expect("the connection ended");
        }
    }

    mod refused {
        use super::harness::{
            Client, Plane, alone_refusing, alone_refusing_on_the_runtime_thread, parsed,
        };
        use super::*;
        use crate::data::Transport;
        use crate::data::locks::ranges_after_change;
        use crate::data::node::NodeKey;
        use crate::data::node::tests::{capacities, promise_room_for};
        use crate::data::session::{Link, Session};
        use crate::data::sessions::Registered;
        use crate::host::lock::{LockKind, LockRange};
        use indexmap::IndexSet;
        use rustix::fs::OFlags;
        use std::alloc::Layout;
        use std::os::fd::AsFd;
        use std::os::unix::fs::MetadataExt as _;
        use voidport_memory::Memory;
        use voidport_proto::ops::file::{
            FileLock, OpenResponse, SetlkRequest, WriteRequest, lock_type, setlk_flags,
        };
        use voidport_proto::ops::handshake::{Mutability, RemovedNames};
        use voidport_proto::ops::node::{
            GetattrRequest, GetattrResponse, LookupRequest, LookupResponse,
        };
        use voidport_proto::ops::xattr::SetxattrRequest;
        use voidport_rules::{HostBacking, HostTarget, Name, NamespacePath};
        use voidport_test_alloc::{Allocations, LARGE, Refusal, TableGrowth};
        use voidport_test_support::until_parked;

        fn bytes(len: usize) -> Allocations {
            Allocations::bytes(len).expect("a length within the address space")
        }

        /// The room for the host paths of a file that has one and gains
        /// another: the first allocation of a set of two.
        fn two_host_paths(refusal: &Refusal) -> Allocations {
            refusal
                .layout_of(|| {
                    let mut paths = IndexSet::<HostBacking>::new();
                    paths.try_reserve(2).map(|()| paths)
                })
                .map(Allocations::Exactly)
                .expect("the room for two host paths takes memory")
        }

        /// The table an empty map of `K` to `V` takes for its first entry.
        fn first_table_of<K: Eq + std::hash::Hash, V>(refusal: &Refusal) -> Allocations {
            refusal
                .layout_of(|| {
                    let mut map = HashMap::<K, V>::new();
                    map.try_reserve(1).map(|()| map)
                })
                .map(Allocations::Exactly)
                .expect("a map with an entry takes memory")
        }

        /// A subpath of four names in the shared tree, each as long as a name
        /// may be, so that a hello naming it takes a handshake buffer of over
        /// a KiB: no other allocation of the connection thread has that size
        /// while the buffer is refused. Its directories exist on the host, so
        /// the hello mounts once the buffer is given.
        fn long_subpath(plane: &Plane) -> String {
            let name = "d".repeat(usize::try_from(LIMITS.name_max).expect("a name length"));
            let relative = [name.as_str(); 4].join("/");
            drop(plane.scratch.directory(&format!("tree/{relative}")));
            format!("/tree/{relative}")
        }

        /// [`park_while_another_is_served`], and the reply of the parked
        /// request, read after the refusal ends and the memory wakes.
        async fn parked_while_another_is_served(
            plane: &Plane,
            refusal: &Refusal,
            refused: Allocations,
            (parked, sent): (&mut Client, &[u8]),
            other: &mut Client,
        ) -> super::harness::Reply {
            park_while_another_is_served(plane, refusal, refused, (&mut *parked, sent), other)
                .await;
            parked.reply().await
        }

        /// Sends `sent` on `parked` while the plane fails allocations of
        /// `refused`, waits until the plane parks it, and checks that `other`
        /// is served meanwhile. `other` is served once before, so its
        /// connection holds the room for the id of its next request, and the
        /// frames of that request are checked to differ in size from the
        /// refused allocation. Ends the refusal and wakes the memory.
        async fn park_while_another_is_served(
            plane: &Plane,
            refusal: &Refusal,
            refused: Allocations,
            (parked, sent): (&mut Client, &[u8]),
            other: &mut Client,
        ) {
            let memory = Arc::clone(plane.plane.memory());
            let (id, request) = other.request(ROOT_NODE_ID, &root_getattr(), &[]);
            other.send(&request).await;
            let served = other.reply().await;
            assert_eq!(parsed(&served.0).request_id(), id);
            assert_root_attributes(&served);
            for len in [request.len(), served.0.len()] {
                assert_ne!(bytes(len), refused, "the other request is not refused");
            }
            refusal.refuse(&[refused]);
            parked.send(sent).await;
            let parked_at_first = until_parked(&memory).await;
            let refused_count = refusal.refused();
            let meanwhile = served_meanwhile(other, &memory).await;
            refusal.lift();
            assert_eq!(parked_at_first, 1, "the refused allocation parks");
            assert!(refused_count > 0);
            meanwhile.check();

            memory.wake();
        }

        fn root_getattr() -> GetattrRequest {
            GetattrRequest {
                handle: U64::ZERO,
                flags: U32::ZERO,
                reserved: U32::ZERO,
            }
        }

        /// The reply `other` got while an allocation was parked, and the
        /// allocations still parked once it arrived.
        struct ServedMeanwhile {
            reply: super::harness::Reply,
            parked: usize,
        }

        impl ServedMeanwhile {
            fn check(&self) {
                assert_root_attributes(&self.reply);
                assert_eq!(self.parked, 1, "still parked");
            }
        }

        /// Serves `other` while an allocation of `memory` is parked. A
        /// refusal in place stays so: the caller checks the result once it
        /// lifted it.
        async fn served_meanwhile(other: &mut Client, memory: &Memory) -> ServedMeanwhile {
            let reply = other.call_raw(ROOT_NODE_ID, &root_getattr(), &[]).await;
            ServedMeanwhile {
                reply,
                parked: memory.parked(),
            }
        }

        fn assert_root_attributes(reply: &super::harness::Reply) {
            let root = Client::body::<GetattrResponse>(reply);
            assert_eq!(
                rustix::fs::FileType::from_raw_mode(root.attr.mode.get()),
                rustix::fs::FileType::Directory,
                "the reply carries the attributes of the shared root"
            );
        }

        /// The node and a handle of the file `log` in the shared tree.
        async fn opened(client: &mut Client, flags: OFlags) -> (u64, U64) {
            let mut node = ROOT_NODE_ID;
            for name in [&b"tree"[..], b"log"] {
                let lookup = LookupRequest {
                    name_len: U32::new(wire_len(name.len()).expect("a short name")),
                };
                let found = client.call_raw(node, &lookup, name).await;
                node = Client::body::<LookupResponse>(&found).entry.node_id.get();
            }
            let open = voidport_test_server::wire::open_request(flags);
            let opened = client.call_raw(node, &open, &[]).await;
            (node, Client::body::<OpenResponse>(&opened).handle)
        }

        async fn looked_up(client: &mut Client, parent: u64, name: &str) -> u64 {
            let found = client.lookup(parent, name).await;
            Client::body::<LookupResponse>(&found).entry.node_id.get()
        }

        async fn tree(client: &mut Client) -> u64 {
            looked_up(client, ROOT_NODE_ID, "tree").await
        }

        fn host_path(plane: &Plane, path: &str) -> HostBacking {
            let root = HostBacking::graft_root(HostTarget::new(
                plane.scratch.join("tree").display().to_string(),
            ));
            path.split('/').fold(root, |parent, name| {
                parent.child(&Name::new(name).expect("a valid test name"))
            })
        }

        fn assert_rebound(session: &Session, node_id: u64, host: HostBacking, namespace: &str) {
            let node = session.node(node_id).expect("the moved node remains");
            let namespace = NamespacePath::parse(namespace).expect("a valid namespace path");
            assert_eq!(node.path, namespace);
            let pin = node.pin().expect("a host node");
            assert_eq!(pin.placement().path, namespace);
            assert_eq!(pin.first_host_path(), Some(host));
        }

        /// Completes once `expected` is moved into `directory`, or with the
        /// error that ended the watch, which the caller checks once it lifted
        /// a refusal in place.
        fn moved_in(
            directory: std::path::PathBuf,
            expected: &'static str,
        ) -> tokio::task::JoinHandle<Result<(), Errno>> {
            use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
            use std::mem::MaybeUninit;

            let changes = inotify::init(CreateFlags::CLOEXEC).expect("an inotify instance");
            let watch = inotify::add_watch(&changes, directory, WatchFlags::MOVED_TO)
                .expect("the directory is watched");
            tokio::task::spawn_blocking(move || {
                let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
                // One reader for every event: a read returns all the events
                // queued, and a new reader would drop those after the first.
                let mut reader = inotify::Reader::new(&changes, &mut buffer);
                loop {
                    match reader.next() {
                        Ok(event)
                            if event.wd() == watch
                                && event
                                    .file_name()
                                    .is_some_and(|name| name.to_bytes() == expected.as_bytes()) =>
                        {
                            return Ok(());
                        }
                        Ok(_) | Err(Errno::INTR) => {}
                        Err(errno) => return Err(errno),
                    }
                }
            })
        }

        /// The frames of a hello not sent yet, and the id of its request.
        struct UnsentHello {
            id: u64,
            bytes: Vec<u8>,
        }

        /// A connection to `plane` and the hello that mounts `subpath` of its
        /// namespace, not sent yet.
        fn mounting(
            plane: &Plane,
            subpath: &str,
        ) -> (Client, tokio::task::JoinHandle<()>, UnsentHello) {
            let (mut client, serving) = plane.connect();
            let namespace = b"plain";
            let body = HelloRequest::new(
                wire_len(namespace.len()).expect("a short name"),
                wire_len(subpath.len()).expect("a subpath within the limits"),
                RemovedNames::Ignored,
                Mutability::Mutable,
            );
            let regions = [&namespace[..], subpath.as_bytes()].concat();
            let (id, bytes) = client.request(0, &body, &regions);
            (client, serving, UnsentHello { id, bytes })
        }

        /// Mounts `subpath` on a fresh connection while the plane fails the
        /// allocations that `refused` names from the connection served
        /// meanwhile and the hello, and checks the mount once it is served.
        async fn mounted_after_a_park(
            plane: &Plane,
            refusal: &Refusal,
            subpath: &str,
            refused: impl FnOnce(&Client, &[u8]) -> Allocations,
        ) {
            let (mut other, other_serving) = plane.mount().await;
            let (mut parked, parked_serving, hello) = mounting(plane, subpath);
            let refused = refused(&other, &hello.bytes);
            let reply = parked_while_another_is_served(
                plane,
                refusal,
                refused,
                (&mut parked, &hello.bytes),
                &mut other,
            )
            .await;
            assert_eq!(parsed(&reply.0).request_id(), hello.id);
            assert_eq!(parsed(&reply.0).status().expect("a reply"), 0, "mounted");
            drop((parked, other));
            parked_serving.await.expect("the parked connection ended");
            other_serving.await.expect("the other connection ended");
        }

        /// The handshake buffer holds the whole hello.
        #[test]
        fn a_refused_handshake_buffer_parks_while_another_connection_is_served() {
            alone_refusing_on_the_runtime_thread(async |refusal| {
                let plane = Plane::start("conn-refused-handshake");
                let subpath = long_subpath(&plane);
                mounted_after_a_park(&plane, refusal, &subpath, |_, hello| bytes(hello.len()))
                    .await;
            });
        }

        #[test]
        fn a_refused_connection_room_parks_while_another_connection_is_served() {
            alone_refusing_on_the_runtime_thread(async |refusal| {
                let plane = Plane::start("conn-refused-room");
                let room = first_table_of::<u64, Arc<Link>>(refusal);
                mounted_after_a_park(&plane, refusal, "", |_, _| room).await;
            });
        }

        /// The mount is of the namespace root, which has no host path whose
        /// strings could have the size of the reply.
        #[test]
        fn a_refused_hello_reply_parks_while_another_connection_is_served() {
            alone_refusing_on_the_runtime_thread(async |refusal| {
                let plane = Plane::start("conn-refused-hello");
                mounted_after_a_park(&plane, refusal, "", |other, _| {
                    bytes(FrameWriter::response_len::<HelloReply>(other.token.len()))
                })
                .await;
            });
        }

        #[test]
        fn a_refused_list_of_append_pieces_parks_while_another_connection_is_served() {
            alone_refusing_on_the_runtime_thread(async |refusal| {
                refused_append_pieces(refusal).await;
            });
        }

        /// The append carries one piece of the size of a block of the log for
        /// each of the pieces whose list takes [`LARGE`] bytes, so the list is
        /// an allocation that no other one of the connection thread has. The
        /// list is made before any byte of the append is read: the bytes are
        /// sent once the list is given, since the socket holds fewer of them.
        async fn refused_append_pieces(refusal: &Refusal) {
            let plane = Plane::start("conn-refused-append");
            let log = plane.file("log", b"");
            let (mut first, first_serving) = plane.mount().await;
            let (mut second, second_serving) = plane.mount().await;
            let (node, handle) = opened(&mut first, OFlags::WRONLY | OFlags::APPEND).await;
            let block = std::fs::metadata(&log).expect("the log").blksize();
            let block = usize::try_from(block).expect("a block size");
            let pieces = LARGE.div_ceil(size_of::<Buffer>());
            let data: Vec<u8> = (0..=250u8).cycle().take(pieces * block).collect();
            let write = WriteRequest {
                handle,
                offset: U64::ZERO,
                data_len: U32::new(wire_len(data.len()).expect("a write of one call")),
                flags: U32::ZERO,
                write_flags: U32::ZERO,
                reserved: U32::ZERO,
            };
            let (id, bytes) = first.request(node, &write, &data);
            let (head, appended) = bytes.split_at(bytes.len() - data.len());
            let list = Layout::array::<Buffer>(pieces).expect("a list within the address space");

            park_while_another_is_served(
                &plane,
                refusal,
                Allocations::Exactly(list),
                (&mut first, head),
                &mut second,
            )
            .await;
            first.send(appended).await;
            let reply = first.reply().await;
            assert_eq!(parsed(&reply.0).request_id(), id);
            assert_eq!(parsed(&reply.0).status().expect("a reply"), 0, "written");
            assert_eq!(std::fs::read(log).expect("the log"), data);
            drop((first, second));
            first_serving.await.expect("the first connection ended");
            second_serving.await.expect("the second connection ended");
        }

        /// A pressure while collected bytes drain closes Arena 2: the piece of
        /// the next append parks there, and the end of the drain serves it.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn an_append_parks_at_a_closed_arena_two_until_the_collected_bytes_drained() {
            let plane = Plane::start("conn-closed-arena");
            let log = plane.file("log", b"");
            let (mut first, first_serving) = plane.mount().await;
            let (mut second, second_serving) = plane.mount().await;
            let (node, handle) = opened(&mut first, OFlags::WRONLY | OFlags::APPEND).await;
            let data = b"appended";
            let write = WriteRequest {
                handle,
                offset: U64::ZERO,
                data_len: U32::new(wire_len(data.len()).expect("a short write")),
                flags: U32::ZERO,
                write_flags: U32::ZERO,
                reserved: U32::ZERO,
            };
            let (id, bytes) = first.request(node, &write, data);

            let memory = Arc::clone(plane.plane.memory());
            let arena_drain = memory.draining();
            memory.press();
            first.send(&bytes).await;
            assert_eq!(
                until_parked(&memory).await,
                1,
                "the piece parks at the closed arena"
            );
            let getattr = GetattrRequest {
                handle: U64::ZERO,
                flags: U32::ZERO,
                reserved: U32::ZERO,
            };
            let served = second.call_raw(ROOT_NODE_ID, &getattr, &[]).await;
            assert_root_attributes(&served);
            assert_eq!(memory.parked(), 1, "still parked");
            assert_eq!(std::fs::read(&log).expect("the log"), [] as [u8; 0]);

            drop(arena_drain);
            let reply = first.reply().await;
            assert_eq!(parsed(&reply.0).request_id(), id);
            assert_eq!(parsed(&reply.0).status().expect("a reply"), 0, "written");
            assert_eq!(std::fs::read(log).expect("the log"), data);
            drop((first, second));
            first_serving.await.expect("the first connection ended");
            second_serving.await.expect("the second connection ended");
        }

        /// The record of the ranges of a lock holder.
        fn record(len: usize) -> Layout {
            Layout::array::<(LockKind, LockRange)>(len).expect("a record within the address space")
        }

        /// The fewest ranges a holder holds for the record its next change
        /// takes to be of [`LARGE`] bytes or more: a record no other
        /// allocation of the plane, its runtime or the test harness has.
        fn ranges_before_a_large_record() -> usize {
            (0..=LARGE)
                .find(|&held| record(ranges_after_change(held)).size() >= LARGE)
                .expect("a record that large")
        }

        /// Locks `held` disjoint bytes of the file of `handle` for its holder,
        /// with a gap after each, so that no two of them merge.
        async fn holding_ranges(client: &mut Client, node: u64, handle: U64, held: usize) {
            for at in (0..held).map(|range| 2 * range) {
                let locked = client.call_raw(node, &write_lock(handle, 0, at), &[]).await;
                assert_eq!(parsed(&locked.0).status().expect("a reply"), 0, "locked");
            }
        }

        /// A write lock of the one byte at offset `at`.
        fn write_lock(handle: U64, flags: u32, at: usize) -> SetlkRequest {
            let at = U64::new(u64::try_from(at).expect("an offset of the file"));
            SetlkRequest {
                handle,
                lock: FileLock {
                    start: at,
                    end: at,
                    owner: U64::new(1),
                    pid: U32::ZERO,
                    lock_type: U32::new(lock_type::WRITE),
                },
                flags: U32::new(flags),
                reserved: U32::ZERO,
            }
        }

        #[test]
        fn a_refused_lock_record_parks_while_another_connection_is_served() {
            alone_refusing(async |refusal| refused_lock_record(refusal).await);
        }

        async fn refused_lock_record(refusal: &Refusal) {
            let plane = Plane::start("conn-refused-lock");
            let memory = Arc::clone(plane.plane.memory());
            drop(plane.file("log", b""));
            let (mut first, first_serving) = plane.mount().await;
            let (mut second, second_serving) = plane.mount().await;
            let (node, handle) = opened(&mut first, OFlags::RDWR).await;
            let held = ranges_before_a_large_record();
            holding_ranges(&mut first, node, handle, held).await;
            let (id, bytes) = first.request(node, &write_lock(handle, 0, 2 * held), &[]);

            refusal.refuse(&[Allocations::Exactly(record(ranges_after_change(held)))]);
            first.send(&bytes).await;
            let parked = until_parked(&memory).await;
            let meanwhile = served_meanwhile(&mut second, &memory).await;
            refusal.lift();
            assert_eq!(parked, 1, "the record parks");
            meanwhile.check();
            memory.wake();
            let reply = first.reply().await;
            assert_eq!(parsed(&reply.0).request_id(), id);
            assert_eq!(parsed(&reply.0).status().expect("a reply"), 0, "locked");
            drop((first, second));
            first_serving.await.expect("the first connection ended");
            second_serving.await.expect("the second connection ended");
        }

        #[test]
        fn a_waiting_lock_whose_record_is_refused_parks_until_a_wake() {
            alone_refusing(async |refusal| waiting_lock_refused_its_record(refusal).await);
        }

        async fn waiting_lock_refused_its_record(refusal: &Refusal) {
            // The first run of the request receives its record, and then finds
            // the lock of another open file description of the log on the host.
            let plane = Plane::start("conn-refused-lock-wait");
            let memory = Arc::clone(plane.plane.memory());
            let log = plane.file("log", b"");
            let theirs = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&log)
                .expect("the log");
            let held = ranges_before_a_large_record();
            let wanted = u64::try_from(2 * held).expect("an offset of the file");
            crate::host::lock::set(
                theirs.as_fd(),
                LockKind::Write,
                LockRange::new(wanted, wanted),
            )
            .expect("free");
            let (mut client, serving) = plane.mount().await;
            let (node, handle) = opened(&mut client, OFlags::RDWR).await;
            holding_ranges(&mut client, node, handle, held).await;
            let wait = write_lock(handle, setlk_flags::WAIT, 2 * held);
            let (id, bytes) = client.request(node, &wait, &[]);

            refusal.refuse_after(
                1,
                &[Allocations::Exactly(record(ranges_after_change(held)))],
            );
            client.send(&bytes).await;
            // A second request on the same connection is answered only once
            // the first run of the lock request has returned and parked on the
            // host lock.
            let probe = client.call_raw(ROOT_NODE_ID, &getattr(), &[]).await;
            drop(theirs);
            let parked = until_parked(&memory).await;
            refusal.lift();
            assert_root_attributes(&probe);
            assert_eq!(parked, 1, "the record parks");
            memory.wake();
            let reply = client.reply().await;
            assert_eq!(parsed(&reply.0).request_id(), id);
            assert_eq!(parsed(&reply.0).status().expect("a reply"), 0, "locked");
            drop(client);
            serving.await.expect("the connection ended");
        }

        /// A session of the namespace root of `plane`, made as a handshake
        /// makes one but without a token: signing one would take most of the
        /// time of the many sessions [`registered_until_a_large_growth`]
        /// makes.
        async fn root_session(plane: &DataPlane, peer: &Peer) -> Session {
            let name = voidport_control::NamespaceName::new("plain").expect("a namespace name");
            let Some((namespace, Some(records))) = plane.mount_of(&name) else {
                panic!("the namespace is mounted with its records");
            };
            let id = plane.sessions().next_id().expect("a session id");
            let tables = plane
                .memory()
                .obtain(|attempt| TableRoom::make(attempt, RemovedNames::Ignored))
                .await;
            let identity = plane.identity();
            let root_ino = identity.ino.room(1).await;
            Session::mount(
                id,
                String::new(),
                peer.clone(),
                plane.registries(),
                MountTarget {
                    namespace,
                    records,
                    subpath: NamespacePath::root(),
                    removed_names: RemovedNames::Ignored,
                    mutability: Mutability::Mutable,
                },
                identity,
                MountRoom { tables, root_ino },
            )
            .expect("the namespace root mounts")
        }

        /// Registers sessions of the namespace root of `plane` until the place
        /// the registry takes for one more is of [`LARGE`] bytes or more, and
        /// returns their registrations with that growth. The registry is a
        /// vector of its sessions that grows by one at a time, which a vector
        /// of the same sessions follows here. The sessions hold no descriptor.
        async fn registered_until_a_large_growth(
            plane: &DataPlane,
            refusal: &Refusal,
        ) -> (Vec<Registered>, Allocations) {
            let peer = Peer::new(Transport::Unix, "harness");
            let mut sessions = Vec::<Arc<Session>>::new();
            let mut registrations = Vec::new();
            loop {
                if sessions.len() == sessions.capacity() {
                    let growth = refusal
                        .layout_of(|| sessions.try_reserve(1))
                        .expect("a place for one more session takes memory");
                    if growth.size() >= LARGE {
                        return (registrations, Allocations::Exactly(growth));
                    }
                }
                let session = Arc::new(root_session(plane, &peer).await);
                let registration = plane
                    .sessions()
                    .register(Arc::clone(&session), plane.memory())
                    .await;
                registrations.push(registration);
                sessions.push(session);
            }
        }

        #[test]
        fn a_refused_place_in_the_registry_parks_the_mount_until_a_wake() {
            alone_refusing_on_the_runtime_thread(async |refusal| {
                refused_registry_place(refusal).await;
            });
        }

        async fn refused_registry_place(refusal: &Refusal) {
            let plane = Plane::start("conn-refused-registry");
            let memory = Arc::clone(plane.plane.memory());
            let (mut parked, serving, hello) = mounting(&plane, "");
            let (registrations, growth) =
                registered_until_a_large_growth(&plane.plane, refusal).await;
            refusal.refuse(&[growth]);
            parked.send(&hello.bytes).await;
            let parked_count = until_parked(&memory).await;
            let registered_while_parked = plane.plane.sessions().len();
            refusal.lift();
            assert_eq!(parked_count, 1, "the place in the registry parks");
            assert_eq!(
                registered_while_parked,
                registrations.len(),
                "not registered yet"
            );

            memory.wake();
            let reply = parked.reply().await;
            assert_eq!(parsed(&reply.0).request_id(), hello.id);
            assert_eq!(parsed(&reply.0).status().expect("a reply"), 0, "mounted");
            assert_eq!(plane.plane.sessions().len(), registrations.len() + 1);
            drop((registrations, parked));
            serving.await.expect("the connection ended");
        }

        #[test]
        fn a_parked_handshake_ends_once_its_client_goes_away() {
            alone_refusing_on_the_runtime_thread(async |refusal| {
                let plane = Plane::start("conn-refused-gone");
                let memory = Arc::clone(plane.plane.memory());
                let subpath = long_subpath(&plane);
                let (mut parked, serving, hello) = mounting(&plane, &subpath);
                refusal.refuse(&[bytes(hello.bytes.len())]);
                parked.send(&hello.bytes).await;
                let parked_count = until_parked(&memory).await;
                drop(parked);
                let served = serving.await;
                let parked_after = memory.parked();
                refusal.lift();
                assert_eq!(parked_count, 1, "the handshake buffer parks");
                served.expect("the connection ended");
                assert_eq!(parked_after, 0, "the park ended with its client");
            });
        }

        #[test]
        fn a_refused_request_frame_parks_while_another_connection_is_served() {
            alone_refusing(async |refusal| refused_request_frame(refusal).await);
        }

        async fn refused_request_frame(refusal: &Refusal) {
            let plane = Plane::start("conn-refused-frame");
            let (mut first, first_serving) = plane.mount().await;
            let (mut second, second_serving) = plane.mount().await;
            let name = b"user.large";
            let value = vec![7u8; LARGE];
            let setxattr = SetxattrRequest {
                flags: U32::ZERO,
                name_len: U32::new(wire_len(name.len()).expect("a short name")),
                value_len: U32::new(wire_len(value.len()).expect("a value within the limits")),
                reserved: U32::ZERO,
            };
            let payload = [&name[..], &value].concat();
            let (id, bytes) = first.request(ROOT_NODE_ID, &setxattr, &payload);

            let reply = parked_while_another_is_served(
                &plane,
                refusal,
                self::bytes(bytes.len()),
                (&mut first, &bytes),
                &mut second,
            )
            .await;
            assert_eq!(
                parsed(&reply.0).request_id(),
                id,
                "the frame is served once the memory wakes"
            );
            drop((first, second));
            first_serving.await.expect("the first connection ended");
            second_serving.await.expect("the second connection ended");
        }

        #[test]
        fn a_refused_place_among_the_outstanding_requests_parks_while_another_is_served() {
            alone_refusing_on_the_runtime_thread(async |refusal| {
                refused_outstanding_place(refusal).await;
            });
        }

        async fn refused_outstanding_place(refusal: &Refusal) {
            let plane = Plane::start("conn-refused-outstanding");
            let (mut first, first_serving) = plane.mount().await;
            let (mut second, second_serving) = plane.mount().await;
            let lookup = LookupRequest {
                name_len: U32::new(4),
            };
            let (id, bytes) = first.request(ROOT_NODE_ID, &lookup, b"tree");

            let reply = parked_while_another_is_served(
                &plane,
                refusal,
                first_table_of::<u64, bool>(refusal),
                (&mut first, &bytes),
                &mut second,
            )
            .await;
            assert_eq!(parsed(&reply.0).request_id(), id);
            assert_eq!(parsed(&reply.0).status().expect("a reply"), 0, "found");
            drop((first, second));
            first_serving.await.expect("the first connection ended");
            second_serving.await.expect("the second connection ended");
        }

        #[test]
        fn a_refused_reply_buffer_parks_while_another_connection_is_served() {
            alone_refusing(async |refusal| refused_reply_buffer(refusal).await);
        }

        async fn refused_reply_buffer(refusal: &Refusal) {
            let plane = Plane::start("conn-refused-reply");
            let (mut first, first_serving) = plane.mount().await;
            let (mut second, second_serving) = plane.mount().await;
            let name = b"user.absent";
            let size = voidport_linux_limits::LIMITS.xattr_size_max;
            let getxattr = GetxattrRequest {
                size: U32::new(size),
                name_len: U32::new(wire_len(name.len()).expect("a short name")),
            };
            let (id, bytes) = first.request(ROOT_NODE_ID, &getxattr, name);
            let reply_buffer = FrameWriter::response_len::<GetxattrResponse>(
                usize::try_from(size).expect("a length within the address space"),
            );

            let reply = parked_while_another_is_served(
                &plane,
                refusal,
                self::bytes(reply_buffer),
                (&mut first, &bytes),
                &mut second,
            )
            .await;
            assert_eq!(parsed(&reply.0).request_id(), id);
            assert!(
                parsed(&reply.0).status().expect("a reply") < 0,
                "the attribute is absent"
            );
            drop((first, second));
            first_serving.await.expect("the first connection ended");
            second_serving.await.expect("the second connection ended");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_rename_rekeys_every_session_of_its_namespace() {
            let plane = Plane::start("conn-rebind-peers");
            drop(plane.scratch.directory("tree/old"));
            let _child = plane.file("old/child", b"contents");
            let (mut first, first_serving) = plane.mount().await;
            let (mut second, second_serving) = plane.mount().await;
            let first_tree = tree(&mut first).await;
            let second_tree = tree(&mut second).await;
            let first_dir = looked_up(&mut first, first_tree, "old").await;
            let first_child = looked_up(&mut first, first_dir, "child").await;
            let second_dir = looked_up(&mut second, second_tree, "old").await;
            let second_child = looked_up(&mut second, second_dir, "child").await;

            let reply = first.rename(first_tree, "old", first_tree, "new").await;
            assert_eq!(parsed(&reply.0).status().expect("a reply"), 0, "renamed");
            for (session_id, dir, child) in
                [(1, first_dir, first_child), (2, second_dir, second_child)]
            {
                let session = plane
                    .plane
                    .sessions()
                    .get(session_id)
                    .expect("the session remains registered");
                assert_rebound(&session, dir, host_path(&plane, "new"), "/tree/new");
                assert_rebound(
                    &session,
                    child,
                    host_path(&plane, "new/child"),
                    "/tree/new/child",
                );
            }
            let found = second.lookup(second_tree, "new").await;
            assert_eq!(
                Client::body::<LookupResponse>(&found).entry.node_id.get(),
                second_dir,
                "the peer's new directory key names the moved node"
            );
            let old = second.lookup(second_tree, "old").await;
            assert_eq!(
                parsed(&old.0).status().expect("a reply"),
                -Errno::NOENT.raw_os_error()
            );
            drop((first, second));
            first_serving.await.expect("the first connection ended");
            second_serving.await.expect("the second connection ended");
        }

        #[test]
        fn a_rename_whose_rekey_room_is_refused_does_not_touch_the_host() {
            alone_refusing(async |refusal| refused_rekey_room(refusal).await);
        }

        async fn refused_rekey_room(refusal: &Refusal) {
            let plane = Plane::start("conn-refused-rekey");
            let memory = Arc::clone(plane.plane.memory());
            drop(plane.scratch.directory("tree/old"));
            let (mut client, serving) = plane.mount().await;
            let tree = tree(&mut client).await;
            assert_ne!(looked_up(&mut client, tree, "old").await, tree);
            let session = plane
                .plane
                .sessions()
                .get(1)
                .expect("one session is registered");
            let index_growth =
                TableGrowth::first_reaching::<(NodeKey, u64)>(LARGE).expect("a table that size");
            let held_room = promise_room_for(&mut session.nodes(), index_growth.entries_before)
                .expect("the index holds fewer keys than the table below the large one");
            let places = session.nodes().places();
            assert!(
                places.take(1).is_none(),
                "the room for the entries includes every free place"
            );
            assert_eq!(
                capacities(&session.nodes()).1,
                index_growth.entries_before,
                "a new key grows the index into the large table"
            );
            let (id, bytes) = client.request_rename(tree, "old", tree, "new", 0);

            refusal.refuse(&[index_growth.table]);
            client.send(&bytes).await;
            let parked = until_parked(&memory).await;
            let old_kept = plane.scratch.join("tree/old").is_dir();
            let new_made = plane.scratch.join("tree/new").exists();
            refusal.lift();
            assert_eq!(parked, 1, "the rekey room parks");
            assert!(old_kept);
            assert!(!new_made);

            memory.wake();
            let reply = client.reply().await;
            assert_eq!(parsed(&reply.0).request_id(), id);
            assert_eq!(
                parsed(&reply.0).status().expect("a reply"),
                0,
                "renamed once"
            );
            assert!(!plane.scratch.join("tree/old").exists());
            assert!(plane.scratch.join("tree/new").is_dir());
            drop((held_room, client));
            serving.await.expect("the connection ended");
        }

        #[test]
        fn a_later_finish_completes_an_earlier_rename_that_parked() {
            alone_refusing_on_the_runtime_thread(async |refusal| {
                later_finish_completes_parked_rename(refusal).await;
            });
        }

        async fn later_finish_completes_parked_rename(refusal: &Refusal) {
            let plane = Plane::start("conn-rebind-ordered");
            let memory = Arc::clone(plane.plane.memory());
            drop(plane.file("log", b"contents"));
            let (mut first, first_serving) = plane.mount().await;
            let (mut second, second_serving) = plane.mount().await;
            let first_tree = tree(&mut first).await;
            let second_tree = tree(&mut second).await;
            let first_node = looked_up(&mut first, first_tree, "log").await;
            let second_node = looked_up(&mut second, second_tree, "log").await;
            let (first_id, first_bytes) =
                first.request_rename(first_tree, "log", first_tree, "middle", 0);
            let (second_id, second_bytes) =
                second.request_rename(second_tree, "middle", second_tree, "final", 0);

            let final_moved = moved_in(plane.scratch.join("tree"), "final");
            refusal.refuse(&[two_host_paths(refusal)]);
            first.send(&first_bytes).await;
            let parked_at_first = until_parked(&memory).await;
            let middle_made = plane.scratch.join("tree/middle").is_file();

            second.send(&second_bytes).await;
            let moved = final_moved.await;
            let parked_meanwhile = memory.parked();
            let final_made = plane.scratch.join("tree/final").is_file();
            refusal.lift();
            assert_eq!(parked_at_first, 1, "the first finish parks");
            assert!(middle_made);
            moved
                .expect("the watch ran")
                .expect("the second host rename ends");
            assert_eq!(parked_meanwhile, 1, "the first finish is still parked");
            assert!(final_made);

            memory.wake();
            let second_reply = second.reply().await;
            assert_eq!(parsed(&second_reply.0).request_id(), second_id);
            assert_eq!(
                parsed(&second_reply.0).status().expect("a reply"),
                0,
                "the second host rename was not repeated"
            );
            let first_reply = first.reply().await;
            assert_eq!(parsed(&first_reply.0).request_id(), first_id);
            assert_eq!(
                parsed(&first_reply.0).status().expect("a reply"),
                0,
                "the first host rename was not repeated"
            );
            for (session_id, node_id) in [(1, first_node), (2, second_node)] {
                let session = plane
                    .plane
                    .sessions()
                    .get(session_id)
                    .expect("the session remains registered");
                let node = session.node(node_id).expect("the moved node remains");
                assert_eq!(
                    node.pin().expect("a host node").first_host_path(),
                    Some(host_path(&plane, "final")),
                    "both moves ran in host order"
                );
            }
            drop((first, second));
            first_serving.await.expect("the first connection ended");
            second_serving.await.expect("the second connection ended");
        }

        #[test]
        fn a_finish_rebinds_peers_after_its_origin_leaves_the_registry() {
            alone_refusing_on_the_runtime_thread(async |refusal| {
                finish_rebinds_peers_of_gone_origin(refusal).await;
            });
        }

        async fn finish_rebinds_peers_of_gone_origin(refusal: &Refusal) {
            let plane = Plane::start("conn-rebind-origin-gone");
            let memory = Arc::clone(plane.plane.memory());
            drop(plane.file("log", b"contents"));
            let (mut first, first_serving) = plane.mount().await;
            let (mut second, second_serving) = plane.mount().await;
            let first_tree = tree(&mut first).await;
            let second_tree = tree(&mut second).await;
            let first_node = looked_up(&mut first, first_tree, "log").await;
            let second_node = looked_up(&mut second, second_tree, "log").await;
            let (id, bytes) = first.request_rename(first_tree, "log", first_tree, "new", 0);

            refusal.refuse(&[two_host_paths(refusal)]);
            first.send(&bytes).await;
            let parked = until_parked(&memory).await;
            let origin = plane.plane.sessions().get(1);
            let left_the_registry = origin.as_ref().map(|origin| {
                drop(origin.detach(&Link::new(1)));
                plane.plane.sessions().get(1).is_none()
            });
            refusal.lift();
            assert_eq!(parked, 1, "the finish parks");
            let origin = origin.expect("the origin is registered");
            assert_eq!(left_the_registry, Some(true));

            memory.wake();
            let reply = first.reply().await;
            assert_eq!(parsed(&reply.0).request_id(), id);
            assert_eq!(
                parsed(&reply.0).status().expect("a reply"),
                0,
                "renamed once"
            );
            let peer = plane
                .plane
                .sessions()
                .get(2)
                .expect("the peer remains registered");
            for (session, node_id) in [(origin, first_node), (peer, second_node)] {
                let node = session.node(node_id).expect("the moved node remains");
                assert_eq!(
                    node.pin().expect("a host node").first_host_path(),
                    Some(host_path(&plane, "new"))
                );
            }
            drop((first, second));
            first_serving.await.expect("the first connection ended");
            second_serving.await.expect("the second connection ended");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_reader_waits_while_a_finished_reply_waits_for_the_sink() {
        let waiting = Arc::new(Waiting::default());
        let (stop, _) = watch::channel(false);
        let servable = |waiting: &Waiting| {
            waiting.thread.load(Ordering::SeqCst) == 0 && waiting.sink.load(Ordering::SeqCst) == 0
        };
        assert!(servable(&waiting), "an idle connection reads");
        {
            let _reply = waiting.for_sink();
            assert!(
                !servable(&waiting),
                "a reply waiting for the sink stops the reader"
            );
        }
        assert!(servable(&waiting), "the written reply lets it read");
        drop(stop);
    }
}
