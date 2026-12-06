//! A framing error poisons the byte stream, so the caller closes the
//! connection. A semantic error is an errno in a well-formed response, and the
//! session lives on.

mod dax;
pub mod dir;
pub mod file;
mod node;
mod xattr;

use std::sync::Arc;

use rustix::io::Errno;
use voidport_linux_limits::LIMITS;
use voidport_memory::{Buffer, Promise};
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::{Frame, FrameWriter};
use voidport_proto::message::ResponseBody;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::subscribe::{
    SubscribeRequest, SubscribeResponse, UnsubscribeRequest, UnsubscribeResponse,
};
use zerocopy::byteorder::little_endian::U32;

pub use file::LockWait;
use voidport_rules::Name;

use super::cache::{Postponed, Unserved};
use super::locks::{LockRoom, Wanted};
use super::node::NodeRoom;
use super::session::{Rebind, RekeyWanted, Session};
use super::virtio::dax::ChannelDax;

#[derive(Debug)]
pub enum Reply {
    Frame(FixedFrame),
    Buffer(Buffer),
}

impl Reply {
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Frame(bytes) => bytes,
            Self::Buffer(buffer) => buffer,
        }
    }
}

#[derive(Debug)]
pub enum Needed {
    Lock(Wanted),
    Rekey(RekeyWanted),
}

#[derive(Debug)]
pub enum Served {
    Reply(Reply),
    Silent,
    /// The request is parked on a lock of another holder. Dropping the wait
    /// cancels it, which is what a dead connection does.
    Waiting(LockWait),
    /// Nothing ran: the cache of the file delays the request. The caller waits
    /// until it may go ahead and runs it again.
    Postponed(Postponed),
    /// The create made its host entry and counted its node, and the cache of
    /// the file delays the open of its handle. The caller waits until it may
    /// go ahead and finishes it with [`finish_create`], never running the
    /// request again.
    CreatePostponed(file::PendingCreate, Postponed),
    /// Nothing ran: the host failed to allocate what the request needs on a
    /// pool thread, which may not wait for it. The caller waits for it and runs
    /// the request again with its room in [`Buffers`].
    NeedsRoom(Needed),
    /// The host rename or link is done. Its reply is sent after the node
    /// tables finish following it, whose reservations may park the connection.
    Rebinding {
        rebind: Arc<Rebind>,
        reply: Reply,
    },
    /// A confirm to write back, and then register the share subscription of the
    /// session. The confirm reply must precede the first snapshot part, and
    /// registration queues the snapshot, so the connection layer registers after
    /// the confirm is written: it has the sink.
    Subscribed(Reply),
}

#[derive(Debug, Default)]
pub struct Buffers {
    pub reply: Option<Buffer>,
    pub list: Option<Buffer>,
    pub lock_room: Option<LockRoom>,
    /// Directory rekey places reserved before a rename.
    pub rekey: Option<Promise>,
    /// The place of a request that [`admits_a_node`].
    pub nodes: Option<NodeRoom>,
    /// The place of a request that [`opens_a_handle`].
    pub handle: Option<Promise>,
    /// The place of a request that [`joins_a_lock_set`].
    pub lock_set: Option<Promise>,
}

impl Buffers {
    /// # Panics
    ///
    /// When the connection reserved no place for a request that
    /// [`admits_a_node`].
    fn node_room(&mut self) -> NodeRoom {
        self.nodes
            .take()
            .expect("the connection reserves a place for every request that admits a node")
    }

    /// # Panics
    ///
    /// When the connection reserved no place for a request that
    /// [`opens_a_handle`].
    fn handle_place(&mut self) -> Promise {
        self.handle
            .take()
            .expect("the connection reserves a place for every request that opens a handle")
    }

    /// # Panics
    ///
    /// When the connection reserved no place for a request that
    /// [`joins_a_lock_set`].
    fn lock_set_place(&mut self) -> Promise {
        self.lock_set
            .take()
            .expect("the connection reserves a place for every request that joins a lock set")
    }
}

/// Whether a request may admit a node, whose place in the node table the
/// connection reserves before the request gets its pool thread.
#[must_use]
pub fn admits_a_node(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Lookup
            | Opcode::Create
            | Opcode::Mkdir
            | Opcode::Mknod
            | Opcode::Symlink
            | Opcode::Link
    )
}

/// Whether a request may open a handle, whose place in the handle table the
/// connection reserves before the request gets its pool thread.
#[must_use]
pub fn opens_a_handle(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::Open | Opcode::Create)
}

/// Whether a request may join the lock set of a file, whose place in the lock
/// sets the connection reserves before the request gets its pool thread. A
/// truncate without a handle opens the file for itself.
#[must_use]
pub fn joins_a_lock_set(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::Open | Opcode::Create | Opcode::Setattr)
}

type OpResult = Result<Reply, Errno>;

/// `window` is the window of the channel the request came on, which only a
/// channel of a virtio device has.
pub(in crate::data) fn serve(
    session: &Arc<Session>,
    window: Option<&ChannelDax>,
    bytes: &[u8],
    buffers: Buffers,
) -> Result<Served, FramingError> {
    let frame = Frame::parse(bytes, &LIMITS)?;
    let request_id = frame.request_id();
    let opcode = frame
        .opcode()
        .map_err(|unknown| FramingError::UnknownOpcode { opcode: unknown.0 })?;
    let served = serve_request(session, window, &frame, opcode, buffers)?;
    reply_to_failure(request_id, opcode, served)
}

/// Finishes the create of request `request_id` that [`Served::CreatePostponed`]
/// handed back, once its wait has ended, with the places of its handle in
/// `buffers`.
pub(in crate::data) fn finish_create(
    session: &Arc<Session>,
    window: Option<&ChannelDax>,
    request_id: u64,
    pending: file::PendingCreate,
    mut buffers: Buffers,
) -> Result<Served, FramingError> {
    let context = Context {
        session,
        window,
        request_id,
    };
    let created = file::finish_create(
        &context,
        pending,
        buffers.handle_place(),
        buffers.lock_set_place(),
    );
    reply_to_failure(request_id, Opcode::Create, created.map(Served::from))
}

fn reply_to_failure(
    request_id: u64,
    opcode: Opcode,
    served: Result<Served, Errno>,
) -> Result<Served, FramingError> {
    match served {
        Ok(served) => Ok(served),
        Err(errno) => Ok(Served::Reply(Reply::Frame(error_reply(
            request_id, opcode, errno,
        )?))),
    }
}

impl From<file::Created> for Served {
    fn from(created: file::Created) -> Self {
        match created {
            file::Created::Answered(reply) => Self::Reply(reply),
            file::Created::Waiting(create, postponed) => Self::CreatePostponed(create, postponed),
        }
    }
}

fn serve_request(
    session: &Arc<Session>,
    window: Option<&ChannelDax>,
    frame: &Frame<'_>,
    opcode: Opcode,
    mut buffers: Buffers,
) -> Result<Result<Served, Errno>, FramingError> {
    let request_id = frame.request_id();
    if opcode == Opcode::Hello {
        // A session accepts exactly one handshake, and the connection layer has
        // already consumed it.
        return Err(FramingError::RepeatedHandshake);
    }
    if opcode == Opcode::Forget {
        node::forget(session, frame)?;
        return Ok(Ok(Served::Silent));
    }

    let context = Context {
        session,
        window,
        request_id,
    };
    if opcode == Opcode::Subscribe {
        // Handled before dispatch because the confirm and the registration are
        // ordered against each other, and only the connection layer can order
        // them: it has the sink the confirm goes through.
        let _validated = frame.request::<SubscribeRequest>()?;
        let outcome = if session.is_tombstoned() {
            // The namespace is gone and a tombstone can never change again, so
            // a stream over it could only say nothing.
            Err(Errno::NOENT)
        } else {
            context.reply(&SubscribeResponse {
                reserved: U32::ZERO,
            })
        };
        return Ok(outcome.map(Served::Subscribed));
    }
    if opcode == Opcode::Unsubscribe {
        // Unsubscribing enqueues nothing, so it is done where it is decided. A
        // session that is not subscribed gets plain success, which makes the
        // operation idempotent, replay included.
        let _validated = frame.request::<UnsubscribeRequest>()?;
        session.unsubscribe();
        let outcome = context.reply(&UnsubscribeResponse {
            reserved: U32::ZERO,
        });
        return Ok(outcome.map(Served::Reply));
    }
    if opcode == Opcode::Rename {
        // A rename may need rekey room before its host call and has bookkeeping
        // to finish after it.
        return Ok(unserved(dir::rename(
            &context,
            frame.request()?,
            buffers.rekey,
        )));
    }
    if opcode == Opcode::Link {
        // A link has bookkeeping to finish after its host call.
        return Ok(unserved(dir::link(
            &context,
            frame.request()?,
            buffers.node_room(),
        )));
    }
    if opcode == Opcode::Create {
        let created = file::create(
            &context,
            frame.request()?,
            buffers.node_room(),
            buffers.handle_place(),
            buffers.lock_set_place(),
        );
        return Ok(unserved(created.map(Served::from)));
    }
    if delays(opcode) {
        // Handled before dispatch because the cache of the file, or the
        // recalls of the immutable delegations a change waits for
        // ([`Session::start_change`]), may delay the request, which hands
        // back a wait instead of a frame.
        let served = serve_delayable(&context, opcode, frame, buffers)?;
        return Ok(unserved(served.map(Served::Reply)));
    }
    if opcode == Opcode::Setlk {
        // Handled before dispatch because it may not be finished when its
        // function returns: a blocking request whose range is held hands back a
        // wait instead of a frame, and so does the cache of the file.
        let locked =
            file::setlk(&context, frame.request()?, buffers.lock_room).map(|locked| match locked {
                file::Locked::Answered(reply) => Served::Reply(reply),
                file::Locked::Waiting(wait) => Served::Waiting(wait),
                file::Locked::NeedsRoom(len) => Served::NeedsRoom(Needed::Lock(len)),
            });
        return Ok(unserved(locked));
    }
    Ok(dispatch(&context, opcode, frame, buffers)?.map(Served::Reply))
}

/// Whether the request may wait before it runs ([`serve_delayable`]).
fn delays(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Open
            | Opcode::Setattr
            | Opcode::Fsync
            | Opcode::Getlk
            | Opcode::MapWindow
            | Opcode::Mkdir
            | Opcode::Mknod
            | Opcode::Unlink
            | Opcode::Rmdir
            | Opcode::Symlink
            | Opcode::Setxattr
            | Opcode::Removexattr
    )
}

/// Serves a request that [`delays`] lists.
fn serve_delayable(
    context: &Context<'_>,
    opcode: Opcode,
    frame: &Frame<'_>,
    mut buffers: Buffers,
) -> Result<Result<Reply, Unserved>, FramingError> {
    Ok(match opcode {
        Opcode::Open => file::open(
            context,
            frame.request()?,
            buffers.handle_place(),
            buffers.lock_set_place(),
        ),
        Opcode::Fsync => file::fsync(context, frame.request()?),
        Opcode::Getlk => file::getlk(context, frame.request()?),
        Opcode::MapWindow => dax::map_window(context, frame.request()?),
        Opcode::Mkdir => dir::mkdir(context, frame.request()?, buffers.node_room()),
        Opcode::Mknod => dir::mknod(context, frame.request()?, buffers.node_room()),
        Opcode::Unlink => dir::unlink(context, frame.request()?),
        Opcode::Rmdir => dir::rmdir(context, frame.request()?),
        Opcode::Symlink => dir::symlink(context, frame.request()?, buffers.node_room()),
        Opcode::Setxattr => xattr::setxattr(context, frame.request()?),
        Opcode::Removexattr => xattr::removexattr(context, frame.request()?),
        Opcode::Setattr => node::setattr(context, frame.request()?, buffers.lock_set_place()),
        _ => unreachable!("served only where `delays` lists it"),
    })
}

fn dispatch(
    context: &Context<'_>,
    opcode: Opcode,
    frame: &Frame<'_>,
    mut buffers: Buffers,
) -> Result<OpResult, FramingError> {
    Ok(match opcode {
        Opcode::Hello
        | Opcode::Forget
        | Opcode::Setlk
        | Opcode::Open
        | Opcode::Create
        | Opcode::Setattr
        | Opcode::Fsync
        | Opcode::Getlk
        | Opcode::MapWindow
        | Opcode::Mkdir
        | Opcode::Mknod
        | Opcode::Unlink
        | Opcode::Rmdir
        | Opcode::Symlink
        | Opcode::Setxattr
        | Opcode::Removexattr
        | Opcode::Rename
        | Opcode::Link
        | Opcode::Subscribe
        | Opcode::Unsubscribe => {
            unreachable!("handled before dispatch")
        }
        Opcode::Read | Opcode::Write | Opcode::Readdirplus => {
            unreachable!("served by the connection's wire")
        }
        // They name another connection of the session, wait for the recalls of
        // the session, or end a request of the connection, which only the
        // connection layer can do.
        Opcode::Outcome | Opcode::Retire | Opcode::Renew | Opcode::Cancel | Opcode::Ping => {
            unreachable!("served by the connection")
        }
        Opcode::Lookup => node::lookup(context, frame.request()?, buffers.node_room()),
        Opcode::Getattr => node::getattr(context, frame.request()?),
        Opcode::Readlink => node::readlink(context, frame.request()?, buffers.reply),
        Opcode::Statfs => node::statfs(context, frame.request()?),
        Opcode::Release => file::release(context, frame.request()?),
        Opcode::Flush => file::flush(context, frame.request()?),
        Opcode::Recalled => file::recalled(context, frame.request()?),
        Opcode::Relinquish => file::relinquish(context, frame.request()?),
        Opcode::Getxattr => xattr::getxattr(context, frame.request()?, buffers.reply),
        Opcode::Listxattr => xattr::listxattr(context, frame.request()?, buffers),
        Opcode::UnmapWindow => dax::unmap_window(context, frame.request()?),
    })
}

fn unserved(served: Result<Served, Unserved>) -> Result<Served, Errno> {
    match served {
        Ok(served) => Ok(served),
        Err(Unserved::Failed(errno)) => Err(errno),
        Err(Unserved::Postponed(postponed)) => Ok(Served::Postponed(postponed)),
    }
}

#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub session: &'a Arc<Session>,
    pub(in crate::data) window: Option<&'a ChannelDax>,
    pub request_id: u64,
}

impl Context<'_> {
    /// An encoding failure becomes `EOVERFLOW`, not a closed connection: the
    /// request was well framed, so the client gets an answer.
    fn reply<M: ResponseBody>(&self, body: &M) -> OpResult {
        FixedFrame::response(self.request_id, body)
            .map(Reply::Frame)
            .map_err(|error| {
                tracing::warn!(%error, "a reply could not be encoded");
                Errno::OVERFLOW
            })
    }

    fn reply_in<M: ResponseBody>(
        &self,
        mut buffer: Buffer,
        body: &M,
        payload_len: usize,
    ) -> OpResult {
        let length = {
            let mut encode = || -> Result<usize, FramingError> {
                let mut writer =
                    FrameWriter::response(&mut buffer, &LIMITS, self.request_id, body)?;
                // The payload is in the buffer already: the writer only moves past it.
                let _filled = writer.payload_buf(payload_len)?;
                Ok(writer.finish()?.len())
            };
            encode().map_err(|error| {
                tracing::warn!(%error, "a reply could not be encoded");
                Errno::OVERFLOW
            })?
        };
        buffer.truncate(length);
        Ok(Reply::Buffer(buffer))
    }
}

/// An operation that finishes after its function returned, a lock wait, no
/// longer has a session to borrow, so it encodes its own reply through here.
pub(super) fn encode_outcome<M: ResponseBody>(
    request_id: u64,
    opcode: Opcode,
    outcome: Result<M, Errno>,
) -> Result<FixedFrame, FramingError> {
    match outcome {
        Ok(body) => FixedFrame::response(request_id, &body),
        Err(errno) => error_reply(request_id, opcode, errno),
    }
}

pub fn error_reply(
    request_id: u64,
    opcode: Opcode,
    errno: Errno,
) -> Result<FixedFrame, FramingError> {
    FixedFrame::error_response(request_id, opcode, status(errno))
}

fn status(errno: Errno) -> i32 {
    -errno.raw_os_error()
}

/// The engine may assume components are single names, so `/`, `.`, `..`, the
/// empty name and embedded NULs are rejected before resolution.
fn name_of(bytes: &[u8]) -> Result<Name, Errno> {
    Name::new(bytes).map_err(|_| Errno::INVAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_are_negated_errnos() {
        assert_eq!(status(Errno::NOENT), -2);
        assert_eq!(status(Errno::ROFS), -30);
        assert!(voidport_proto::message::is_error_status(status(
            Errno::OPNOTSUPP
        )));
    }

    #[test]
    fn only_single_components_are_accepted_as_names() {
        assert!(name_of(b"file").is_ok());
        for rejected in [&b""[..], b".", b"..", b"a/b", b"a\0b"] {
            assert_eq!(name_of(rejected), Err(Errno::INVAL));
        }
    }
}
