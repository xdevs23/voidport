//! Data moves from a source to a sink a piece at a time. The operation that
//! decides which bytes move names the source and the sink and never uses a
//! socket.
//!
//! The wire is backpressured. Without a spare buffer, at most one piece is held
//! and the next piece is read from the source only once the sink has taken the
//! last one. With a spare buffer, at most two pieces are held: the next piece
//! is read while the sink writes the one before. A stage sees every piece on
//! its way and neither adds nor drops bytes.
//!
//! The two ends fail differently ([`End`]): an error of the file end is an
//! errno sent to the client, and an error of the socket end ends the
//! connection.
//!
//! A piece is an owned [`Buffer`] that travels to the end that fills or empties
//! it and comes back, because an end that makes a host call makes it on a pool
//! thread, which cannot borrow from the task of the request.

use std::future::Future;
use std::io::{self, IoSlice};
use std::task::Poll;

use rustix::io::{Errno, ReadWriteFlags};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use voidport_linux_limits::LIMITS;
use voidport_memory::{Attempt, Buffer, Refused, Reserved};
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::FrameWriter;
use voidport_proto::message::ResponseBody;
use voidport_proto::opcode::Opcode;
use voidport_proto::piece::{self, CLOSING_LEN, Closing, PIECE_LEN_LEN};

use super::pool::Thread;
use crate::host::{FileOffset, Io};

#[derive(Debug)]
pub enum End {
    File(Errno),
    Socket(io::Error),
}

impl End {
    #[must_use]
    pub fn stopping() -> Self {
        Self::Socket(io::Error::other("the connection is stopping"))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Then {
    More,
    Exhausted,
    Stop,
}

#[derive(Debug)]
pub struct Filled {
    pub buffer: Buffer,
    pub len: usize,
    pub then: Then,
}

#[derive(Debug)]
pub struct Taken {
    pub buffer: Buffer,
    pub len: usize,
}

/// A future that does `work` when it is first polled, not when it is made, as
/// an `async fn` does: a `select!` makes every branch, also on a connection
/// that is stopping.
pub(crate) fn when_polled<T>(work: impl FnOnce() -> T) -> impl Future<Output = T> {
    let mut work = Some(work);
    std::future::poll_fn(move |_| {
        let work = work.take().expect("a finished future is not polled again");
        Poll::Ready(work())
    })
}

pub trait Source: Send {
    fn read(
        &mut self,
        buffer: Buffer,
        len: usize,
    ) -> impl Future<Output = Result<Filled, End>> + Send;
}

pub trait Sink: Send {
    fn write(
        &mut self,
        buffer: Buffer,
        len: usize,
    ) -> impl Future<Output = Result<Taken, End>> + Send;
}

pub trait Stage: Send {
    fn pass(&mut self, piece: &[u8]);
}

#[derive(Debug)]
pub enum Ending {
    Delivered,
    Exhausted,
    Stopped,
    Short,
    Failed(End),
}

#[derive(Debug)]
pub struct Carried {
    pub moved: u64,
    pub ending: Ending,
    pub buffer: Option<Buffer>,
}

/// `cut` sizes each piece from what has moved and what remains, and a size
/// larger than the buffer is clamped to the buffer length. With a `spare`
/// buffer, the next piece is read into the spare buffer while the sink writes
/// the piece before, so the waits of a source and a sink on different ends
/// overlap. Without a spare buffer, each piece is read only after the piece
/// before was written.
pub async fn carry<S: Source, K: Sink>(
    source: &mut S,
    stages: &mut [&mut dyn Stage],
    sink: &mut K,
    (buffer, spare): (Buffer, Option<Buffer>),
    want: u64,
    mut cut: impl FnMut(u64, u64) -> usize + Send,
) -> Carried {
    let first = first_piece(source, stages, buffer, want, &mut cut).await;
    carry_from(source, stages, sink, first, spare, cut).await
}

/// The first piece of a carry of `want` bytes, read before the carry acquires
/// the sink, so the sink is not acquired while the source waits for the piece.
pub struct First {
    piece: Next,
    want: u64,
}

impl First {
    /// Whether the carry ended before a first piece.
    #[must_use]
    pub fn is_end(&self) -> bool {
        matches!(self.piece, Next::End(..))
    }

    /// Gives the buffer of a carry that ended before a first piece back to
    /// the allocator, so the buffer is freed while the caller waits for the
    /// sink. The buffer of a first piece is left in place.
    pub fn release_end_buffer(&mut self) {
        if let Next::End(_, buffer) = &mut self.piece {
            drop(buffer.take());
        }
    }
}

pub async fn first_piece<S: Source>(
    source: &mut S,
    stages: &mut [&mut dyn Stage],
    buffer: Buffer,
    want: u64,
    cut: &mut (impl FnMut(u64, u64) -> usize + Send),
) -> First {
    First {
        piece: next_piece(source, stages, buffer, 0, want, cut).await,
        want,
    }
}

/// [`carry`] from a `first` piece already read with `cut`.
pub async fn carry_from<S: Source, K: Sink>(
    source: &mut S,
    stages: &mut [&mut dyn Stage],
    sink: &mut K,
    First { piece: first, want }: First,
    spare: Option<Buffer>,
    mut cut: impl FnMut(u64, u64) -> usize + Send,
) -> Carried {
    let mut moved = 0u64;
    let mut spare = spare;
    let mut piece = match first {
        Next::Piece(filled) => filled,
        Next::End(ending, buffer) => {
            return Carried {
                moved,
                ending,
                buffer: buffer.or(spare),
            };
        }
    };
    loop {
        let Filled {
            buffer: filled,
            len,
            then,
        } = piece;
        let after = moved + len as u64;
        let overlapped = if then == Then::More && after < want {
            spare.take()
        } else {
            None
        };
        let (written, following) = match overlapped {
            Some(spare) => {
                let (written, following) = tokio::join!(
                    sink.write(filled, len),
                    next_piece(source, stages, spare, after, want, &mut cut)
                );
                (written, Some(following))
            }
            None => (sink.write(filled, len).await, None),
        };
        let Taken {
            buffer: taken_back,
            len: taken,
        } = match written {
            Ok(taken) => taken,
            Err(end) => {
                let (ending, buffer) = sink_ending(Ending::Failed(end), following);
                return Carried {
                    moved,
                    ending,
                    buffer: buffer.or(spare),
                };
            }
        };
        moved += taken as u64;
        if taken < len {
            let (ending, read_ahead) = sink_ending(Ending::Short, following);
            drop(read_ahead);
            return Carried {
                moved,
                ending,
                buffer: Some(taken_back),
            };
        }
        let next = match (following, then) {
            (Some(following), _) => {
                spare = Some(taken_back);
                following
            }
            (None, Then::More) => {
                next_piece(source, stages, taken_back, moved, want, &mut cut).await
            }
            (None, Then::Exhausted) => Next::End(Ending::Exhausted, Some(taken_back)),
            (None, Then::Stop) => Next::End(Ending::Stopped, Some(taken_back)),
        };
        piece = match next {
            Next::Piece(filled) => filled,
            Next::End(ending, buffer) => {
                return Carried {
                    moved,
                    ending,
                    buffer: buffer.or(spare),
                };
            }
        };
    }
}

/// How a carry ends when the sink stops it with `ending` while the `following`
/// piece was read, with the buffer of that piece. A socket that failed during
/// that read ends the connection, so the caller does not drain the socket.
fn sink_ending(ending: Ending, following: Option<Next>) -> (Ending, Option<Buffer>) {
    match (ending, following) {
        (
            Ending::Failed(End::File(_)) | Ending::Short,
            Some(Next::End(Ending::Failed(End::Socket(error)), buffer)),
        ) => (Ending::Failed(End::Socket(error)), buffer),
        (ending, following) => (ending, following.and_then(Next::into_buffer)),
    }
}

/// A piece read and passed through the stages, or how the carry ends before
/// one, with the buffer where it is still there.
enum Next {
    Piece(Filled),
    End(Ending, Option<Buffer>),
}

impl Next {
    /// The buffer of the piece, or of the end where the buffer is still
    /// there.
    fn into_buffer(self) -> Option<Buffer> {
        match self {
            Self::Piece(filled) => Some(filled.buffer),
            Self::End(_, buffer) => buffer,
        }
    }
}

async fn next_piece<S: Source>(
    source: &mut S,
    stages: &mut [&mut dyn Stage],
    buffer: Buffer,
    moved: u64,
    want: u64,
    cut: &mut (impl FnMut(u64, u64) -> usize + Send),
) -> Next {
    if moved >= want {
        return Next::End(Ending::Delivered, Some(buffer));
    }
    let len = cut(moved, want - moved).clamp(1, buffer.len().max(1));
    match source.read(buffer, len).await {
        Err(end) => Next::End(Ending::Failed(end), None),
        Ok(Filled { buffer, len: 0, .. }) => Next::End(Ending::Exhausted, Some(buffer)),
        Ok(filled) => {
            for stage in stages.iter_mut() {
                stage.pass(&filled.buffer[..filled.len]);
            }
            Next::Piece(filled)
        }
    }
}

/// A cached handle takes whole pieces and a remainder. An uncached one cuts its
/// pieces at multiples of the offset alignment direct I/O demands.
#[must_use]
pub fn cut(piece: usize, remaining: u64, alignment: Option<usize>) -> usize {
    let len = usize::try_from(remaining).unwrap_or(usize::MAX).min(piece);
    if let Some(alignment) = alignment {
        let tail = len % alignment.max(1);
        if tail != 0 && len > tail {
            return len - tail;
        }
    }
    len
}

pub trait Out: Send {
    /// Puts every part, in order, with as few writes as the end accepts.
    fn put_vectored(
        &mut self,
        parts: &mut [IoSlice<'_>],
    ) -> impl Future<Output = io::Result<()>> + Send;

    fn flush(&mut self) -> impl Future<Output = io::Result<()>> + Send;

    fn put(&mut self, bytes: &[u8]) -> impl Future<Output = io::Result<()>> + Send {
        async move { self.put_vectored(&mut [IoSlice::new(bytes)]).await }
    }
}

pub async fn write_all_vectored<W: AsyncWrite + Unpin + Send>(
    writer: &mut W,
    mut parts: &mut [IoSlice<'_>],
) -> io::Result<()> {
    IoSlice::advance_slices(&mut parts, 0);
    while !parts.is_empty() {
        match writer.write_vectored(parts).await? {
            0 => return Err(io::ErrorKind::WriteZero.into()),
            written => IoSlice::advance_slices(&mut parts, written),
        }
    }
    Ok(())
}

/// How a reply of pieces ended, as its closing piece shows the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ended {
    Exhausted,
    Cut,
    Failed(Errno),
}

impl Ended {
    fn closing(self) -> Closing {
        match self {
            Self::Exhausted => Closing::done(true),
            Self::Cut => Closing::done(false),
            Self::Failed(errno) => Closing {
                status: -errno.raw_os_error(),
                exhausted: false,
            },
        }
    }
}

/// Returns the length of the head.
fn write_head<M: ResponseBody + Default>(
    into: &mut [u8],
    request_id: u64,
) -> Result<usize, FramingError> {
    Ok(
        FrameWriter::response(into, &LIMITS, request_id, &M::default())?
            .finish()?
            .len(),
    )
}

fn length_word(len: usize) -> io::Result<[u8; PIECE_LEN_LEN]> {
    piece::length(len).map_err(|error| io::Error::other(error.to_string()))
}

/// A reply that fails before its first piece is the error reply alone.
fn write_refusal(
    into: &mut [u8],
    request_id: u64,
    opcode: Opcode,
    errno: Errno,
) -> Result<&[u8], FramingError> {
    FrameWriter::error_response(into, request_id, opcode, -errno.raw_os_error())
}

#[derive(Debug)]
pub struct ReplySink<'o, O> {
    out: &'o mut O,
    head: FixedFrame,
    started: bool,
    request_id: u64,
    opcode: Opcode,
}

impl<'o, O: Out> ReplySink<'o, O> {
    pub fn new<M: ResponseBody + Default>(
        out: &'o mut O,
        request_id: u64,
    ) -> Result<Self, FramingError> {
        Ok(Self {
            out,
            head: FixedFrame::response(request_id, &M::default())?,
            started: false,
            request_id,
            opcode: M::OPCODE,
        })
    }

    pub async fn start(&mut self) -> io::Result<()> {
        if !self.started {
            self.out.put(&self.head).await?;
            self.started = true;
        }
        Ok(())
    }

    pub async fn piece(&mut self, piece: &[u8]) -> io::Result<()> {
        self.start().await?;
        let length = length_word(piece.len())?;
        self.out
            .put_vectored(&mut [IoSlice::new(&length), IoSlice::new(piece)])
            .await
    }

    pub async fn placed(&mut self, len: usize) -> io::Result<()> {
        self.start().await?;
        self.out.put(&length_word(len)?).await
    }

    pub async fn close(&mut self, ended: Ended) -> io::Result<()> {
        match ended {
            Ended::Failed(errno) if !self.started => {
                let mut bytes = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
                let reply = write_refusal(&mut bytes, self.request_id, self.opcode, errno)
                    .map_err(|error| io::Error::other(error.to_string()))?;
                self.out.put(reply).await?;
                self.started = true;
                Ok(())
            }
            ended => {
                self.start().await?;
                self.out.put(&ended.closing().encode()).await
            }
        }
    }

    pub async fn finish(&mut self, ending: Ending) -> io::Result<()> {
        match ending {
            Ending::Failed(End::Socket(error)) => Err(error),
            Ending::Failed(End::File(errno)) => self.close(Ended::Failed(errno)).await,
            Ending::Exhausted => self.close(Ended::Exhausted).await,
            Ending::Delivered | Ending::Stopped | Ending::Short => self.close(Ended::Cut).await,
        }
    }
}

/// The reply has no room for what is put into it, or one of its parts cannot
/// be encoded.
#[derive(Debug, thiserror::Error)]
pub enum Unbuilt {
    #[error("the head of the reply cannot be written")]
    Head(#[source] FramingError),
    #[error("the length word of a piece cannot be written")]
    Length(#[source] FramingError),
    #[error("the error reply cannot be written")]
    Refusal(#[source] FramingError),
    #[error("the reply needs {needed} bytes and its buffer has {found}")]
    NoRoom { needed: usize, found: usize },
}

/// The closing piece of a reply of pieces, with its length word.
const CLOSING_PIECE_LEN: usize = PIECE_LEN_LEN + CLOSING_LEN;

/// A reply of pieces built whole in memory, each piece encoded in place
/// behind its length word. It grows as pieces are added
/// ([`Self::make_room`]), and its room always holds the closing piece or the
/// error reply after its pieces, so closing it allocates nothing.
#[derive(Debug)]
pub struct ReplyBuffer {
    /// As long as its capacity and zeroed past `len`, so a piece is encoded
    /// into it without allocating.
    bytes: Reserved<u8>,
    len: usize,
    head: usize,
    request_id: u64,
    opcode: Opcode,
}

impl ReplyBuffer {
    /// The room a reply of `M` needs before its first piece: its head and its
    /// closing piece, or the error reply that replaces them.
    #[must_use]
    pub const fn len_without_pieces<M: ResponseBody>() -> usize {
        let closed = FrameWriter::response_len::<M>(0) + CLOSING_PIECE_LEN;
        if closed > FrameWriter::ERROR_RESPONSE_LEN {
            closed
        } else {
            FrameWriter::ERROR_RESPONSE_LEN
        }
    }

    /// The room a piece of `len` bytes takes in a reply.
    #[must_use]
    pub const fn piece_len(len: usize) -> usize {
        PIECE_LEN_LEN + len
    }

    /// The reply takes all of `bytes`, its capacity included.
    pub fn start<M: ResponseBody + Default>(
        mut bytes: Reserved<u8>,
        request_id: u64,
    ) -> Result<Self, Unbuilt> {
        fill_capacity(&mut bytes);
        let found = bytes.len();
        let needed = Self::len_without_pieces::<M>();
        if found < needed {
            return Err(Unbuilt::NoRoom { needed, found });
        }
        let head = write_head::<M>(&mut bytes, request_id).map_err(Unbuilt::Head)?;
        Ok(Self {
            bytes,
            len: head,
            head,
            request_id,
            opcode: M::OPCODE,
        })
    }

    #[must_use]
    pub fn has_pieces(&self) -> bool {
        self.len > self.head
    }

    /// Grows the reply until a piece of `len` bytes fits after its pieces,
    /// with the closing piece behind it. The host is asked only for the room
    /// the reply lacks.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host fails to allocate the growth.
    pub fn make_room(&mut self, attempt: &Attempt<'_>, len: usize) -> Result<(), Refused> {
        let needed = self
            .len
            .checked_add(Self::piece_len(len))
            .and_then(|end| end.checked_add(CLOSING_PIECE_LEN))
            .ok_or(Refused)?;
        let more = needed.saturating_sub(self.bytes.len());
        attempt.reserve(&mut *self.bytes, more)?;
        fill_capacity(&mut self.bytes);
        Ok(())
    }

    /// Where the pieces end at the latest, before the room of the closing
    /// piece.
    fn pieces_end(&self) -> usize {
        self.bytes.len() - CLOSING_PIECE_LEN
    }

    pub fn next_piece(&mut self) -> Result<NextPiece<'_>, Unbuilt> {
        let start = self.len + PIECE_LEN_LEN;
        if start > self.pieces_end() {
            return Err(Unbuilt::NoRoom {
                needed: start + CLOSING_PIECE_LEN,
                found: self.bytes.len(),
            });
        }
        Ok(NextPiece { reply: self, start })
    }

    pub fn close(self, ended: Ended) -> Result<Buffer, Unbuilt> {
        let has_pieces = self.has_pieces();
        let Self {
            mut bytes,
            len,
            request_id,
            opcode,
            ..
        } = self;
        let len = match ended {
            Ended::Failed(errno) if !has_pieces => {
                write_refusal(&mut bytes, request_id, opcode, errno)
                    .map_err(Unbuilt::Refusal)?
                    .len()
            }
            ended => {
                let closing = ended.closing().encode();
                let end = len + closing.len();
                let found = bytes.len();
                bytes
                    .get_mut(len..end)
                    .ok_or(Unbuilt::NoRoom { needed: end, found })?
                    .copy_from_slice(&closing);
                end
            }
        };
        bytes.truncate(len);
        Ok(Buffer::from(bytes))
    }
}

/// Lengthens `bytes` to its capacity with zeros, which allocates nothing.
fn fill_capacity(bytes: &mut Reserved<u8>) {
    let capacity = bytes.capacity();
    bytes.resize(capacity, 0);
}

/// The piece is part of the reply only once it is committed.
#[derive(Debug)]
pub struct NextPiece<'r> {
    reply: &'r mut ReplyBuffer,
    start: usize,
}

impl NextPiece<'_> {
    pub fn room(&mut self) -> &mut [u8] {
        let end = self.reply.pieces_end();
        &mut self.reply.bytes[self.start..end]
    }

    pub fn commit(self, len: usize) -> Result<(), Unbuilt> {
        let end = self.start + len;
        if end > self.reply.pieces_end() {
            return Err(Unbuilt::NoRoom {
                needed: end + CLOSING_PIECE_LEN,
                found: self.reply.bytes.len(),
            });
        }
        let length = piece::length(len).map_err(Unbuilt::Length)?;
        self.reply.bytes[self.reply.len..self.start].copy_from_slice(&length);
        self.reply.len = end;
        Ok(())
    }
}

impl<O: Out> Sink for ReplySink<'_, O> {
    async fn write(&mut self, buffer: Buffer, len: usize) -> Result<Taken, End> {
        self.piece(&buffer[..len]).await.map_err(End::Socket)?;
        Ok(Taken { buffer, len })
    }
}

pub trait Threads: Send + Sync {
    fn thread(&self) -> impl Future<Output = Result<Thread, End>> + Send;
}

/// A cached handle reads again after a short read, and a read of zero bytes is
/// the end of the file. An uncached handle cannot continue from inside a piece,
/// because the next read would start at an offset direct I/O refuses, so a
/// short piece stops the reply; the size of the file on the host, asked for on
/// the same thread, shows whether that was the end.
#[derive(Debug)]
pub struct FileSource<'t, T> {
    threads: &'t T,
    first: Option<Thread>,
    file: Io,
    offset: Result<FileOffset, Errno>,
}

impl<'t, T: Threads> FileSource<'t, T> {
    #[must_use]
    pub fn new(threads: &'t T, first: Thread, file: Io, offset: FileOffset) -> Self {
        Self {
            threads,
            first: Some(first),
            file,
            offset: Ok(offset),
        }
    }

    /// Gives the first thread back to the pool if a read has not used it, so
    /// a later read waits for a thread from the pool.
    pub fn release_first_thread(&mut self) {
        drop(self.first.take());
    }
}

impl<T: Threads> Source for FileSource<'_, T> {
    async fn read(&mut self, buffer: Buffer, len: usize) -> Result<Filled, End> {
        let offset = self.offset.map_err(End::File)?;
        let mut thread = match self.first.take() {
            Some(first) => first,
            None => self.threads.thread().await?,
        };
        let file = self.file.clone();
        let (buffer, read) = thread
            .run(move || {
                let mut buffer = buffer;
                let read = file
                    .read(&mut buffer[..len], offset)
                    .and_then(|read| Ok((read, after_read(&file, offset, len, read)?)));
                (buffer, read)
            })
            .await
            .map_err(|_| End::File(Errno::IO))?;
        drop(thread);
        let (len, then) = read.map_err(End::File)?;
        self.offset = offset.advanced(len);
        Ok(Filled { buffer, len, then })
    }
}

pub fn after_read(file: &Io, offset: FileOffset, len: usize, read: usize) -> Result<Then, Errno> {
    if read == 0 {
        return Ok(Then::Exhausted);
    }
    if read == len || !file.transfer().is_direct() {
        return Ok(Then::More);
    }
    let size = u64::try_from(rustix::fs::fstat(file.fd())?.st_size).map_err(|_| Errno::IO)?;
    Ok(if offset.advanced(read).is_ok_and(|end| end.get() < size) {
        Then::Stop
    } else {
        Then::Exhausted
    })
}

/// A host write that takes less than its piece without an errno is followed by
/// another for the rest, on a cached handle. An uncached handle makes no
/// continuation from inside a piece, since it would start at an offset direct
/// I/O refuses. An errno after progress inside a piece returns that
/// progress, as a local write that fails partway does.
#[derive(Debug)]
pub struct FileSink<'t, T> {
    threads: &'t T,
    file: Io,
    flags: ReadWriteFlags,
    offset: Result<FileOffset, Errno>,
}

impl<'t, T: Threads> FileSink<'t, T> {
    #[must_use]
    pub fn new(threads: &'t T, file: Io, flags: ReadWriteFlags, offset: FileOffset) -> Self {
        Self {
            threads,
            file,
            flags,
            offset: Ok(offset),
        }
    }
}

impl<T: Threads> Sink for FileSink<'_, T> {
    async fn write(&mut self, buffer: Buffer, len: usize) -> Result<Taken, End> {
        let offset = self.offset.map_err(End::File)?;
        let mut thread = self.threads.thread().await?;
        let (file, flags) = (self.file.clone(), self.flags);
        let (buffer, written) = thread
            .run(move || {
                let written = write_piece(&file, &buffer[..len], offset, flags);
                (buffer, written)
            })
            .await
            .map_err(|_| End::File(Errno::IO))?;
        drop(thread);
        let written = written.map_err(End::File)?;
        self.offset = offset.advanced(written);
        Ok(Taken {
            buffer,
            len: written,
        })
    }
}

fn write_piece(
    file: &Io,
    piece: &[u8],
    offset: FileOffset,
    flags: ReadWriteFlags,
) -> Result<usize, Errno> {
    write_at(
        file.transfer().is_direct(),
        piece.len(),
        offset,
        |done, at| {
            let rest = &piece[done..];
            file.write(&[IoSlice::new(rest)], at, flags)
                .map(|count| (count, rest.len()))
        },
    )
}

/// A call that wrote less than it offered is followed by another for the rest
/// on a cached handle; an `uncached` handle makes no continuation. Each call
/// either makes progress or ends the write, and a call that writes nothing ends
/// it with the count so far. An error after progress returns that progress.
pub fn write_at<E: From<Errno>>(
    uncached: bool,
    len: usize,
    offset: FileOffset,
    mut call: impl FnMut(usize, FileOffset) -> Result<(usize, usize), E>,
) -> Result<usize, E> {
    let mut written = 0usize;
    while written < len {
        match offset
            .advanced(written)
            .map_err(E::from)
            .and_then(|at| call(written, at))
        {
            Ok((0, _)) => break,
            Ok((count, offered)) => {
                written += count;
                if count < offered && uncached {
                    break;
                }
            }
            Err(error) if written == 0 => return Err(error),
            Err(_) => break,
        }
    }
    Ok(written)
}

/// An append is the one host call the kernel leaves whole, which places it at
/// the end of the file whatever `offset` is. Any other write goes a piece
/// after the other, up to the first that is written short.
pub fn write_collected(
    file: &Io,
    pieces: &[Buffer],
    offset: FileOffset,
    flags: ReadWriteFlags,
) -> Result<usize, Errno> {
    if flags.contains(ReadWriteFlags::APPEND) {
        let slices: Vec<IoSlice<'_>> = pieces.iter().map(|piece| IoSlice::new(piece)).collect();
        return file.write(&slices, offset, flags);
    }
    let mut written = 0usize;
    for piece in pieces {
        match offset
            .advanced(written)
            .and_then(|at| write_piece(file, piece, at, flags))
        {
            Ok(count) => {
                written += count;
                if count < piece.len() {
                    break;
                }
            }
            Err(errno) if written == 0 => return Err(errno),
            Err(_) => break,
        }
    }
    Ok(written)
}

#[derive(Debug)]
pub struct SocketSource<'r, R> {
    reader: &'r mut R,
    stop: tokio::sync::watch::Receiver<bool>,
}

impl<'r, R: AsyncRead + Unpin + Send> SocketSource<'r, R> {
    #[must_use]
    pub fn new(reader: &'r mut R, stop: tokio::sync::watch::Receiver<bool>) -> Self {
        Self { reader, stop }
    }
}

impl<R: AsyncRead + Unpin + Send> Source for SocketSource<'_, R> {
    async fn read(&mut self, buffer: Buffer, len: usize) -> Result<Filled, End> {
        let mut buffer = buffer;
        tokio::select! {
            biased;
            _ = self.stop.wait_for(|stopped| *stopped) => Err(End::stopping()),
            read = self.reader.read_exact(&mut buffer[..len]) => match read {
                Ok(_) => Ok(Filled {
                    buffer,
                    len,
                    then: Then::More,
                }),
                Err(error) => Err(End::Socket(error)),
            },
        }
    }
}

pub fn written_or_errno(carried: &Carried) -> Result<u64, Errno> {
    match &carried.ending {
        Ending::Failed(End::File(errno)) if carried.moved == 0 => Err(*errno),
        _ => Ok(carried.moved),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::sync::{Semaphore, watch};
    use voidport_memory::Memory;
    use voidport_proto::frame::{Frame, Parsed};
    use voidport_proto::ops::file::ReadResponse;
    use voidport_proto::piece::ClosingBody;

    #[tokio::test]
    async fn the_work_of_a_future_runs_when_it_is_polled() {
        let ran = std::cell::Cell::new(false);
        let future = when_polled(|| ran.set(true));
        assert!(!ran.get(), "making the future does no work");
        future.await;
        assert!(ran.get());
    }

    struct Plain<W>(W);

    impl<W: AsyncWrite + Unpin + Send> Out for Plain<W> {
        async fn put_vectored(&mut self, parts: &mut [IoSlice<'_>]) -> io::Result<()> {
            write_all_vectored(&mut self.0, parts).await
        }

        async fn flush(&mut self) -> io::Result<()> {
            self.0.flush().await
        }
    }

    struct Recording {
        data: Vec<u8>,
        at: usize,
        reads: Arc<Mutex<Vec<usize>>>,
        fails_at: Option<usize>,
    }

    impl Recording {
        fn fill(&mut self, mut buffer: Buffer, len: usize) -> Result<Filled, End> {
            let mut reads = self.reads.lock().expect("reads");
            if self.fails_at == Some(reads.len()) {
                return Err(End::File(Errno::IO));
            }
            reads.push(len);
            let len = len.min(self.data.len() - self.at);
            buffer[..len].copy_from_slice(&self.data[self.at..self.at + len]);
            self.at += len;
            Ok(Filled {
                buffer,
                len,
                then: Then::More,
            })
        }
    }

    impl Source for Recording {
        fn read(
            &mut self,
            buffer: Buffer,
            len: usize,
        ) -> impl Future<Output = Result<Filled, End>> {
            when_polled(move || self.fill(buffer, len))
        }
    }

    struct Gated {
        permits: Arc<Semaphore>,
        taken: Arc<Mutex<Vec<u8>>>,
        pieces: Arc<Mutex<usize>>,
    }

    impl Sink for Gated {
        async fn write(&mut self, buffer: Buffer, len: usize) -> Result<Taken, End> {
            self.permits.acquire().await.expect("open").forget();
            self.taken
                .lock()
                .expect("taken")
                .extend_from_slice(&buffer[..len]);
            *self.pieces.lock().expect("pieces") += 1;
            Ok(Taken { buffer, len })
        }
    }

    #[derive(Default)]
    struct Counting(usize, usize);

    impl Stage for Counting {
        fn pass(&mut self, piece: &[u8]) {
            self.0 += 1;
            self.1 += piece.len();
        }
    }

    fn recording(len: usize, fails_at: Option<usize>) -> (Recording, Arc<Mutex<Vec<usize>>>) {
        let reads = Arc::new(Mutex::new(Vec::new()));
        (
            Recording {
                data: (0..=250u8).cycle().take(len).collect(),
                at: 0,
                reads: Arc::clone(&reads),
                fails_at,
            },
            reads,
        )
    }

    async fn settle() {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn the_source_is_read_only_as_the_sink_takes() {
        let (mut source, reads) = recording(10 * 64, None);
        let permits = Arc::new(Semaphore::new(0));
        let taken = Arc::new(Mutex::new(Vec::new()));
        let pieces = Arc::new(Mutex::new(0));
        let mut sink = Gated {
            permits: Arc::clone(&permits),
            taken: Arc::clone(&taken),
            pieces: Arc::clone(&pieces),
        };
        let buffer = Memory::host().buffer(64, 1).await;
        let carrying = tokio::spawn(async move {
            carry(
                &mut source,
                &mut [],
                &mut sink,
                (buffer, None),
                10 * 64,
                |_, rest| cut(64, rest, None),
            )
            .await
        });
        settle().await;
        assert_eq!(reads.lock().expect("reads").len(), 1, "one piece, waiting");
        for piece in 1..=10 {
            permits.add_permits(1);
            settle().await;
            let read = reads.lock().expect("reads").len();
            let written = *pieces.lock().expect("pieces");
            assert_eq!(written, piece, "the sink took one more piece");
            assert!(read <= written + 1, "at most one piece is held");
        }
        let carried = carrying.await.expect("joined");
        assert_eq!(carried.moved, 640);
        assert!(matches!(carried.ending, Ending::Delivered));
        assert_eq!(taken.lock().expect("taken").len(), 640);
    }

    #[tokio::test]
    async fn a_stage_is_inserted_and_removed_without_changing_the_ends() {
        let mut arrived = Vec::new();
        for with_stage in [false, true] {
            let (mut source, _reads) = recording(1000, None);
            let permits = Arc::new(Semaphore::new(usize::MAX >> 4));
            let taken = Arc::new(Mutex::new(Vec::new()));
            let mut sink = Gated {
                permits,
                taken: Arc::clone(&taken),
                pieces: Arc::default(),
            };
            let mut counting = Counting::default();
            let buffer = Memory::host().buffer(64, 1).await;
            let mut stages: Vec<&mut dyn Stage> = Vec::new();
            if with_stage {
                stages.push(&mut counting);
            }
            let carried = carry(
                &mut source,
                &mut stages,
                &mut sink,
                (buffer, None),
                1000,
                |_, rest| cut(64, rest, None),
            )
            .await;
            assert_eq!(carried.moved, 1000);
            if with_stage {
                assert_eq!((counting.0, counting.1), (16, 1000));
            }
            arrived.push(taken.lock().expect("taken").clone());
        }
        assert_eq!(arrived[0], arrived[1], "the same bytes arrive either way");
    }

    #[tokio::test]
    async fn a_source_that_fails_after_a_piece_closes_the_reply_with_its_errno() {
        let (mut source, _reads) = recording(1000, Some(1));
        let mut out = Plain(Vec::new());
        let mut reply = ReplySink::new::<ReadResponse>(&mut out, 5).expect("a head");
        let buffer = Memory::host().buffer(64, 1).await;
        let carried = carry(
            &mut source,
            &mut [],
            &mut reply,
            (buffer, None),
            1000,
            |_, rest| cut(64, rest, None),
        )
        .await;
        assert_eq!(carried.moved, 64);
        reply.finish(carried.ending).await.expect("written");
        let bytes = out.0;
        let Ok(Parsed::Frame(head)) = Frame::parse_prefix(&bytes, &LIMITS) else {
            panic!("a reply head");
        };
        assert_eq!(head.status(), Ok(0));
        let rest = &bytes[head.len()..];
        assert_eq!(
            piece::read_length(rest[..4].try_into().expect("a length")),
            64
        );
        let rest = &rest[4 + 64..];
        assert_eq!(
            piece::read_length(rest[..4].try_into().expect("a length")),
            0
        );
        let closing = ClosingBody::parse(rest[4..12].try_into().expect("a closing"))
            .expect("a legal closing piece");
        assert_eq!(closing.status, -Errno::IO.raw_os_error());
        assert!(!closing.exhausted);
    }

    #[tokio::test]
    async fn a_source_that_fails_first_answers_with_the_errno_alone() {
        let (mut source, _reads) = recording(1000, Some(0));
        let mut out = Plain(Vec::new());
        let mut reply = ReplySink::new::<ReadResponse>(&mut out, 5).expect("a head");
        let buffer = Memory::host().buffer(64, 1).await;
        let carried = carry(
            &mut source,
            &mut [],
            &mut reply,
            (buffer, None),
            1000,
            |_, rest| cut(64, rest, None),
        )
        .await;
        reply.finish(carried.ending).await.expect("written");
        let frame = Frame::parse(&out.0, &LIMITS).expect("one error reply and nothing after");
        assert_eq!(frame.status(), Ok(-Errno::IO.raw_os_error()));
    }

    /// Fails the write of the second piece.
    struct Failing(usize);

    impl Sink for Failing {
        fn write(
            &mut self,
            buffer: Buffer,
            len: usize,
        ) -> impl Future<Output = Result<Taken, End>> {
            when_polled(move || {
                self.0 += 1;
                if self.0 == 2 {
                    Err(End::File(Errno::NOSPC))
                } else {
                    Ok(Taken { buffer, len })
                }
            })
        }
    }

    /// With a spare buffer, the next piece is read while the sink writes the
    /// piece before, and at most one piece is read ahead.
    #[tokio::test]
    async fn a_spare_buffer_reads_one_piece_ahead_of_the_sink() {
        let (mut source, reads) = recording(10 * 64 + 7, None);
        let expected = source.data.clone();
        let permits = Arc::new(Semaphore::new(0));
        let taken = Arc::new(Mutex::new(Vec::new()));
        let pieces = Arc::new(Mutex::new(0));
        let mut sink = Gated {
            permits: Arc::clone(&permits),
            taken: Arc::clone(&taken),
            pieces: Arc::clone(&pieces),
        };
        let memory = Memory::host();
        let buffers = (memory.buffer(64, 1).await, memory.spare(64, 1));
        assert!(buffers.1.is_some(), "the host has the memory of the spare");
        let carrying = tokio::spawn(async move {
            let mut counting = Counting::default();
            let carried = carry(
                &mut source,
                &mut [&mut counting],
                &mut sink,
                buffers,
                10 * 64 + 7,
                |_, rest| cut(64, rest, None),
            )
            .await;
            (carried, counting.1)
        });
        settle().await;
        assert_eq!(
            reads.lock().expect("reads").len(),
            2,
            "the next piece is read while the sink waits"
        );
        for piece in 1..=11 {
            permits.add_permits(1);
            settle().await;
            let read = reads.lock().expect("reads").len();
            let written = *pieces.lock().expect("pieces");
            assert_eq!(written, piece, "the sink took one more piece");
            assert!(read <= written + 2, "at most two pieces are held");
        }
        let (carried, passed) = carrying.await.expect("joined");
        assert_eq!(carried.moved, 647);
        assert_eq!(passed, 647, "every piece passed the stages once");
        assert!(matches!(carried.ending, Ending::Delivered));
        assert!(carried.buffer.is_some(), "the buffer comes back");
        assert_eq!(*taken.lock().expect("taken"), expected, "in order");
    }

    /// The piece read ahead while the write of a piece fails is not written,
    /// but the stages count it, so the caller drains only the bytes that were
    /// not read.
    #[tokio::test]
    async fn a_sink_that_fails_while_a_piece_is_read_ahead_counts_only_the_written_ones() {
        let (mut source, reads) = recording(400, None);
        let memory = Memory::host();
        let buffers = (memory.buffer(64, 1).await, memory.spare(64, 1));
        let mut counting = Counting::default();
        let carried = carry(
            &mut source,
            &mut [&mut counting],
            &mut Failing(0),
            buffers,
            400,
            |_, rest| cut(64, rest, None),
        )
        .await;
        assert_eq!(carried.moved, 64);
        assert!(matches!(
            carried.ending,
            Ending::Failed(End::File(Errno::NOSPC))
        ));
        assert_eq!(reads.lock().expect("reads").len(), 3);
        assert_eq!(counting.1, 3 * 64, "the stages saw every piece read");
        assert!(
            carried.buffer.is_some(),
            "the buffer of the piece read ahead comes back for the drain"
        );
    }

    /// A source that fails while the sink writes ends the carry after the piece
    /// being written, as without a spare buffer.
    #[tokio::test]
    async fn a_source_that_fails_while_a_piece_is_written_ends_after_that_piece() {
        let (mut source, reads) = recording(400, Some(1));
        let memory = Memory::host();
        let buffers = (memory.buffer(64, 1).await, memory.spare(64, 1));
        let mut sink = Gated {
            permits: Arc::new(Semaphore::new(usize::MAX >> 4)),
            taken: Arc::default(),
            pieces: Arc::default(),
        };
        let carried = carry(&mut source, &mut [], &mut sink, buffers, 400, |_, rest| {
            cut(64, rest, None)
        })
        .await;
        assert_eq!(carried.moved, 64, "the piece read before was written");
        assert!(matches!(
            carried.ending,
            Ending::Failed(End::File(Errno::IO))
        ));
        assert_eq!(
            *reads.lock().expect("reads"),
            [64],
            "the second read failed"
        );
    }

    /// Fills the first piece and fails every later read at the socket end.
    struct LostAfterFirst(bool);

    impl Source for LostAfterFirst {
        fn read(
            &mut self,
            buffer: Buffer,
            len: usize,
        ) -> impl Future<Output = Result<Filled, End>> {
            when_polled(move || {
                if std::mem::replace(&mut self.0, true) {
                    Err(End::Socket(io::ErrorKind::ConnectionReset.into()))
                } else {
                    Ok(Filled {
                        buffer,
                        len,
                        then: Then::More,
                    })
                }
            })
        }
    }

    /// Takes half of every piece.
    struct Halving;

    impl Sink for Halving {
        fn write(
            &mut self,
            buffer: Buffer,
            len: usize,
        ) -> impl Future<Output = Result<Taken, End>> {
            when_polled(move || {
                Ok(Taken {
                    buffer,
                    len: len / 2,
                })
            })
        }
    }

    /// A socket that fails while a piece is read ahead ends the connection
    /// also where the sink refused or shortened the piece before, so the
    /// caller does not drain the socket.
    #[tokio::test]
    async fn a_socket_that_fails_while_the_sink_stops_ends_the_connection() {
        let memory = Memory::host();
        let pieces = |_, rest| cut(64, rest, None);
        let buffers = (memory.buffer(64, 1).await, memory.spare(64, 1));
        // `Failing(1)` fails the first write.
        let refused = carry(
            &mut LostAfterFirst(false),
            &mut [],
            &mut Failing(1),
            buffers,
            400,
            pieces,
        )
        .await;
        assert_eq!(refused.moved, 0);
        assert!(matches!(refused.ending, Ending::Failed(End::Socket(_))));
        let buffers = (memory.buffer(64, 1).await, memory.spare(64, 1));
        let short = carry(
            &mut LostAfterFirst(false),
            &mut [],
            &mut Halving,
            buffers,
            400,
            pieces,
        )
        .await;
        assert_eq!(short.moved, 32, "the half the sink took counts");
        assert!(matches!(short.ending, Ending::Failed(End::Socket(_))));
    }

    /// The last piece is written without a read ahead, so the spare buffer
    /// comes back for the drain when the sink fails on it.
    #[tokio::test]
    async fn a_sink_that_fails_on_the_last_piece_gives_back_the_spare_buffer() {
        let (mut source, _reads) = recording(64, None);
        let memory = Memory::host();
        let buffers = (memory.buffer(64, 1).await, memory.spare(64, 1));
        assert!(buffers.1.is_some(), "the host has the memory of the spare");
        // `Failing(1)` fails the first write.
        let carried = carry(
            &mut source,
            &mut [],
            &mut Failing(1),
            buffers,
            64,
            |_, rest| cut(64, rest, None),
        )
        .await;
        assert_eq!(carried.moved, 0);
        assert!(matches!(
            carried.ending,
            Ending::Failed(End::File(Errno::NOSPC))
        ));
        assert!(carried.buffer.is_some(), "the spare buffer comes back");
    }

    /// A carry that ends before a first piece gives the buffer back before
    /// the carry waits for the sink.
    #[tokio::test]
    async fn a_carry_that_ends_before_a_first_piece_releases_the_buffer_before_the_sink() {
        let (mut source, reads) = recording(0, None);
        let buffer = Memory::host().buffer(64, 1).await;
        let mut pieces = |_, rest| cut(64, rest, None);
        let mut first = first_piece(&mut source, &mut [], buffer, 64, &mut pieces).await;
        assert!(first.is_end(), "the source was empty");
        first.release_end_buffer();
        let carried = carry_from(&mut source, &mut [], &mut Failing(0), first, None, pieces).await;
        assert!(matches!(carried.ending, Ending::Exhausted));
        assert!(
            carried.buffer.is_none(),
            "the buffer went back before the sink"
        );
        assert_eq!(*reads.lock().expect("reads"), [64]);
    }

    #[tokio::test]
    async fn a_file_that_fails_on_the_second_piece_answers_the_first_pieces_count() {
        let (mut source, _reads) = recording(200, None);
        let buffer = Memory::host().buffer(64, 1).await;
        let carried = carry(
            &mut source,
            &mut [],
            &mut Failing(0),
            (buffer, None),
            200,
            |_, rest| cut(64, rest, None),
        )
        .await;
        assert_eq!(carried.moved, 64);
        assert!(matches!(
            carried.ending,
            Ending::Failed(End::File(Errno::NOSPC))
        ));
        assert_eq!(written_or_errno(&carried), Ok(64));
    }

    fn at(offset: u64) -> FileOffset {
        FileOffset::try_from(offset).expect("a file offset")
    }

    #[test]
    fn a_write_goes_on_after_a_short_call_only_on_a_cached_handle() {
        let short = |done: usize, at: FileOffset| -> Result<(usize, usize), Errno> {
            assert_eq!(
                at.get(),
                100 + done as u64,
                "a call starts where the last stopped"
            );
            Ok(((10 - done).min(4), 10 - done))
        };
        assert_eq!(write_at(false, 10, at(100), short), Ok(10));
        assert_eq!(write_at(true, 10, at(100), short), Ok(4));
        assert_eq!(
            write_at(false, 10, at(0), |_, _| Ok::<_, Errno>((0, 10))),
            Ok(0)
        );
        let last = libc::off_t::MAX.unsigned_abs();
        assert_eq!(
            write_at(false, 10, at(last - 3), |_, _| Ok::<_, Errno>((4, 10))),
            Ok(4),
            "no call starts past the last file offset"
        );
        let mut calls = 0;
        let failing = |_: usize, _: FileOffset| {
            calls += 1;
            if calls == 1 {
                Ok((4, 4))
            } else {
                Err(Errno::NOSPC)
            }
        };
        assert_eq!(write_at(true, 10, at(0), failing), Ok(4));
        assert_eq!(
            write_at(false, 10, at(0), |_, _| Err::<(usize, usize), _>(
                Errno::NOSPC
            )),
            Err(Errno::NOSPC)
        );
    }

    #[test]
    fn uncached_pieces_are_cut_at_the_alignment() {
        assert_eq!(cut(4096, 10_000, None), 4096);
        assert_eq!(cut(4096, 1000, None), 1000);
        assert_eq!(cut(4096, 1000, Some(512)), 512, "the aligned part first");
        assert_eq!(cut(4096, 488, Some(512)), 488, "then the tail alone");
        assert_eq!(cut(4096, 1024, Some(512)), 1024);
    }

    #[tokio::test]
    async fn a_stop_ends_a_socket_source() {
        let (stop, stopped) = watch::channel(false);
        let (mut near, _far) = tokio::io::duplex(64);
        let mut source = SocketSource::new(&mut near, stopped);
        let buffer = Memory::host().buffer(8, 1).await;
        let reading = source.read(buffer, 8);
        let mut reading = std::pin::pin!(reading);
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(
                reading.as_mut().poll(cx).is_pending()
            ))
            .await
        );
        stop.send(true).expect("a receiver");
        assert!(matches!(reading.await, Err(End::Socket(_))));
    }
}
