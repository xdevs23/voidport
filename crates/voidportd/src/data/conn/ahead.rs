//! A read that asks for read-ahead goes on past its size with the bytes that
//! follow, to the end of the file. Each piece past the size is read only once
//! the kernel reports room in the send buffer of the socket, into a buffer made
//! for that piece alone, which goes back right after the piece is written. So
//! while a client does not read, every buffer of the stream is back with the
//! allocator.

use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};

use rustix::event::{PollFd, PollFlags, Timespec};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncWrite, Interest};
use tokio::net::{tcp, unix};
use voidport_proto::ops::file::read_flags;

use super::{Connection, Replies};
use crate::data::handle::FileHandle;
use crate::data::wire::{self, End, Ending, Sink, Source};
use crate::host::Transfer;

/// The writing half of a connection.
pub trait Socket: AsyncWrite + Unpin + Send + 'static {
    fn socket(&self) -> BorrowedFd<'_>;
}

impl Socket for tcp::OwnedWriteHalf {
    fn socket(&self) -> BorrowedFd<'_> {
        self.as_ref().as_fd()
    }
}

impl Socket for unix::OwnedWriteHalf {
    fn socket(&self) -> BorrowedFd<'_> {
        self.as_ref().as_fd()
    }
}

impl Socket for voidport_vsock::WriteHalf {
    fn socket(&self) -> BorrowedFd<'_> {
        self.as_fd()
    }
}

/// A descriptor of the socket registered for writability alone. tokio reports a
/// socket writable until a write would block, so `poll(2)` asks the kernel
/// whether the send buffer has room at that moment.
#[derive(Debug)]
pub struct Room(AsyncFd<OwnedFd>);

impl Room {
    pub(super) fn of(socket: BorrowedFd<'_>) -> io::Result<Self> {
        AsyncFd::with_interest(socket.try_clone_to_owned()?, Interest::WRITABLE).map(Self)
    }

    async fn ready(&self) -> io::Result<()> {
        let now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        loop {
            let mut ready = self.0.writable().await?;
            let mut socket = [PollFd::new(self.0.get_ref(), PollFlags::OUT)];
            let _ready = rustix::event::poll(&mut socket, Some(&now))?;
            if socket[0].revents().contains(PollFlags::OUT) {
                return Ok(());
            }
            ready.clear_ready();
        }
    }
}

/// Under host direct I/O a piece cannot start at an offset that direct I/O
/// rejects, so a read goes on only from an aligned end.
pub(super) fn asked(flags: u32, offset: u64, size: u64, transfer: Transfer) -> bool {
    flags & read_flags::AHEAD != 0
        && offset
            .checked_add(size)
            .is_some_and(|end| transfer.continues_at(end))
}

/// A read of `handle` that goes on past its size.
pub(super) struct ReadAhead<'a, P> {
    pub(super) connection: &'a Connection<P>,
    pub(super) request_id: u64,
    pub(super) handle: &'a FileHandle,
    pub(super) transfer: Transfer,
    pub(super) room: Room,
}

impl<P: Replies> ReadAhead<'_, P> {
    /// Sends pieces until the file ends, the source stops, memory comes
    /// under pressure, or [`Connection::reads_ahead`] turns `false`. A buffer
    /// that the host cannot allocate ends the reply as well, because the bytes
    /// past the size are optional.
    pub(super) async fn read<S: Source, K: Sink>(self, source: &mut S, sink: &mut K) -> Ending {
        let Self {
            connection,
            request_id,
            handle,
            transfer,
            room,
        } = self;
        let piece = transfer.piece_len();
        let Ok(want) = u64::try_from(piece) else {
            return Ending::Stopped;
        };
        let mut stopped = connection.stopped();
        let memory = connection.plane.memory();
        // Made once for the whole stream, so a pressure raised while a piece is
        // written still ends the stream before the next one.
        let mut pressure = std::pin::pin!(memory.pressure());
        loop {
            if !connection.reads_ahead(request_id, handle) {
                return Ending::Stopped;
            }
            tokio::select! {
                biased;
                _ = stopped.wait_for(|stopped| *stopped) => return Ending::Failed(End::stopping()),
                () = &mut pressure => return Ending::Stopped,
                () = connection.stops_reading_ahead(request_id, handle) => continue,
                ready = room.ready() => {
                    if ready.is_err() {
                        return Ending::Stopped;
                    }
                }
            }
            if !connection.reads_ahead(request_id, handle) {
                return Ending::Stopped;
            }
            let Some(buffer) = memory.spare(piece, transfer.memory_alignment()) else {
                return Ending::Stopped;
            };
            let carried = wire::carry(source, &mut [], sink, (buffer, None), want, |_, rest| {
                wire::cut(piece, rest, transfer.offset_alignment())
            })
            .await;
            match carried.ending {
                Ending::Delivered => {}
                ending => return ending,
            }
        }
    }
}
