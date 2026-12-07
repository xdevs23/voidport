// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use voidport_session::ahead::{Positioned, Read as StreamRead};

use super::streams::Returned;
use super::Streams;
use crate::aops::Read;
use crate::connection::ahead::{AheadStream, StreamHandoff, Taken};
use crate::connection::{Filled, ReadEnd, ReadRange};
use crate::node::{session_and_id, streams};
use crate::ops::Through;
use crate::session::Session;
use crate::wire::Caller;

pub(crate) struct Reader<'a> {
    session: &'a Session,
    streams: &'a Streams,
    through: Through,
}

impl Reader<'static> {
    /// # Safety
    ///
    /// `inode` is a live, initialised inode of this filesystem.
    pub(crate) unsafe fn new(inode: *mut bindings::inode, caller: Caller, handle: u64) -> Self {
        // SAFETY: the caller upholds the contract of these functions.
        let ((session, node_id), streams) = unsafe { (session_and_id(inode), streams(inode)) };
        Self {
            session,
            streams,
            through: Through {
                caller,
                node_id,
                handle,
            },
        }
    }
}

impl Reader<'_> {
    /// Reads into `range` from `offset`, from the stream of the handle when
    /// the stream is at that position. A read that the stream closes on
    /// before any byte arrives, and one whose stream was lost first, go out
    /// as requests of their own.
    pub(crate) fn read(&self, offset: u64, range: ReadRange) -> Result<Read> {
        match self
            .streams
            .plan_read(self.through.handle, offset, range.remaining())
        {
            StreamRead::Plain { ended } => {
                drop(ended);
                self.read_plain(offset, range)
            }
            StreamRead::Start => self.start(offset, range),
            StreamRead::Take(stream) => self.take(offset, range, stream),
        }
    }

    fn read_plain(&self, offset: u64, range: ReadRange) -> Result<Read> {
        self.session.read_into(self.through, offset, range)
    }

    /// A stream that cannot be allocated leaves the read plain.
    fn start(&self, offset: u64, range: ReadRange) -> Result<Read> {
        let mut returning = self.returning();
        let next = offset.checked_add(range.remaining());
        let Ok(handoff) = StreamHandoff::new() else {
            return self.read_plain(offset, range);
        };
        let (read, stream) = self
            .session
            .read_ahead(self.through, offset, range, handoff)?;
        returning.returned = Returned::Stream(
            stream
                .zip(next)
                .map(|(stream, next)| Positioned { next, stream }),
        );
        Ok(read)
    }

    /// A signal before the thread of the connection fills the range leaves
    /// the stream as it was, and one while it fills the range ends the
    /// stream. A stream whose connection the pool reclaimed before the read
    /// leaves the read plain.
    fn take(&self, offset: u64, range: ReadRange, stream: AheadStream) -> Result<Read> {
        let mut returning = self.returning();
        let next = offset.checked_add(range.remaining());
        match stream.take(range) {
            Taken::Full { range, stream } => {
                returning.returned = Returned::Stream(
                    stream
                        .zip(next)
                        .map(|(stream, next)| Positioned { next, stream }),
                );
                Ok(Read {
                    filled: range.filled(),
                    exhausted: false,
                })
            }
            Taken::Reclaimed(range) => self.read_plain(offset, range),
            Taken::Ended { range, end } => match Filled::Ended(end).of_read(range.filled()) {
                ReadEnd::EndOfFile => Ok(Read {
                    filled: range.filled(),
                    exhausted: true,
                }),
                // The bytes of a stream lost before its closing piece count
                // for nothing, as for a read lost on its own.
                ReadEnd::Lost => self.read_plain(offset, range.taken_back()),
                _ if range.filled() == 0 => self.read_plain(offset, range),
                _ => Ok(Read {
                    filled: range.filled(),
                    exhausted: false,
                }),
            },
            Taken::Withdrawn(stream) => {
                returning.returned = Returned::Stream(Some(Positioned {
                    next: offset,
                    stream,
                }));
                Err(ERESTARTSYS)
            }
            Taken::Left(error) => {
                returning.returned = Returned::Ended;
                Err(error)
            }
        }
    }

    fn returning(&self) -> Returning<'_> {
        Returning {
            streams: self.streams,
            handle: self.through.handle,
            returned: Returned::Stream(None),
        }
    }
}

/// Returns the stream to the record of its handle once the read that started
/// it or read from it is done, also when that read fails.
struct Returning<'a> {
    streams: &'a Streams,
    handle: u64,
    returned: Returned,
}

impl Drop for Returning<'_> {
    fn drop(&mut self) {
        let returned = core::mem::replace(&mut self.returned, Returned::Stream(None));
        self.streams.return_stream(self.handle, returned);
    }
}
