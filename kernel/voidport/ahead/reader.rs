// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use voidport_session::ahead::{Positioned, Read as StreamRead};
use voidport_transport::wire::Caller;

use super::streams::Returned;
use super::Streams;
use crate::aops::Read;
use crate::connection::ahead::{AheadStream, StreamHandoff, Taken};
use crate::connection::{Filled, Left, ReadEnd, ReadRange};
use crate::node::VoidportInode;
use crate::ops::Through;
use crate::session::{ExchangeError, Session};

pub(crate) struct Reader<'a> {
    session: &'a Session,
    streams: &'a Streams,
    through: Through,
    fatal_only: bool,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(inode: VoidportInode<'a>, caller: Caller, handle: u64) -> Self {
        Self::with_mode(inode, caller, handle, false)
    }

    pub(crate) fn new_killable(inode: VoidportInode<'a>, caller: Caller, handle: u64) -> Self {
        Self::with_mode(inode, caller, handle, true)
    }

    fn with_mode(
        inode: VoidportInode<'a>,
        caller: Caller,
        handle: u64,
        fatal_only: bool,
    ) -> Self {
        Self {
            session: inode.session(),
            streams: inode.streams(),
            through: Through {
                caller,
                node_id: inode.id(),
                handle,
            },
            fatal_only,
        }
    }

    pub(crate) fn read(
        &self,
        offset: u64,
        range: ReadRange,
    ) -> core::result::Result<Read, ExchangeError> {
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

    fn read_plain(
        &self,
        offset: u64,
        range: ReadRange,
    ) -> core::result::Result<Read, ExchangeError> {
        self.session
            .read_into(self.through, offset, range, self.fatal_only)
    }

    fn start(&self, offset: u64, range: ReadRange) -> core::result::Result<Read, ExchangeError> {
        let mut returning = self.returning();
        let next = offset.checked_add(range.remaining());
        let Ok(handoff) = StreamHandoff::new() else {
            return self.read_plain(offset, range);
        };
        let (read, stream) =
            self.session
                .read_ahead(self.through, offset, range, handoff, self.fatal_only)?;
        returning.returned = Returned::Stream(
            stream
                .zip(next)
                .map(|(stream, next)| Positioned { next, stream }),
        );
        Ok(read)
    }

    fn take(
        &self,
        offset: u64,
        range: ReadRange,
        stream: AheadStream,
    ) -> core::result::Result<Read, ExchangeError> {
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
                Err(ExchangeError::Failed(ERESTARTSYS))
            }
            Taken::Left(Left::Interrupted(error)) => {
                returning.returned = Returned::Ended;
                Err(ExchangeError::Failed(error))
            }
            Taken::Left(Left::Handed) => {
                returning.returned = Returned::Ended;
                Err(ExchangeError::Handed)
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
