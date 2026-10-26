//! Read-ahead on one handle. A read request that starts where the last read of
//! the handle ended asks the server for the bytes that follow it, and those
//! bytes wait on the connection of that request, which is the stream of the
//! handle. A later read at the position of the stream gets its bytes from there
//! and sends no request. One read at a time reads from the stream, and every
//! other read of the handle is sent as a request of its own meanwhile.
//!
//! The first read after an open, a read elsewhere, and the first read after an
//! event that ends the stream are sent as requests of their own. A stream that
//! a read starts or reads from while an event ends it is ended once that read
//! is done with it.
//!
//! The adapter ends the stream when this core returns it.

/// The position of a handle and its stream.
#[derive(Debug)]
pub struct Reads<S> {
    /// Where the last read of the handle ended.
    end: Option<u64>,
    stream: StreamState<S>,
}

/// A stream together with the offset of its next byte.
#[derive(Debug, PartialEq, Eq)]
pub struct Positioned<S> {
    pub next: u64,
    pub stream: S,
}

#[derive(Debug)]
enum StreamState<S> {
    None,
    /// The request that asked for read-ahead waits for its reply. An event
    /// that ends the stream meanwhile clears `kept`.
    Starting {
        kept: bool,
    },
    Open(Positioned<S>),
    /// A read gets its bytes from the stream.
    Taking {
        kept: bool,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Read<S> {
    /// Sent as a request of its own, once `ended` is ended.
    Plain { ended: Option<S> },
    /// Sent as a request of its own that asks for read-ahead.
    Start,
    /// Read from the stream, which comes back through [`Reads::back`].
    Take(S),
}

impl<S> Default for Reads<S> {
    fn default() -> Self {
        Self {
            end: None,
            stream: StreamState::None,
        }
    }
}

impl<S> Reads<S> {
    /// A read of `len` bytes at `offset`.
    pub fn read(&mut self, offset: u64, len: u64) -> Read<S> {
        let sequential = self.end == Some(offset);
        self.end = offset.checked_add(len);
        match core::mem::replace(&mut self.stream, StreamState::None) {
            StreamState::Open(open) if open.next == offset => {
                self.stream = StreamState::Taking { kept: true };
                Read::Take(open.stream)
            }
            StreamState::Open(open) => Read::Plain {
                ended: Some(open.stream),
            },
            busy @ (StreamState::Starting { .. } | StreamState::Taking { .. }) => {
                self.stream = busy;
                Read::Plain { ended: None }
            }
            StreamState::None if sequential => {
                self.stream = StreamState::Starting { kept: true };
                Read::Start
            }
            StreamState::None => Read::Plain { ended: None },
        }
    }

    /// The read that started the stream or read from it is done. `open` is
    /// the stream, or `None` once it closed or was lost. Returns the stream to
    /// end, when an event ended it meanwhile.
    pub fn back(&mut self, open: Option<Positioned<S>>) -> Option<S> {
        let kept = match self.stream {
            StreamState::Starting { kept } | StreamState::Taking { kept } => kept,
            StreamState::None | StreamState::Open(_) => return open.map(|open| open.stream),
        };
        self.stream = StreamState::None;
        match open {
            Some(open) if kept => {
                self.stream = StreamState::Open(open);
                None
            }
            open => open.map(|open| open.stream),
        }
    }

    /// A recall, a lapse of the window, a change of the size and a release end
    /// the stream. Returns an open stream to end. A stream that a read starts
    /// or reads from is ended once that read gives it back.
    pub fn end(&mut self) -> Option<S> {
        self.end = None;
        match core::mem::replace(&mut self.stream, StreamState::None) {
            StreamState::Open(open) => Some(open.stream),
            StreamState::Starting { .. } => {
                self.stream = StreamState::Starting { kept: false };
                None
            }
            StreamState::Taking { .. } => {
                self.stream = StreamState::Taking { kept: false };
                None
            }
            StreamState::None => None,
        }
    }

    /// A write of `len` bytes at `offset` through this client ends the stream
    /// when it reaches the bytes from the position of the stream on. A stream
    /// that a read starts or reads from has no known position, so the write
    /// ends it.
    pub fn write(&mut self, offset: u64, len: u64) -> Option<S> {
        match &self.stream {
            StreamState::Open(open) if offset.saturating_add(len) <= open.next => None,
            _ => self.end(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stream that the tests tell apart by its number.
    type Reads = super::Reads<u32>;

    fn at(next: u64, stream: u32) -> Positioned<u32> {
        Positioned { next, stream }
    }

    fn started(reads: &mut Reads, offset: u64, len: u64, stream: u32) {
        assert_eq!(reads.read(offset, len), Read::Start);
        assert_eq!(reads.back(Some(at(offset + len, stream))), None);
    }

    #[test]
    fn the_first_read_is_plain_and_a_sequential_one_starts_a_stream() {
        let mut reads = Reads::default();
        assert_eq!(reads.read(0, 10), Read::Plain { ended: None });
        assert_eq!(reads.read(10, 10), Read::Start);
        assert_eq!(reads.back(Some(at(20, 1))), None);
        assert_eq!(reads.read(20, 10), Read::Take(1));
        assert_eq!(reads.back(Some(at(30, 1))), None);
        assert_eq!(reads.read(30, 5), Read::Take(1));
    }

    #[test]
    fn a_read_elsewhere_ends_the_stream_and_is_plain() {
        let mut reads = Reads::default();
        assert_eq!(reads.read(0, 10), Read::Plain { ended: None });
        started(&mut reads, 10, 10, 1);
        assert_eq!(reads.read(100, 10), Read::Plain { ended: Some(1) });
        assert_eq!(reads.read(110, 10), Read::Start, "sequential again");
    }

    #[test]
    fn a_read_while_another_reads_from_the_stream_is_plain() {
        let mut reads = Reads::default();
        assert_eq!(reads.read(0, 10), Read::Plain { ended: None });
        started(&mut reads, 10, 10, 1);
        assert_eq!(reads.read(20, 10), Read::Take(1));
        assert_eq!(reads.read(30, 10), Read::Plain { ended: None });
        assert_eq!(reads.back(Some(at(30, 1))), None);
        assert_eq!(
            reads.read(40, 10),
            Read::Plain { ended: Some(1) },
            "the stream is behind the reads"
        );
    }

    #[test]
    fn a_read_while_the_stream_starts_is_plain() {
        let mut reads = Reads::default();
        assert_eq!(reads.read(0, 10), Read::Plain { ended: None });
        assert_eq!(reads.read(10, 10), Read::Start);
        assert_eq!(reads.read(20, 10), Read::Plain { ended: None });
    }

    #[test]
    fn a_stream_that_closed_or_was_lost_is_gone() {
        let mut reads = Reads::default();
        assert_eq!(reads.read(0, 10), Read::Plain { ended: None });
        started(&mut reads, 10, 10, 1);
        assert_eq!(reads.read(20, 10), Read::Take(1));
        assert_eq!(reads.back(None), None);
        assert_eq!(reads.read(30, 10), Read::Start);
        assert_eq!(reads.back(None), None);
        assert_eq!(reads.read(40, 10), Read::Start);
    }

    #[test]
    fn an_event_ends_an_open_stream_and_the_next_read_is_plain() {
        let mut reads = Reads::default();
        assert_eq!(reads.read(0, 10), Read::Plain { ended: None });
        started(&mut reads, 10, 10, 1);
        assert_eq!(reads.end(), Some(1));
        assert_eq!(reads.read(20, 10), Read::Plain { ended: None });
        assert_eq!(reads.read(30, 10), Read::Start);
        assert_eq!(reads.end(), None, "nothing is open to end");
    }

    #[test]
    fn an_event_while_a_read_starts_or_reads_ends_the_stream_it_gives_back() {
        let mut reads = Reads::default();
        assert_eq!(reads.read(0, 10), Read::Plain { ended: None });
        assert_eq!(reads.read(10, 10), Read::Start);
        assert_eq!(reads.end(), None);
        assert_eq!(reads.back(Some(at(20, 1))), Some(1));
        assert_eq!(reads.read(20, 10), Read::Plain { ended: None });

        started(&mut reads, 30, 10, 2);
        assert_eq!(reads.read(40, 10), Read::Take(2));
        assert_eq!(reads.end(), None);
        assert_eq!(reads.back(Some(at(50, 2))), Some(2));
        assert_eq!(reads.read(50, 10), Read::Plain { ended: None });
    }

    #[test]
    fn a_write_before_the_position_of_the_stream_leaves_it_open() {
        let mut reads = Reads::default();
        assert_eq!(reads.read(0, 10), Read::Plain { ended: None });
        started(&mut reads, 10, 10, 1);
        assert_eq!(reads.write(10, 10), None);
        assert_eq!(reads.read(20, 10), Read::Take(1));
    }

    #[test]
    fn a_write_that_reaches_the_position_of_the_stream_ends_it() {
        let mut reads = Reads::default();
        assert_eq!(reads.read(0, 10), Read::Plain { ended: None });
        started(&mut reads, 10, 10, 1);
        assert_eq!(reads.write(15, 6), Some(1));
        assert_eq!(reads.read(20, 10), Read::Plain { ended: None });
    }

    #[test]
    fn a_write_while_a_read_starts_the_stream_ends_it() {
        let mut reads = Reads::default();
        assert_eq!(reads.read(0, 10), Read::Plain { ended: None });
        assert_eq!(reads.read(10, 10), Read::Start);
        assert_eq!(reads.write(0, 1), None);
        assert_eq!(reads.back(Some(at(20, 1))), Some(1));
    }
}
