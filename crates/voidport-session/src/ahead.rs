#[derive(Debug)]
pub struct Reads<S> {
    end: Option<u64>,
    stream: StreamState<S>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Positioned<S> {
    pub next: u64,
    pub stream: S,
}

#[derive(Debug)]
enum StreamState<S> {
    None,
    Starting { kept: bool },
    Open(Positioned<S>),
    Taking { kept: bool },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Read<S> {
    Plain { ended: Option<S> },
    Start,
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
