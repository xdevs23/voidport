//! A reply that goes on past the room of its destination, to a request that
//! lets it park ([`Overflow::Park`](super::Overflow::Park)), leaves the rest of
//! the reply on the connection it used. The reader of the connection reads the
//! rest only into the buffer of the read that takes from the parked reply
//! next, so the bytes after that buffer wait in the socket buffers of the two
//! kernels. A piece that goes on past a buffer goes on into the next one.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{Notify, oneshot};
use voidport_proto::piece::Closing;

use super::{Connection, Data, Piece, ReadError, ReadVectored, read_length, read_piece};

/// How a parked reply ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StreamEnd {
    Closed(Closing),
    /// The connection was discarded before the closing piece arrived.
    Lost,
}

/// Run once a parked reply ended, to give its connection back.
pub(crate) trait Release: Send + fmt::Debug {
    fn release(self: Box<Self>, ended: StreamEnd);
}

/// The rest of a reply on its connection. Dropped, it ends the reply: the
/// reader of the connection cancels the request, reads the reply to its
/// closing piece and discards it.
#[derive(Debug)]
pub struct ParkedReply {
    tap: Arc<Tap>,
}

#[derive(Debug)]
pub(crate) enum Taken {
    /// The buffer is full, and the reply goes on.
    Full(ParkedReply),
    Closed(Closing),
    Lost,
}

/// What the parked reply and the reader of its connection share.
#[derive(Debug, Default)]
pub(super) struct Tap {
    state: Mutex<TapState>,
    /// Raised when a buffer is lent and when the end is asked for.
    changed: Notify,
}

#[derive(Debug, Default)]
struct TapState {
    lent: Option<Taking>,
    ending: bool,
    ended: Option<StreamEnd>,
    release: Option<Box<dyn Release>>,
}

impl ParkedReply {
    pub(super) fn new() -> Self {
        Self {
            tap: Arc::default(),
        }
    }

    pub(super) fn tap(&self) -> Arc<Tap> {
        Arc::clone(&self.tap)
    }

    /// `release` runs once the reply ended, at once when it already has.
    pub(crate) fn release_with(&self, release: Box<dyn Release>) {
        let mut state = self.tap.lock();
        match state.ended {
            Some(ended) => {
                drop(state);
                release.release(ended);
            }
            None => state.release = Some(release),
        }
    }

    /// Fills `data` from the reply.
    pub(crate) async fn take(self, data: Data) -> (Data, Taken) {
        let (wake, woken) = oneshot::channel();
        {
            let mut state = self.tap.lock();
            if let Some(ended) = state.ended {
                return (data, Taken::of(ended));
            }
            state.lent = Some(Taking(Some((data, wake))));
        }
        self.tap.changed.notify_waiters();
        let (data, took) = woken
            .await
            .expect("a lent buffer comes back before it is dropped");
        match took {
            Took::Full => (data, Taken::Full(self)),
            Took::Ended(ended) => (data, Taken::of(ended)),
        }
    }
}

impl Drop for ParkedReply {
    fn drop(&mut self) {
        let mut state = self.tap.lock();
        if state.ended.is_some() {
            return;
        }
        state.ending = true;
        drop(state);
        self.tap.changed.notify_waiters();
    }
}

impl Taken {
    fn of(ended: StreamEnd) -> Self {
        match ended {
            StreamEnd::Closed(closing) => Self::Closed(closing),
            StreamEnd::Lost => Self::Lost,
        }
    }
}

impl Tap {
    fn lock(&self) -> MutexGuard<'_, TapState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn ending(&self) -> bool {
        self.lock().ending
    }

    /// Records the end once, gives a buffer lent meanwhile back with it, and
    /// releases the connection.
    fn end(&self, ended: StreamEnd) {
        let mut state = self.lock();
        if state.ended.is_some() {
            return;
        }
        state.ended = Some(ended);
        let lent = state.lent.take();
        let release = state.release.take();
        drop(state);
        if let Some(lent) = lent {
            lent.give_back(Took::Ended(ended));
        }
        if let Some(release) = release {
            release.release(ended);
        }
    }

    /// Waits for a buffer, the end of the reply or the end of the connection.
    async fn next(&self, connection: &Connection) -> Next {
        loop {
            let changed = self.changed.notified();
            let buried = connection.buried.notified();
            if connection.death().is_some() {
                return Next::Buried;
            }
            {
                let mut state = self.lock();
                if let Some(taking) = state.lent.take() {
                    return Next::Lend(taking);
                }
                if state.ending {
                    return Next::End;
                }
            }
            tokio::select! {
                () = changed => {}
                () = buried => {}
            }
        }
    }
}

enum Next {
    Lend(Taking),
    End,
    Buried,
}

/// The buffer of a read that takes from a parked reply. A buffer dropped
/// before it is given back, because its connection was discarded, comes back
/// lost.
#[derive(Debug)]
struct Taking(Option<(Data, oneshot::Sender<(Data, Took)>)>);

#[derive(Debug)]
enum Took {
    Full,
    Ended(StreamEnd),
}

impl Taking {
    fn data(&mut self) -> &mut Data {
        let (data, _) = self.0.as_mut().expect("given back only once");
        data
    }

    fn give_back(mut self, took: Took) {
        self.wake(took);
    }

    fn wake(&mut self, took: Took) {
        if let Some((data, wake)) = self.0.take() {
            // A read that an interrupt ended has left, and its buffer is
            // dropped.
            let _taker_left = wake.send((data, took));
        }
    }
}

impl Drop for Taking {
    fn drop(&mut self) {
        self.wake(Took::Ended(StreamEnd::Lost));
    }
}

/// Ends the parked reply with what the reader recorded last, on every way out
/// of [`serve`].
struct Serving<'a> {
    tap: &'a Tap,
    ended: StreamEnd,
}

impl Drop for Serving<'_> {
    fn drop(&mut self) {
        self.tap.end(self.ended);
    }
}

/// Feeds the reads that take from the parked reply of request `request_id` in
/// turn, until the reply closes or is ended. `rest` is what is left of the
/// piece read last. Between two buffers, the next piece length is read, so a
/// reply that closes there ends without a read. Returns `false` once the
/// connection is discarded, which ends its reader.
pub(super) async fn serve<R: ReadVectored>(
    connection: &Connection,
    reader: &mut R,
    request_id: u64,
    mut rest: u32,
    tap: &Tap,
    discarded: &mut [u8],
) -> Result<bool, ReadError> {
    let mut serving = Serving {
        tap,
        ended: StreamEnd::Lost,
    };
    loop {
        if rest == 0 && !tap.ending() {
            match read_length(reader).await? {
                Piece::Closing(closing) => {
                    serving.ended = StreamEnd::Closed(closing);
                    return Ok(true);
                }
                Piece::Of(len) => rest = len,
            }
        }
        match tap.next(connection).await {
            Next::Buried => return Ok(false),
            Next::Lend(mut taking) => match taking.data().receive(reader, &mut rest).await? {
                None => taking.give_back(Took::Full),
                Some(closing) => {
                    serving.ended = StreamEnd::Closed(closing);
                    taking.give_back(Took::Ended(serving.ended));
                    return Ok(true);
                }
            },
            Next::End => {
                connection.cancel(request_id).await;
                serving.ended = StreamEnd::Closed(drain(reader, rest, discarded).await?);
                return Ok(true);
            }
        }
    }
}

impl Data {
    async fn receive<R: ReadVectored>(
        &mut self,
        reader: &mut R,
        rest: &mut u32,
    ) -> Result<Option<Closing>, ReadError> {
        let (filled, closing) = fill_from(reader, &mut self.buffer[self.filled..], rest).await?;
        self.filled += filled;
        Ok(closing)
    }
}

/// Reads the rest of a reply to its closing piece into `discarded`, which is
/// not empty.
async fn drain<R: ReadVectored>(
    reader: &mut R,
    mut rest: u32,
    discarded: &mut [u8],
) -> Result<Closing, ReadError> {
    loop {
        if let (_, Some(closing)) = fill_from(reader, discarded, &mut rest).await? {
            return Ok(closing);
        }
    }
}

/// Reads the pieces of a reply into `room` until it is full or the closing
/// piece arrives, and returns how many bytes it read. `rest` is what is left of
/// the piece read last, which the next call reads first.
async fn fill_from<R: ReadVectored>(
    reader: &mut R,
    room: &mut [u8],
    rest: &mut u32,
) -> Result<(usize, Option<Closing>), ReadError> {
    let mut filled = 0;
    while filled < room.len() {
        if *rest == 0 {
            match read_length(reader).await? {
                Piece::Closing(closing) => return Ok((filled, Some(closing))),
                Piece::Of(len) => *rest = len,
            }
        }
        let step = (*rest).min(u32::try_from(room.len() - filled).unwrap_or(u32::MAX));
        let end = filled + step as usize;
        let fills = end == room.len();
        let length = read_piece(reader, &mut room[filled..end], fills).await?;
        *rest -= step;
        filled = end;
        if let Some(length) = length {
            match length.finish(reader).await? {
                Piece::Closing(closing) => return Ok((filled, Some(closing))),
                Piece::Of(len) => *rest = len,
            }
        }
    }
    Ok((filled, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::UnixStream;
    use voidport_memory::Refused;
    use voidport_proto::frame::{Frame, FrameWriter};
    use voidport_proto::limits::LIMITS;
    use voidport_proto::opcode::Opcode;
    use voidport_proto::ops::connection::CancelRequest;
    use voidport_proto::ops::file::ReadResponse;
    use voidport_session::replay::OpenFlags;
    use voidportd::data::SocketTransport;

    use crate::client::connection::tests::{
        CountedReads, assert_one_read_per_piece, closing, data, head, over_pair, piece, socket_pair,
    };
    use crate::client::connection::{Nothing, Overflow, Tail};
    use crate::client::pool::Pool;
    use crate::client::pool::tests::{endpoint_path, poll_once, pool_at};

    /// A pool of one connection, whose far end is the returned socket. Nothing
    /// listens at the endpoint of the pool, so a request that finds no idle
    /// connection waits for one.
    async fn pool(name: &str) -> (Arc<Pool>, UnixStream) {
        let (established, server) = over_pair(1);
        (pool_at(&endpoint_path(name), established).await, server)
    }

    /// A read of `room` bytes that may park, whose reply is the head followed
    /// by `pieces`. Its connection goes back to the pool once the reply ended.
    /// Returns the id of the request too.
    async fn started(
        pool: &Arc<Pool>,
        server: &mut UnixStream,
        room: usize,
        pieces: &[Vec<u8>],
    ) -> (Data, Tail, u64) {
        let checkout = pool.take().await.expect("the idle connection");
        let ticket = checkout
            .claim(Opcode::Read, OpenFlags::NONE)
            .await
            .expect("a slot");
        let request_id = ticket.request_id();
        let pending = checkout
            .send_request(ticket, b"q", &[], data(room).await, Overflow::Park)
            .await;
        let _filled = server.read_exact(&mut [0u8; 1]).await.expect("the request");
        let mut reply = head(request_id, &ReadResponse);
        reply.extend(pieces.concat());
        server.write_all(&reply).await.expect("sent");
        let (data, answered) = pending.answer().await;
        let answer = answered.expect("answered");
        match &answer.tail {
            Tail::Parked(parked) => parked.release_with(Box::new(checkout)),
            Tail::Nothing | Tail::Closed(_) => drop(checkout.give_back()),
        }
        (data, answer.tail, request_id)
    }

    fn parked(tail: Tail) -> ParkedReply {
        let Tail::Parked(parked) = tail else {
            panic!("the reply goes on, not {tail:?}");
        };
        parked
    }

    /// The id of the request that the cancel written to `server` refers to.
    async fn cancelled(server: &mut UnixStream) -> u64 {
        let mut frame = vec![0u8; FrameWriter::request_len::<CancelRequest>(0)];
        let length = server.read_exact(&mut frame).await.expect("the cancel");
        let parsed = Frame::parse(&frame[..length], &LIMITS).expect("a frame");
        parsed
            .request::<CancelRequest>()
            .expect("a cancel")
            .body()
            .request_id
            .get()
    }

    async fn idle(pool: &Arc<Pool>) -> bool {
        let mut taking = std::pin::pin!(pool.take());
        poll_once(taking.as_mut()).await.is_ready()
    }

    #[tokio::test]
    async fn the_reads_from_a_parked_reply_split_its_pieces_where_their_buffers_end() {
        let (pool, mut server) = pool("parked-split").await;
        let pieces = [piece(b"abcdef"), piece(b"gh"), closing(0, true)];
        let (first, tail, _) = started(&pool, &mut server, 4, &pieces).await;
        assert_eq!(first.filled(), b"abcd");

        let (second, taken) = parked(tail).take(data(3).await).await;
        assert_eq!(second.filled(), b"efg");
        let Taken::Full(rest) = taken else {
            panic!("the buffer is full, not {taken:?}");
        };
        let (last, taken) = rest.take(data(4).await).await;
        assert_eq!(last.filled(), b"h");
        assert!(
            matches!(taken, Taken::Closed(closing) if closing == Closing::done(true)),
            "{taken:?}"
        );
        assert!(idle(&pool).await, "the connection is idle");
    }

    #[tokio::test]
    async fn a_reply_that_closes_where_a_buffer_ends_gives_the_connection_back() {
        let (pool, mut server) = pool("parked-closed").await;
        let pieces = [piece(b"abcd"), closing(0, true)];
        let (first, tail, _) = started(&pool, &mut server, 4, &pieces).await;
        assert_eq!(first.filled(), b"abcd");
        let rest = parked(tail);
        let checkout = pool.take().await.expect("the connection goes back");
        drop(checkout.give_back());

        let (data, taken) = rest.take(data(4).await).await;
        assert_eq!(data.filled(), b"");
        assert!(
            matches!(taken, Taken::Closed(closing) if closing == Closing::done(true)),
            "{taken:?}"
        );
    }

    #[tokio::test]
    async fn an_ended_reply_is_cancelled_and_read_to_its_end_before_its_connection_goes_back() {
        let (pool, mut server) = pool("parked-end").await;
        let (_, tail, request_id) = started(&pool, &mut server, 4, &[piece(b"abcdef")]).await;
        drop(tail);
        assert_eq!(cancelled(&mut server).await, request_id);
        let mut taking = std::pin::pin!(pool.take());
        assert!(
            poll_once(taking.as_mut()).await.is_pending(),
            "the reply has not ended"
        );

        server
            .write_all(&[piece(b"gh"), closing(0, false)].concat())
            .await
            .expect("sent");
        let checkout = taking.await.expect("the connection goes back");
        let ticket = checkout
            .claim(Opcode::Getattr, OpenFlags::NONE)
            .await
            .expect("a slot");
        let getattr = ticket.request_id();
        let pending = checkout
            .send_request(ticket, b"q", &[], Nothing, Overflow::Fault)
            .await;
        let _filled = server.read_exact(&mut [0u8; 1]).await.expect("the request");
        let mut error = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
        let refused = FrameWriter::error_response(&mut error, getattr, Opcode::Getattr, -2)
            .expect("encodable")
            .to_vec();
        server.write_all(&refused).await.expect("sent");
        let (Nothing, answered) = pending.answer().await;
        assert_eq!(
            answered.expect("answered").frame[..],
            refused,
            "the next reply on the connection is read whole"
        );
        drop(checkout.give_back());
    }

    #[tokio::test]
    async fn an_ended_reply_wakes_a_parked_allocation_once_it_closed() {
        let (pool, mut server) = pool("parked-wake").await;
        let (_, tail, request_id) = started(&pool, &mut server, 4, &[piece(b"abcdef")]).await;
        let giving = AtomicBool::new(false);
        let mut parked = std::pin::pin!(pool.memory().obtain(|_| {
            if giving.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(Refused)
            }
        }));
        assert!(poll_once(parked.as_mut()).await.is_pending());
        giving.store(true, Ordering::SeqCst);

        drop(tail);
        assert_eq!(cancelled(&mut server).await, request_id);
        assert!(
            poll_once(parked.as_mut()).await.is_pending(),
            "the reply has not ended"
        );
        server.write_all(&closing(0, false)).await.expect("sent");
        let checkout = pool.take().await.expect("the connection goes back");
        assert!(poll_once(parked.as_mut()).await.is_ready());
        drop(checkout.give_back());
    }

    /// The read is dropped while the reader fills its buffer, as an interrupt
    /// drops it.
    #[tokio::test]
    async fn a_reply_that_closes_after_its_read_left_gives_the_connection_back() {
        let (pool, mut server) = pool("parked-left").await;
        let (_, tail, _) = started(&pool, &mut server, 4, &[piece(b"abcdef")]).await;
        let mut taking = Box::pin(parked(tail).take(data(4).await));
        assert!(poll_once(taking.as_mut()).await.is_pending());
        server.write_all(&piece(b"g")).await.expect("sent");
        drop(taking);

        server.write_all(&closing(0, true)).await.expect("sent");
        let checkout = pool.take().await.expect("the connection goes back");
        drop(checkout.give_back());
    }

    #[tokio::test]
    async fn each_piece_read_into_a_buffer_of_a_parked_reply_takes_one_read() {
        let bodies: Vec<Vec<u8>> = (0..9u8).map(|at| vec![at; 16]).collect();
        assert_one_read_per_piece(&bodies, async |transport, bodies| {
            let (client, mut server) = socket_pair(transport);
            let (reader, _writer) = client.split().expect("two halves");
            let mut sent: Vec<u8> = bodies.iter().flat_map(|body| piece(body)).collect();
            sent.extend(closing(0, true));
            server.write_all(&sent).await.expect("sent");

            let mut reader = CountedReads { reader, reads: 0 };
            let mut room = [0u8; 1024];
            let mut rest = 0;
            let (filled, closed) = fill_from(&mut reader, &mut room, &mut rest)
                .await
                .expect("in frame");
            assert_eq!(room[..filled], bodies.concat(), "{transport}");
            assert_eq!(
                (closed, rest),
                (Some(Closing::done(true)), 0),
                "{transport}"
            );
            reader.reads
        })
        .await;
    }

    /// The server is gone after the piece. A call for the length after it
    /// would fail.
    #[tokio::test]
    async fn a_piece_that_fills_a_buffer_is_read_without_the_length_after_it() {
        let (client, mut server) = socket_pair(SocketTransport::Unix);
        let (mut reader, _writer) = client.split().expect("two halves");
        server.write_all(&piece(b"abcd")).await.expect("sent");
        drop(server);

        let mut room = [0u8; 4];
        let mut rest = 0;
        let (filled, closed) = fill_from(&mut reader, &mut room, &mut rest)
            .await
            .expect("in frame");
        assert_eq!((filled, closed, rest), (4, None, 0));
        assert_eq!(&room, b"abcd");
    }

    #[tokio::test]
    async fn a_read_from_a_lost_connection_gets_its_buffer_back() {
        let (pool, mut server) = pool("parked-lost").await;
        let (_, tail, _) = started(&pool, &mut server, 4, &[piece(b"abcd")]).await;
        let taking = tokio::spawn(parked(tail).take(data(4).await));
        drop(server);
        let (data, taken) = taking.await.expect("joined");
        assert!(matches!(taken, Taken::Lost), "{taken:?}");
        assert_eq!(data.remaining(), 4, "the buffer comes back");
    }
}
