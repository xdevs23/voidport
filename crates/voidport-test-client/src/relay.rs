use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::thread;

use rustix::io::Errno;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use voidport::client::{Client, Origin, ROOT_NODE_ID};
use voidport::subscribe::Recall;
use voidport::url::Endpoint;
use voidport_linux_limits::LIMITS;
use voidport_proto::frame::{
    FLAG_RESPONSE, FRAME_HEADER_LEN, Frame, FrameHeader, FrameWriter, Parsed,
};
use voidport_proto::message::{Follows, RequestBody};
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::recall::{Grants, Recall as RecallBody};
use voidport_proto::piece::{self, CLOSING_LEN, Closing, PIECE_LEN_LEN};
use zerocopy::FromBytes as _;

use crate::LoopbackListener;

#[derive(Clone, Debug)]
pub enum Cut {
    DropRequest,
    HoldRequest(Latch),
    /// The relay passes the request message and this many bytes of the data
    /// after it to the server.
    Request {
        data: usize,
    },
    /// The relay passes the whole request to the server and ends the connection
    /// before the reply.
    AfterRequest,
    /// The relay passes the whole request to the server and nothing more from
    /// the client on that connection, and ends the connection once the latch is
    /// released. A test can then see the server apply a request without a reply,
    /// such as a forget, before the connection ends.
    AfterRequestUntil(Latch),
    /// The relay replies to the request with this error and passes nothing of
    /// the request to the server. The connection goes on.
    Fail(Errno),
    DiscardReply,
    /// The relay passes the reply message and this many of its pieces to the
    /// client.
    Reply {
        pieces: usize,
    },
    HoldReply(Latch),
    /// The relay passes the reply message and this many of its pieces to the
    /// client, and the rest once the latch is released.
    HoldPieces {
        after: usize,
        latch: Latch,
    },
    /// The relay passes the reply message and this many of its pieces to the
    /// client, then a closing piece without the exhausted bit, and discards the
    /// rest of the reply.
    ClosePieces {
        after: usize,
    },
}

impl Cut {
    fn latch(&self) -> Option<&Latch> {
        match self {
            Self::HoldRequest(latch)
            | Self::AfterRequestUntil(latch)
            | Self::HoldReply(latch)
            | Self::HoldPieces { latch, .. } => Some(latch),
            Self::DropRequest
            | Self::Request { .. }
            | Self::AfterRequest
            | Self::Fail(_)
            | Self::DiscardReply
            | Self::Reply { .. }
            | Self::ClosePieces { .. } => None,
        }
    }
}

/// How many pieces of a reply the relay reads.
#[derive(Clone, Copy, Debug)]
enum Pieces {
    None,
    UpTo(usize),
    /// Every piece, to the closing piece.
    All,
}

impl Pieces {
    fn of(follows: Follows) -> Self {
        match follows {
            Follows::Pieces(_) => Self::All,
            Follows::Nothing | Follows::Data(_) => Self::None,
        }
    }

    fn up_to(self, count: usize) -> Self {
        match self {
            Self::None => Self::None,
            Self::UpTo(_) | Self::All => Self::UpTo(count),
        }
    }

    fn more(&mut self) -> bool {
        match self {
            Self::None | Self::UpTo(0) => false,
            Self::UpTo(count) => {
                *count -= 1;
                true
            }
            Self::All => true,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Latch(Arc<(Mutex<bool>, Condvar)>);

impl Latch {
    /// A latch already released: a hold on it only reports the connection on which
    /// the message came.
    #[must_use]
    pub fn released() -> Self {
        let latch = Self::default();
        latch.release();
        latch
    }

    pub fn release(&self) {
        let (open, changed) = &*self.0;
        *open.lock().unwrap_or_else(PoisonError::into_inner) = true;
        changed.notify_all();
    }

    fn wait(&self) {
        let (open, changed) = &*self.0;
        let mut open = open.lock().expect("unpoisoned");
        while !*open {
            open = changed.wait(open).expect("unpoisoned");
        }
    }
}

/// A request that the relay passed on whole.
#[derive(Clone, Copy, Debug)]
pub struct Carried<M> {
    /// Connections are numbered from one in the order they were accepted.
    pub connection: usize,
    pub request_id: u64,
    pub body: M,
}

/// The message of a request passed on whole, without the data after it.
#[derive(Debug)]
struct Logged {
    connection: usize,
    message: Vec<u8>,
}

impl Logged {
    fn opcode(&self) -> u16 {
        header_opcode(&self.message)
    }
}

#[derive(Debug)]
struct Trap {
    opcode: u16,
    cut: Cut,
    sprung: mpsc::Sender<usize>,
}

/// Its drop releases every latch a trap was armed with, so that no connection
/// thread waits on one when the listener joins it.
#[derive(Debug)]
pub struct Relay {
    state: Arc<State>,
    listener: LoopbackListener,
}

#[derive(Debug)]
struct State {
    server: Mutex<PathBuf>,
    /// Whether a new connection is passed on. Any other connection is closed at
    /// once, before its hello gets to the server.
    accepting: AtomicBool,
    traps: Mutex<Vec<Trap>>,
    carried: Mutex<Vec<u16>>,
    connections: AtomicUsize,
    refused: AtomicUsize,
    /// The data bytes of the READ replies passed to the client.
    read_bytes: AtomicUsize,
    /// Every request passed on whole.
    log: Mutex<Vec<Logged>>,
    ends: Mutex<Vec<(usize, Ends)>>,
    latches: Mutex<Vec<Latch>>,
    /// Where the recalls passed to the client go, once a test asked for them.
    recalls: Mutex<Option<UnboundedSender<Recall>>>,
}

impl Relay {
    /// # Panics
    ///
    /// Panics where no port can be bound.
    #[must_use]
    pub fn start(server: &Path) -> Self {
        let state = Arc::new(State {
            server: Mutex::new(server.to_path_buf()),
            accepting: AtomicBool::new(true),
            traps: Mutex::new(Vec::new()),
            carried: Mutex::new(Vec::new()),
            connections: AtomicUsize::new(0),
            refused: AtomicUsize::new(0),
            read_bytes: AtomicUsize::new(0),
            log: Mutex::new(Vec::new()),
            ends: Mutex::new(Vec::new()),
            latches: Mutex::new(Vec::new()),
            recalls: Mutex::new(None),
        });
        let accepting = Arc::clone(&state);
        let listener = LoopbackListener::start(move |client: TcpStream| {
            if !accepting.accepting.load(Ordering::SeqCst) {
                let _peer_may_be_gone = client.shutdown(Shutdown::Both);
                let _previous_count = accepting.refused.fetch_add(1, Ordering::SeqCst);
                return None;
            }
            let number = accepting.connections.fetch_add(1, Ordering::SeqCst) + 1;
            let state = Arc::clone(&accepting);
            Some(move || state.serve(number, client))
        });
        Self { state, listener }
    }

    #[must_use]
    pub fn url(&self, namespace: &str, subpath: &str) -> String {
        crate::tcp_url(self.listener.address(), namespace, subpath)
    }

    #[must_use]
    pub fn endpoint(&self) -> Endpoint {
        let address = self.listener.address();
        Endpoint::Tcp {
            host: address.ip().to_string(),
            port: address.port(),
        }
    }

    /// Arms a trap for the next message of `opcode`: a request for the
    /// request cuts, a reply for the reply cuts. Once the trap fires, the
    /// receiver gets the number of the connection on which it fired.
    ///
    /// # Panics
    ///
    /// Panics where a thread panicked while it held a lock of the relay.
    #[must_use]
    pub fn arm(&self, opcode: Opcode, cut: Cut) -> mpsc::Receiver<usize> {
        let (sprung, fired) = mpsc::channel();
        if let Some(latch) = cut.latch() {
            self.state
                .latches
                .lock()
                .expect("unpoisoned")
                .push(latch.clone());
        }
        self.state.traps.lock().expect("unpoisoned").push(Trap {
            opcode: opcode.as_u16(),
            cut,
            sprung,
        });
        fired
    }

    /// The server applies the requests of a connection in the order it reads them,
    /// and a forget before it reads the next request, so each reply proves that
    /// everything written before it on its connection was applied. A getattr that
    /// finds no idle connection opens a new one, so a pool that did not grow proves
    /// that each getattr took a connection nobody else held. A pool that grew is
    /// fenced again.
    ///
    /// # Panics
    ///
    /// Panics where the client has no session, a held reply does not arrive or
    /// a getattr is not answered.
    pub fn fence(&self, runtime: &tokio::runtime::Runtime, client: &Arc<Client>) {
        loop {
            let pool = client.connections().expect("a session").pooled;
            self.fence_over(runtime, client, pool);
            if client.connections().expect("a session").pooled == pool {
                return;
            }
        }
    }

    fn fence_over(&self, runtime: &tokio::runtime::Runtime, client: &Arc<Client>, pool: usize) {
        let latch = Latch::default();
        let held: Vec<_> = (0..pool)
            .map(|_| self.arm(Opcode::Getattr, Cut::HoldReply(latch.clone())))
            .collect();
        let releasing = thread::spawn(move || {
            for reply in &held {
                let _connection = reply.recv().expect("the reply is held");
            }
            latch.release();
        });
        let root = ROOT_NODE_ID;
        runtime.block_on(async {
            let mut asking = tokio::task::JoinSet::new();
            for _ in 0..pool {
                let client = Arc::clone(client);
                drop(
                    asking
                        .spawn(async move { client.getattr(Origin::default(), root, None).await }),
                );
            }
            while let Some(asked) = asking.join_next().await {
                let _attributes = asked.expect("joined").expect("the getattr is answered");
            }
        });
        releasing.join().expect("every reply was held");
    }

    /// The recalls that the server sends through the relay from now on, each
    /// once the client has it, for a test that answers them as a mount does. A
    /// client that subscribes without a subscription of its own drops them.
    ///
    /// # Panics
    ///
    /// Panics where a thread panicked while it held a lock of the relay.
    #[must_use]
    pub fn recalls(&self) -> UnboundedReceiver<Recall> {
        let (sink, recalls) = unbounded_channel();
        *self.state.recalls.lock().expect("unpoisoned") = Some(sink);
        recalls
    }

    pub fn refuse_new(&self, refuse: bool) {
        self.state.accepting.store(!refuse, Ordering::SeqCst);
    }

    #[must_use]
    pub fn refused(&self) -> usize {
        self.state.refused.load(Ordering::SeqCst)
    }

    /// # Panics
    ///
    /// Panics where a thread panicked while it held a lock of the relay.
    #[must_use]
    pub fn carried(&self, opcode: Opcode) -> usize {
        self.state
            .carried
            .lock()
            .expect("unpoisoned")
            .iter()
            .filter(|carried| **carried == opcode.as_u16())
            .count()
    }

    /// # Panics
    ///
    /// Panics where a thread panicked while it held a lock of the relay.
    #[must_use]
    pub fn carried_requests<M: RequestBody + Copy>(&self) -> Vec<Carried<M>> {
        self.state
            .log
            .lock()
            .expect("unpoisoned")
            .iter()
            .filter(|logged| logged.opcode() == M::OPCODE.as_u16())
            .map(|logged| {
                let frame = Frame::parse(&logged.message, &LIMITS).expect("a whole message");
                Carried {
                    connection: logged.connection,
                    request_id: frame.request_id(),
                    body: *frame
                        .request::<M>()
                        .expect("a request of its opcode")
                        .body(),
                }
            })
            .collect()
    }

    #[must_use]
    pub fn connections(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }

    /// The data bytes of the READ replies passed to the client so far, the
    /// piece being passed included.
    #[must_use]
    pub fn read_bytes(&self) -> usize {
        self.state.read_bytes.load(Ordering::SeqCst)
    }

    /// # Panics
    ///
    /// Panics where a thread panicked while it held a lock of the relay.
    pub fn redirect(&self, server: &Path) {
        *self.state.server.lock().expect("unpoisoned") = server.to_path_buf();
    }

    /// # Panics
    ///
    /// Panics where a thread panicked while it held a lock of the relay.
    #[must_use]
    pub fn carried_beside(&self, opcode: Opcode) -> Vec<Opcode> {
        let log = self.state.log.lock().expect("unpoisoned");
        let carriers: Vec<usize> = log
            .iter()
            .filter(|logged| logged.opcode() == opcode.as_u16())
            .map(|logged| logged.connection)
            .collect();
        log.iter()
            .filter(|logged| carriers.contains(&logged.connection))
            .filter_map(|logged| Opcode::try_from(logged.opcode()).ok())
            .collect()
    }

    /// # Panics
    ///
    /// Panics where a thread panicked while it held a lock of the relay.
    pub fn end_carriers(&self, opcode: Opcode) {
        let carriers: Vec<usize> = self
            .state
            .log
            .lock()
            .expect("unpoisoned")
            .iter()
            .filter(|logged| logged.opcode() == opcode.as_u16())
            .map(|logged| logged.connection)
            .collect();
        for (number, ends) in self.state.ends.lock().expect("unpoisoned").iter() {
            if carriers.contains(number) {
                ends.end();
            }
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let latches = self
            .state
            .latches
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        latches.iter().for_each(Latch::release);
    }
}

impl State {
    /// Whichever direction ends first ends the other.
    fn serve(self: Arc<Self>, number: usize, client: TcpStream) {
        let _batching_only_slows_it = client.set_nodelay(true);
        let path = self.server.lock().expect("unpoisoned").clone();
        let Ok(server) = UnixStream::connect(&path) else {
            let _peer_may_be_gone = client.shutdown(Shutdown::Both);
            return;
        };
        let ends = Ends {
            client: client.try_clone().expect("a second client handle"),
            server: server.try_clone().expect("a second server handle"),
        };
        self.ends
            .lock()
            .expect("unpoisoned")
            .push((number, ends.clone()));
        let from_client = client.try_clone().expect("a client handle");
        // Both directions write to the client. A frame holds the lock from its
        // message to its last piece, so the frames of one direction stay apart
        // from the frames of the other.
        let to_client = Arc::new(Mutex::new(client));
        let upstream = {
            let state = Arc::clone(&self);
            let ends = ends.clone();
            let to_server = server.try_clone().expect("a server handle");
            let to_client = Arc::clone(&to_client);
            thread::spawn(move || {
                ends.end_after(&state.requests(number, from_client, to_server, &to_client));
            })
        };
        ends.end_after(&self.replies(number, server, &to_client));
        if let Err(panic) = upstream.join() {
            std::panic::resume_unwind(panic);
        }
    }

    fn take(&self, opcode: u16, reply: bool) -> Option<(Cut, mpsc::Sender<usize>)> {
        let mut traps = self.traps.lock().expect("unpoisoned");
        let at = traps.iter().position(|trap| {
            trap.opcode == opcode
                && reply
                    == matches!(
                        trap.cut,
                        Cut::DiscardReply
                            | Cut::Reply { .. }
                            | Cut::HoldReply(_)
                            | Cut::HoldPieces { .. }
                            | Cut::ClosePieces { .. }
                    )
        })?;
        let trap = traps.remove(at);
        Some((trap.cut, trap.sprung))
    }

    /// The request counts as passed on before its last byte is written, since
    /// the server can reply to it from then on, and stops counting if the write
    /// fails.
    fn carry(
        &self,
        number: usize,
        message: &[u8],
        write: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let opcode = header_opcode(message);
        let logged = Logged {
            connection: number,
            message: message.to_vec(),
        };
        self.carried.lock().expect("unpoisoned").push(opcode);
        self.log.lock().expect("unpoisoned").push(logged);
        write().inspect_err(|_| {
            let mut carried = self.carried.lock().expect("unpoisoned");
            if let Some(at) = carried.iter().rposition(|carried| *carried == opcode) {
                let _opcode = carried.remove(at);
            }
            let mut log = self.log.lock().expect("unpoisoned");
            if let Some(at) = log
                .iter()
                .rposition(|entry| entry.connection == number && entry.message == message)
            {
                let _entry = log.remove(at);
            }
        })
    }

    fn requests(
        &self,
        number: usize,
        mut from: TcpStream,
        mut to: UnixStream,
        client: &Mutex<TcpStream>,
    ) -> io::Result<()> {
        loop {
            let (message, follows) = read_frame(&mut from)?;
            let opcode = header_opcode(&message);
            let data = match follows {
                Follows::Data(len) => len as usize,
                _ => 0,
            };
            match self.take(opcode, false) {
                None => self.carry(number, &message, || {
                    to.write_all(&message)?;
                    copy(&mut from, &mut to, data)
                })?,
                Some((Cut::HoldRequest(latch), sprung)) => {
                    let _unwatched_trap = sprung.send(number);
                    latch.wait();
                    self.carry(number, &message, || {
                        to.write_all(&message)?;
                        copy(&mut from, &mut to, data)
                    })?;
                }
                Some((Cut::Fail(errno), sprung)) => {
                    copy(&mut from, &mut io::sink(), data)?;
                    self.send(client, opcode, &failed(&message, errno), &[])?;
                    let _unwatched_trap = sprung.send(number);
                }
                Some((cut, sprung)) => {
                    match &cut {
                        Cut::DropRequest => {}
                        Cut::Request { data: through } => {
                            to.write_all(&message)?;
                            copy(&mut from, &mut to, (*through).min(data))?;
                        }
                        Cut::AfterRequest | Cut::AfterRequestUntil(_) => {
                            self.carry(number, &message, || {
                                to.write_all(&message)?;
                                copy(&mut from, &mut to, data)
                            })?;
                        }
                        Cut::HoldRequest(_)
                        | Cut::Fail(_)
                        | Cut::DiscardReply
                        | Cut::Reply { .. }
                        | Cut::HoldReply(_)
                        | Cut::HoldPieces { .. }
                        | Cut::ClosePieces { .. } => {
                            unreachable!("handled above, or a reply trap")
                        }
                    }
                    to.flush()?;
                    let _unwatched_trap = sprung.send(number);
                    if let Cut::AfterRequestUntil(latch) = &cut {
                        latch.wait();
                    }
                    return Ok(());
                }
            }
        }
    }

    /// The pieces of a reply that no trap delays are passed on as they
    /// arrive, so that the client reads a stream while the server sends it.
    fn replies(
        &self,
        number: usize,
        mut from: UnixStream,
        client: &Mutex<TcpStream>,
    ) -> io::Result<()> {
        loop {
            let (message, follows) = read_frame(&mut from)?;
            let opcode = header_opcode(&message);
            let bound = Pieces::of(follows);
            let reply = header_flags(&message) & FLAG_RESPONSE != 0;
            let trap = reply.then(|| self.take(opcode, true)).flatten();
            match trap {
                None => {
                    let mut to = client.lock().expect("unpoisoned");
                    to.write_all(&message)?;
                    let _closing_passed = self.pass(&mut from, &mut to, opcode, bound)?;
                    drop(to);
                    if let Some(recall) = recall_of(&message) {
                        self.forward_recall(recall);
                    }
                }
                Some((Cut::HoldPieces { after, latch }, sprung)) => {
                    let mut to = client.lock().expect("unpoisoned");
                    to.write_all(&message)?;
                    let closed = self.pass(&mut from, &mut to, opcode, bound.up_to(after))?;
                    let _unwatched_trap = sprung.send(number);
                    latch.wait();
                    if !closed {
                        let _closing_passed = self.pass(&mut from, &mut to, opcode, bound)?;
                    }
                }
                Some((Cut::ClosePieces { after }, sprung)) => {
                    let mut to = client.lock().expect("unpoisoned");
                    to.write_all(&message)?;
                    let closed = self.pass(&mut from, &mut to, opcode, bound.up_to(after))?;
                    if !closed {
                        to.write_all(&Closing::done(false).encode())?;
                        drop(read_pieces(&mut from, bound)?);
                    }
                    let _unwatched_trap = sprung.send(number);
                }
                Some((Cut::HoldReply(latch), sprung)) => {
                    let pieces = read_pieces(&mut from, bound)?;
                    let _unwatched_trap = sprung.send(number);
                    latch.wait();
                    self.send(client, opcode, &message, &pieces)?;
                }
                Some((cut, sprung)) => {
                    let pieces = read_pieces(&mut from, bound)?;
                    if let Cut::Reply { pieces: through } = cut {
                        let through = through.min(pieces.len());
                        self.send(client, opcode, &message, &pieces[..through])?;
                    }
                    let _unwatched_trap = sprung.send(number);
                    return Ok(());
                }
            }
        }
    }

    /// A test that stopped listening gets no more recalls.
    fn forward_recall(&self, recall: Recall) {
        let mut recalls = self.recalls.lock().expect("unpoisoned");
        if let Some(sink) = recalls.as_ref()
            && sink.send(recall).is_err()
        {
            *recalls = None;
        }
    }

    /// Passes up to `count` pieces on as they arrive, and returns whether the
    /// closing piece was among them.
    fn pass(
        &self,
        from: &mut UnixStream,
        to: &mut TcpStream,
        opcode: u16,
        mut count: Pieces,
    ) -> io::Result<bool> {
        while count.more() {
            let piece = read_piece(from)?;
            self.passed(to, opcode, &piece)?;
            if piece.closing() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Writes a whole frame to the client.
    fn send(
        &self,
        client: &Mutex<TcpStream>,
        opcode: u16,
        message: &[u8],
        pieces: &[Piece],
    ) -> io::Result<()> {
        let mut to = client.lock().expect("unpoisoned");
        to.write_all(message)?;
        for piece in pieces {
            self.passed(&mut to, opcode, piece)?;
        }
        to.flush()
    }

    /// Counts the piece before it is written, so that a client that received
    /// it finds it counted.
    fn passed(&self, to: &mut TcpStream, opcode: u16, piece: &Piece) -> io::Result<()> {
        if opcode == Opcode::Read.as_u16() {
            let _previous_total = self.read_bytes.fetch_add(piece.data, Ordering::SeqCst);
        }
        to.write_all(&piece.bytes)
    }
}

#[derive(Debug)]
struct Ends {
    client: TcpStream,
    server: UnixStream,
}

impl Clone for Ends {
    fn clone(&self) -> Self {
        Self {
            client: self.client.try_clone().expect("a client handle"),
            server: self.server.try_clone().expect("a server handle"),
        }
    }
}

impl Ends {
    fn end(&self) {
        let _client_side_may_be_shut_already = self.client.shutdown(Shutdown::Both);
        let _server_side_may_be_shut_already = self.server.shutdown(Shutdown::Both);
    }

    /// Ends both sides once one direction stopped. An error other than the end
    /// of a side is printed, since the relay itself broke the connection then.
    fn end_after(&self, passed: &io::Result<()>) {
        if let Err(error) = passed
            && !matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::NotConnected
            )
        {
            eprintln!("the relay ended a connection: {error}");
        }
        self.end();
    }
}

fn read_frame(from: &mut impl Read) -> io::Result<(Vec<u8>, Follows)> {
    let mut bytes = vec![0u8; FRAME_HEADER_LEN];
    from.read_exact(&mut bytes)?;
    loop {
        let needed = match Frame::parse_prefix(&bytes, &LIMITS).map_err(io::Error::other)? {
            Parsed::Frame(frame) => return Ok((bytes.clone(), frame.follows())),
            Parsed::Need(needed) => needed,
        };
        let have = bytes.len();
        bytes.resize(needed, 0);
        from.read_exact(&mut bytes[have..])?;
    }
}

/// A piece with its length, and the length of its data, which is 0 for the
/// closing piece.
struct Piece {
    bytes: Vec<u8>,
    data: usize,
}

impl Piece {
    fn closing(&self) -> bool {
        self.data == 0
    }
}

fn read_piece(from: &mut impl Read) -> io::Result<Piece> {
    let mut length = [0u8; PIECE_LEN_LEN];
    from.read_exact(&mut length)?;
    let data = piece::read_length(&length) as usize;
    let mut bytes = length.to_vec();
    bytes.resize(
        PIECE_LEN_LEN + if data == 0 { CLOSING_LEN } else { data },
        0,
    );
    from.read_exact(&mut bytes[PIECE_LEN_LEN..])?;
    Ok(Piece { bytes, data })
}

/// Up to `count` pieces, the closing piece included.
fn read_pieces(from: &mut impl Read, mut count: Pieces) -> io::Result<Vec<Piece>> {
    let mut pieces = Vec::new();
    while count.more() {
        let piece = read_piece(from)?;
        let closing = piece.closing();
        pieces.push(piece);
        if closing {
            break;
        }
    }
    Ok(pieces)
}

fn copy(from: &mut impl Read, to: &mut impl Write, len: usize) -> io::Result<()> {
    let mut rest = len;
    let mut buffer = [0u8; 8192];
    while rest > 0 {
        let step = rest.min(buffer.len());
        from.read_exact(&mut buffer[..step])?;
        to.write_all(&buffer[..step])?;
        rest -= step;
    }
    Ok(())
}

fn failed(request: &[u8], errno: Errno) -> Vec<u8> {
    let header = header(request);
    let opcode = Opcode::try_from(header.opcode.get()).expect("a known opcode");
    let mut buffer = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
    FrameWriter::error_response(
        &mut buffer,
        header.request_id.get(),
        opcode,
        -errno.raw_os_error(),
    )
    .expect("an error reply to the request")
    .to_vec()
}

/// `None` for any message but a recall notification.
fn recall_of(message: &[u8]) -> Option<Recall> {
    let frame = Frame::parse(message, &LIMITS).ok()?;
    let notice = frame.notification::<RecallBody>().ok()?;
    let body = notice.body();
    Some(Recall {
        node_id: body.node_id.get(),
        recall: body.recall.get(),
        covers: Grants::from_wire(body.covers),
    })
}

fn header(message: &[u8]) -> &FrameHeader {
    FrameHeader::ref_from_prefix(message)
        .map(|(header, _)| header)
        .expect("a whole message starts with its header")
}

fn header_opcode(message: &[u8]) -> u16 {
    header(message).opcode.get()
}

fn header_flags(message: &[u8]) -> u16 {
    header(message).flags.get()
}
