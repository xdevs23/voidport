// SPDX-License-Identifier: GPL-2.0

use core::time::Duration;

use kernel::prelude::*;
use kernel::sync::{new_condvar, new_mutex, Arc, ArcBorrow, CondVar, Mutex};
use voidport_proto::frame::FrameWriter;
use voidport_proto::message::{NotificationBody, ResponseOutcome};
use voidport_proto::opcode::NotificationOpcode;
use voidport_proto::ops::connection::PingRequest;
use voidport_proto::ops::file::ReadRequest;
use voidport_proto::ops::handshake::Mutability;
use voidport_session::backoff::Pauses;
use voidport_session::cleanup::Disposition;
use voidport_session::interrupt::{self, InterruptClass};
use voidport_session::reconnect::{Cause, Lost, Machine, Phase, Refusals, Serve};
use voidport_session::replay::{self, Decision};
use voidport_session::settling::{conclude, settled, Concluded};
use voidport_session::time::DeadlineVerdict;

use crate::aops::Read;
use crate::cleanup::{Cleanup, EndedSession, Records, Retiring};
use crate::clock::{now, wait_until};
use crate::connection::ahead::AheadStream;
use crate::connection::{
    reply_area, sent_of, Claim, ClosedConnection, Connection, ConnectionIdentity, Death, Interrupt,
    Landing, Notification, Outbound, Owed, PageData, Pieces, Received, Reply, Transmit, Wait,
    NOTIFICATION_LEN,
};
use crate::diag::warn_limited;
use crate::handle::Handle;
use crate::handshake::{Dial, Dialed, Dialer, Server, Token};
use crate::ops::{Expect, Operation, Request, Unserved};
use crate::part::fitting;
use crate::pool::{Joiner, Member, Pool, StreamConnection};
use crate::socket::Network;
use crate::stats;
use crate::task::{FatalSignalsOnly, Killable};
use crate::thread::Thread;
use crate::virtio::ShmWindow;
use crate::wire::{encode, request_len, Caller, LIMITS};

pub(crate) mod lease;
mod probe;
pub(crate) mod window;
mod worker;

/// What a read answers when its caller left while the reply was streaming
/// into the caller's folio: the reader ends the folio's read.
pub(crate) fn handed() -> Error {
    crate::errno::einprogress()
}

/// The error a peer's status is answered with.
///
/// `EINPROGRESS` from the peer is answered as `EIO`, so that [`handed`]
/// comes only from this module and a read that sees it can trust that the
/// reader ends its folio.
pub(crate) fn peer_error(status: i32) -> Error {
    let error = Error::from_errno(status);
    if error == handed() {
        EIO
    } else {
        error
    }
}

/// Local extraction failures do not invalidate a peer's well-formed reply.
pub(crate) enum ExtractError {
    Protocol(voidport_proto::error::FramingError),
    Local(Error),
}

impl From<voidport_proto::error::FramingError> for ExtractError {
    fn from(error: voidport_proto::error::FramingError) -> Self {
        Self::Protocol(error)
    }
}

/// What the thread of a connection runs for a notification of the server.
type Notified = fn(&Session, &Notification) -> Result;

/// What the thread of a connection runs once the connection ended.
type Ended = fn(&Session, ConnectionIdentity);

/// What runs for the notifications of the server and the ends of the
/// connections, by the opcode of each notification.
#[derive(Default)]
struct Listeners {
    notified: KVec<(NotificationOpcode, Notified)>,
    ended: KVec<Ended>,
}

struct State {
    machine: Machine<Arc<Pool>>,
    pauses: Pauses,
    tick: u64,
    network_changes: u64,
}

impl State {
    fn bump(&mut self) {
        self.tick = self.tick.wrapping_add(1);
    }
}

#[pin_data]
pub(crate) struct Session {
    dialer: Arc<Dialer>,
    #[pin]
    state: Mutex<State>,
    #[pin]
    changes: CondVar,
    /// The probe waits on it in a pause that a change of the network can end,
    /// so the change wakes no waiting request.
    #[pin]
    pause_ends: CondVar,
    /// The threads of the connections, of the dials and of the probes,
    /// joined at teardown. A thread that has exited is joined when the next
    /// one starts. `None` once teardown joined the last one: a thread started
    /// after that would never be joined.
    #[pin]
    threads: Mutex<Option<KVec<Thread>>>,
    /// The first connection of the session the mount opened, until its
    /// thread starts.
    #[pin]
    first: Mutex<Option<Member>>,
    #[pin]
    cleanup: Mutex<Option<Thread>>,
    #[pin]
    records: Mutex<Records>,
    #[pin]
    cleanup_ready: CondVar,
    #[pin]
    listeners: Mutex<Listeners>,
    #[pin]
    pub(crate) lease: lease::Lease,
    #[pin]
    window: window::Window,
}

pub(crate) struct Owned {
    landing: Landing,
    source: Arc<Connection>,
    orphan: Option<KBox<Cleanup>>,
}

impl Owned {
    pub(crate) fn bytes(&self) -> &[u8] {
        self.landing.bytes()
    }

    pub(crate) fn into_pieces(self) -> Pieces {
        self.landing.pieces
    }
}

pub(crate) enum Attempt<Q> {
    Answered(Owned, Q),
    /// The connection had died before the request was claimed on it.
    Dead,
    Lost(Unanswered<Q>),
    /// The request ended with this error, and nothing of it is owed a reply.
    Failed(Error),
    /// The caller left with this error while the reply is owed: the thread
    /// of the connection reads it and gives the connection back.
    Left(Error),
}

pub(crate) struct Unanswered<Q> {
    /// The replay decision for its attempt, which stands when the session
    /// ended.
    pub(crate) decision: Decision,
    request_id: u64,
    body: Q,
    /// Where a reply the server stored for it lands, and the cleanup that
    /// reply needs.
    landing: Landing,
    orphan: Option<KBox<Cleanup>>,
    reply: Arc<Reply>,
}

impl<Q> Unanswered<Q> {
    /// The request of `opcode`, left to the thread of its lost connection,
    /// which settles it: the reply the server stored for it lands where this
    /// attempt had it land.
    fn into_owed(self, opcode: voidport_proto::opcode::Opcode) -> Owed {
        let Unanswered {
            request_id,
            landing,
            orphan,
            reply,
            ..
        } = self;
        reply.leave_unsettled(landing, orphan);
        Owed {
            request_id,
            opcode,
            reply,
        }
    }
}

/// A claimed ticket is returned on every setup failure. Once armed, the shared
/// table owns its completion and refuses abandonment through this same path.
struct Claimed<'a> {
    connection: Option<&'a Connection>,
    ticket: voidport_session::table::Ticket,
}

impl Drop for Claimed<'_> {
    fn drop(&mut self) {
        if let Some(connection) = self.connection {
            connection.abandon_claim(&mut self.ticket);
        }
    }
}

struct RequestAttempt<'a, Q> {
    claim: Claimed<'a>,
    body: Q,
    frame: KVVec<u8>,
    /// How many bytes the reply needs, without the bytes a read puts in
    /// pages.
    reply_len: usize,
    data_len: usize,
    reply: Arc<Reply>,
    interrupt: Interrupt,
}

enum AttemptBuildError {
    Claim(Claim),
    Local(Error),
}

impl From<Error> for AttemptBuildError {
    fn from(error: Error) -> Self {
        Self::Local(error)
    }
}

impl<'a, Q: Operation> RequestAttempt<'a, Q> {
    fn new(
        connection: &'a Connection,
        request: &Request<'a, Q>,
        data: &PageData<'_>,
        orphan: Option<KBox<Cleanup>>,
        replay: replay::Replay,
    ) -> core::result::Result<Self, AttemptBuildError> {
        let claim = Claimed {
            connection: Some(connection),
            ticket: connection
                .claim(Q::OPCODE, replay)
                .map_err(AttemptBuildError::Claim)?,
        };
        let pieces = match &request.expect {
            Expect::Nothing => Pieces::None,
            Expect::Read(range) => Pieces::Read(range.clone()),
            Expect::Entries(size) => Pieces::Entries {
                buffer: KVVec::from_elem(0u8, *size, GFP_KERNEL).map_err(|_| ENOMEM)?,
                len: 0,
            },
            Expect::Bytes(size) => Pieces::Bytes {
                buffer: KVVec::from_elem(0u8, *size, GFP_KERNEL).map_err(|_| ENOMEM)?,
                len: 0,
            },
        };
        let body = request.body.prepare();
        let request_len = request_len::<Q>(request.payload.len());
        let reply_len = reply_area(body.reply_capacity(), &pieces);
        // A link that has room for only some parts of the data beside the
        // frame and the reply sends the data of those parts, and the caller
        // asks again for the rest.
        let (body, data_len) = match connection.data_room(request_len, reply_len)? {
            Some(count) => cut(body, request, data, count)?,
            None => (body, data.len()),
        };
        let mut frame = KVVec::from_elem(0u8, request_len, GFP_KERNEL).map_err(|_| ENOMEM)?;
        let frame_len = encode(
            &mut frame,
            claim.ticket.request_id(),
            request.caller,
            request.node_id,
            &body,
            request.payload,
        )
        // A part longer than the kernel's interface takes is refused as the
        // interface refuses it.
        .map_err(|_| crate::errno::enametoolong())?
        .len();
        frame.truncate(frame_len);
        let interrupt = interrupt_of(replay, body.interrupt_class(), &pieces);
        let reply = Reply::new(body.reply_capacity(), pieces, orphan)?;
        Ok(Self {
            claim,
            body,
            frame,
            reply_len,
            data_len,
            reply,
            interrupt,
        })
    }
}

/// `body`, cut to the bytes in the first `count` parts of `data`, the data
/// of `request` in pages, and how many bytes that is. `EIO` for data of which
/// no part fits.
fn cut<Q>(
    body: Q,
    request: &Request<'_, Q>,
    data: &PageData<'_>,
    count: usize,
) -> Result<(Q, usize)> {
    // Only a request with data in pages has a cut.
    let Some(cut) = request.cut else {
        return Ok((body, 0));
    };
    let len = fitting(count, |visit| data.parts(visit))?;
    if len == 0 && data.len() != 0 {
        return Err(EIO);
    }
    Ok((cut(body, len), len))
}

/// Which signals end the wait for the reply to a request sent whole. A read
/// waits as [`crate::connection::ReadPages::interrupt`] sets. A request that
/// must not be sent twice waits through non-fatal signals, sending an advisory
/// cancel first when [`interrupt::Ending::CancelAndWait`] applies, so its
/// caller always learns whether the request took effect.
fn interrupt_of(replay: replay::Replay, class: InterruptClass, pieces: &Pieces) -> Interrupt {
    match (replay, class, pieces) {
        (_, _, Pieces::Read(range)) => range.pages().interrupt(),
        (replay::Replay::Once, InterruptClass::CutShort(interrupt::Ending::CancelAndWait), _) => {
            Interrupt::CancelAndWait
        }
        (replay::Replay::Once, _, _) => Interrupt::Fatal,
        (replay::Replay::Idempotent | replay::Replay::Moot, _, _) => Interrupt::Any,
    }
}

/// Why a call failed.
#[derive(Clone, Copy, Debug)]
pub(crate) enum CallError {
    /// The request changed nothing: the server refused it, or it was not
    /// sent.
    Unchanged(Error),
    /// The server may have carried the request out.
    Unknown(Error),
}

impl From<CallError> for Error {
    fn from(error: CallError) -> Self {
        match error {
            CallError::Unchanged(error) | CallError::Unknown(error) => error,
        }
    }
}

/// Mount setup preserves transport and handshake failures for context errors.
pub(crate) enum OpenError {
    /// Local startup allocation failed before a usable session existed.
    Allocation,
    Dial(Dial),
}

impl OpenError {
    pub(crate) fn errno(&self) -> Error {
        match self {
            Self::Allocation => ENOMEM,
            Self::Dial(error) => error.errno(),
        }
    }

    pub(crate) fn diagnostic(&self) -> &'static core::ffi::CStr {
        match self {
            Self::Allocation => c"cannot allocate mount session state",
            Self::Dial(Dial::FamilyUnavailable) => c"the endpoint's address family is unavailable",
            Self::Dial(Dial::Connect(error)) if *error == ENOMEM => {
                c"cannot allocate the connection"
            }
            Self::Dial(Dial::Connect(_)) => c"cannot connect to the endpoint",
            Self::Dial(Dial::Transport(_)) => c"transport I/O failed during the handshake",
            Self::Dial(Dial::Refused(_)) => c"the server refused the mount",
            Self::Dial(Dial::Handshake(_)) => c"the server sent an invalid handshake",
            Self::Dial(Dial::TooLong) => {
                c"the namespace or the path is longer than a handshake can fit"
            }
            Self::Dial(Dial::NoDevice) => c"no voidport virtio device has the tag",
        }
    }
}

impl Session {
    /// Every socket, the first and each reconnect, is dialled from the
    /// network namespace `network`, which the session has until it is
    /// dropped. Each session the server opens for it must confirm
    /// `mutability`, the first and each one after a reconnect, or the mount
    /// is not served.
    ///
    /// That first attempt ends when the handshake completes, when the
    /// connection fails, or when a signal interrupts the mounting task, which
    /// already has the means to abandon it.
    pub(crate) fn open(
        server: Server,
        namespace: KVec<u8>,
        path: KVec<u8>,
        mutability: Mutability,
        network: Network,
    ) -> core::result::Result<Arc<Self>, OpenError> {
        let _scope = crate::task::NoFsScope::enter();
        let dialer = Dialer::new(network, server, namespace, path, mutability)
            .map_err(|_| OpenError::Allocation)?;
        let dialed = dialer.dial().map_err(OpenError::Dial)?;
        let (pool, first) = Pool::open(voidport_session::reconnect::FIRST_GENERATION, dialed)
            .map_err(|_| OpenError::Allocation)?;
        Arc::pin_init(
            pin_init!(Session {
                dialer,
                state <- new_mutex!(State {
                    machine: Machine::connected(pool),
                    pauses: Pauses::seeded(crate::random::seed()),
                    tick: 0,
                    network_changes: 0,
                }, "voidport::session"),
                changes <- new_condvar!("voidport::changes"),
                pause_ends <- new_condvar!("voidport::pause_ends"),
                threads <- new_mutex!(Some(KVec::new()), "voidport::threads"),
                first <- new_mutex!(Some(first), "voidport::first"),
                cleanup <- new_mutex!(None, "voidport::cleanup"),
                records <- new_mutex!(Records::default(), "voidport::records"),
                cleanup_ready <- new_condvar!("voidport::cleanup_ready"),
                listeners <- new_mutex!(Listeners::default(), "voidport::listeners"),
                lease <- lease::Lease::new(),
                window <- window::Window::new(),
            }),
            GFP_KERNEL,
        )
        .map_err(|_| OpenError::Allocation)
    }

    pub(crate) fn namespace(&self) -> &[u8] {
        self.dialer.namespace()
    }

    pub(crate) fn path(&self) -> &[u8] {
        self.dialer.path()
    }

    /// The DAX window of the device of the server, which every mount on the
    /// device shares, or `None` for a server behind no device with one.
    pub(crate) fn shm_window(&self) -> Option<Arc<ShmWindow>> {
        self.dialer.shm_window()
    }

    /// Starts the thread that reads the first connection. It starts once, and a
    /// later call fails with `EIO`.
    pub(crate) fn start_reading(&self) -> Result {
        let pool = self.current().ok_or(EIO)?;
        let member = self.first.lock().take().ok_or(EIO)?;
        self.spawn(
            c"voidport-conn",
            move |session| serve(session, pool, member),
            || {},
        )
    }

    fn shared(&self) -> Arc<Self> {
        // SAFETY: a session exists only inside the `Arc` that `open` returns,
        // so `self` is the pointer `Arc::as_ptr` returns for it, and the
        // borrow of the caller keeps that `Arc` alive for this call.
        Arc::from(unsafe { ArcBorrow::from_raw(self) })
    }

    /// Runs `f` on a new thread of this session, which teardown cancels with
    /// `cancel` and joins. The threads that have exited are joined first.
    /// Fails with `EIO` once teardown joined every thread.
    pub(crate) fn spawn(
        &self,
        name: &'static core::ffi::CStr,
        f: impl FnOnce(Arc<Self>) + Send + 'static,
        cancel: impl Fn() + Send + 'static,
    ) -> Result {
        let mut threads = self.threads.lock();
        let Some(threads) = &mut *threads else {
            return Err(EIO);
        };
        threads.retain(|thread| !thread.exited());
        // The room for the handle is reserved before the thread starts, so a
        // failed allocation leaves nothing running, and the push below does
        // not allocate.
        threads.reserve(1, GFP_KERNEL)?;
        let session = self.shared();
        // Teardown ends every connection, cancels every dial and closes the
        // dialler before it joins, which ends every wait of the thread.
        threads.push(Thread::spawn(name, move || f(session), cancel)?, GFP_KERNEL)?;
        Ok(())
    }

    /// Runs `notified` on the thread of a connection for every notification
    /// of `M`, which a connection reads whole into its notification room.
    pub(crate) fn listen<M: NotificationBody>(&self, notified: Notified) -> Result {
        const {
            assert!(!M::HAS_VARIABLE_PART);
            assert!(FrameWriter::notification_len::<M>(0) <= NOTIFICATION_LEN);
        };
        self.listeners
            .lock()
            .notified
            .push((M::OPCODE, notified), GFP_KERNEL)?;
        Ok(())
    }

    /// Runs `ended` on the thread of each connection once it ended.
    pub(crate) fn on_connection_ended(&self, ended: Ended) -> Result {
        self.listeners.lock().ended.push(ended, GFP_KERNEL)?;
        Ok(())
    }

    /// A notification that nothing listens to is dropped.
    fn notified(&self, notification: &Notification) -> Result {
        let notified = self
            .listeners
            .lock()
            .notified
            .iter()
            .find(|(opcode, _)| *opcode == notification.opcode())
            .map(|&(_, notified)| notified);
        notified.map_or(Ok(()), |notified| notified(self, notification))
    }

    fn connection_ended(&self, connection: ConnectionIdentity) {
        let listeners = self.listeners.lock();
        for ended in listeners.ended.iter() {
            ended(self, connection);
        }
    }

    /// Publish a complete ownership record, and then the record paired with
    /// it. Validation precedes accounting so a malformed suffix cannot hide a
    /// partially admitted directory batch. A record whose reply leaves nothing
    /// to give back is dropped.
    pub(crate) fn record(
        &self,
        source: Arc<Connection>,
        mut cleanup: KBox<Cleanup>,
        disposition: Disposition,
    ) {
        if let Err(error) = cleanup.admit(source.generation()) {
            source.poison(error);
            return;
        }
        if !cleanup.owes(disposition) {
            return;
        }
        let paired = cleanup.take_paired();
        // The insert runs under the session state lock, so either the end of
        // the session finds the record, or the record finds the ended session
        // and ends it the same way.
        let state = self.state.lock();
        let mut records = self.records.lock();
        records.insert(cleanup, disposition);
        let ended = match state.machine.serving(source.generation()) {
            Some(_) => EndedSession::default(),
            None => records.session_ended(source.generation()),
        };
        drop(records);
        drop(state);
        ended.complete();
        self.cleanup_ready.notify_one();
        if let Some(paired) = paired {
            self.record(source, paired, disposition);
        }
    }

    /// Transfer cleanup without allocating or waiting for a peer. The live
    /// list records the session of each reference, including after reconnect.
    pub(crate) fn retire(&self, retiring: Retiring, caller: Caller) {
        if !self.records.lock().release(retiring, caller) {
            warn_limited!(Cleanup, "cleanup has no matching live reference");
        }
        self.cleanup_ready.notify_one();
    }

    /// Hands the cleanup worker `record`, which a close of a descriptor of
    /// `handle` leaves to the worker in the session that opened the handle:
    /// the record of a Flush that the process closing the descriptor could not
    /// send as it died, or of an unlock of locks of an open file description
    /// that the release of the description did not send. Once that session
    /// ended, the server ended the locks with it, and the record drops.
    pub(crate) fn after_close(&self, record: KBox<Cleanup>, handle: &Arc<Handle>) {
        let record = record.through(handle.clone());
        // An unsent record drops after the lock: the handle it holds may be
        // the last, and its release takes the lock.
        let unsent = self
            .records
            .lock()
            .after_close(record, handle.id(), handle.generation());
        drop(unsent);
        self.cleanup_ready.notify_one();
    }

    /// What a request takes when it starts, and hands to [`Self::connected`]
    /// each time it asks for a session.
    pub(crate) fn refusals(&self) -> Refusals {
        self.state.lock().machine.refusals()
    }

    /// The pool of the session to serve a request in, waiting while the mount
    /// reconnects. `EIO` once the mount closed, and once the server refused
    /// the session or broke the protocol after `since` was taken.
    pub(crate) fn connected(&self, since: Refusals) -> Result<Arc<Pool>> {
        self.connected_unless(since, || Ok(()))
    }

    /// As [`Self::connected`], ending with the error of `stop` once it
    /// returns one. What makes `stop` fail wakes the waiters of the session
    /// ([`Self::wake_waiters`]).
    pub(crate) fn connected_unless(
        &self,
        since: Refusals,
        stop: impl Fn() -> Result,
    ) -> Result<Arc<Pool>> {
        let mut state = self.state.lock();
        let mut signalled = false;
        loop {
            stop()?;
            match state.machine.serve(since) {
                Serve::Now { connection: pool } => return Ok(pool.clone()),
                Serve::Fail => return Err(EIO),
                Serve::Wait if signalled => return Err(ERESTARTSYS),
                Serve::Wait => {}
            }
            signalled = self.changes.wait_interruptible(&mut state);
        }
    }

    /// Wakes the callers that wait for the session, for a change outside it
    /// that a `stop` of [`Self::connected_unless`] reads. The change is made
    /// before the call, and the lock taken here orders it before the check
    /// of each waiter.
    pub(crate) fn wake_waiters(&self) {
        let mut state = self.state.lock();
        state.bump();
        drop(state);
        self.changes.notify_all();
    }

    /// As [`Self::connected`], with `EAGAIN` in place of the wait.
    fn connected_now(&self, since: Refusals) -> Result<Arc<Pool>> {
        match self.state.lock().machine.serve(since) {
            Serve::Now { connection: pool } => Ok(pool.clone()),
            Serve::Wait => Err(EAGAIN),
            Serve::Fail => Err(EIO),
        }
    }

    /// The pool of the installed session, or `None`. Never waits.
    fn current(&self) -> Option<Arc<Pool>> {
        self.state.lock().machine.installed().cloned()
    }

    /// The pool of the session of `generation`, or `None` once that session
    /// ended. Never waits.
    fn serving(&self, generation: u64) -> Option<Arc<Pool>> {
        self.state.lock().machine.serving(generation).cloned()
    }

    /// Waits until the session of `pool`, which ended, is no longer the
    /// installed one.
    fn replaced(&self, pool: &Arc<Pool>) -> Result {
        let mut state = self.state.lock();
        while state
            .machine
            .installed()
            .is_some_and(|installed| Arc::ptr_eq(installed, pool))
        {
            if self.changes.wait_interruptible(&mut state) {
                return Err(ERESTARTSYS);
            }
        }
        Ok(())
    }

    /// Sends `request` on a connection of the installed session until it is
    /// answered, or until the core ends it after the loss of its connection.
    fn exchange<Q: Operation>(&self, request: &Request<'_, Q>) -> Result<Option<(Owned, Q)>> {
        self.exchange_in(None, request)
    }

    /// As [`Self::exchange`], in the session of `generation` when one is
    /// given, which ends the request with `None` once that session ended.
    fn exchange_in<Q: Operation>(
        &self,
        generation: Option<u64>,
        request: &Request<'_, Q>,
    ) -> Result<Option<(Owned, Q)>> {
        let since = self.refusals();
        loop {
            let pool = match (generation, request.unserved) {
                (None, Unserved::Waits) => self.connected(since)?,
                (None, Unserved::Fails) => self.connected_now(since)?,
                (Some(generation), _) => match self.serving(generation) {
                    Some(pool) => pool,
                    None => return Ok(None),
                },
            };
            let Some(lent) = pool.take(self)? else {
                if generation.is_some() {
                    return Ok(None);
                }
                // The session ended while this request waited for a
                // connection: it follows the reconnect path.
                self.replaced(&pool)?;
                continue;
            };
            let lost = match self.attempt(lent.connection(), request) {
                Attempt::Answered(mut owned, body) => {
                    // The thread of the connection reads the rest of a reply
                    // that went on past its read, and gives the connection
                    // back once the reply ended.
                    if owned.landing.has_stream() {
                        if let StreamConnection::Reclaimed = lent.leave_to_stream() {
                            drop(owned.landing.take_stream());
                        }
                    }
                    return Ok(Some((owned, body)));
                }
                Attempt::Dead => continue,
                Attempt::Failed(error) => return Err(error),
                Attempt::Left(error) => {
                    lent.leave_to_thread();
                    return Err(error);
                }
                Attempt::Lost(lost) => lost,
            };
            let source = lent.connection().clone();
            let fate = {
                // Settling a request sent only once ends only on a fatal
                // signal, so a non-fatal signal never leaves a mutation with
                // an unknown outcome.
                let once = replay::of(Q::OPCODE, request.body.open_flags()) == replay::Replay::Once;
                let _signals = once.then(FatalSignalsOnly::enter);
                self.fate_after_loss(
                    &pool,
                    &source,
                    Q::OPCODE,
                    lost.request_id,
                    lost.landing.kept_bound(),
                )
            };
            // The lost connection is given back after its request is
            // settled, since it is retired only once its request is. A
            // caller that leaves first leaves the request to the thread of
            // the connection, which settles it.
            let fate = match fate {
                Ok(fate) => fate,
                Err(error) => {
                    source.leave(lost.into_owed(Q::OPCODE));
                    return Err(error);
                }
            };
            drop(lent);
            // A request bound to one session is moot once that session
            // ended, since the server ended what the request changes with it.
            let ended = match generation {
                Some(_) => Decision::Moot,
                None => lost.decision,
            };
            // Every attempt lands in storage of its own, so a request can
            // always be sent again.
            match conclude(settled(fate), ended, true) {
                Concluded::Answer(kept) => return self.kept(&kept, lost, &source).map(Some),
                Concluded::SendAgain => {}
                Concluded::Fail => return Err(EIO),
                Concluded::Moot => return Ok(None),
            }
        }
    }

    /// The answer to the request that `lost` describes, from `kept`, the
    /// reply the server stored for it on `source`.
    fn kept<Q: Operation>(
        &self,
        kept: &[u8],
        lost: Unanswered<Q>,
        source: &Arc<Connection>,
    ) -> Result<(Owned, Q)> {
        let Unanswered {
            request_id,
            body,
            mut landing,
            orphan,
            ..
        } = lost;
        landing.read_kept(kept, request_id)?;
        Ok((
            Owned {
                landing,
                source: source.clone(),
                orphan,
            },
            body,
        ))
    }

    pub(crate) fn attempt<Q: Operation>(
        &self,
        connection: &Arc<Connection>,
        request: &Request<'_, Q>,
    ) -> Attempt<Q> {
        let replay = replay::of(Q::OPCODE, request.body.open_flags());
        // Cleanup storage must exist before the peer can admit a reference.
        let orphan = match request.body.cleanup(request.caller, request.node_id) {
            Ok(orphan) => orphan,
            Err(error) => return Attempt::Failed(error),
        };
        let data = request.page_data();
        let attempt = match RequestAttempt::new(connection, request, &data, orphan, replay) {
            Ok(attempt) => attempt,
            Err(AttemptBuildError::Claim(Claim::Dead)) => return Attempt::Dead,
            Err(AttemptBuildError::Claim(Claim::Allocation)) => return Attempt::Failed(ENOMEM),
            Err(AttemptBuildError::Local(error)) => return Attempt::Failed(error),
        };
        self.finish_attempt(connection, attempt, data)
    }

    /// Reply completion, interruption and loss share one outcome matrix. Only
    /// loss reaches the core's replay decision; a departed caller never does.
    fn finish_attempt<Q: Operation>(
        &self,
        connection: &Arc<Connection>,
        mut attempt: RequestAttempt<'_, Q>,
        data: PageData<'_>,
    ) -> Attempt<Q> {
        let outbound = Outbound {
            frame: &attempt.frame,
            reply_len: attempt.reply_len,
            data,
            data_len: attempt.data_len,
        };
        let transmit =
            connection.transmit(&mut attempt.claim.ticket, &outbound, attempt.reply.clone());
        // Transmission either arms the ticket or retires it before returning.
        attempt.claim.connection = None;
        let request_id = attempt.claim.ticket.request_id();
        let wait = match transmit {
            Transmit::Written => attempt
                .reply
                .wait(attempt.interrupt, || connection.cancel(request_id)),
            Transmit::Cancelled => {
                stats::record(stats::Event::Cancelled);
                return Attempt::Failed(ERESTARTSYS);
            }
            Transmit::Failed(error) => return Attempt::Failed(error),
            // A reply that was never armed is failed here, as the death of
            // the connection fails an armed one.
            Transmit::Dead => {
                attempt.reply.fail();
                attempt.reply.wait(attempt.interrupt, || {})
            }
        };
        match wait {
            Wait::Answered { landing, orphan } => {
                let owned = Owned {
                    landing,
                    source: connection.clone(),
                    orphan,
                };
                Attempt::Answered(owned, attempt.body)
            }
            Wait::Interrupted(error) => {
                stats::record(stats::Event::Interrupted);
                Attempt::Left(error)
            }
            Wait::Lost { landing, orphan } => Attempt::Lost(Unanswered {
                decision: attempt.claim.ticket.decide(sent_of(transmit)),
                request_id: attempt.claim.ticket.request_id(),
                body: attempt.body,
                landing,
                orphan,
                reply: attempt.reply,
            }),
        }
    }

    pub(crate) fn call<Q: Operation>(&self, request: Request<'_, Q>) -> Result<Q::Output> {
        self.call_from(request).map(|(output, _)| output)
    }

    /// As [`Self::call`], with the connection that carried the reply.
    pub(crate) fn call_from<Q: Operation>(
        &self,
        request: Request<'_, Q>,
    ) -> Result<(Q::Output, Arc<Connection>)> {
        self.call_telling(request).map_err(Error::from)
    }

    /// As [`Self::call_from`], telling a request that changed nothing apart
    /// from one whose outcome is unknown.
    pub(crate) fn call_telling<Q: Operation>(
        &self,
        request: Request<'_, Q>,
    ) -> core::result::Result<(Q::Output, Arc<Connection>), CallError> {
        let _scope = crate::task::NoFsScope::enter();
        let (owned, body) = self
            .exchange(&request)
            .map_err(CallError::Unknown)?
            .ok_or(CallError::Unknown(EIO))?;
        self.settle(owned, &body)
    }

    /// As [`Self::call_telling`], in the session of `generation` only: it
    /// never waits for a later session, and ends with `None` once that session
    /// ended.
    pub(crate) fn call_in<Q: Operation>(
        &self,
        generation: u64,
        request: Request<'_, Q>,
    ) -> core::result::Result<Option<Q::Output>, CallError> {
        let _scope = crate::task::NoFsScope::enter();
        let exchanged = self
            .exchange_in(Some(generation), &request)
            .map_err(CallError::Unknown)?;
        let Some((owned, body)) = exchanged else {
            return Ok(None);
        };
        self.settle(owned, &body).map(|(output, _)| Some(output))
    }

    /// The outcome of the answer `owned` to the request `body`, with the
    /// connection that carried it. What the reply leaves to clean up goes to
    /// the records.
    fn settle<Q: Operation>(
        &self,
        mut owned: Owned,
        body: &Q,
    ) -> core::result::Result<(Q::Output, Arc<Connection>), CallError> {
        let result = self.outcome(&owned, body);
        let source = owned.source.clone();
        if let Some(mut cleanup) = owned.orphan.take() {
            let disposition = if result.is_ok() {
                Disposition::Retain
            } else {
                Disposition::GiveBack
            };
            cleanup.carry(owned.landing);
            self.record(owned.source, cleanup, disposition);
        }
        result.map(|output| (output, source))
    }

    /// As [`Self::call`], for a read that asks for read-ahead: with the stream
    /// of the rest of the reply, when the reply went on past the read. A read
    /// does not need a reference, so its reply has nothing to clean up.
    pub(crate) fn call_ahead(
        &self,
        request: Request<'_, ReadRequest>,
    ) -> Result<(Read, Option<AheadStream>)> {
        let _scope = crate::task::NoFsScope::enter();
        let (mut owned, body) = self.exchange(&request)?.ok_or(EIO)?;
        let read = self.interpret(&owned, &body)?;
        Ok((read, owned.landing.take_stream()))
    }

    pub(crate) fn interpret<Q: Operation>(&self, owned: &Owned, body: &Q) -> Result<Q::Output> {
        self.outcome(owned, body).map_err(Error::from)
    }

    /// Only the server's refusal of the request is [`CallError::Unchanged`].
    fn outcome<Q: Operation>(
        &self,
        owned: &Owned,
        body: &Q,
    ) -> core::result::Result<Q::Output, CallError> {
        let frame = voidport_proto::frame::Frame::parse(owned.bytes(), &LIMITS)
            .map_err(|_| CallError::Unknown(self.poison_source(owned)))?;
        let (read, failed): (_, fn(Error) -> CallError) = match frame.response::<Q::Response>() {
            Ok(ResponseOutcome::Success(response)) => (
                body.extract(response.body(), response.payload(), &owned.landing),
                CallError::Unknown,
            ),
            Ok(ResponseOutcome::Error(status)) => (body.refused(status), CallError::Unchanged),
            Err(_) => return Err(CallError::Unknown(self.poison_source(owned))),
        };
        read.map_err(|error| match error {
            ExtractError::Local(error) => failed(error),
            ExtractError::Protocol(error) => {
                owned.source.poison(error);
                CallError::Unknown(EIO)
            }
        })
    }

    /// A late parser error belongs only to the connection that sent the reply.
    fn poison_source(&self, owned: &Owned) -> Error {
        owned
            .source
            .poison(voidport_proto::error::FramingError::LengthOverflow);
        EIO
    }

    /// The mount hears of the first reply of the session only.
    fn record_reply(&self, pool: &Pool) {
        if pool.record_reply() {
            self.state.lock().machine.record_reply(pool.generation());
        }
    }

    /// Reports to the mount that the session of `pool` ended over `reason`,
    /// once: requests wait until the probe brings a session back, and every
    /// reference of the session ended with it. Every connection of the session
    /// is closed by then.
    pub(crate) fn session_ended(&self, pool: &Pool, reason: Death) {
        let cause = match reason {
            Death::Protocol(_) => Cause::Protocol,
            Death::Closed | Death::Transport(_) | Death::Local(_) => Cause::Connection,
        };
        let mut state = self.state.lock();
        let lost = state.machine.lost(pool.generation(), cause);
        if lost == Lost::Ignored {
            return;
        }
        // Under the lock, so the grants of the session end before a later
        // session can serve the mount.
        self.lease.session_ended(pool.generation());
        let ended = self.records.lock().session_ended(pool.generation());
        stats::record(stats::Event::ConnectionLost);
        match reason {
            Death::Protocol(_) => {
                warn_limited!(
                    Protocol,
                    "the server sent a frame the protocol does not allow; the pending requests fail"
                );
            }
            Death::Local(message) => {
                warn_limited!(Transport, "the client failed: {message}");
            }
            _ => warn_limited!(
                Transport,
                "the server connection ended; requests wait until it is back"
            ),
        }
        state.bump();
        drop(state);
        self.changes.notify_all();
        ended.complete();
        self.retry_refused_cleanup();
    }

    /// The first step of a teardown that is decided: a mount without a session
    /// fails its waiting and later requests with `EIO`, and a connected mount
    /// stays connected for the final sync.
    pub(crate) fn stop_reconnecting(&self) {
        let mut state = self.state.lock();
        if state.machine.stop_reconnecting() {
            state.bump();
            drop(state);
            self.changes.notify_all();
        }
    }

    /// Ends peer waits without joining, including from a worker handle's drop
    /// and from the unmount, whose waits for a stalled server end with it.
    pub(crate) fn begin_close(&self) {
        self.shut(|connection| connection.bury(Death::Closed));
    }

    /// Moves the mount to closed and ends every connection of the installed
    /// session cleanly. Returns the ends of those connections.
    fn close_cleanly(&self) -> KVec<ClosedConnection> {
        let mut closed = KVec::new();
        self.shut(|connection| {
            let Some(end) = connection.close() else {
                return;
            };
            // An end that cannot be kept is cut at once.
            if closed.push(end.clone(), GFP_KERNEL).is_err() {
                end.abort();
            }
        });
        closed
    }

    /// Moves the mount to closed, which fails every waiting caller, ends every
    /// connection of the installed session with `end`, and stops dialling.
    fn shut(&self, end: impl FnMut(Arc<Connection>)) {
        let _scope = crate::task::NoFsScope::enter();
        let mut state = self.state.lock();
        let installed = state.machine.close();
        state.bump();
        drop(state);
        self.changes.notify_all();
        self.pause_ends.notify_all();
        if let Some(pool) = installed {
            pool.end(end);
            let ended = self.records.lock().session_ended(pool.generation());
            ended.complete();
            self.retry_refused_cleanup();
        }
        self.dialer.close();
    }

    /// A task that a fatal signal can stop ends each connection cleanly: the
    /// server reads every frame whole and then an end of file, and this task
    /// waits until the server has closed its side, while the thread of each
    /// connection, or this task when the session started no thread, reads and
    /// drops what still arrives. A fatal signal shuts both directions of every
    /// connection and ends the wait, and so does any signal that ends the read
    /// of this task. Any other task, a kernel thread among them, shuts both
    /// directions at once, since a signal cannot end its wait.
    pub(crate) fn close(&self) {
        let _scope = crate::task::NoFsScope::enter();
        self.lease.close();
        self.window.close();
        // Once the session has started a thread, every connection it installs
        // is read by a thread of its own.
        let threaded = self
            .threads
            .lock()
            .as_ref()
            .is_some_and(|threads| !threads.is_empty());
        match crate::task::current_killable() {
            Some(killable) if threaded => {
                let closed = self.close_cleanly();
                self.join_threads(Some((&closed, &killable)));
            }
            Some(_) => {
                for closed in self.close_cleanly() {
                    closed.drain();
                }
                self.join_threads(None);
            }
            None => {
                self.begin_close();
                self.join_threads(None);
            }
        }
        self.end_cleanup();
    }

    /// Joins every thread of the session, the ones started meanwhile
    /// included: the shutdown of each connection ended the reads, the end of
    /// the pool every wait for a connection, the cancellation every dial, and
    /// the closed phase the probe. With `draining`, it first waits until each
    /// thread has exited, so that the thread of each connection a clean close
    /// ended drains it. A fatal signal ends that wait and shuts both
    /// directions of those connections. Once none is left, no thread starts.
    fn join_threads(&self, draining: Option<(&KVec<ClosedConnection>, &Killable)>) {
        loop {
            let threads = {
                let mut threads = self.threads.lock();
                match &mut *threads {
                    Some(started) if !started.is_empty() => core::mem::take(started),
                    _ => {
                        *threads = None;
                        return;
                    }
                }
            };
            for thread in &threads {
                thread.cancel();
            }
            for thread in threads {
                if let Some((closed, killable)) = draining {
                    if thread.wait_exited_killable(killable).is_err() {
                        for closed in closed.iter() {
                            closed.abort();
                        }
                    }
                }
                thread.stop();
            }
        }
    }

    /// Wait for the core's delay or teardown. Teardown closes the machine and
    /// notifies changes under the same mutex as this wait.
    pub(crate) fn wait_backoff(&self, duration: Duration) {
        self.wait_backoff_unless(duration, |_| false);
    }

    /// Waits as [`Self::wait_backoff`] does, and ends early once `ended`
    /// returns true for the state. Only teardown and a notification of
    /// `pause_ends` wake it. Returns whether `ended` ended the wait.
    fn wait_backoff_unless(&self, duration: Duration, ended: impl Fn(&State) -> bool) -> bool {
        let deadline = now().saturating_add(duration);
        let mut state = self.state.lock();
        loop {
            if ended(&state) {
                return true;
            }
            if matches!(state.machine.phase(), Phase::Closed)
                || Thread::should_stop()
                || wait_until(&self.pause_ends, &mut state, deadline, now())
                    == DeadlineVerdict::Proceed
            {
                return false;
            }
        }
    }

    /// Waits for `duration` as [`Self::wait_backoff`] does, and returns
    /// whether the thread goes on: `false` once the mount closed or the thread
    /// is to stop.
    pub(crate) fn pause(&self, duration: Duration) -> bool {
        self.wait_backoff(duration);
        !Thread::should_stop() && !matches!(self.state.lock().machine.phase(), Phase::Closed)
    }
}

/// The thread of the connection `member` of `pool`: reads every reply on it
/// until it ends, gives the connection back after a reply no caller waits
/// for, settles what its loss left, drains it after a clean close, and starts
/// the probe thread when the session ended.
pub(crate) fn serve(session: Arc<Session>, pool: Arc<Pool>, member: Member) {
    let _scope = crate::task::NoFsScope::enter();
    let mut replied = false;
    let death = loop {
        let received = member.connection.receive();
        if !replied && matches!(received, Ok(Received::Taken | Received::Callerless(_))) {
            replied = true;
            session.record_reply(&pool);
        }
        match received {
            Ok(Received::Taken | Received::Dropped) => {}
            Ok(Received::Notification(notification)) => {
                if session.notified(&notification).is_err() {
                    break Death::Local("a notification could not be handled");
                }
            }
            Ok(Received::Callerless(cleanup)) => {
                if let Some(cleanup) = cleanup {
                    session.record(member.connection.clone(), cleanup, Disposition::GiveBack);
                }
                pool.give_back(&member);
            }
            Err(death) => break death,
        }
    };
    member.connection.bury(death);
    session.connection_ended(member.connection.identity());
    session.settle_loss(&pool, &member, death);
    // A clean close leaves the rest of the connection it ended to this
    // thread. The teardown goes on whether the server closed or the read
    // failed.
    if member.connection.death() == Some(Death::Closed) {
        member.connection.drain();
    }
    // The connection is freed before a probe thread that may have to wait
    // until it can start.
    drop(member);
    drop(pool);
    session.start_probe_thread();
}

impl Joiner for Session {
    fn spawn_dial(
        &self,
        body: impl FnOnce(Arc<Self>) + Send + 'static,
        cancel: impl Fn() + Send + 'static,
    ) -> Result {
        self.spawn(c"voidport-conn", body, cancel)
    }

    fn dial_joining(&self, token: &Token) -> core::result::Result<Dialed<()>, Dial> {
        self.dialer.join(token)
    }

    fn serve(this: Arc<Self>, pool: Arc<Pool>, member: Member) {
        serve(this, pool, member);
    }

    /// The refused cleanup records may be written on the connection now.
    fn joined(&self) {
        self.retry_refused_cleanup();
    }

    /// The thread of the connection reports the end of a connection that was
    /// not answered, which ends the session when it is the last one.
    fn ping(&self, member: &Member) {
        let request = Request::new(Caller::default(), 0, PingRequest::new());
        match self.attempt(&member.connection, &request) {
            Attempt::Answered(owned, body) => {
                // Any answer shows that the peer is alive. One that breaks the
                // protocol poisons the connection.
                if let Err(error) = self.interpret(&owned, &body) {
                    warn_limited!(
                        Transport,
                        "kernel received an error reply to ping: {error:?}"
                    );
                }
            }
            Attempt::Failed(error) => {
                warn_limited!(
                    Transport,
                    "kernel ping attempt failed before an answer: {error:?}"
                );
            }
            Attempt::Left(error) => {
                warn_limited!(
                    Transport,
                    "kernel ping attempt was interrupted before an answer: {error:?}"
                );
            }
            Attempt::Dead => {}
            Attempt::Lost(_loss_is_reported_by_the_connection_thread) => {}
        }
    }
}
