//! No node id, handle id or lock is rebuilt across a reconnect. The ids handed
//! out by the server never repeat across sessions and restarts, so an id the
//! kernel still has from before the reconnect refers to nothing in the new
//! session, and the server returns `ESTALE` for it (a node) or `EBADF` (a
//! handle). The kernel then heals the tree: entries expire, `ESTALE` makes the
//! VFS walk the path again, and descriptors open across the reconnect fail
//! until they are opened again.

mod ahead;
mod connection;
mod connection_log;
mod counts;
mod exchange;
mod forgets;
mod interrupt;
mod network_watch;
mod ops;
mod pool;
mod storage;
mod streams;
mod transport;
mod waiter;
mod wakeup;

pub use connection::{Data, EntrySink, Notice};
pub(crate) use connection_log::ConnectionLog;
pub use exchange::Interrupted;
pub use interrupt::{Interrupt, Origin, Raise};
pub use ops::{
    AttrChange, Listing, Lock, LockKind, NewFile, Placement, Streamed, TimeChange, XattrNames,
    XattrValue,
};
pub(crate) use streams::{Changes, EndedForChange, EndsStreams};
pub(crate) use waiter::Waiter;

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use rustix::io::Errno;
use tokio::sync::watch;
use voidport_memory::{Attempt, Buffer};
use voidport_proto::attr::Attr;
use voidport_proto::error::FramingError;
use voidport_proto::frame::Frame;
use voidport_proto::limits::{LIMITS, Part};
use voidport_proto::message::{RequestBody, RequestHead, ResponseBody, ResponseOutcome};
use voidport_session::backoff::{Pause, Pauses};
use voidport_session::handshake::{Failure, HandshakeError, TooLong};
use voidport_session::owed;
use voidport_session::probe::{Action as ProbeAction, Driver, Event};
use voidport_session::reconnect::{Cause, FIRST_GENERATION, Lost, Machine, Phase, Refusals, Serve};
use voidport_session::replay::OpenFlags;

use crate::url::Endpoint;
#[cfg(test)]
pub(crate) use connection::tests::{RefusingMemory, closing, entry, head, piece};
use connection::{Connection, Forget, Nothing, Unread};
use counts::Counts;
use exchange::Reply;
pub use pool::Connections;
#[cfg(test)]
pub(crate) use pool::tests::{endpoint_path, join_reply};
use pool::{Counted, Pool};
pub use voidport_memory::Memory;
pub use voidport_proto::ops::handshake::RemovedNames;
pub use voidport_session::cache::Pages;
pub use voidport_session::handshake::ROOT_NODE_ID;
use wakeup::{Wakeup, WatchFailures};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caller {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
}

impl Caller {
    pub(crate) fn request_head(self, node_id: u64) -> RequestHead {
        RequestHead::new(node_id, self.uid, self.gid, self.pid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub node_id: u64,
    pub generation: u64,
    pub attr: Attr,
}

impl Entry {
    fn of(entry: &voidport_proto::attr::EntryOut) -> Self {
        Self {
            node_id: entry.node_id.get(),
            generation: entry.generation.get(),
            attr: entry.attr,
        }
    }
}

#[derive(Debug)]
pub struct DirEntry {
    pub name: Buffer,
    pub entry: Entry,
    pub next_cookie: u64,
    pub entry_type: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountState {
    Connected,
    Reconnecting,
    Closed,
}

impl MountState {
    fn of(phase: Phase) -> Self {
        match phase {
            Phase::Connected => Self::Connected,
            Phase::Reconnecting => Self::Reconnecting,
            Phase::Closed => Self::Closed,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Target {
    pub endpoint: Endpoint,
    pub namespace: String,
    pub subpath: Buffer,
    /// Asked again by every session that a reconnect opens.
    pub removed_names: RemovedNames,
}

#[derive(Debug)]
pub struct Client {
    target: Arc<Target>,
    log: ConnectionLog,
    waiter: Waiter,
    state: Mutex<State>,
    changes: watch::Sender<u64>,
    memory: Arc<Memory>,
    /// Named instead of taken from the ambient context, because not every caller
    /// has one: [`Self::resume_recovery`] is reached from
    /// [`Mount::unmount`](crate::mount::Mount::unmount) on an ordinary blocking
    /// thread, and a bare `tokio::spawn` there panics for want of a reactor.
    runtime: tokio::runtime::Handle,
    me: OnceLock<Weak<Client>>,
    /// It lives on the mount, not on a connection, because the stream outlives
    /// its socket: when the connection it is subscribed on goes, the
    /// subscription is re-established on another and keeps feeding the same
    /// consumer. Unset until something subscribes, so a mount that never
    /// subscribes is byte-identical on the wire.
    notifications: Mutex<Option<tokio::sync::mpsc::UnboundedSender<Notice>>>,
    /// Unbounded, because a dispatch thread queues on it and must not wait.
    /// Each forget gives back lookups that the server answered, so the queue
    /// grows only as fast as lookups complete, and each pass of the sending
    /// task empties it.
    forgets: tokio::sync::mpsc::UnboundedSender<forgets::QueuedForget>,
    sending_forgets: tokio::task::AbortHandle,
    ending_streams: tokio::task::AbortHandle,
    streams: streams::Streams,
}

#[derive(Debug)]
struct State {
    machine: Machine<Arc<Pool>>,
    probe: Option<tokio::task::AbortHandle>,
    reason: Option<Death>,
    pauses: Pauses,
    tick: u64,
}

impl State {
    /// Cancelling is not synchronous, since an attempt already past its last
    /// suspension runs to its end. That is why the machine retires the token as
    /// well: the survivor can no longer transition the mount.
    fn cancel_probe(&mut self) {
        if let Some(probe) = self.probe.take() {
            probe.abort();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Death {
    Closed,
    Transport(String),
    Protocol(String),
    Local(String),
    /// The server is reachable but refuses to serve this mount. The
    /// configuration may come back, so the probe continues.
    Refused(String),
}

impl fmt::Display for Death {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("the mount closed the connection"),
            Self::Local(reason) => write!(f, "the client failed: {reason}"),
            Self::Transport(reason) | Self::Protocol(reason) | Self::Refused(reason) => {
                f.write_str(reason)
            }
        }
    }
}

impl Client {
    /// # Errors
    ///
    /// As [`Self::mount_with`].
    pub async fn mount(
        endpoint: &Endpoint,
        namespace: &str,
        subpath: &[u8],
        memory: Arc<Memory>,
    ) -> Result<Arc<Self>, ConnectError> {
        Self::mount_with(
            endpoint,
            namespace,
            subpath,
            RemovedNames::Ignored,
            memory,
            ConnectionLog::Plain,
            Waiter::timer(),
        )
        .await
    }

    /// The first handshake is not resilient: a mount that cannot be established
    /// is a mount error, not a mount that silently starts out reconnecting.
    /// Every buffer of the mount comes from `memory`, and a refusal parks the
    /// request that asked for it until a buffer of `memory` is released.
    ///
    /// # Errors
    ///
    /// A [`ConnectError`] for a server that cannot be reached, refuses the
    /// mount, or answers the handshake wrongly.
    pub(crate) async fn mount_with(
        endpoint: &Endpoint,
        namespace: &str,
        subpath: &[u8],
        removed_names: RemovedNames,
        memory: Arc<Memory>,
        log: ConnectionLog,
        waiter: Waiter,
    ) -> Result<Arc<Self>, ConnectError> {
        let target = Arc::new(Target {
            endpoint: endpoint.clone(),
            namespace: namespace.to_owned(),
            subpath: memory.copied(subpath).await,
            removed_names,
        });
        let (first, token) = Connection::open(&target, FIRST_GENERATION, &memory).await?;
        let first = pool::First::new(first, &memory).await;
        let (changes, _) = watch::channel(0);
        let runtime = tokio::runtime::Handle::current();
        let mut unwatched = None;
        let (forgets, queued) = tokio::sync::mpsc::unbounded_channel();
        let client = Arc::new_cyclic(|me| {
            let sending_forgets = runtime
                .spawn(forgets::send_queued(me.clone(), queued))
                .abort_handle();
            let ending_streams = runtime
                .spawn(streams::end_on_pressure(me.clone(), Arc::clone(&memory)))
                .abort_handle();
            let (pool, first) = Pool::open(
                me.clone(),
                Arc::clone(&target),
                FIRST_GENERATION,
                token,
                Arc::clone(&memory),
                runtime.clone(),
                first,
            );
            unwatched = Some(first);
            Self {
                target,
                log,
                waiter,
                state: Mutex::new(State {
                    machine: Machine::connected(pool),
                    probe: None,
                    reason: None,
                    pauses: Pauses::seeded(seed()),
                    tick: 0,
                }),
                changes,
                memory,
                runtime,
                me: OnceLock::new(),
                notifications: Mutex::new(None),
                forgets,
                sending_forgets,
                ending_streams,
                streams: streams::Streams::default(),
            }
        });
        let _fresh_lock_is_empty = client.me.set(Arc::downgrade(&client));
        // The loss of the first connection is reported through the reference of
        // the pool to the mount, which leads nowhere until the mount exists, and
        // the probe the report starts needs `me`.
        if let Some(first) = unwatched {
            first.watch();
        }
        Ok(client)
    }

    /// Always 1: every handshake refuses a server that announces anything else,
    /// and the allocator of the server never hands that number to anything but a
    /// mount root, which makes it the one id that survives a reconnect.
    #[must_use]
    pub fn root_node_id(&self) -> u64 {
        ROOT_NODE_ID
    }

    #[must_use]
    pub fn state(&self) -> MountState {
        MountState::of(self.lock().machine.phase())
    }

    /// The phase word alone cannot tell "never left Connected" from "died and
    /// came back": a watch receiver coalesces, so a session replaced inside one
    /// scheduling gap of an observer wakes it once, reading `Connected`. The
    /// generation is monotonic, so it makes that flap visible.
    #[must_use]
    pub fn connected_generation(&self) -> Option<u64> {
        self.lock().machine.connected_generation()
    }

    pub(crate) fn subscription_key(&self) -> Option<(u64, u64)> {
        let pool = self.current()?;
        pool.subscribed_id().map(|id| (pool.generation(), id))
    }

    #[must_use]
    pub fn connections(&self) -> Option<Connections> {
        self.current().map(|pool| pool.connections())
    }

    #[must_use]
    pub fn death(&self) -> Option<Death> {
        let state = self.lock();
        match state.machine.phase() {
            Phase::Connected => None,
            Phase::Reconnecting => state.reason.clone(),
            Phase::Closed => Some(Death::Closed),
        }
    }

    /// The FUSE library reuses its buffer when the callback returns, so the
    /// names and the data of a request are copied out of it, and a lost
    /// connection may require sending them again. Made on the thread of the
    /// callback, which is not one of the runtime: a refusal parks that call until
    /// a buffer of this mount is released.
    #[must_use]
    pub fn copy_of(&self, data: &[u8]) -> Buffer {
        self.memory.obtain_blocking(|attempt| attempt.copied(data))
    }

    /// A refusal parks the asking request, as [`Self::buffer`] does.
    pub async fn copy(&self, data: &[u8]) -> Buffer {
        self.memory.copied(data).await
    }

    /// A refusal parks the asking request, and never the reader task, until a
    /// buffer of this mount is released, which a reply arriving for any request
    /// in flight brings about.
    pub async fn buffer(&self, len: usize) -> Buffer {
        self.memory.buffer(len, 1).await
    }

    pub(crate) fn memory(&self) -> &Arc<Memory> {
        &self.memory
    }

    /// It never waits for a caller that is mid-write, which keeps teardown
    /// bounded when the peer has stopped reading.
    pub fn close(&self) {
        let mut state = self.lock();
        let installed = state.machine.close();
        state.cancel_probe();
        // The forgets still queued name nodes of the session that ends here.
        self.sending_forgets.abort();
        self.ending_streams.abort();
        if let Some(pool) = installed {
            pool.close(&Death::Closed);
        }
        self.announce(&mut state);
    }

    /// Recovery ends from here on in every phase, so a server breaking away after
    /// this call neither starts a probe behind the teardown nor leaves callbacks
    /// waiting that the teardown is about to fail anyway. A mount that is
    /// Connected keeps its connection, because the teardown order closes the
    /// connection only after the kernel unmount, or at a second signal.
    pub fn stop_reconnecting(&self) {
        let mut state = self.lock();
        let closed = state.machine.stop_reconnecting();
        state.cancel_probe();
        if closed {
            self.announce(&mut state);
        }
    }

    /// The bar holds until the pause is lifted, so a connection dying
    /// mid-unmount cannot start a probe either, and an attempt already past its
    /// last await cannot install itself. The phase is left as it was, because the
    /// kernel may yet refuse the unmount (see [`Self::resume_recovery`]).
    pub fn pause_recovery(&self) {
        let mut state = self.lock();
        state.machine.pause_recovery();
        state.cancel_probe();
    }

    /// A recovery that ended is never resumed: only a pause is lifted here.
    pub fn resume_recovery(&self) {
        // Taken before the core is asked for an attempt, so that a client that
        // cannot spawn one never leaves the machine holding a token for a task
        // nobody started.
        let Some(me) = self.weak() else { return };
        let mut state = self.lock();
        if let Some(token) = state.machine.resume_recovery() {
            self.spawn_probe(&mut state, me, token);
        }
    }

    /// What a request takes when it starts, and hands to [`Self::connected`]
    /// each time it asks for a session.
    fn refusals(&self) -> Refusals {
        self.lock().machine.refusals()
    }

    /// # Errors
    ///
    /// `EIO` once the mount is closed, and once the server refused the session
    /// or broke the protocol after `since` was taken.
    async fn connected(&self, since: Refusals) -> Result<Arc<Pool>, Errno> {
        loop {
            let mut changes = {
                let state = self.lock();
                match state.machine.serve(since) {
                    Serve::Now { connection } => return Ok(Arc::clone(connection)),
                    Serve::Fail => return Err(Errno::IO),
                    Serve::Wait => self.changes.subscribe(),
                }
            };
            let _sender_gone_ends_the_wait_too = changes.changed().await;
        }
    }

    /// Waits until the requests of the mount fail, and returns the error they
    /// fail with, as [`Self::connected`] decides it. Pending while a session
    /// serves the mount.
    pub(crate) async fn fails_requests(&self) -> Errno {
        let since = self.refusals();
        loop {
            match self.connected(since).await {
                Ok(pool) => self.moved_on_from(&pool).await,
                Err(errno) => return errno,
            }
        }
    }

    /// The end of a session is reported to the mount just after the session ends.
    /// A request that asked for a session in between would be handed the ended
    /// one again, and again, without ever waiting. Subscribing under the lock the
    /// report changes the phase under makes the wait race-free.
    async fn moved_on_from(&self, ended: &Pool) {
        let mut changes = {
            let state = self.lock();
            if state.machine.serving(ended.generation()).is_none() {
                return;
            }
            self.changes.subscribe()
        };
        let _sender_gone_ends_the_wait_too = changes.changed().await;
    }

    /// Never waits, for a request with nothing to wait for, such as a `forget`.
    fn current(&self) -> Option<Arc<Pool>> {
        self.lock().machine.installed().map(Arc::clone)
    }

    /// # Errors
    ///
    /// The errno the server answered with, `EIO` for a mount that closed or
    /// whose server refused the session while the request waited, and for a
    /// non-idempotent request lost in flight, the errno the kernel
    /// returns for a name or a value longer than the kernel interface accepts,
    /// and `EINTR` for a request ended by the interrupt.
    async fn call<Q, R, T, C>(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        body: &Q,
        payload: &[u8],
        extract: fn(&R, &[u8], &Attempt<'_>) -> Result<T, Unread>,
    ) -> Result<T, Errno>
    where
        Q: RequestBody,
        R: ResponseBody + 'static,
        T: 'static,
        C: Counts<T>,
    {
        let request = Outgoing {
            node_id,
            open: OpenFlags::NONE,
            body,
            payload,
            data: &[],
            overflow: connection::Overflow::Fault,
            changes: streams::Changes::Nothing,
        };
        self.call_on::<Q, R, T, C>(origin, &request, extract)
            .await
            .map(|(value, _)| value)
    }

    /// A replayed request is answered by the session whose connection carried its
    /// last attempt, not necessarily the one it was first written to. The
    /// generation of the mount read around the call cannot say which, so the
    /// answering connection is the source.
    ///
    /// `C` names what a value counts on the server, which is given back for a
    /// reply that comes after its caller left.
    async fn call_on<Q, R, T, C>(
        &self,
        origin: Origin<'_>,
        request: &Outgoing<'_, Q>,
        extract: fn(&R, &[u8], &Attempt<'_>) -> Result<T, Unread>,
    ) -> Result<(T, u64), Errno>
    where
        Q: RequestBody,
        R: ResponseBody + 'static,
        T: 'static,
        C: Counts<T>,
    {
        const {
            assert!(
                C::OWED.same(owed::of(R::OPCODE)),
                "the reply counts what the session core does not owe for its opcode"
            );
        };
        let (Nothing, answered) = self
            .exchange(origin, R::OPCODE, request, Nothing, kept_bound::<R>())
            .await
            .or_hand_over(move |&Nothing, answer, attempt| {
                let value = reply_value(&answer.frame, |body, payload| {
                    extract(body, payload, attempt)
                })?;
                match value {
                    Ok(value) => Ok(C::counted(&value, attempt)?),
                    Err(_) => Ok(Counted::default()),
                }
            })
            .map_err(|Interrupted| Errno::INTR)?;
        // Only a moot operation answers without a reply, and those take
        // `call_moot`. A caller here that reaches this arm has lost its
        // connection and gets what every lost request gets.
        let Reply::Answered(connection, answer) = answered? else {
            return Err(Errno::IO);
        };
        let value = self
            .memory
            .try_obtain(|attempt| {
                reply_value(&answer.frame, |body, payload| {
                    extract(body, payload, attempt)
                })
            })
            .await
            .unwrap_or_else(|fault| Err(poison(&connection, fault)))?;
        Ok((value, connection.generation()))
    }

    /// An attempt lost with its session is not an error: the handle it names is
    /// gone either way, so the guest is told the close succeeded. It never
    /// waits: with no session installed, every handle of the mount belongs to
    /// a session that ended, and the request is moot.
    async fn call_moot<Q, R>(
        &self,
        caller: Caller,
        node_id: u64,
        body: &Q,
        payload: &[u8],
    ) -> Result<(), Errno>
    where
        Q: RequestBody,
        R: ResponseBody,
    {
        if self.current().is_none() {
            return Ok(());
        }
        let request = Outgoing {
            node_id,
            open: OpenFlags::NONE,
            body,
            payload,
            data: &[],
            overflow: connection::Overflow::Fault,
            changes: streams::Changes::Nothing,
        };
        let (Nothing, answered) = self
            .exchange(
                Origin::detached(caller),
                R::OPCODE,
                &request,
                Nothing,
                kept_bound::<R>(),
            )
            .await
            .or_hand_over(|&Nothing, _, _| Ok(Counted::default()))
            .map_err(|Interrupted| Errno::INTR)?;
        match answered? {
            Reply::Answered(connection, answer) => {
                interpret::<R, ()>(&connection, &answer.frame, |_, _| Ok(()))
            }
            Reply::Moot => Ok(()),
        }
    }

    /// It never waits, and a mount with no session installed drops it, since a
    /// `forget` whose session is gone names a node that died with the session.
    async fn forget_now(&self, forget: Forget) {
        if let Some(pool) = self.current() {
            pool.forget(&[forget]).await;
        }
    }

    /// A mount with another session installed, or none, drops them: the
    /// lookups they give back were counted by a session that is gone.
    async fn forget_within(&self, generation: u64, forgets: &[Forget]) {
        if let Some(pool) = self.serving(generation) {
            pool.forget(forgets).await;
        }
    }

    /// `None` for a mount with another session installed, or none: a lookup
    /// that session counted went with it.
    fn serving(&self, generation: u64) -> Option<Arc<Pool>> {
        self.lock().machine.serving(generation).map(Arc::clone)
    }

    /// This is where session losses coalesce: the pool reports one when a join
    /// is refused and when the last connection of the session, the subscribed one
    /// included, is lost, and the core discards every report that names a
    /// generation the mount has already replaced.
    fn session_lost(&self, generation: u64, reason: Death) {
        let mut state = self.lock();
        let cause = match reason {
            Death::Protocol(_) => Cause::Protocol,
            Death::Closed | Death::Transport(_) | Death::Local(_) | Death::Refused(_) => {
                Cause::Connection
            }
        };
        match state.machine.lost(generation, cause) {
            Lost::Ignored => return,
            Lost::Reconnecting => match cause {
                Cause::Protocol => tracing::warn!(
                    %reason,
                    "the server sent a frame the protocol does not allow; the pending requests fail"
                ),
                Cause::Connection => self.log.interrupted(&self.target.endpoint, &reason),
            },
            Lost::Closed => {}
        }
        state.reason = Some(reason);
        self.announce(&mut state);
        self.start_probe(&mut state);
    }

    fn session_replied(&self, generation: u64) {
        self.lock().machine.record_reply(generation);
    }

    fn touch(&self) {
        let mut state = self.lock();
        self.announce(&mut state);
    }

    fn probe_action(
        &self,
        driver: &mut Driver,
        event: Event,
        reason: Option<Death>,
    ) -> ProbeAction {
        let mut state = self.lock();
        let State {
            machine, pauses, ..
        } = &mut *state;
        let action = driver.advance(event, machine, pauses);
        if let ProbeAction::Refused { repeated } = action {
            if let Some(reason) = reason {
                if !repeated {
                    tracing::warn!(
                        %reason,
                        "the server refuses to serve this mount; the waiting requests fail"
                    );
                }
                state.reason = Some(reason);
            }
            self.announce(&mut state);
        }
        action
    }

    /// The core says whether this attempt may install at all: a torn-down mount,
    /// a paused recovery and a superseded attempt each answer no. It hands a
    /// session it will not take straight back to be closed, which keeps a mount
    /// from ever holding two live sessions and splitting its callbacks across
    /// them.
    fn install(&self, opened: Opened, probe: u64) {
        let Opened {
            first,
            token,
            generation,
        } = opened;
        let Some(me) = self.weak() else { return };
        let (pool, first) = Pool::open(
            me,
            Arc::clone(&self.target),
            generation,
            token,
            Arc::clone(&self.memory),
            self.runtime.clone(),
            first,
        );
        let mut state = self.lock();
        if let Err(refused) = state.machine.install(probe, generation, pool) {
            refused.close(&Death::Closed);
            return;
        }
        // Read once the mount holds the session, the only session a report of
        // its end is acted on for.
        first.watch();
        state.reason = None;
        // The task that installed a session is done, so its handle is let go with
        // the token the core just retired.
        state.probe = None;
        self.log.reconnected(&self.target.endpoint);
        self.announce(&mut state);
    }

    /// Spawns an attempt under the token that the core returns, if it returns
    /// one.
    fn start_probe(&self, state: &mut MutexGuard<'_, State>) {
        // Taken before the core is asked for an attempt: a client that cannot
        // spawn a task must not leave the machine holding a token for one nobody
        // started. The reference is set the moment the client is built, before
        // anything can lose a connection.
        let Some(me) = self.weak() else { return };
        if let Some(token) = state.machine.start_probe() {
            self.spawn_probe(state, me, token);
        }
    }

    fn spawn_probe(&self, state: &mut MutexGuard<'_, State>, me: Weak<Client>, token: u64) {
        state.probe = Some(self.runtime.spawn(reconnect(me, token)).abort_handle());
    }

    /// Done under the state lock, so that a caller subscribing under that same
    /// lock cannot miss the next one.
    fn announce(&self, state: &mut MutexGuard<'_, State>) {
        state.tick += 1;
        let _nobody_subscribed = self.changes.send(state.tick);
    }

    fn weak(&self) -> Option<Weak<Client>> {
        self.me.get().cloned()
    }

    /// Every transition bumps the tick under the state lock, so a consumer that
    /// subscribes and then reads [`Self::state`] cannot miss one.
    #[must_use]
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// `false` means one is already routed and the caller may not open a second.
    /// There is exactly one notification stream on a connection, and the server
    /// has no way to say which of two consumers a frame is for, so a second sink
    /// could only replace the first and starve a consumer that believes it is
    /// listening. A sink whose consumer has dropped its receiver does not stand
    /// in the way of a new one.
    pub(crate) fn route_notifications(
        &self,
        sink: tokio::sync::mpsc::UnboundedSender<Notice>,
    ) -> bool {
        {
            let mut routed = self
                .notifications
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if routed.as_ref().is_some_and(|held| !held.is_closed()) {
                return false;
            }
            *routed = Some(sink.clone());
        }
        if let Some(connection) = self.current().and_then(|pool| pool.subscribed()) {
            connection.route_notifications(sink);
        }
        true
    }

    fn notification_route(&self) -> Option<tokio::sync::mpsc::UnboundedSender<Notice>> {
        self.notifications
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .filter(|sink| !sink.is_closed())
    }

    /// The sink of the connection is left as it is: frames sent into a channel
    /// nobody holds are dropped, and the next subscription installs its own on
    /// the connection it subscribes on.
    pub(crate) fn release_notifications(&self) {
        *self
            .notifications
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Client {
    /// A safety net under the unmount path, which closes explicitly and in
    /// order.
    fn drop(&mut self) {
        self.close();
    }
}

/// One per mount at a time, owned by the state machine and cancelled by
/// teardown, so that a dial or a pause in flight never delays an unmount.
/// `token` identifies this task to the mount. Every transition of the task
/// first checks that `token` is still the current one, because an abort takes
/// effect only at the next await and this task may already be past its last.
async fn reconnect(client: Weak<Client>, token: u64) {
    let mut driver = Driver::new(token);
    let mut event = Event::Continue;
    let mut established = None;
    let mut reason = None;
    let mut failure = None;
    let mut wakeup = Wakeup::default();
    let mut watch_failures = WatchFailures::default();
    loop {
        let Some(client) = client.upgrade() else {
            return;
        };
        match client.probe_action(&mut driver, event, reason.take()) {
            ProbeAction::Dial { generation } => {
                wakeup = Wakeup::before_dial(&client.target.endpoint).unwrap_or_else(|error| {
                    watch_failures.report(&client.target.endpoint, &error);
                    Wakeup::default()
                });
                event = match Connection::open(&client.target, generation, &client.memory).await {
                    Ok((first, token)) => {
                        established = Some(Opened {
                            first: pool::First::new(first, &client.memory).await,
                            token,
                            generation,
                        });
                        Event::Dialed(Ok(()))
                    }
                    Err(error) => {
                        let (class, death) = connect_failure(&error);
                        wakeup = std::mem::take(&mut wakeup).after(class);
                        reason = Some(death);
                        failure = Some(error);
                        Event::Dialed(Err(class))
                    }
                };
            }
            ProbeAction::Refused { .. } => event = Event::Continue,
            ProbeAction::Prepare => event = Event::Prepared(established.is_some()),
            ProbeAction::Install => {
                if let Some(opened) = established.take() {
                    client.install(opened, token);
                }
                return;
            }
            ProbeAction::Pause {
                pause,
                attempt,
                report,
            } => {
                client.log.attempt_failed(
                    &client.target.endpoint,
                    attempt,
                    report,
                    failure.take().as_ref(),
                );
                let wakeup = std::mem::take(&mut wakeup);
                event = wait_out(client, pause, wakeup, &mut watch_failures).await;
            }
            ProbeAction::RepliedToNothing { pause } => {
                let wakeup = std::mem::take(&mut wakeup);
                event = wait_out(client, pause, wakeup, &mut watch_failures).await;
            }
            ProbeAction::Stop => return,
        }
    }
}

/// Drops the client first, so a pause does not extend the life of a dropped
/// mount. A watch that fails leaves the rest of the pause to its timer.
async fn wait_out(
    client: Arc<Client>,
    pause: Pause,
    wakeup: Wakeup,
    watch_failures: &mut WatchFailures,
) -> Event {
    let mut waiting = client.waiter.wait(pause);
    let target = Arc::clone(&client.target);
    drop(client);
    tokio::select! {
        () = &mut waiting => {}
        fired = wakeup.fired() => {
            if let Err(error) = fired {
                watch_failures.report(&target.endpoint, &error);
                waiting.await;
            }
        }
    }
    Event::Continue
}

#[derive(Debug)]
struct Opened {
    first: pool::First,
    token: Buffer,
    generation: u64,
}

#[derive(Clone, Copy)]
struct Outgoing<'a, Q> {
    node_id: u64,
    open: OpenFlags,
    body: &'a Q,
    payload: &'a [u8],
    data: &'a [u8],
    overflow: connection::Overflow,
    changes: streams::Changes,
}

/// No request whose reply is kept carries a variable part in it but a listing,
/// whose bound its caller states.
const fn kept_bound<R: ResponseBody>() -> usize {
    let reply = voidport_proto::frame::FrameWriter::response_len::<R>(0);
    let error = voidport_proto::frame::FrameWriter::ERROR_RESPONSE_LEN;
    if reply > error { reply } else { error }
}

/// Nothing about it needs to be unpredictable, only uncorrelated between two
/// mounts that lost the same server, so that they do not retry in lockstep. The
/// hash builder the standard library seeds from the system is exactly that much
/// randomness with no dependency behind it.
fn seed() -> u64 {
    use std::hash::{BuildHasher as _, Hasher as _, RandomState};

    RandomState::new().build_hasher().finish()
}

fn connect_failure(error: &ConnectError) -> (Failure, Death) {
    let failure = failure(error);
    let reason = error.to_string();
    let death = match (failure, error) {
        (Failure::NothingListens | Failure::Transport, _) => Death::Transport(reason),
        (_, ConnectError::Protocol { .. }) => Death::Protocol(reason),
        _ => Death::Refused(reason),
    };
    (failure, death)
}

fn failure(error: &ConnectError) -> Failure {
    match error {
        ConnectError::Refused { status } => {
            Failure::Refused(voidport_session::handshake::Refusal::from_linux_errno(
                errno_of(*status).raw_os_error(),
            ))
        }
        ConnectError::RootNodeId { .. } | ConnectError::Protocol { .. } => {
            Failure::InvalidHandshake
        }
        ConnectError::Connect { source, .. } => source
            .raw_os_error()
            .map_or(Failure::Transport, Failure::of_connect_errno),
        ConnectError::Transport { .. } => Failure::Transport,
        ConnectError::TooLong => Failure::Local,
    }
}

/// Every failure here poisons the connection exactly as a bad frame read off
/// the socket would.
fn interpret<R: ResponseBody, T>(
    connection: &Connection,
    bytes: &[u8],
    extract: impl FnOnce(&R, &[u8]) -> Result<T, FramingError>,
) -> Result<T, Errno> {
    reply_value(bytes, extract).unwrap_or_else(|fault| Err(poison(connection, fault)))
}

/// The inner `Err` is the errno a well-formed reply reports.
fn reply_value<R: ResponseBody, T, E: From<FramingError>>(
    bytes: &[u8],
    extract: impl FnOnce(&R, &[u8]) -> Result<T, E>,
) -> Result<Result<T, Errno>, E> {
    match Frame::parse(bytes, &LIMITS)?.response::<R>()? {
        ResponseOutcome::Success(response) => extract(response.body(), response.payload()).map(Ok),
        ResponseOutcome::Error(status) => Ok(Err(errno_of(status))),
    }
}

/// The mount notices through the reader task, which watches the same connection
/// and wakes as soon as its socket is shut down.
fn poison(connection: &Connection, fault: FramingError) -> Errno {
    connection.poison(fault);
    Errno::IO
}

/// The only thing a well-formed request can get wrong here is a part longer
/// than the interface of the kernel takes.
fn unencodable(error: FramingError) -> Errno {
    match error {
        FramingError::RegionTooLong {
            part: Part::Name | Part::Path,
            ..
        } => Errno::NAMETOOLONG,
        FramingError::RegionTooLong {
            part: Part::XattrName,
            ..
        } => Errno::RANGE,
        FramingError::RegionTooLong { .. } => Errno::TOOBIG,
        error => {
            tracing::error!(%error, "a request could not be encoded");
            Errno::IO
        }
    }
}

fn errno_of(status: i32) -> Errno {
    Errno::from_raw_os_error(-status)
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConnectError {
    #[error("cannot connect to {endpoint}")]
    Connect {
        endpoint: String,
        #[source]
        source: io::Error,
    },
    #[error("the handshake with {endpoint} failed")]
    Transport {
        endpoint: String,
        #[source]
        source: io::Error,
    },
    #[error("the server refused the mount: {}", io::Error::from_raw_os_error(-status))]
    Refused { status: i32 },
    #[error("the server's handshake reply is malformed: {reason}")]
    Protocol { reason: String },
    #[error("the server announced root node id {announced}, and a FUSE mount root is {expected}")]
    RootNodeId { announced: u64, expected: u64 },
    #[error("{}", TooLong)]
    TooLong,
}

impl From<HandshakeError> for ConnectError {
    /// Two classes have a mount error of their own, because an operator acting
    /// on them acts differently: a refusal names the answer of the server, and
    /// the root node id names what was announced. The rest are one thing to an
    /// operator: the peer is not speaking this protocol.
    fn from(error: HandshakeError) -> Self {
        match error {
            HandshakeError::Refused { status } => Self::Refused { status },
            HandshakeError::RootNodeId {
                announced,
                expected,
            } => Self::RootNodeId {
                announced,
                expected,
            },
            other => Self::Protocol {
                reason: other.to_string(),
            },
        }
    }
}

impl From<TooLong> for ConnectError {
    fn from(TooLong: TooLong) -> Self {
        Self::TooLong
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn refusal_errnos_are_mapped_without_changing_the_shared_disposition() {
        use voidport_session::handshake::Refusal;
        for value in 1..=4095 {
            let errno = Errno::from_raw_os_error(value);
            assert_eq!(
                failure(&ConnectError::Refused {
                    status: -errno.raw_os_error()
                }),
                Failure::Refused(Refusal::from_linux_errno(value)),
            );
            assert_eq!(
                failure(&ConnectError::Transport {
                    endpoint: "test".to_owned(),
                    source: io::Error::from_raw_os_error(errno.raw_os_error()),
                }),
                Failure::Transport
            );
        }
    }

    #[test]
    fn a_reachable_server_that_says_no_refuses_and_an_unreachable_one_does_not() {
        use voidport_session::handshake::Refusal;
        assert!(matches!(
            connect_failure(&ConnectError::Refused { status: -2 }),
            (Failure::Refused(Refusal::Other), Death::Refused(_))
        ));
        assert!(matches!(
            connect_failure(&ConnectError::RootNodeId {
                announced: 7,
                expected: 1
            }),
            (Failure::InvalidHandshake, Death::Refused(_))
        ));
        assert!(matches!(
            connect_failure(&ConnectError::Protocol {
                reason: "nonsense".to_owned()
            }),
            (Failure::InvalidHandshake, Death::Protocol(_))
        ));
        let connect = |errno: Errno| ConnectError::Connect {
            endpoint: "127.0.0.1:1".to_owned(),
            source: io::Error::from_raw_os_error(errno.raw_os_error()),
        };
        for errno in [Errno::CONNREFUSED, Errno::CONNRESET, Errno::NOENT] {
            assert!(
                matches!(
                    connect_failure(&connect(errno)),
                    (Failure::NothingListens, Death::Transport(_))
                ),
                "a server that is not there yet is exactly what the probe waits for: {errno}"
            );
        }
        assert!(matches!(
            connect_failure(&connect(Errno::HOSTUNREACH)),
            (Failure::Transport, Death::Transport(_))
        ));
    }

    #[test]
    fn a_transient_refusal_keeps_the_mount_retrying() {
        use voidport_session::handshake::Disposition;
        // A handshake `EMFILE` is the host of the server out of descriptors. They
        // may come back, so this is not the configuration refusal that fails
        // the requests waiting for a session.
        assert_eq!(
            failure(&ConnectError::Refused {
                status: -Errno::MFILE.raw_os_error(),
            })
            .disposition(),
            Disposition::Retry,
            "a host out of descriptors is a resource, not a configuration"
        );
        assert_eq!(
            failure(&ConnectError::Refused {
                status: -Errno::NOENT.raw_os_error(),
            })
            .disposition(),
            Disposition::Unservable,
            "an unknown namespace only comes back through the configuration"
        );
    }

    /// The waiter of the test ends each pause when the test lets it, so the
    /// lines are counted by attempt and no timer runs.
    #[tokio::test]
    async fn nothing_listening_is_reported_while_the_pause_grows_and_then_as_a_wait() {
        use tokio::io::AsyncWriteExt as _;

        let (output, _logging) = capture_log();
        let path = endpoint_path("nothing-listens");
        let endpoint = Endpoint::Unix { path: path.clone() };
        let listener = tokio::net::UnixListener::bind(&path).expect("a listener");
        let serving = async {
            let (mut accepted, _) = listener.accept().await.expect("the mount dials");
            let reply = join_reply(voidport_session::handshake::HELLO_REQUEST_ID, 1, b"t");
            accepted.write_all(&reply).await.expect("the reply");
            accepted
        };
        let (sender, mut probe_waits) = tokio::sync::mpsc::unbounded_channel();
        let waiter = Waiter::new(move |_pause| {
            let (resume, resumed) = tokio::sync::oneshot::channel::<()>();
            sender.send(resume).expect("the test takes every pause");
            async move {
                let _resumed_or_ended = resumed.await;
            }
        });
        let mounted = Client::mount_with(
            &endpoint,
            "",
            b"",
            RemovedNames::Ignored,
            Memory::host(),
            ConnectionLog::Mount(PathBuf::from("/mnt/project")),
            waiter,
        );
        let (client, mut accepted) = tokio::join!(mounted, serving);
        let client = client.expect("the mount");
        // A session that replied ends the outage before it, so the pauses of the
        // next one start over.
        refuse_a_statfs(&client, &mut accepted).await;
        drop(listener);
        std::fs::remove_file(&path).expect("the socket file goes");
        drop(accepted);

        let widest = u16::BITS;
        for _ in 1..widest + 2 {
            let resume = probe_waits.recv().await.expect("the probe pauses");
            resume.send(()).expect("the probe waits for its pause");
        }
        let _last = probe_waits.recv().await.expect("the probe pauses");

        let output = output.text();
        for attempt in 1..=widest {
            let refused = format!(
                "WARN Reconnect attempt {attempt} was refused because voidportd is not running at {endpoint}. File operations under /mnt/project are waiting. No operation has failed and no data has been lost. The client will try again after a longer pause. Start voidportd on the host to restore the share."
            );
            let with_fields =
                format!("{refused} attempts={attempt} error=cannot connect to {endpoint}");
            assert_eq!(
                output.count(&with_fields),
                1,
                "attempt {attempt}:\n{output}"
            );
        }
        let still_waiting = format!(
            "INFO The client is still waiting for voidportd at {endpoint} and retries automatically. File operations under /mnt/project continue to wait without data loss. Start voidportd on the host to end the wait."
        );
        assert_eq!(output.count(&still_waiting), 2, "{output}");
        for attempt in [widest + 1, widest + 2] {
            let with_fields =
                format!("{still_waiting} attempts={attempt} error=cannot connect to {endpoint}");
            assert_eq!(
                output.count(&with_fields),
                1,
                "attempt {attempt}:\n{output}"
            );
        }
        client.close();
    }

    /// The stand-in server completes each handshake and ends the session at the
    /// first request, which every next session is sent again. The waiter ends
    /// each pause at once, so the test counts turns and no timer runs.
    #[tokio::test]
    async fn a_session_that_replied_to_nothing_widens_the_pause_on_each_turn() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let path = endpoint_path("replied-to-nothing");
        let endpoint = Endpoint::Unix { path: path.clone() };
        let listener = tokio::net::UnixListener::bind(&path).expect("a listener");
        let serving = tokio::spawn(async move {
            loop {
                let (mut accepted, _) = listener.accept().await.expect("the mount dials");
                let reply = join_reply(voidport_session::handshake::HELLO_REQUEST_ID, 1, b"t");
                accepted.write_all(&reply).await.expect("the reply");
                let _request_arrived_or_the_mount_ended = accepted.read(&mut [0; 1]).await;
            }
        });
        let (sender, mut pauses) = tokio::sync::mpsc::unbounded_channel();
        let waiter = Waiter::new(move |pause| {
            let _test_done_counting = sender.send(pause);
            std::future::ready(())
        });
        let client = Client::mount_with(
            &endpoint,
            "",
            b"",
            RemovedNames::Ignored,
            Memory::host(),
            ConnectionLog::Mount(PathBuf::from("/mnt/project")),
            waiter,
        )
        .await
        .expect("the mount");
        let asking = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                client
                    .statfs(Origin::detached(Caller::default()), ROOT_NODE_ID)
                    .await
            }
        });

        for width in 1..=u16::BITS + 2 {
            let pause = pauses.recv().await.expect("the probe pauses");
            let low = 1u128 << (width.min(u16::BITS) - 1);
            assert!(
                (low..low * 2).contains(&pause.duration().as_millis()),
                "turn {width}: {pause:?}"
            );
        }
        client.close();
        assert_eq!(
            asking.await.expect("joined").map(|_| ()),
            Err(Errno::IO),
            "the request waited until the mount closed"
        );
        serving.abort();
        std::fs::remove_file(&path).expect("the socket file goes");
    }

    /// The stand-in server replies to the hello of the first session and ends
    /// it. It holds the reply to the hello of the next until the test has seen
    /// the mount wait for it, as a listener held while voidportd restarts.
    #[tokio::test]
    async fn a_dial_waits_for_its_reply_and_the_lines_name_the_endpoint_and_the_mountpoint() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (output, _logging) = capture_log();
        let path = endpoint_path("interrupted");
        let endpoint = Endpoint::Unix { path: path.clone() };
        let listener = tokio::net::UnixListener::bind(&path).expect("a listener");
        let hello_reply = || join_reply(voidport_session::handshake::HELLO_REQUEST_ID, 1, b"t");
        let serving = async {
            let (mut accepted, _) = listener.accept().await.expect("the mount dials");
            accepted.write_all(&hello_reply()).await.expect("the reply");
            accepted
        };
        let mounted = Client::mount_with(
            &endpoint,
            "",
            b"",
            RemovedNames::Ignored,
            Memory::host(),
            ConnectionLog::Mount(PathBuf::from("/mnt/project")),
            Waiter::new(|_pause| std::future::ready(())),
        );
        let (client, first) = tokio::join!(mounted, serving);
        let client = client.expect("the mount");
        drop(first);

        let (mut next, _) = listener.accept().await.expect("the probe dials");
        let mut hello = vec![0u8; voidport_session::handshake::request_len(b"", b"")];
        let _hello_len = next.read_exact(&mut hello).await.expect("the hello");
        assert_eq!(client.state(), MountState::Reconnecting);
        let mut changes = client.changes();
        next.write_all(&hello_reply()).await.expect("the reply");
        while client.state() != MountState::Connected {
            changes
                .changed()
                .await
                .expect("the mount announces its state");
        }

        let output = output.text();
        let interrupted = format!(
            "WARN Connection to voidportd at {endpoint} was interrupted. File operations under /mnt/project will wait while the client reconnects automatically."
        );
        assert_eq!(output.count(&interrupted), 1, "{output}");
        assert!(
            output
                .to_string()
                .contains(&format!("{interrupted} reason=")),
            "the line names the reason:\n{output}"
        );
        let reconnected = format!(
            "INFO Reconnected to voidportd at {endpoint}. Paused file operations under /mnt/project have resumed."
        );
        assert_eq!(output.count(&reconnected), 1, "{output}");
        assert!(
            !output.to_string().contains("attempt"),
            "no attempt failed:\n{output}"
        );
        client.close();
        drop(listener);
        std::fs::remove_file(&path).expect("the socket file goes");
    }

    /// The waiter of the test never ends a pause, so only the socket file
    /// moved onto its path can start the attempt that connects.
    #[tokio::test]
    async fn the_socket_file_appearing_ends_the_pause() {
        use tokio::io::AsyncWriteExt as _;

        let directory = voidport_test_support::TempDir::new("appears");
        let path = directory.join("data.sock");
        let endpoint = Endpoint::Unix { path: path.clone() };
        let listener = tokio::net::UnixListener::bind(&path).expect("a listener");
        let hello_reply = || join_reply(voidport_session::handshake::HELLO_REQUEST_ID, 1, b"t");
        let serving = async {
            let (mut accepted, _) = listener.accept().await.expect("the mount dials");
            accepted.write_all(&hello_reply()).await.expect("the reply");
            accepted
        };
        let (waiter, mut paused) = waiter_that_never_ends();
        let mounted = Client::mount_with(
            &endpoint,
            "",
            b"",
            RemovedNames::Ignored,
            Memory::host(),
            ConnectionLog::Mount(PathBuf::from("/mnt/project")),
            waiter,
        );
        let (client, mut accepted) = tokio::join!(mounted, serving);
        let client = client.expect("the mount");
        // Only a session that replied lets the next probe dial at once.
        refuse_a_statfs(&client, &mut accepted).await;
        drop(listener);
        std::fs::remove_file(&path).expect("the socket file goes");
        drop(accepted);

        let _pause = paused.recv().await.expect("the probe pauses");
        let mut changes = client.changes();
        let published = voidportd::socket::UnixSocket::bind(&path).expect("the socket binds");
        let listener = std::os::unix::net::UnixListener::from(
            std::os::fd::AsFd::as_fd(&published)
                .try_clone_to_owned()
                .expect("a copy of the listener"),
        );
        let listener =
            tokio::net::UnixListener::from_std(listener).expect("a listener of the runtime");
        let (mut next, _) = listener.accept().await.expect("the probe dials");
        next.write_all(&hello_reply()).await.expect("the reply");
        while client.state() != MountState::Connected {
            changes
                .changed()
                .await
                .expect("the mount announces its state");
        }
        assert!(paused.try_recv().is_err(), "the probe paused only once");
        client.close();
    }

    const OWN_NETWORK: &str = "VOIDPORT_TEST_OWN_NETWORK";

    const CONNECTED: &str = "the mount connected once the route was back";

    /// Runs in a network namespace of its own, so the test can take away the
    /// address and the route of the server and add them again. The waiter of
    /// the test never ends a pause, so only a network change can start the
    /// attempt that connects.
    #[test]
    fn a_network_change_ends_the_pause_of_a_tcp_endpoint() {
        if std::env::var_os(OWN_NETWORK).is_some() {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime")
                .block_on(connect_once_the_route_comes_back());
            println!("{CONNECTED}");
            return;
        }
        let output = voidport_spawn::Program::new(std::env::current_exe().expect("a test binary"))
            .args([
                "--exact",
                &voidport_test_support::test_name!(
                    a_network_change_ends_the_pause_of_a_tcp_endpoint
                ),
                "--nocapture",
            ])
            .env(OWN_NETWORK, "1")
            .run_through("unshare", ["--net"])
            .output()
            .expect("unshare starts");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.lines().any(|line| line == CONNECTED),
            "the test in a network namespace of its own failed ({}):\n{stdout}{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    async fn connect_once_the_route_comes_back() {
        use std::net::Ipv4Addr;
        use tokio::io::AsyncWriteExt as _;
        use voidport_test_support::run;

        run("ip", &["link", "set", "lo", "up"]);
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a listener");
        let port = listener.local_addr().expect("a bound port").port();
        let endpoint = Endpoint::Tcp {
            host: Ipv4Addr::LOCALHOST.to_string(),
            port,
        };
        let hello_reply = || join_reply(voidport_session::handshake::HELLO_REQUEST_ID, 1, b"t");
        let serving = async {
            let (mut accepted, _) = listener.accept().await.expect("the mount dials");
            accepted.write_all(&hello_reply()).await.expect("the reply");
            accepted
        };
        let (waiter, mut paused) = waiter_that_never_ends();
        let mounted = Client::mount_with(
            &endpoint,
            "",
            b"",
            RemovedNames::Ignored,
            Memory::host(),
            ConnectionLog::Mount(PathBuf::from("/mnt/project")),
            waiter,
        );
        let (client, mut accepted) = tokio::join!(mounted, serving);
        let client = client.expect("the mount");
        // Only a session that replied lets the next probe dial at once.
        refuse_a_statfs(&client, &mut accepted).await;
        drop(accepted);
        // A connection ended before its reply is a failure the network can
        // end. A refused one is left to the pause.
        let (dropped, _) = listener.accept().await.expect("the probe dials");
        drop(dropped);
        drop(listener);
        let _dropped = paused.recv().await.expect("the probe pauses");

        // Nothing else runs on this thread until `ip` has ended, so the probe
        // dials once after the whole change.
        run("ip", &["address", "del", "127.0.0.1/8", "dev", "lo"]);
        let _unreachable = paused.recv().await.expect("the probe pauses");
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
            .await
            .expect("a listener on the port of the mount");
        let mut changes = client.changes();
        run("ip", &["address", "add", "127.0.0.1/8", "dev", "lo"]);
        let (mut next, _) = listener.accept().await.expect("the probe dials");
        next.write_all(&hello_reply()).await.expect("the reply");
        while client.state() != MountState::Connected {
            changes
                .changed()
                .await
                .expect("the mount announces its state");
        }
        assert!(paused.try_recv().is_err(), "the probe paused only twice");
        client.close();
    }

    #[test]
    fn only_the_first_watch_failure_of_a_probe_is_logged() {
        let (output, _logging) = capture_log();
        let endpoint = Endpoint::Unix {
            path: PathBuf::from("/run/voidportd/data.sock"),
        };
        let mut failures = WatchFailures::default();
        for _ in 0..2 {
            failures.report(
                &endpoint,
                &transport::WatchError::Runtime(io::Error::from_raw_os_error(
                    Errno::MFILE.raw_os_error(),
                )),
            );
        }
        let output = output.text();
        assert_eq!(
            output
                .to_string()
                .matches("cannot watch for the server")
                .count(),
            1,
            "{output}"
        );
    }

    /// Hands every pause to the test and never ends it.
    fn waiter_that_never_ends() -> (Waiter, tokio::sync::mpsc::UnboundedReceiver<Pause>) {
        let (sender, paused) = tokio::sync::mpsc::unbounded_channel();
        let waiter = Waiter::new(move |pause| {
            let _test_done_counting = sender.send(pause);
            std::future::pending()
        });
        (waiter, paused)
    }

    /// Refuses the first request of the session on `accepted`, after its hello,
    /// so the session counts as one that replied.
    async fn refuse_a_statfs(
        client: &Client,
        accepted: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    ) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use voidport_proto::frame::{FRAME_HEADER_LEN, FrameHeader, FrameWriter};

        let asking = client.statfs(Origin::detached(Caller::default()), ROOT_NODE_ID);
        let answering = async {
            let mut hello = vec![0u8; voidport_session::handshake::request_len(b"", b"")];
            let _hello_len = accepted.read_exact(&mut hello).await.expect("the hello");
            let mut header = [0u8; FRAME_HEADER_LEN];
            let _header_len = accepted.read_exact(&mut header).await.expect("the request");
            let request_id = FrameHeader::parse(&header)
                .expect("a request")
                .request_id
                .get();
            let mut reply = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
            let refused = FrameWriter::error_response(
                &mut reply,
                request_id,
                voidport_proto::opcode::Opcode::Statfs,
                -Errno::NOENT.raw_os_error(),
            )
            .expect("encodable");
            accepted.write_all(refused).await.expect("the reply");
        };
        let (answered, ()) = tokio::join!(asking, answering);
        assert_eq!(answered.map(|_| ()), Err(Errno::NOENT));
    }

    /// Records every line logged on this thread until the guard is dropped.
    fn capture_log() -> (Output, tracing::subscriber::DefaultGuard) {
        let output = Output(Arc::new(Mutex::new(Vec::new())));
        let guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer({
                    let output = output.clone();
                    move || output.clone()
                })
                .with_ansi(false)
                .with_target(false)
                .without_time()
                .finish(),
        );
        (output, guard)
    }

    #[derive(Clone)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    impl Output {
        fn text(&self) -> Logged {
            let bytes = self
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            Logged(String::from_utf8(bytes).expect("text"))
        }
    }

    struct Logged(String);

    impl Logged {
        /// Counts the lines whose text is `line`, with or without fields.
        fn count(&self, line: &str) -> usize {
            self.0
                .lines()
                .filter_map(|logged| logged.trim_start().strip_prefix(line))
                .filter(|fields| fields.is_empty() || fields.starts_with(' '))
                .count()
        }
    }

    impl fmt::Display for Logged {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str(&self.0)
        }
    }

    impl io::Write for Output {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_part_longer_than_the_interface_takes_answers_the_kernels_errno() {
        let too_long = |part| FramingError::RegionTooLong {
            part,
            declared: 1,
            bound: 0,
        };
        assert_eq!(unencodable(too_long(Part::Name)), Errno::NAMETOOLONG);
        assert_eq!(unencodable(too_long(Part::Path)), Errno::NAMETOOLONG);
        assert_eq!(unencodable(too_long(Part::XattrName)), Errno::RANGE);
        assert_eq!(unencodable(too_long(Part::XattrValue)), Errno::TOOBIG);
        assert_eq!(unencodable(FramingError::LengthOverflow), Errno::IO);
    }
}
