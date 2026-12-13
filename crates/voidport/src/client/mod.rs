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
mod wakeup;

pub use connection::{Data, EntrySink};
pub(crate) use connection::{Notice, Payload};
pub(crate) use connection_log::ConnectionLog;
pub use exchange::Interrupted;
pub use interrupt::{Interrupt, Origin, Raise};
pub(crate) use ops::{AttrChange, NewFile, TimeChange};
pub use ops::{Listing, Lock, LockKind, Placement, Streamed};
pub(crate) use streams::WindowLapse;

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use rustix::io::Errno;
use tokio::sync::watch;
use voidport_linux_limits::LIMITS;
use voidport_memory::{Attempt, Buffer};
use voidport_proto::attr::Attr;
use voidport_proto::error::FramingError;
use voidport_proto::frame::Frame;
use voidport_proto::limits::Part;
use voidport_proto::message::{RequestBody, RequestHead, ResponseBody, ResponseOutcome};
use voidport_session::backoff::{Pause, Pauses};
use voidport_session::handshake::{Failure, HandshakeError, RefusalErrnos, TooLong};
use voidport_session::owed;
use voidport_session::probe::{Action as ProbeAction, Driver, Event};
use voidport_session::reconnect::{Cause, FIRST_GENERATION, Lost, Machine, Phase, Refusals, Serve};
use voidport_session::replay::OpenFlags;

use crate::url::Endpoint;
use connection::{Connection, Forget, Nothing, Unread};
use counts::Counts;
use exchange::Reply;
pub use pool::Connections;
use pool::{Counted, Pool};
use streams::StreamEvents;
pub use voidport_memory::{Memory, PressuredMemory};
pub use voidport_proto::ops::handshake::RemovedNames;
pub use voidport_session::cache::Pages;
pub use voidport_session::handshake::ROOT_NODE_ID;
use wakeup::{Wakeup, WatchFailures};

#[must_use]
pub fn can_dial(endpoint: &Endpoint) -> bool {
    !matches!(endpoint, Endpoint::Virtio { .. })
}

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
    pub next_cookie: voidport_proto::ops::dir::DirCursor,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SubscriptionView {
    Connected {
        generation: u64,
        connection: Option<u64>,
    },
    Reconnecting,
    Closed,
}

#[derive(Debug)]
pub(crate) struct Target {
    pub endpoint: Endpoint,
    pub namespace: String,
    pub subpath: Buffer,
    pub removed_names: RemovedNames,
}

#[derive(Debug)]
pub struct Client {
    target: Arc<Target>,
    log: ConnectionLog,
    state: Mutex<State>,
    changes: watch::Sender<u64>,
    memory: Arc<Memory>,
    runtime: tokio::runtime::Handle,
    me: OnceLock<Weak<Client>>,
    notifications: Mutex<Option<tokio::sync::mpsc::Sender<Notice>>>,
    forgets: Arc<forgets::PendingForgets>,
    sending_forgets: tokio::task::AbortHandle,
    ending_streams: tokio::task::AbortHandle,
    streams: Arc<streams::Streams>,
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
        )
        .await
    }

    pub(crate) async fn mount_with(
        endpoint: &Endpoint,
        namespace: &str,
        subpath: &[u8],
        removed_names: RemovedNames,
        memory: Arc<Memory>,
        log: ConnectionLog,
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
        let forgets = Arc::new(forgets::PendingForgets::new(&memory));
        let client = Arc::new_cyclic(|me| {
            let sending_forgets = runtime
                .spawn(forgets::send_queued(me.clone(), Arc::clone(&forgets)))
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
                streams: Arc::default(),
            }
        });
        let _fresh_lock_is_empty = client.me.set(Arc::downgrade(&client));
        if let Some(first) = unwatched {
            first.watch();
        }
        Ok(client)
    }

    #[must_use]
    pub fn state(&self) -> MountState {
        MountState::of(self.lock().machine.phase())
    }

    #[must_use]
    pub fn connected_generation(&self) -> Option<u64> {
        self.lock().machine.connected_generation()
    }

    pub(crate) fn subscription_view(&self) -> SubscriptionView {
        let state = self.lock();
        match state.machine.phase() {
            Phase::Connected => {
                let pool = state
                    .machine
                    .installed()
                    .expect("a connected mount has a pool");
                SubscriptionView::Connected {
                    generation: pool.generation(),
                    connection: pool.subscribed_id(),
                }
            }
            Phase::Reconnecting => SubscriptionView::Reconnecting,
            Phase::Closed => SubscriptionView::Closed,
        }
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

    #[must_use]
    pub(crate) fn copy_of(&self, data: &[u8]) -> Buffer {
        self.memory.obtain_blocking(|attempt| attempt.copied(data))
    }

    #[must_use]
    pub(crate) fn payload_of(&self, data: &[u8]) -> Payload {
        if data.is_empty() {
            Payload::Empty
        } else {
            Payload::from(self.copy_of(data))
        }
    }

    pub async fn buffer(&self, len: usize) -> Buffer {
        self.memory.buffer(len, 1).await
    }

    pub(crate) fn memory(&self) -> &Arc<Memory> {
        &self.memory
    }

    pub(crate) fn lapse_window(&self) -> WindowLapse {
        WindowLapse::new(&self.streams)
    }

    pub fn close(&self) {
        let mut state = self.lock();
        let installed = state.machine.close();
        state.cancel_probe();
        self.sending_forgets.abort();
        self.ending_streams.abort();
        if let Some(pool) = installed {
            pool.close(&Death::Closed);
        }
        self.announce(&mut state);
    }

    pub fn stop_reconnecting(&self) {
        let mut state = self.lock();
        let closed = state.machine.stop_reconnecting();
        state.cancel_probe();
        if closed {
            self.announce(&mut state);
        }
    }

    pub(crate) fn pause_recovery(&self) {
        let mut state = self.lock();
        state.machine.pause_recovery();
        state.cancel_probe();
    }

    pub(crate) fn resume_recovery(&self) {
        let Some(me) = self.weak() else { return };
        let mut state = self.lock();
        if let Some(token) = state.machine.resume_recovery() {
            self.spawn_probe(&mut state, me, token);
        }
    }

    fn refusals(&self) -> Refusals {
        self.lock().machine.refusals()
    }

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

    pub(crate) async fn fails_requests(&self) -> Errno {
        let since = self.refusals();
        loop {
            match self.connected(since).await {
                Ok(pool) => self.moved_on_from(&pool).await,
                Err(errno) => return errno,
            }
        }
    }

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

    fn current(&self) -> Option<Arc<Pool>> {
        self.lock().machine.installed().map(Arc::clone)
    }

    async fn call<Q, R, T, C>(
        &self,
        origin: Origin<'_>,
        node_id: u64,
        body: &Q,
        payload: &[u8],
        extract: fn(&R, &[u8], &Attempt<'_>) -> Result<T, Unread>,
    ) -> Result<T, Errno>
    where
        Q: RequestBody + StreamEvents,
        R: ResponseBody + 'static,
        T: 'static,
        C: Counts<T>,
    {
        let request = Outgoing {
            node_id,
            open: OpenFlags::NONE,
            body,
            payload,
            data: Payload::Empty,
            overflow: connection::Overflow::Fault,
        };
        self.call_on::<Q, R, T, C>(origin, &request, extract)
            .await
            .map(|(value, _)| value)
    }

    async fn call_on<Q, R, T, C>(
        &self,
        origin: Origin<'_>,
        request: &Outgoing<'_, Q>,
        extract: fn(&R, &[u8], &Attempt<'_>) -> Result<T, Unread>,
    ) -> Result<(T, u64), Errno>
    where
        Q: RequestBody + StreamEvents,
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

    async fn call_moot<Q, R>(
        &self,
        caller: Caller,
        node_id: u64,
        body: &Q,
        payload: &[u8],
    ) -> Result<(), Errno>
    where
        Q: RequestBody + StreamEvents,
        R: ResponseBody,
    {
        if self.current().is_none() {
            drop(
                self.streams
                    .sending(&self.memory, node_id, body.stream_event()),
            );
            return Ok(());
        }
        let request = Outgoing {
            node_id,
            open: OpenFlags::NONE,
            body,
            payload,
            data: Payload::Empty,
            overflow: connection::Overflow::Fault,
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

    async fn forget_now(&self, forget: Forget) {
        if let Some(pool) = self.current() {
            pool.forget(&[forget]).await;
        }
    }

    async fn forget_within(&self, generation: u64, forgets: &[Forget]) {
        if let Some(pool) = self.serving(generation) {
            pool.forget(forgets).await;
        }
    }

    fn serving(&self, generation: u64) -> Option<Arc<Pool>> {
        self.lock().machine.serving(generation).map(Arc::clone)
    }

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
        first.watch();
        state.reason = None;
        state.probe = None;
        self.log.reconnected(&self.target.endpoint);
        self.announce(&mut state);
    }

    fn start_probe(&self, state: &mut MutexGuard<'_, State>) {
        let Some(me) = self.weak() else { return };
        if let Some(token) = state.machine.start_probe() {
            self.spawn_probe(state, me, token);
        }
    }

    fn spawn_probe(&self, state: &mut MutexGuard<'_, State>, me: Weak<Client>, token: u64) {
        state.probe = Some(self.runtime.spawn(reconnect(me, token)).abort_handle());
    }

    fn announce(&self, state: &mut MutexGuard<'_, State>) {
        state.tick += 1;
        let _nobody_subscribed = self.changes.send(state.tick);
    }

    fn weak(&self) -> Option<Weak<Client>> {
        self.me.get().cloned()
    }

    #[must_use]
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    pub(crate) fn route_notifications(&self, sink: tokio::sync::mpsc::Sender<Notice>) -> bool {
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

    fn notification_route(&self) -> Option<tokio::sync::mpsc::Sender<Notice>> {
        self.notifications
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .filter(|sink| !sink.is_closed())
    }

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
    fn drop(&mut self) {
        self.close();
    }
}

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

async fn wait_out(
    client: Arc<Client>,
    pause: Pause,
    wakeup: Wakeup,
    watch_failures: &mut WatchFailures,
) -> Event {
    let mut waiting = std::pin::pin!(tokio::time::sleep(pause.duration()));
    let target = Arc::clone(&client.target);
    drop(client);
    tokio::select! {
        () = waiting.as_mut() => {}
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

struct Outgoing<'a, Q> {
    node_id: u64,
    open: OpenFlags,
    body: &'a Q,
    payload: &'a [u8],
    data: Payload,
    overflow: connection::Overflow,
}

const fn kept_bound<R: ResponseBody>() -> usize {
    let reply = voidport_proto::frame::FrameWriter::response_len::<R>(0);
    let error = voidport_proto::frame::FrameWriter::ERROR_RESPONSE_LEN;
    if reply > error { reply } else { error }
}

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
            Failure::Refused(REFUSAL_ERRNOS.classify(&errno_of(*status)))
        }
        ConnectError::RootNodeId { .. } | ConnectError::Protocol { .. } => {
            Failure::InvalidHandshake
        }
        ConnectError::Connect { source, .. } => failure_of_connect(source),
        ConnectError::Transport { .. } => Failure::Transport,
        ConnectError::TooLong => Failure::Local,
    }
}

const REFUSAL_ERRNOS: RefusalErrnos<Errno> = RefusalErrnos {
    intr: Errno::INTR,
    again: Errno::AGAIN,
    busy: Errno::BUSY,
    nomem: Errno::NOMEM,
    mfile: Errno::MFILE,
    nfile: Errno::NFILE,
};

fn failure_of_connect(source: &io::Error) -> Failure {
    match source.kind() {
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::NotFound => Failure::NothingListens,
        _ => Failure::Transport,
    }
}

fn interpret<R: ResponseBody, T>(
    connection: &Connection,
    bytes: &[u8],
    extract: impl FnOnce(&R, &[u8]) -> Result<T, FramingError>,
) -> Result<T, Errno> {
    reply_value(bytes, extract).unwrap_or_else(|fault| Err(poison(connection, fault)))
}

fn reply_value<R: ResponseBody, T, E: From<FramingError>>(
    bytes: &[u8],
    extract: impl FnOnce(&R, &[u8]) -> Result<T, E>,
) -> Result<Result<T, Errno>, E> {
    match Frame::parse(bytes, &LIMITS)?.response::<R>()? {
        ResponseOutcome::Success(response) => extract(response.body(), response.payload()).map(Ok),
        ResponseOutcome::Error(status) => Ok(Err(errno_of(status))),
    }
}

fn poison(connection: &Connection, fault: FramingError) -> Errno {
    connection.poison(fault);
    Errno::IO
}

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
pub(crate) mod tests;
