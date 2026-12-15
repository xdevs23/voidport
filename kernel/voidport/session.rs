// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::atomic::{Acquire, Atomic, Release};
use kernel::sync::{
    new_condvar, new_mutex, new_spinlock, Arc, ArcBorrow, CondVar, Mutex, SpinLock,
};
use voidport_proto::opcode::NotificationOpcode;
use voidport_proto::ops::file::{ReadRequest, ReadResponse, WriteRequest, WriteResponse};
use voidport_proto::ops::handshake::Mutability;
use voidport_session::backoff::Pauses;
use voidport_session::cleanup::Disposition;
use voidport_session::reconnect::{Machine, Phase, Refusals};
use voidport_transport::handshake::{Dial, Dialer, Server};
use voidport_transport::socket::Network;
use voidport_transport::thread::Thread;
use voidport_transport::virtio::ShmWindow;
use voidport_transport::wire::{reply_capacity, request_len, Caller};
use voidport_transport::workqueue::OwnedWorkqueue;

use crate::cleanup::{Cleanup, EndedSession, Records, Retiring};
use crate::connection::{Connection, ConnectionIdentity, Fault, Notification};
use crate::diag::warn_limited;
use crate::handle::Handle;
use crate::killable_condvar::KillableCondVar;
use crate::pool::{Member, Pool};

mod exchange;
pub(crate) mod lease;
mod probe;
mod supervisor;
pub(crate) mod window;
mod worker;

pub(crate) use exchange::{
    Attempt, ExchangeError, Owned, PendingCall, PendingCallError, PipelineSubmit,
};

pub(crate) fn peer_error(status: i32) -> Error {
    Error::from_errno(status)
}

pub(crate) enum ExtractError {
    Protocol(Fault),
    Local(Error),
}

impl From<voidport_proto::error::FramingError> for ExtractError {
    fn from(error: voidport_proto::error::FramingError) -> Self {
        Self::Protocol(Fault::Framing(error))
    }
}

impl From<crate::attr::AttrError> for ExtractError {
    fn from(error: crate::attr::AttrError) -> Self {
        match error {
            crate::attr::AttrError::Framing(error) => Self::Protocol(Fault::Framing(error)),
            crate::attr::AttrError::Local(error) => Self::Local(error),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum CallError {
    Unchanged(Error),
    Unknown(Error),
}

impl From<CallError> for Error {
    fn from(error: CallError) -> Self {
        match error {
            CallError::Unchanged(error) | CallError::Unknown(error) => error,
        }
    }
}

pub(crate) enum OpenError {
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

pub(super) struct State {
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

pub(super) enum FastPhase {
    Serving { generation: u64, pool: Arc<Pool> },
    Waiting,
    Closed,
}

pub(super) struct FastSession {
    pub(super) phase: FastPhase,
    pub(super) refusals: Refusals,
}

impl FastSession {
    fn of(machine: &Machine<Arc<Pool>>) -> Self {
        let phase = match (
            machine.phase(),
            machine.connected_generation(),
            machine.installed(),
        ) {
            (Phase::Connected, Some(generation), Some(pool)) => FastPhase::Serving {
                generation,
                pool: pool.clone(),
            },
            (Phase::Closed, _, _) => FastPhase::Closed,
            _ => FastPhase::Waiting,
        };
        Self {
            phase,
            refusals: machine.refusals(),
        }
    }
}

pub(super) struct Runners {
    pub(super) active: usize,
    pub(super) closed: bool,
}

impl Drop for Runners {
    fn drop(&mut self) {
        let active = self.active;
        if active != 0 {
            warn_limited!(
                Transport,
                "session dropped with {active} active channel runners"
            );
        }
    }
}

#[pin_data]
pub(crate) struct Session {
    dialer: Arc<Dialer>,
    serving_generation: Atomic<u64>,
    #[pin]
    fast: SpinLock<FastSession>,
    #[pin]
    state: Mutex<State>,
    #[pin]
    changes: KillableCondVar,
    #[pin]
    pause_ends: KillableCondVar,
    #[pin]
    threads: Mutex<Option<KVec<Thread>>>,
    #[pin]
    runners: Mutex<Runners>,
    #[pin]
    runners_done: KillableCondVar,
    channel_wq: OwnedWorkqueue,
    #[pin]
    first: Mutex<Option<Member>>,
    #[pin]
    cleanup: Mutex<Option<Thread>>,
    #[pin]
    records: Mutex<Records>,
    #[pin]
    cleanup_ready: CondVar,
    #[pin]
    pub(crate) lease: lease::Lease,
    #[pin]
    window: window::Window,
}

impl Session {
    pub(crate) fn open(
        server: Server,
        namespace: KVec<u8>,
        path: KVec<u8>,
        mutability: Mutability,
        network: Network,
    ) -> core::result::Result<Arc<Self>, OpenError> {
        let _scope = voidport_transport::task::NoFsScope::enter();
        let dialer = Dialer::new(network, server, namespace, path, mutability)
            .map_err(|_| OpenError::Allocation)?;
        let dialed = dialer.dial().map_err(OpenError::Dial)?;
        let (pool, first) = Pool::open(voidport_session::reconnect::FIRST_GENERATION, dialed)
            .map_err(|_| OpenError::Allocation)?;
        let channel_wq =
            OwnedWorkqueue::new(c"voidport-chan").map_err(|_| OpenError::Allocation)?;
        let machine = Machine::connected(pool);
        let fast = FastSession::of(&machine);
        Arc::pin_init(
            pin_init!(Session {
                dialer,
                serving_generation: Atomic::new(voidport_session::reconnect::FIRST_GENERATION),
                fast <- new_spinlock!(fast, "voidport::session_fast"),
                state <- new_mutex!(State {
                    machine,
                    pauses: Pauses::seeded(crate::random::seed()),
                    tick: 0,
                    network_changes: 0,
                }, "voidport::session"),
                changes <- KillableCondVar::new(
                    kernel::optional_name!("voidport::changes"),
                    kernel::static_lock_class!(),
                ),
                pause_ends <- KillableCondVar::new(
                    kernel::optional_name!("voidport::pause_ends"),
                    kernel::static_lock_class!(),
                ),
                threads <- new_mutex!(Some(KVec::new()), "voidport::threads"),
                runners <- new_mutex!(Runners {
                    active: 0,
                    closed: false,
                }, "voidport::runners"),
                runners_done <- KillableCondVar::new(
                    kernel::optional_name!("voidport::runners_done"),
                    kernel::static_lock_class!(),
                ),
                channel_wq,
                first <- new_mutex!(Some(first), "voidport::first"),
                cleanup <- new_mutex!(None, "voidport::cleanup"),
                records <- new_mutex!(Records::default(), "voidport::records"),
                cleanup_ready <- new_condvar!("voidport::cleanup_ready"),
                lease <- lease::Lease::new(),
                window <- window::Window::new(),
            }),
            GFP_KERNEL,
        )
        .map_err(|_| OpenError::Allocation)
    }

    pub(super) fn sync_fast(&self, state: &State) {
        let next = FastSession::of(&state.machine);
        let generation = match next.phase {
            FastPhase::Serving { generation, .. } => generation,
            FastPhase::Waiting | FastPhase::Closed => 0,
        };
        let previous = {
            let mut fast = self.fast.lock();
            self.serving_generation.store(generation, Release);
            core::mem::replace(&mut *fast, next)
        };
        drop(previous);
    }

    pub(crate) fn serving_generation(&self) -> Option<u64> {
        let generation = self.serving_generation.load(Acquire);
        (generation != 0).then_some(generation)
    }

    pub(crate) fn wait_connected(&self, since: Refusals, fatal_only: bool) -> Result<Arc<Pool>> {
        if fatal_only {
            self.connected_killable(since)
        } else {
            self.connected(since)
        }
    }

    pub(crate) fn wait_replaced(&self, pool: &Arc<Pool>, fatal_only: bool) -> Result {
        if fatal_only {
            self.replaced_killable(pool)
        } else {
            self.replaced(pool)
        }
    }

    pub(crate) fn namespace(&self) -> &[u8] {
        self.dialer.namespace()
    }

    pub(crate) fn path(&self) -> &[u8] {
        self.dialer.path()
    }

    pub(crate) fn shm_window(&self) -> Option<Arc<ShmWindow>> {
        self.dialer.shm_window()
    }

    fn shared(&self) -> Arc<Self> {
        // SAFETY: a session exists only inside the `Arc` that `open` returns,
        // so `self` is the pointer `Arc::as_ptr` returns for it, and the
        // borrow of the caller keeps that `Arc` alive for this call.
        Arc::from(unsafe { ArcBorrow::from_raw(self) })
    }

    fn notified(&self, notification: &Notification) -> Result {
        match notification.opcode() {
            NotificationOpcode::Recall => self.lease_recalled(notification),
            NotificationOpcode::WindowRecall => self.lease_window_recalled(notification),
            NotificationOpcode::ShareSnapshotBegin
            | NotificationOpcode::ShareSnapshotPart
            | NotificationOpcode::ShareSnapshotEnd
            | NotificationOpcode::ShareAdded
            | NotificationOpcode::ShareRemoved
            | NotificationOpcode::ShareChanged
            | NotificationOpcode::ShareEnded
            | NotificationOpcode::NameRemoved => Ok(()),
        }
    }

    fn connection_ended(&self, connection: ConnectionIdentity) {
        self.lease.connection_ended(connection);
        self.window.connection_ended(connection);
    }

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
        let state = self.state.lock();
        let mut records = self.records.lock();
        let queued = records.insert(cleanup, disposition);
        let ended = match state.machine.serving(source.generation()) {
            Some(_) => EndedSession::default(),
            None => records.session_ended(source.generation()),
        };
        drop(records);
        drop(state);
        ended.complete();
        if queued {
            self.cleanup_ready.notify_one();
        }
        if let Some(paired) = paired {
            self.record(source, paired, disposition);
        }
    }

    pub(crate) fn retire(&self, retiring: Retiring, caller: Caller) {
        if !self.records.lock().release(retiring, caller) {
            warn_limited!(Cleanup, "cleanup has no matching live reference");
        }
        self.cleanup_ready.notify_one();
    }

    pub(crate) fn retire_in(&self, generation: u64, retiring: Retiring, caller: Caller) {
        if !self.records.lock().release_in(generation, retiring, caller) {
            warn_limited!(Cleanup, "cleanup has no matching live reference");
        }
        self.cleanup_ready.notify_one();
    }

    pub(crate) fn after_close(&self, record: KBox<Cleanup>, handle: &Arc<Handle>) {
        let (record, handle_id, generation) = record.through(handle.clone());
        let unsent = self
            .records
            .lock()
            .after_close(record, handle_id, generation);
        drop(unsent);
        self.cleanup_ready.notify_one();
    }

    pub(crate) fn write_run_limit(&self) -> Option<u64> {
        let pool = self.current()?;
        pool.write_run_limit(
            request_len::<WriteRequest>(0),
            reply_capacity::<WriteResponse>(0),
        )
    }

    pub(crate) fn read_run_limit(&self) -> Option<u64> {
        let pool = self.current()?;
        pool.write_run_limit(
            request_len::<ReadRequest>(0),
            reply_capacity::<ReadResponse>(0),
        )
    }
}
