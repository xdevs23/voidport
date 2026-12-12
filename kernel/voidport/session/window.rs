// SPDX-License-Identifier: GPL-2.0

use core::mem::ManuallyDrop;

use kernel::prelude::*;
use kernel::sync::atomic::{Acquire, Atomic, Release};
use kernel::sync::{new_mutex, Arc, Mutex};
use voidport_proto::ops::dax::{MapWindowRequest, UnmapWindowRequest, WindowAccess};
use voidport_session::Instant;
use voidport_transport::clock::now;
use voidport_transport::task::NoFsScope;
use voidport_transport::virtio::{ChannelWindow, ExtentSpan, LentExtent, WindowExtent};
use voidport_transport::wire::Caller;

use super::exchange::{InFlightAttempt, Submitted};
use super::{Attempt, Session};
use crate::connection::{Connection, ConnectionIdentity, Death};
use crate::killable_condvar::KillableCondVar;
use crate::ops::{Operation, Request};
use crate::pool::{Member, Pool};

struct Carrier {
    id: u64,
    pool: Arc<Pool>,
    member: Member,
    in_flight: usize,
    retiring: bool,
    left: bool,
}

impl Carrier {
    fn give_back(self) {
        self.pool.give_back(&self.member);
    }
}

pub(crate) trait WindowWatcher: Send + Sync {
    fn carrier_ended(&self);
}

struct State {
    carrier: Option<Carrier>,
    next_carrier_id: u64,
    watcher: Option<Arc<dyn WindowWatcher>>,
}

#[pin_data]
pub(crate) struct Window {
    live_carrier: Atomic<u64>,
    #[pin]
    state: Mutex<State>,
    #[pin]
    idle: KillableCondVar,
}

impl Window {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            live_carrier: Atomic::new(0),
            state <- new_mutex!(State {
                carrier: None,
                next_carrier_id: 1,
                watcher: None,
            }, "voidport::window"),
            idle <- KillableCondVar::new(
                kernel::optional_name!("voidport::window_idle"),
                kernel::static_lock_class!(),
            ),
        })
    }

    pub(super) fn is_carrier(&self, connection: &Arc<Connection>) -> bool {
        self.state
            .lock()
            .carrier
            .as_ref()
            .is_some_and(|carrier| Arc::ptr_eq(&carrier.member.connection, connection))
    }

    pub(super) fn connection_ended(&self, connection: ConnectionIdentity) {
        let mut state = self.state.lock();
        let mut ended = None;
        let mut watcher = None;
        if let Some(carrier) = state.carrier.as_mut() {
            if carrier.member.connection.identity() == connection {
                carrier.retiring = true;
                self.live_carrier.store(0, Release);
                if carrier.in_flight == 0 {
                    ended = state.carrier.take();
                    watcher = state.watcher.clone();
                }
            }
        }
        drop(state);
        if ended.is_some() {
            self.idle.notify_all();
        }
        if let Some(ended) = ended {
            ended.give_back();
        }
        if let Some(watcher) = watcher {
            watcher.carrier_ended();
        }
    }

    pub(super) fn close(&self) {
        let mut state = self.state.lock();
        self.live_carrier.store(0, Release);
        let carrier = if let Some(carrier) = state.carrier.as_mut() {
            carrier.retiring = true;
            (carrier.in_flight == 0)
                .then(|| state.carrier.take())
                .flatten()
        } else {
            None
        };
        drop(state);
        self.idle.notify_all();
        if let Some(carrier) = carrier {
            carrier.give_back();
        }
    }
}

pub(crate) struct Mapped {
    extent: LentExtent,
    carrier_id: u64,
}

impl Mapped {
    pub(crate) fn span(&self) -> &ExtentSpan {
        self.extent.span()
    }

    pub(crate) fn abandon(self) {
        self.extent.park();
    }
}

pub(crate) enum MapFailed {
    Refused(Error),
    Unanswered(Error),
}

impl From<MapFailed> for Error {
    fn from(failed: MapFailed) -> Self {
        match failed {
            MapFailed::Refused(error) | MapFailed::Unanswered(error) => error,
        }
    }
}

enum Outcome<O> {
    Known(Result<O>),
    Lost,
    Left(Error),
}

enum Carried<O> {
    Dead,
    Reached(Outcome<O>),
}

struct Carrying {
    carrier_id: u64,
    connection: Arc<Connection>,
    channel: ChannelWindow,
}

pub(crate) struct WindowWatch {
    session: Arc<Session>,
}

impl Drop for WindowWatch {
    fn drop(&mut self) {
        let watcher = self.session.window.state.lock().watcher.take();
        drop(watcher);
    }
}

pub(crate) struct PendingUnmap<'a> {
    session: &'a Session,
    connection: ManuallyDrop<Arc<Connection>>,
    in_flight: ManuallyDrop<InFlightAttempt<UnmapWindowRequest>>,
    extent: ManuallyDrop<LentExtent>,
    started: Instant,
}

impl PendingUnmap<'_> {
    pub(crate) fn wait(self) -> Option<u64> {
        let started = self.started;
        if self.complete() {
            Some(now().as_nanos().saturating_sub(started.as_nanos()))
        } else {
            None
        }
    }

    fn complete(self) -> bool {
        let _scope = NoFsScope::enter();
        let mut this = ManuallyDrop::new(self);
        let session = this.session;
        // SAFETY: `this` is wrapped in `ManuallyDrop`, so `Drop` will not run
        // and each field is taken out once.
        let (connection, in_flight, extent) = unsafe {
            (
                ManuallyDrop::take(&mut this.connection),
                ManuallyDrop::take(&mut this.in_flight),
                ManuallyDrop::take(&mut this.extent),
            )
        };
        let carried = session.finish_carried(&connection, in_flight.wait().into());
        let unmapped = matches!(carried, Carried::Reached(Outcome::Known(Ok(()))));
        if unmapped {
            drop(extent);
        } else {
            extent.park();
        }
        unmapped
    }
}

impl Drop for PendingUnmap<'_> {
    fn drop(&mut self) {
        // SAFETY: `complete` suppresses `Drop` via `ManuallyDrop`, so each
        // field is still initialized and taken out once here.
        let (connection, in_flight, extent) = unsafe {
            (
                ManuallyDrop::take(&mut self.connection),
                ManuallyDrop::take(&mut self.in_flight),
                ManuallyDrop::take(&mut self.extent),
            )
        };
        drop(in_flight);
        extent.park();
        self.session.carried(&connection, true);
    }
}

impl Session {
    pub(crate) fn start_window(&self, watcher: Arc<dyn WindowWatcher>) -> Result<WindowWatch> {
        self.window.state.lock().watcher = Some(watcher);
        Ok(WindowWatch {
            session: self.shared(),
        })
    }

    pub(crate) fn map_window(
        &self,
        node_id: u64,
        handle: u64,
        file_offset: u64,
        extent: WindowExtent,
        access: WindowAccess,
    ) -> core::result::Result<Mapped, MapFailed> {
        let span = extent.span();
        let body = MapWindowRequest::new(
            handle,
            file_offset,
            span.window_offset(),
            span.length(),
            access,
        );
        let request = Request::new(Caller::default(), node_id, body).fatal_interrupt();
        let _scope = NoFsScope::enter();
        let mut extent = extent;
        loop {
            if extent.span().is_revoked() {
                return Err(MapFailed::Unanswered(ENODEV));
            }
            let carrying = self
                .any_carrier(extent.span())
                .map_err(MapFailed::Unanswered)?;
            let lent = match carrying.channel.lend(extent) {
                Ok(lent) => lent,
                Err(unmatched) => {
                    drop(unmatched);
                    self.carried(&carrying.connection, false);
                    return Err(MapFailed::Unanswered(ENODEV));
                }
            };
            match self.send_on(&carrying.connection, &request) {
                Carried::Dead => extent = lent.recall(),
                Carried::Reached(Outcome::Known(Ok(()))) => {
                    return Ok(Mapped {
                        extent: lent,
                        carrier_id: carrying.carrier_id,
                    });
                }
                Carried::Reached(Outcome::Known(Err(error))) => {
                    return Err(MapFailed::Refused(error));
                }
                Carried::Reached(Outcome::Lost) => {
                    lent.park();
                    return Err(MapFailed::Unanswered(EIO));
                }
                Carried::Reached(Outcome::Left(error)) => {
                    lent.park();
                    return Err(MapFailed::Unanswered(error));
                }
            }
        }
    }

    pub(crate) fn submit_unmap(&self, mapped: Mapped) -> Option<PendingUnmap<'_>> {
        let Mapped { extent, carrier_id } = mapped;
        let _scope = NoFsScope::enter();
        let Some(connection) = self.carrier_of(carrier_id) else {
            extent.park();
            return None;
        };
        let span = extent.span();
        let body = UnmapWindowRequest::new(span.window_offset(), span.length());
        let request = Request::new(Caller::default(), 0, body).fatal_interrupt();
        let started = now();
        match self.submit_attempt(&connection, &request) {
            Submitted::InFlight(in_flight) => Some(PendingUnmap {
                session: self,
                connection: ManuallyDrop::new(connection),
                in_flight: ManuallyDrop::new(in_flight),
                extent: ManuallyDrop::new(extent),
                started,
            }),
            Submitted::Dead => {
                self.carried(&connection, false);
                extent.park();
                None
            }
            Submitted::Failed(error) => {
                pr_debug!("DAX unmap_window submit failed ({error:?}); parking extent\n");
                self.carried(&connection, false);
                extent.park();
                None
            }
        }
    }

    pub(crate) fn unmap_window(&self, mapped: Mapped) {
        if let Some(pending) = self.submit_unmap(mapped) {
            if !pending.complete() {
                pr_debug!("DAX unmap_window: extent parked\n");
            }
        }
    }

    pub(crate) fn window_mapping_lives(&self, mapped: &Mapped) -> bool {
        self.window.live_carrier.load(Acquire) == mapped.carrier_id
    }

    fn send_on<Q: Operation>(
        &self,
        connection: &Arc<Connection>,
        request: &Request<'_, Q>,
    ) -> Carried<Q::Output> {
        let attempt = self.attempt(connection, request);
        self.finish_carried(connection, attempt)
    }

    fn finish_carried<Q: Operation>(
        &self,
        connection: &Arc<Connection>,
        attempt: Attempt<Q>,
    ) -> Carried<Q::Output> {
        let carried = match attempt {
            Attempt::Answered(owned, body) => {
                Carried::Reached(Outcome::Known(self.interpret(&owned, &body)))
            }
            Attempt::Failed(error) => Carried::Reached(Outcome::Known(Err(error))),
            Attempt::Dead => Carried::Dead,
            Attempt::Lost(_) => Carried::Reached(Outcome::Lost),
            Attempt::Left(error) => Carried::Reached(Outcome::Left(error)),
            Attempt::Handed => Carried::Reached(Outcome::Left(ERESTARTSYS)),
        };
        let left = matches!(carried, Carried::Reached(Outcome::Left(_)));
        self.carried(connection, left);
        carried
    }

    fn carrier_of(&self, carrier_id: u64) -> Option<Arc<Connection>> {
        let mut state = self.window.state.lock();
        let carrier = state.carrier.as_mut()?;
        if carrier.id != carrier_id || carrier.retiring {
            return None;
        }
        if carrier.member.connection.death().is_some() {
            carrier.retiring = true;
            self.window.live_carrier.store(0, Release);
            let ended = (carrier.in_flight == 0)
                .then(|| state.carrier.take())
                .flatten();
            let watcher = ended.as_ref().and_then(|_| state.watcher.clone());
            drop(state);
            if ended.is_some() {
                self.window.idle.notify_all();
            }
            if let Some(ended) = ended {
                ended.give_back();
            }
            if let Some(watcher) = watcher {
                watcher.carrier_ended();
            }
            return None;
        }
        carrier.in_flight += 1;
        Some(carrier.member.connection.clone())
    }

    fn any_carrier(&self, extent: &ExtentSpan) -> Result<Carrying> {
        let since = self.refusals();
        loop {
            let mut state = self.window.state.lock();
            while let Some(carrier) = state.carrier.as_mut() {
                if !carrier.retiring && carrier.member.connection.death().is_none() {
                    let connection = carrier.member.connection.clone();
                    let channel = connection
                        .window()
                        .ok_or_else(voidport_transport::errno::eopnotsupp)?;
                    let carrier_id = carrier.id;
                    carrier.in_flight += 1;
                    return Ok(Carrying {
                        carrier_id,
                        connection,
                        channel,
                    });
                }
                carrier.retiring = true;
                self.window.live_carrier.store(0, Release);
                if carrier.in_flight == 0 {
                    let ended = state.carrier.take();
                    let watcher = ended
                        .as_ref()
                        .filter(|c| c.left || c.member.connection.death().is_some())
                        .and_then(|_| state.watcher.clone());
                    drop(state);
                    self.window.idle.notify_all();
                    if let Some(ended) = ended {
                        if ended.left {
                            ended.member.connection.bury(Death::Closed);
                        }
                        ended.give_back();
                    }
                    if let Some(watcher) = watcher {
                        watcher.carrier_ended();
                    }
                    state = self.window.state.lock();
                    break;
                }
                state = self.window.idle.wait_killable(state)?;
            }
            drop(state);
            let pool = self.connected_killable_unless(since, || {
                if extent.is_revoked() {
                    Err(ENODEV)
                } else {
                    Ok(())
                }
            })?;
            let Some(lent) = pool.take_killable(self)? else {
                self.replaced_killable(&pool)?;
                continue;
            };
            let member = lent.into_member();
            let Some(channel) = member.connection.window() else {
                pool.give_back(&member);
                return Err(voidport_transport::errno::eopnotsupp());
            };
            let mut state = self.window.state.lock();
            if state.carrier.is_none() && member.connection.death().is_none() {
                let carrier_id = state.next_carrier_id;
                state.next_carrier_id = carrier_id.wrapping_add(1).max(1);
                let connection = member.connection.clone();
                state.carrier = Some(Carrier {
                    id: carrier_id,
                    pool,
                    member,
                    in_flight: 1,
                    retiring: false,
                    left: false,
                });
                self.window.live_carrier.store(carrier_id, Release);
                drop(state);
                return Ok(Carrying {
                    carrier_id,
                    connection,
                    channel,
                });
            }
            drop(state);
            pool.give_back(&member);
        }
    }

    fn carried(&self, connection: &Arc<Connection>, left: bool) {
        let mut state = self.window.state.lock();
        let mut retire_now = None;
        let mut watcher = None;
        if let Some(carrier) = state.carrier.as_mut() {
            if Arc::ptr_eq(&carrier.member.connection, connection) {
                carrier.in_flight -= 1;
                if left {
                    carrier.left = true;
                    carrier.retiring = true;
                } else if carrier.member.connection.death().is_some() {
                    carrier.retiring = true;
                }
                if carrier.retiring {
                    self.window.live_carrier.store(0, Release);
                }
                if carrier.retiring && carrier.in_flight == 0 {
                    retire_now = state.carrier.take();
                    if retire_now
                        .as_ref()
                        .is_some_and(|c| c.left || c.member.connection.death().is_some())
                    {
                        watcher = state.watcher.clone();
                    }
                }
            }
        }
        drop(state);
        if retire_now.is_some() {
            self.window.idle.notify_all();
        }
        if let Some(carrier) = retire_now {
            if carrier.left {
                carrier.member.connection.bury(Death::Closed);
            }
            carrier.give_back();
        }
        if let Some(watcher) = watcher {
            watcher.carrier_ended();
        }
    }
}
