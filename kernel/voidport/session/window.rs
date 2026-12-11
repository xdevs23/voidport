// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::{new_mutex, Arc, Mutex};
use voidport_proto::ops::dax::{MapWindowRequest, UnmapWindowRequest, WindowAccess};

use super::{Attempt, Session};
use crate::connection::{Connection, ConnectionIdentity};
use crate::killable_condvar::KillableCondVar;
use crate::ops::{Operation, Request};
use crate::pool::{Member, Pool};
use crate::task::{FatalSignalsOnly, NoFsScope};
use crate::virtio::{ChannelWindow, ExtentSpan, LentExtent, WindowExtent};
use crate::wire::Caller;

struct Carrier {
    pool: Arc<Pool>,
    member: Member,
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
    busy: bool,
    unmaps_waiting: usize,
    watcher: Option<Arc<dyn WindowWatcher>>,
}

impl State {
    fn watcher_of(&self, ended: Option<&Carrier>) -> Option<Arc<dyn WindowWatcher>> {
        ended
            .filter(|carrier| carrier.member.connection.death().is_some())
            .and_then(|_| self.watcher.clone())
    }

    fn take_carrier_if(&mut self, ended: impl FnOnce(&Arc<Connection>) -> bool) -> Option<Carrier> {
        let connection = &self.carrier.as_ref()?.member.connection;
        if ended(connection) {
            self.carrier.take()
        } else {
            None
        }
    }
}

#[pin_data]
pub(crate) struct Window {
    #[pin]
    state: Mutex<State>,
    #[pin]
    idle: KillableCondVar,
}

impl Window {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            state <- new_mutex!(State {
                carrier: None,
                busy: false,
                unmaps_waiting: 0,
                watcher: None,
            }, "voidport::window"),
            idle <- KillableCondVar::new(
                kernel::optional_name!("voidport::window_idle"),
                kernel::static_lock_class!(),
            ),
        })
    }

    pub(super) fn close(&self) {
        let mut state = self.state.lock();
        let idle = !state.busy;
        let carrier = state.take_carrier_if(|_| idle);
        drop(state);
        if let Some(carrier) = carrier {
            carrier.give_back();
        }
    }
}

pub(crate) struct Mapped {
    extent: LentExtent,
    identity: ConnectionIdentity,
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

impl Session {
    pub(crate) fn start_window(&self, watcher: Arc<dyn WindowWatcher>) -> Result<WindowWatch> {
        self.on_connection_ended(ended)?;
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
        let request = Request::new(Caller::default(), node_id, body);
        let _scope = NoFsScope::enter();
        let _signals = FatalSignalsOnly::enter();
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
                Err(_of_another_device) => {
                    self.carried(&carrying.connection, false);
                    return Err(MapFailed::Unanswered(ENODEV));
                }
            };
            match self.send_on(&carrying.connection, &request) {
                Carried::Dead => extent = lent.recall(),
                Carried::Reached(Outcome::Known(Ok(()))) => {
                    let identity = carrying.connection.identity();
                    return Ok(Mapped {
                        extent: lent,
                        identity,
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

    pub(crate) fn unmap_window(&self, mapped: Mapped) {
        let Mapped { extent, identity } = mapped;
        let span = extent.span();
        let body = UnmapWindowRequest::new(span.window_offset(), span.length());
        let request = Request::new(Caller::default(), 0, body);
        let _scope = NoFsScope::enter();
        let _signals = FatalSignalsOnly::enter();
        let unmapped = self.carrier_of(identity).is_some_and(|connection| {
            matches!(
                self.send_on(&connection, &request),
                Carried::Reached(Outcome::Known(Ok(())))
            )
        });
        if unmapped {
            drop(extent);
        } else {
            extent.park();
        }
    }

    pub(crate) fn window_mapping_lives(&self, mapped: &Mapped) -> bool {
        let state = self.window.state.lock();
        state.carrier.as_ref().is_some_and(|carrier| {
            let connection = &carrier.member.connection;
            connection.identity() == mapped.identity && connection.death().is_none()
        })
    }

    fn send_on<Q: Operation>(
        &self,
        connection: &Arc<Connection>,
        request: &Request<'_, Q>,
    ) -> Carried<Q::Output> {
        let carried = match self.attempt(connection, request) {
            Attempt::Answered(owned, body) => {
                Carried::Reached(Outcome::Known(self.interpret(&owned, &body)))
            }
            Attempt::Failed(error) => Carried::Reached(Outcome::Known(Err(error))),
            Attempt::Dead => Carried::Dead,
            Attempt::Lost(_settled_by_the_end_of_its_channel) => Carried::Reached(Outcome::Lost),
            Attempt::Left(error) => Carried::Reached(Outcome::Left(error)),
        };
        let left = matches!(carried, Carried::Reached(Outcome::Left(_)));
        self.carried(connection, left);
        carried
    }

    fn carrier_of(&self, identity: ConnectionIdentity) -> Option<Arc<Connection>> {
        let mut state = self.window.state.lock();
        state.unmaps_waiting += 1;
        let carrier = loop {
            let Some(connection) = state
                .carrier
                .as_ref()
                .map(|carrier| carrier.member.connection.clone())
                .filter(|connection| {
                    connection.identity() == identity && connection.death().is_none()
                })
            else {
                break None;
            };
            if !state.busy {
                state.busy = true;
                break Some(connection);
            }
            state = self.window.idle.wait(state);
        };
        state.unmaps_waiting -= 1;
        let maps_may_go = state.unmaps_waiting == 0;
        drop(state);
        if maps_may_go {
            self.window.idle.notify_all();
        }
        carrier
    }

    fn any_carrier(&self, extent: &ExtentSpan) -> Result<Carrying> {
        let since = self.refusals();
        loop {
            let mut state = self.window.state.lock();
            while state.carrier.is_some() && (state.busy || state.unmaps_waiting > 0) {
                state = self.window.idle.wait_killable(state)?;
            }
            if let Some(carrier) = &state.carrier {
                let connection = carrier.member.connection.clone();
                if connection.death().is_none() {
                    let channel = connection.window().ok_or_else(crate::errno::eopnotsupp)?;
                    state.busy = true;
                    return Ok(Carrying {
                        connection,
                        channel,
                    });
                }
            }
            let ended = state.take_carrier_if(|connection| connection.death().is_some());
            drop(state);
            if let Some(ended) = ended {
                ended.give_back();
            }
            let pool = self.connected_unless(since, || {
                if extent.is_revoked() {
                    Err(ENODEV)
                } else {
                    Ok(())
                }
            })?;
            let Some(lent) = pool.take(self)? else {
                self.replaced(&pool)?;
                continue;
            };
            let member = lent.into_member();
            let mut state = self.window.state.lock();
            let spare = match state.carrier {
                None => {
                    state.carrier = Some(Carrier { pool, member });
                    None
                }
                Some(_) => Some(Carrier { pool, member }),
            };
            drop(state);
            if let Some(spare) = spare {
                spare.give_back();
            }
        }
    }

    fn carried(&self, connection: &Arc<Connection>, left: bool) {
        let mut state = self.window.state.lock();
        state.busy = false;
        let ended = state.take_carrier_if(|carrier| {
            Arc::ptr_eq(carrier, connection) && (left || carrier.death().is_some())
        });
        let watcher = state.watcher_of(ended.as_ref());
        drop(state);
        self.window.idle.notify_all();
        if let Some(ended) = ended.filter(|_| !left) {
            ended.give_back();
        }
        if let Some(watcher) = watcher {
            watcher.carrier_ended();
        }
    }
}

fn ended(session: &Session, connection: ConnectionIdentity) {
    let mut state = session.window.state.lock();
    let idle = !state.busy;
    let ended = state.take_carrier_if(|carrier| idle && carrier.identity() == connection);
    let watcher = state.watcher_of(ended.as_ref());
    drop(state);
    if let Some(ended) = ended {
        ended.give_back();
    }
    if let Some(watcher) = watcher {
        watcher.carrier_ended();
    }
}
