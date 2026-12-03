// SPDX-License-Identifier: GPL-2.0

//! The requests of the DAX window of a mount. The server lends each range of
//! the window to the channel that mapped it, and only that channel can unmap
//! it, so the mount keeps one connection of its session out of the pool for
//! these requests: the carrier. A channel carries one request at a time, so
//! the requests on the carrier go one after the other. A range whose carrier
//! ended belongs to the server again once the channel of the carrier ended,
//! which [`LentSlot::park`] waits for.

use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::{new_mutex, Arc, Mutex};
use voidport_proto::ops::dax::{MapWindowRequest, UnmapWindowRequest, WindowAccess};

use super::{Attempt, Session};
use crate::connection::{Connection, ConnectionIdentity};
use crate::ops::{Operation, Request};
use crate::pool::{Member, Pool};
use crate::task::{FatalSignalsOnly, NoFsScope};
use crate::virtio::{ChannelWindow, LentSlot, SlotSpan, WindowSlot};
use crate::wire::Caller;

/// The connection that carries the requests of the window, lent by its pool
/// until it is given back.
struct Carrier {
    pool: Arc<Pool>,
    member: Member,
}

impl Carrier {
    fn give_back(self) {
        self.pool.give_back(&self.member);
    }
}

/// What learns that a carrier of the window ended, so that it gives up the
/// slots the carrier mapped, which belong to the server again.
pub(crate) trait WindowWatcher: Send + Sync {
    fn carrier_ended(&self);
}

struct State {
    carrier: Option<Carrier>,
    /// Whether a request is in flight on the carrier. The end of that
    /// request gives the carrier back if the carrier ended meanwhile.
    busy: bool,
    /// The watcher of the window, until its [`WindowWatch`] is dropped.
    watcher: Option<Arc<dyn WindowWatcher>>,
}

impl State {
    /// The watcher to tell, once the lock is released, that the carrier
    /// `ended`, taken out, ended, when its connection did.
    fn watcher_of(&self, ended: Option<&Carrier>) -> Option<Arc<dyn WindowWatcher>> {
        ended
            .filter(|carrier| carrier.member.connection.death().is_some())
            .and_then(|_| self.watcher.clone())
    }

    /// Takes the carrier out when `ended` holds for its connection.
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
    /// Held while a request of the window is sent and answered.
    #[pin]
    sending: Mutex<()>,
    #[pin]
    state: Mutex<State>,
}

impl Window {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            sending <- new_mutex!((), "voidport::window_sending"),
            state <- new_mutex!(State {
                carrier: None,
                busy: false,
                watcher: None,
            }, "voidport::window"),
        })
    }

    /// Gives the carrier back to its pool, for the end of the mount.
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

/// A slot of the window into which the server mapped a range of a file.
pub(crate) struct Mapped {
    slot: LentSlot,
    /// How many bytes from the start of the slot the range has.
    len: usize,
    /// The connection that mapped it.
    identity: ConnectionIdentity,
}

impl Mapped {
    pub(crate) fn span(&self) -> &SlotSpan {
        self.slot.span()
    }

    /// How many bytes from the start of the slot the server mapped.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Gives the slot up without asking the server, since the connection
    /// that mapped it ended: the slot is free once the channel of that
    /// connection ended.
    pub(crate) fn abandon(self) {
        self.slot.park();
    }
}

/// Why the server did not map a range into a slot.
pub(crate) enum MapFailed {
    /// The server answered the request with this error.
    Refused(Error),
    /// The request never reached the server, or what became of it is
    /// unknown.
    Unanswered(Error),
}

impl From<MapFailed> for Error {
    fn from(failed: MapFailed) -> Self {
        match failed {
            MapFailed::Refused(error) | MapFailed::Unanswered(error) => error,
        }
    }
}

/// What came of a request of the window that reached the server.
enum Outcome<O> {
    /// The server answered it.
    Known(Result<O>),
    /// Its connection ended before the answer.
    Lost,
    /// A fatal signal ended the wait for the answer, which the thread of the
    /// connection still reads.
    Left(Error),
}

/// What came of sending a request of the window on the carrier.
enum Carried<O> {
    /// The carrier ended before any of the request reached the server.
    Dead,
    Reached(Outcome<O>),
}

/// The carrier, marked busy, with the window of its channel.
struct Carrying {
    connection: Arc<Connection>,
    channel: ChannelWindow,
}

/// The watch of `watcher` over the window of a session, until it is dropped.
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
    /// Starts the carrier of the requests of the window, which goes back to
    /// the pool once its connection ended, and tells `watcher` of each
    /// carrier that ended until the returned watch is dropped.
    pub(crate) fn start_window(&self, watcher: Arc<dyn WindowWatcher>) -> Result<WindowWatch> {
        self.on_connection_ended(ended)?;
        self.window.state.lock().watcher = Some(watcher);
        Ok(WindowWatch {
            session: self.shared(),
        })
    }

    /// Maps `len` bytes of the file of `handle`, the file `node_id`, from
    /// `file_offset` on into the start of `slot`, for reading, and for
    /// writing as well when `access` grants it. The slot is freed when the
    /// server did not map it, and parked when what became of the request is
    /// unknown. `EINVAL` for a `len` that is not a whole number of pages
    /// from one page up to the size of the slot, and `ENODEV` when the
    /// carrier is a channel of a device whose window does not have `slot`.
    pub(crate) fn map_window(
        &self,
        node_id: u64,
        handle: u64,
        file_offset: u64,
        len: usize,
        slot: WindowSlot,
        access: WindowAccess,
    ) -> core::result::Result<Mapped, MapFailed> {
        let span = slot.span();
        if len == 0 || !len.is_multiple_of(PAGE_SIZE) || len > span.size() {
            return Err(MapFailed::Unanswered(EINVAL));
        }
        let window_offset = span.window_offset();
        let body = MapWindowRequest::new(handle, file_offset, window_offset, len as u64, access);
        let request = Request::new(Caller::default(), node_id, body);
        self.sending(|| {
            let mut slot = slot;
            loop {
                if slot.span().is_revoked() {
                    return Err(MapFailed::Unanswered(ENODEV));
                }
                let carrying = self
                    .any_carrier(slot.span())
                    .map_err(MapFailed::Unanswered)?;
                let lent = match carrying.channel.lend(slot) {
                    Ok(lent) => lent,
                    Err(_of_another_device) => {
                        self.carried(&carrying.connection, false);
                        return Err(MapFailed::Unanswered(ENODEV));
                    }
                };
                match self.send_on(&carrying.connection, &request) {
                    Carried::Dead => slot = lent.recall(),
                    Carried::Reached(Outcome::Known(Ok(()))) => {
                        let identity = carrying.connection.identity();
                        return Ok(Mapped {
                            slot: lent,
                            len,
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
        })
    }

    /// Takes `mapped` back from the server on the connection that mapped it,
    /// and frees its slot. A slot the server did not unmap is parked: it is
    /// free once the channel of that connection ended.
    pub(crate) fn unmap_window(&self, mapped: Mapped) {
        let Mapped {
            slot,
            len,
            identity,
        } = mapped;
        let body = UnmapWindowRequest::new(slot.span().window_offset(), len as u64);
        let request = Request::new(Caller::default(), 0, body);
        let unmapped = self.sending(|| {
            self.carrier_of(identity).is_some_and(|connection| {
                matches!(
                    self.send_on(&connection, &request),
                    Carried::Reached(Outcome::Known(Ok(())))
                )
            })
        });
        if unmapped {
            drop(slot);
        } else {
            slot.park();
        }
    }

    /// Whether the connection that mapped `mapped` still carries the
    /// requests of the window, so that the server still lends the range to
    /// the mount.
    pub(crate) fn window_mapping_lives(&self, mapped: &Mapped) -> bool {
        let state = self.window.state.lock();
        state.carrier.as_ref().is_some_and(|carrier| {
            let connection = &carrier.member.connection;
            connection.identity() == mapped.identity && connection.death().is_none()
        })
    }

    /// Runs `send` once the requests of the window sent before it were
    /// answered. Only a fatal signal ends the waits of `send`.
    fn sending<T>(&self, send: impl FnOnce() -> T) -> T {
        let _scope = NoFsScope::enter();
        let _signals = FatalSignalsOnly::enter();
        let _sending = self.window.sending.lock();
        send()
    }

    /// Sends `request` on `connection`, the carrier, and ends the request
    /// in flight on it.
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

    /// The carrier, marked busy, when it is the connection `identity` and
    /// lives.
    fn carrier_of(&self, identity: ConnectionIdentity) -> Option<Arc<Connection>> {
        let mut state = self.window.state.lock();
        let connection = state.carrier.as_ref()?.member.connection.clone();
        if connection.identity() != identity || connection.death().is_some() {
            return None;
        }
        state.busy = true;
        Some(connection)
    }

    /// The carrier, marked busy, with the window of its channel: the one the
    /// mount has while it lives, or else one the pool lends. `ENODEV` ends
    /// the wait for a reconnect once the device of `slot` is being removed.
    fn any_carrier(&self, slot: &SlotSpan) -> Result<Carrying> {
        let since = self.refusals();
        loop {
            let mut state = self.window.state.lock();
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
                if slot.is_revoked() {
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
            self.window.state.lock().carrier = Some(Carrier { pool, member });
        }
    }

    /// The request in flight on `connection`, the carrier, ended. A carrier
    /// that ended meanwhile goes back to its pool, and the watcher learns of
    /// it. One whose caller `left` while its reply is owed is left to the
    /// thread of the connection, which gives it back once the reply arrived.
    fn carried(&self, connection: &Arc<Connection>, left: bool) {
        let mut state = self.window.state.lock();
        state.busy = false;
        let ended = state.take_carrier_if(|carrier| {
            Arc::ptr_eq(carrier, connection) && (left || carrier.death().is_some())
        });
        let watcher = state.watcher_of(ended.as_ref());
        drop(state);
        if let Some(ended) = ended.filter(|_| !left) {
            ended.give_back();
        }
        if let Some(watcher) = watcher {
            watcher.carrier_ended();
        }
    }
}

/// The carrier that ended goes back to its pool, and the watcher learns of
/// it, unless a request in flight on it does both once that request ended.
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
