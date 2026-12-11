// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use voidport_proto::ops::recall::{
    Grants, Recall as RecallBody, RecalledRequest, RenewRequest, WindowRecall as WindowRecallBody,
};
use voidport_proto::ops::subscribe::SubscribeRequest;
use voidport_session::backoff::Pauses;
use voidport_session::cache::Pages;
use voidport_session::reconnect::{Due, Phase};
use voidport_session::time::{DeadlineVerdict, Instant};
use voidport_session::window::Granted;
use zerocopy::byteorder::little_endian::{U32, U64};

use super::{Attempt, Session};
use crate::clock::{boottime_now, wait_until};
use crate::connection::{ConnectionIdentity, Notification};
use crate::diag::warn_limited;
use crate::ops::lease::Subscription;
use crate::ops::Request;
use crate::thread::Thread;
use crate::wire::Caller;

pub(crate) trait LeaseHolder: Send + Sync {
    fn granted(&self, granted: Granted, sent: Instant);

    fn session_ended(&self, generation: u64);

    fn recalled(&self, session: &Session, recall: Recall) -> Result;

    fn window_recalled(&self, session: &Session, recall: WindowRecall) -> Result;
}

#[derive(Clone, Copy)]
struct Renewal {
    next: Instant,
    renewed_in: Option<u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct Recall {
    pub(crate) node_id: u64,
    pub(crate) covers: Grants,
    pub(crate) reply: RecallReply,
}

#[derive(Clone, Copy)]
pub(crate) struct WindowRecall {
    pub(crate) node_id: u64,
    pub(crate) from: u64,
    pub(crate) reply: RecallReply,
}

#[derive(Clone, Copy)]
pub(crate) struct RecallReply {
    node_id: u64,
    recall_id: u64,
    generation: u64,
}

impl RecallReply {
    fn of(notification: &Notification, node_id: u64, recall_id: u64) -> Self {
        Self {
            node_id,
            recall_id,
            generation: notification.generation(),
        }
    }
}

struct State {
    holder: Option<Arc<dyn LeaseHolder>>,
    subscription: Option<ConnectionIdentity>,
    refused: bool,
    withheld: bool,
}

#[pin_data]
pub(crate) struct Lease {
    #[pin]
    state: Mutex<State>,
    #[pin]
    changed: CondVar,
}

impl Lease {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            state <- new_mutex!(State {
                holder: None,
                subscription: None,
                refused: false,
                withheld: false,
            }, "voidport::lease"),
            changed <- new_condvar!("voidport::lease_changed"),
        })
    }

    pub(crate) fn pages(&self, pages: Pages) -> Pages {
        if self.state.lock().subscription.is_some() {
            pages
        } else {
            Pages::Uncached
        }
    }

    pub(crate) fn receives_recalls(&self) -> bool {
        let state = self.state.lock();
        state.holder.is_some() && !state.refused && !state.withheld
    }

    fn holder(&self) -> Option<Arc<dyn LeaseHolder>> {
        self.state.lock().holder.clone()
    }

    fn wait_to_subscribe(&self) -> bool {
        let mut state = self.state.lock();
        while !Thread::should_stop() && state.holder.is_some() {
            if state.subscription.is_none() {
                return true;
            }
            let _signalled = self.changed.wait_interruptible(&mut state);
        }
        false
    }

    pub(super) fn session_ended(&self, generation: u64) {
        if let Some(holder) = self.holder() {
            holder.session_ended(generation);
        }
    }

    pub(super) fn close(&self) {
        let holder = self.state.lock().holder.take();
        drop(holder);
        self.changed.notify_all();
    }
}

impl Session {
    pub(crate) fn start_lease(&self, holder: Arc<dyn LeaseHolder>) -> Result<bool> {
        self.lease.state.lock().holder = Some(holder);
        self.listen::<RecallBody>(recalled)?;
        self.listen::<WindowRecallBody>(window_recalled)?;
        self.on_connection_ended(ended)?;
        if self.subscribe()? == Subscription::Refused {
            return Ok(false);
        }
        let mut pauses = Pauses::seeded(crate::random::seed());
        if let Some(renewal) = self.renew_window(&mut pauses) {
            self.spawn(
                c"voidport-renew",
                move |session| renew_windows(&session, renewal, pauses),
                self.lease_cancel(),
            )?;
        }
        self.spawn(
            c"voidport-subscribe",
            |session| subscribe_again(&session),
            self.lease_cancel(),
        )?;
        Ok(true)
    }

    fn lease_cancel(&self) -> impl Fn() + Send + 'static {
        let session = self.shared();
        move || {
            session.lease.changed.notify_all();
            session.changes.notify_all();
        }
    }

    fn subscribe(&self) -> Result<Subscription> {
        let body = SubscribeRequest {
            reserved: U32::ZERO,
        };
        let request = Request::new(Caller::default(), 0, body);
        let since = self.refusals();
        loop {
            let pool = self.connected(since)?;
            let Some(member) = pool.subscription(self)? else {
                self.replaced(&pool)?;
                continue;
            };
            let (owned, body) = match self.attempt(&member.connection, &request) {
                Attempt::Answered(owned, body) => (owned, body),
                Attempt::Dead | Attempt::Lost(_) => continue,
                Attempt::Failed(error) => {
                    pool.unsubscribed(&member);
                    return Err(error);
                }
                Attempt::Left(error) => return Err(error),
            };
            let subscription = self.interpret(&owned, &body);
            if let Ok(Subscription::Made) = subscription {
                let mut state = self.lease.state.lock();
                if member.connection.death().is_none() {
                    state.subscription = Some(member.connection.identity());
                }
            } else {
                if let Ok(Subscription::Refused) = subscription {
                    self.lease.state.lock().refused = true;
                }
                pool.unsubscribed(&member);
            }
            return subscription;
        }
    }

    fn renew(&self) -> Result<Granted> {
        let body = RenewRequest {
            reserved: U32::ZERO,
        };
        let (window, connection) = self.call_from(Request::new(Caller::default(), 0, body))?;
        Ok(Granted {
            window,
            generation: connection.generation(),
        })
    }

    fn renew_window(&self, pauses: &mut Pauses) -> Option<Renewal> {
        let serving = self.state.lock().machine.connected_generation();
        let sent = boottime_now();
        match self.renew() {
            Ok(granted) => {
                if granted.window.is_none() {
                    self.lease.state.lock().withheld = true;
                }
                if let Some(holder) = self.lease.holder() {
                    holder.granted(granted, sent);
                }
                if let Some(pool) = self.serving(granted.generation) {
                    pool.renewed(granted.renewal());
                }
                pauses.restart();
                granted.window.map(|window| Renewal {
                    next: window.next_renewal(sent),
                    renewed_in: Some(granted.generation),
                })
            }
            Err(error) => {
                warn_limited!(
                    Cache,
                    "the window of the cached pages was not renewed: {error:?}"
                );
                let pause = pauses.draw().pause.duration();
                Some(Renewal {
                    next: boottime_now().saturating_add(pause),
                    renewed_in: serving,
                })
            }
        }
    }

    fn wait_until_due(&self, sent_in: Option<u64>, at: Instant) -> bool {
        let mut state = self.state.lock();
        while !Thread::should_stop() && !matches!(state.machine.phase(), Phase::Closed) {
            match state.machine.due(sent_in, at) {
                Due::Now => return true,
                Due::At(at) => {
                    if wait_until(&self.changes, &mut state, at, boottime_now())
                        == DeadlineVerdict::Proceed
                    {
                        return true;
                    }
                }
                Due::OnceServed => {
                    let _signalled = self.changes.wait_interruptible(&mut state);
                }
            }
        }
        false
    }

    pub(crate) fn recalled(&self, reply: RecallReply) -> Result {
        let body = RecalledRequest {
            recall: U64::new(reply.recall_id),
        };
        let request = Request::new(Caller::default(), reply.node_id, body);
        match self.exchange_in(Some(reply.generation), &request)? {
            Some((owned, body)) => self.interpret(&owned, &body),
            None => Ok(()),
        }
    }
}

fn recalled(session: &Session, notification: &Notification) -> Result {
    let body = notification
        .body::<RecallBody>()
        .map_err(|_| crate::errno::eproto())?;
    let Some(holder) = session.lease.holder() else {
        return Ok(());
    };
    let node_id = body.node_id.get();
    let recall = Recall {
        node_id,
        covers: Grants::from_wire(body.covers),
        reply: RecallReply::of(notification, node_id, body.recall.get()),
    };
    holder.recalled(session, recall)
}

fn window_recalled(session: &Session, notification: &Notification) -> Result {
    let body = notification
        .body::<WindowRecallBody>()
        .map_err(|_| crate::errno::eproto())?;
    let Some(holder) = session.lease.holder() else {
        return Ok(());
    };
    let node_id = body.node_id.get();
    let recall = WindowRecall {
        node_id,
        from: body.from.get(),
        reply: RecallReply::of(notification, node_id, body.recall.get()),
    };
    holder.window_recalled(session, recall)
}

fn ended(session: &Session, connection: ConnectionIdentity) {
    let mut state = session.lease.state.lock();
    if state.subscription == Some(connection) {
        state.subscription = None;
        drop(state);
        session.lease.changed.notify_all();
    }
}

fn renew_windows(session: &Session, mut renewal: Renewal, mut pauses: Pauses) {
    let _scope = crate::task::NoFsScope::enter();
    while session.wait_until_due(renewal.renewed_in, renewal.next) {
        match session.renew_window(&mut pauses) {
            Some(next) => renewal = next,
            None => return,
        }
    }
}

fn subscribe_again(session: &Session) {
    let _scope = crate::task::NoFsScope::enter();
    let mut pauses = Pauses::seeded(crate::random::seed());
    while session.lease.wait_to_subscribe() {
        let serving = session.state.lock().machine.connected_generation();
        match session.subscribe() {
            Ok(Subscription::Made) => pauses.restart(),
            Ok(Subscription::Refused) => {
                warn_limited!(Cache, "the server no longer sends the recalls of leases");
                return;
            }
            Err(error) => {
                warn_limited!(Cache, "the mount was not subscribed again: {error:?}");
                let pause = pauses.draw().pause.duration();
                let again = boottime_now().saturating_add(pause);
                if !session.wait_until_due(serving, again) {
                    return;
                }
            }
        }
    }
}
