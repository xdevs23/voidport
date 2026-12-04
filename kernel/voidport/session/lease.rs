// SPDX-License-Identifier: GPL-2.0

//! The lease client of a mount: it subscribes to the recalls of the leases of
//! its session, renews the window within which the cached pages are valid,
//! and subscribes again after the connection of the subscription ended. The
//! page cache that the leases cover is a [`LeaseHolder`].

use kernel::prelude::*;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use voidport_proto::ops::recall::{Grants, Recall as RecallBody, RecalledRequest, RenewRequest};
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

/// The page cache that the leases of a session cover.
pub(crate) trait LeaseHolder: Send + Sync {
    /// Records `granted`, the reply to the renewal sent at `sent`.
    fn granted(&self, granted: Granted, sent: Instant);

    /// Ends the grants of the session of `generation`, which ended.
    fn session_ended(&self, generation: u64);

    /// Starts the work for `recall`, which replies with [`Session::recalled`]
    /// once what the recall covers is dropped.
    fn recalled(&self, session: &Session, recall: Recall) -> Result;

    fn end_streams(&self);
}

/// The next renewal of the window.
#[derive(Clone, Copy)]
struct Renewal {
    next: Instant,
    /// The session that answered the last renewal, or the one it was sent in
    /// when none answered it, none while the mount was reconnecting.
    renewed_in: Option<u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct Recall {
    pub(crate) node_id: u64,
    pub(crate) covers: Grants,
    /// The id by which the reply names the recall.
    recall_id: u64,
    /// The generation of the session that sent the recall.
    generation: u64,
}

struct State {
    holder: Option<Arc<dyn LeaseHolder>>,
    /// The connection the mount subscribed on, while it lasts.
    subscription: Option<ConnectionIdentity>,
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
            }, "voidport::lease"),
            changed <- new_condvar!("voidport::lease_changed"),
        })
    }

    /// The pages that a handle caches, as the reply to its open sets them. A
    /// mount that is not subscribed to the recalls caches no page.
    pub(crate) fn pages(&self, pages: Pages) -> Pages {
        if self.state.lock().subscription.is_some() {
            pages
        } else {
            Pages::Uncached
        }
    }

    fn holder(&self) -> Option<Arc<dyn LeaseHolder>> {
        self.state.lock().holder.clone()
    }

    /// Waits until the mount is not subscribed. `false` once the leases ended
    /// or the thread is to stop.
    fn wait_to_subscribe(&self) -> bool {
        let mut state = self.state.lock();
        // The teardown of the session waits until the thread exits before it
        // stops the thread, and ends the leases first.
        while !Thread::should_stop() && state.holder.is_some() {
            if state.subscription.is_none() {
                return true;
            }
            // A thread of the session receives no signal.
            let _signalled = self.changed.wait_interruptible(&mut state);
        }
        false
    }

    /// Ends the grants of the session of `generation`, which ended.
    pub(super) fn session_ended(&self, generation: u64) {
        if let Some(holder) = self.holder() {
            holder.session_ended(generation);
        }
    }

    pub(super) fn end_streams(&self) {
        if let Some(holder) = self.holder() {
            holder.end_streams();
        }
    }

    /// Ends the leases, so that the holder drops with the mount.
    pub(super) fn close(&self) {
        let holder = self.state.lock().holder.take();
        drop(holder);
        self.changed.notify_all();
    }
}

impl Session {
    /// Subscribes the mount to the recalls of the leases of its session,
    /// grants `holder` the first window before the mount opens a file, and
    /// starts the threads that renew the window and subscribe again after the
    /// connection of the subscription ended. Returns whether the server sends
    /// recalls to the mount.
    pub(crate) fn start_lease(&self, holder: Arc<dyn LeaseHolder>) -> Result<bool> {
        self.lease.state.lock().holder = Some(holder);
        // A recall can arrive as soon as the subscription is made.
        self.listen::<RecallBody>(recalled)?;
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

    /// What ends the waits of a thread of the lease client.
    fn lease_cancel(&self) -> impl Fn() + Send + 'static {
        let session = self.shared();
        move || {
            session.lease.changed.notify_all();
            session.changes.notify_all();
        }
    }

    /// Subscribes on a connection that the pool does not lend to requests, so
    /// that a reply to a request never waits in front of a recall.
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
                // The loss of the connection ends its subscription.
                Attempt::Dead | Attempt::Lost(_) => continue,
                Attempt::Failed(error) => {
                    pool.unsubscribed(&member);
                    return Err(error);
                }
                // The reply arrives on the connection, which stays the one of
                // the subscription.
                Attempt::Left(error) => return Err(error),
            };
            let subscription = self.interpret(&owned, &body);
            if let Ok(Subscription::Made) = subscription {
                // The thread of a connection records the death of the
                // connection before it runs the ends of the connection, so a
                // subscription made on a connection that ended is not
                // recorded.
                let mut state = self.lease.state.lock();
                if member.connection.death().is_none() {
                    state.subscription = Some(member.connection.identity());
                }
            } else {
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

    /// When to renew the window next, or `None` once the server does not grant
    /// a window. A renewal that failed is sent again after the next of
    /// `pauses`, which restart once one succeeds.
    fn renew_window(&self, pauses: &mut Pauses) -> Option<Renewal> {
        let serving = self.state.lock().machine.connected_generation();
        let sent = boottime_now();
        match self.renew() {
            Ok(granted) => {
                if let Some(holder) = self.lease.holder() {
                    holder.granted(granted, sent);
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

    /// Waits until a request of the lease client is due that last went out in
    /// the session of `sent_in` and is due there at `at`. `false` once the
    /// mount closed or the thread is to stop.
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
                    // A thread of the session receives no signal.
                    let _signalled = self.changes.wait_interruptible(&mut state);
                }
            }
        }
        false
    }

    /// Replies to `recall` in the session that sent it. The leases of a
    /// session that ended ended with it, so its recalls need no reply.
    pub(crate) fn recalled(&self, recall: Recall) -> Result {
        let body = RecalledRequest {
            recall: U64::new(recall.recall_id),
        };
        let request = Request::new(Caller::default(), recall.node_id, body);
        match self.exchange_in(Some(recall.generation), &request)? {
            Some((owned, body)) => self.interpret(&owned, &body),
            None => Ok(()),
        }
    }
}

/// A recall that cannot be started fails, so that the connection it was sent
/// on ends and the server sends it again on the next subscription.
fn recalled(session: &Session, notification: &Notification) -> Result {
    let body = notification
        .body::<RecallBody>()
        .map_err(|_| crate::errno::eproto())?;
    let Some(holder) = session.lease.holder() else {
        return Ok(());
    };
    let recall = Recall {
        node_id: body.node_id.get(),
        covers: Grants::from_wire(body.covers),
        recall_id: body.recall.get(),
        generation: notification.generation(),
    };
    holder.recalled(session, recall)
}

/// The subscription ends with the connection it was made on.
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

/// The server sends a recall again on the next subscription when the one it
/// was sent on ended before the reply, and does not grant a window until the
/// reply.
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
