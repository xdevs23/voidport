use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustix::process::Pid;
use tokio::sync::watch;
use voidport_session::backoff::Pauses;

use crate::client::{Interrupt, Raise};
use crate::signal::Wait;

#[derive(Debug, Default)]
pub(crate) struct InFlight {
    callbacks: Mutex<HashMap<u64, OwedCallback>>,
    generations: AtomicU64,
}

#[derive(Debug)]
struct OwedCallback {
    generation: u64,
    raise: Raise,
    caller_thread: Option<Pid>,
    wait: Wait,
    answered: watch::Sender<()>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Signals {
    EndTheCall,
    LeaveItRunning,
    Unreadable,
}

#[derive(Debug)]
pub(super) enum Delivery {
    Unregistered,
    Raised,
    Declined,
    Postponed(Answered),
}

#[derive(Debug)]
pub(super) struct Answered {
    unique: u64,
    generation: u64,
    callback: watch::Receiver<()>,
}

impl Answered {
    async fn wait(&mut self) {
        let _callback_dropped = self.callback.changed().await;
    }
}

impl InFlight {
    pub(super) fn owe(
        self: &Arc<Self>,
        unique: u64,
        caller_thread: Option<Pid>,
        wait: Wait,
    ) -> (Ticket, Interrupt) {
        let (raise, interrupt) = Interrupt::new();
        let generation = self.generations.fetch_add(1, Ordering::Relaxed);
        let owed = OwedCallback {
            generation,
            raise,
            caller_thread,
            wait,
            answered: watch::Sender::new(()),
        };
        if self.lock().insert(unique, owed).is_some() {
            tracing::warn!(
                unique,
                "the kernel sent a request whose callback is still owed"
            );
        }
        let ticket = Ticket {
            owed: Arc::clone(self),
            unique,
            generation,
        };
        (ticket, interrupt)
    }

    pub(super) fn interrupt(
        &self,
        unique: u64,
        signals: impl FnOnce(Pid, Wait) -> Signals,
    ) -> Delivery {
        self.deliver(unique, None, signals)
    }

    pub(super) async fn raise_once_signalled(
        &self,
        mut answered: Answered,
        mut pauses: Pauses,
        signals: impl Fn(Pid, Wait) -> Signals,
    ) {
        loop {
            tokio::select! {
                biased;
                () = answered.wait() => return,
                () = tokio::time::sleep(pauses.draw().pause.duration()) => {}
            }
            let generation = Some(answered.generation);
            match self.deliver(answered.unique, generation, &signals) {
                Delivery::Postponed(_) => {}
                Delivery::Unregistered | Delivery::Raised | Delivery::Declined => return,
            }
        }
    }

    fn deliver(
        &self,
        unique: u64,
        generation: Option<u64>,
        signals: impl FnOnce(Pid, Wait) -> Signals,
    ) -> Delivery {
        let Some((generation, caller_thread, wait)) = self.with_owed(unique, generation, |owed| {
            (owed.generation, owed.caller_thread, owed.wait)
        }) else {
            return Delivery::Unregistered;
        };
        let Some(caller_thread) = caller_thread else {
            return Delivery::Declined;
        };
        let delivered = match signals(caller_thread, wait) {
            Signals::EndTheCall => self.with_owed(unique, Some(generation), |owed| {
                owed.raise.raise();
                Delivery::Raised
            }),
            Signals::LeaveItRunning => self.with_owed(unique, Some(generation), |owed| {
                Delivery::Postponed(Answered {
                    unique,
                    generation,
                    callback: owed.answered.subscribe(),
                })
            }),
            Signals::Unreadable => Some(Delivery::Declined),
        };
        delivered.unwrap_or(Delivery::Unregistered)
    }

    fn with_owed<T>(
        &self,
        unique: u64,
        generation: Option<u64>,
        act: impl FnOnce(&OwedCallback) -> T,
    ) -> Option<T> {
        self.lock()
            .get(&unique)
            .filter(|owed| generation.is_none_or(|watched| watched == owed.generation))
            .map(act)
    }

    pub(crate) fn interrupt_all(&self) {
        self.lock().values().for_each(|owed| owed.raise.raise());
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<u64, OwedCallback>> {
        self.callbacks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug)]
pub(super) struct Ticket {
    owed: Arc<InFlight>,
    unique: u64,
    generation: u64,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut callbacks = self.owed.lock();
        if callbacks
            .get(&self.unique)
            .is_some_and(|callback| callback.generation == self.generation)
        {
            drop(callbacks.remove(&self.unique));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    fn is_owed(inflight: &InFlight, unique: u64) -> bool {
        inflight.lock().contains_key(&unique)
    }

    fn postponed(delivery: Delivery) -> Answered {
        match delivery {
            Delivery::Postponed(answered) => answered,
            other => panic!("the interrupt is postponed, and it was {other:?}"),
        }
    }

    #[test]
    fn a_dropped_callback_stops_being_owed() {
        let inflight = Arc::<InFlight>::default();
        let (first, _) = inflight.owe(1, None, Wait::Killable);
        let (second, _) = inflight.owe(2, None, Wait::Killable);
        drop(first);
        assert!(!is_owed(&inflight, 1));
        assert!(is_owed(&inflight, 2));
        drop(second);
        assert!(!is_owed(&inflight, 2));
    }

    #[test]
    fn the_ticket_of_a_replaced_callback_leaves_the_callback_that_replaced_it() {
        let inflight = Arc::<InFlight>::default();
        let (older, _) = inflight.owe(1, None, Wait::Killable);
        let (newer, _) = inflight.owe(1, None, Wait::Killable);
        drop(older);
        assert!(is_owed(&inflight, 1), "the newer request is still owed");
        drop(newer);
        assert!(!is_owed(&inflight, 1));
    }

    #[test]
    fn an_interrupt_arrives_at_the_callback_of_its_request() {
        let inflight = Arc::<InFlight>::default();
        let thread = Pid::from_raw(8);
        let (_first, first) = inflight.owe(1, thread, Wait::Killable);
        let (_second, second) = inflight.owe(2, thread, Wait::Killable);
        assert!(matches!(
            inflight.interrupt(2, |_, _| Signals::EndTheCall),
            Delivery::Raised
        ));
        assert!(
            matches!(
                inflight.interrupt(3, |_, _| Signals::EndTheCall),
                Delivery::Unregistered
            ),
            "the callback of request 3 is not registered"
        );
        assert!(!first.raised());
        assert!(second.raised());
    }

    #[test]
    fn an_interrupt_ends_a_request_once_the_caller_thread_has_a_signal_that_ends_it() {
        let inflight = Arc::<InFlight>::default();
        let thread = Pid::from_raw(8);
        let (_owed, interrupt) = inflight.owe(1, thread, Wait::Interruptible);
        let _answered = postponed(inflight.interrupt(1, |_, _| Signals::LeaveItRunning));
        assert!(!interrupt.raised());
        assert!(matches!(
            inflight.interrupt(1, |caller_thread, wait| {
                if Some(caller_thread) == thread && wait == Wait::Interruptible {
                    Signals::EndTheCall
                } else {
                    Signals::LeaveItRunning
                }
            }),
            Delivery::Raised
        ));
        assert!(interrupt.raised());
    }

    #[test]
    fn an_interrupt_whose_caller_thread_cannot_be_read_is_declined_without_a_watch() {
        let inflight = Arc::<InFlight>::default();
        let (_outside, outside) = inflight.owe(1, None, Wait::Killable);
        assert!(matches!(
            inflight.interrupt(1, |_, _| Signals::EndTheCall),
            Delivery::Declined
        ));
        let (_unreadable, unreadable) = inflight.owe(2, Pid::from_raw(8), Wait::Killable);
        assert!(matches!(
            inflight.interrupt(2, |_, _| Signals::Unreadable),
            Delivery::Declined
        ));
        assert!(!outside.raised());
        assert!(!unreadable.raised());
    }

    #[test]
    fn a_callback_answered_while_its_signals_are_read_without_the_lock_is_not_raised() {
        let inflight = Arc::<InFlight>::default();
        let (owed, interrupt) = inflight.owe(1, Pid::from_raw(8), Wait::Killable);
        assert!(matches!(
            inflight.interrupt(1, move |_, _| {
                drop(owed);
                Signals::EndTheCall
            }),
            Delivery::Unregistered
        ));
        assert!(!interrupt.raised());
    }

    #[test]
    fn a_callback_replaced_while_its_signals_are_read_leaves_the_one_that_replaced_it() {
        let inflight = Arc::<InFlight>::default();
        let (older_ticket, older) = inflight.owe(1, Pid::from_raw(8), Wait::Killable);
        let mut replaced = None;
        let delivery = inflight.interrupt(1, |_, _| {
            replaced = Some(inflight.owe(1, Pid::from_raw(9), Wait::Killable));
            Signals::EndTheCall
        });
        assert!(matches!(delivery, Delivery::Unregistered));
        let (newer_ticket, newer) = replaced.expect("the read replaced the callback");
        assert!(!older.raised());
        assert!(!newer.raised(), "the newer request has its own interrupt");
        drop(older_ticket);
        assert!(is_owed(&inflight, 1), "the newer callback is still owed");
        drop(newer_ticket);
    }

    #[tokio::test(start_paused = true)]
    async fn a_postponed_interrupt_raises_the_callback_once_a_later_signal_ends_the_call() {
        let inflight = Arc::<InFlight>::default();
        let (_owed, interrupt) = inflight.owe(1, Pid::from_raw(8), Wait::Killable);
        let answered = postponed(inflight.interrupt(1, |_, _| Signals::LeaveItRunning));
        let reads = AtomicUsize::new(0);
        inflight
            .raise_once_signalled(answered, Pauses::seeded(1), |_, _| {
                if reads.fetch_add(1, Ordering::SeqCst) < 2 {
                    Signals::LeaveItRunning
                } else {
                    Signals::EndTheCall
                }
            })
            .await;
        assert!(interrupt.raised());
        assert_eq!(
            reads.load(Ordering::SeqCst),
            3,
            "the signals are read until one ends the call"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_watch_of_a_postponed_interrupt_ends_with_the_answer_of_its_request() {
        let inflight = Arc::<InFlight>::default();
        let (owed, interrupt) = inflight.owe(1, Pid::from_raw(8), Wait::Killable);
        let answered = postponed(inflight.interrupt(1, |_, _| Signals::LeaveItRunning));
        drop(owed);
        let reads = AtomicUsize::new(0);
        inflight
            .raise_once_signalled(answered, Pauses::seeded(1), |_, _| {
                let _earlier = reads.fetch_add(1, Ordering::SeqCst);
                Signals::EndTheCall
            })
            .await;
        assert_eq!(
            reads.load(Ordering::SeqCst),
            0,
            "an answered request is not read again"
        );
        assert!(!interrupt.raised());
    }

    #[tokio::test(start_paused = true)]
    async fn the_watch_of_a_replaced_callback_leaves_the_callback_that_replaced_it() {
        let inflight = Arc::<InFlight>::default();
        let (older, _) = inflight.owe(1, Pid::from_raw(8), Wait::Killable);
        let answered = postponed(inflight.interrupt(1, |_, _| Signals::LeaveItRunning));
        let (_newer, newer) = inflight.owe(1, Pid::from_raw(9), Wait::Killable);
        drop(older);
        inflight
            .raise_once_signalled(answered, Pauses::seeded(1), |_, _| Signals::EndTheCall)
            .await;
        assert!(!newer.raised(), "the newer request has its own interrupt");
    }
}
