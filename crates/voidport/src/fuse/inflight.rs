use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustix::process::Pid;

use crate::client::{Interrupt, Raise};
use crate::signal::Wait;

/// A teardown during the window between a callback and its reply fails the
/// unmount, because the waiting caller is a reference the kernel counts against
/// the mountpoint, and the guest is told `EIO` for work that may have
/// completed.
#[derive(Debug, Default)]
pub struct InFlight {
    owed: Mutex<Owed>,
    settled: Condvar,
    /// Tells the callbacks owed for one `unique` apart, so the ticket of a
    /// replaced callback leaves the callback that replaced it.
    generations: AtomicU64,
}

#[derive(Debug, Default)]
struct Owed {
    callbacks: HashMap<u64, OwedCallback>,
    /// The threads in [`InFlight::settle`]. While there are none, a reply
    /// wakes nobody.
    settling: usize,
}

#[derive(Debug)]
struct OwedCallback {
    generation: u64,
    raise: Raise,
    /// The thread that sent the request, `None` for one outside the pid
    /// namespace of the connection.
    caller_thread: Option<Pid>,
    wait: Wait,
}

/// What an interrupt did to the request it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Delivery {
    /// The callback of the request is not registered.
    Unregistered,
    Raised,
    /// The signals of the caller thread leave the call running.
    Declined,
}

impl InFlight {
    /// Returns once no callback is owed, including one owed while it waits.
    /// Where callbacks are owed, `waiting` is first given their count, outside
    /// the lock.
    pub fn settle(&self, waiting: impl FnOnce(NonZeroUsize)) {
        let Some(owed) = NonZeroUsize::new(self.lock().callbacks.len()) else {
            return;
        };
        waiting(owed);
        let mut owed = self.lock();
        owed.settling += 1;
        let mut owed = self
            .settled
            .wait_while(owed, |owed| !owed.callbacks.is_empty())
            .unwrap_or_else(PoisonError::into_inner);
        owed.settling -= 1;
    }

    #[must_use]
    pub fn is_settled(&self) -> bool {
        self.lock().callbacks.is_empty()
    }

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
        };
        if self.lock().callbacks.insert(unique, owed).is_some() {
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

    /// `ends_the_call` decides from the caller thread and the wait of the
    /// request whether the interrupt ends the request. It runs under the same
    /// lookup that raises it.
    pub(super) fn interrupt(
        &self,
        unique: u64,
        ends_the_call: impl FnOnce(Option<Pid>, Wait) -> bool,
    ) -> Delivery {
        match self.lock().callbacks.get(&unique) {
            None => Delivery::Unregistered,
            Some(owed) if ends_the_call(owed.caller_thread, owed.wait) => {
                owed.raise.raise();
                Delivery::Raised
            }
            Some(_) => Delivery::Declined,
        }
    }

    pub fn interrupt_all(&self) {
        self.lock()
            .callbacks
            .values()
            .for_each(|owed| owed.raise.raise());
    }

    fn is_owed(&self, unique: u64) -> bool {
        self.lock().callbacks.contains_key(&unique)
    }

    /// Runs `ask_again` after [`ASK_AGAIN_AFTER`] if request `unique` still
    /// waits for its answer by then.
    pub(super) async fn ask_again_while_owed(&self, unique: u64, ask_again: impl FnOnce()) {
        tokio::time::sleep(ASK_AGAIN_AFTER).await;
        if self.is_owed(unique) {
            ask_again();
        }
    }

    fn lock(&self) -> MutexGuard<'_, Owed> {
        self.owed.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A signal that arrives after the declined interrupt of a request ends the
/// request within this time, short to a person who presses Ctrl-C.
const ASK_AGAIN_AFTER: Duration = Duration::from_millis(100);

/// Dropping a ticket is how a callback whose task is dropped instead of
/// finished, as a released runtime does, stops being counted.
#[derive(Debug)]
pub(super) struct Ticket {
    owed: Arc<InFlight>,
    unique: u64,
    generation: u64,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut owed = self.owed.lock();
        if owed
            .callbacks
            .get(&self.unique)
            .is_some_and(|callback| callback.generation == self.generation)
        {
            drop(owed.callbacks.remove(&self.unique));
        }
        if owed.callbacks.is_empty() && owed.settling > 0 {
            self.owed.settled.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{self, Receiver};
    use std::thread::JoinHandle;

    use super::*;

    #[test]
    fn a_teardown_that_is_owed_nothing_does_not_wait() {
        let inflight = Arc::<InFlight>::default();
        inflight.settle(|owed| panic!("{owed} callbacks were waited for"));
    }

    /// The settling thread reports the count it waits for, and returns whether
    /// anything was still owed when it returned.
    fn settle_on_a_thread(inflight: &Arc<InFlight>) -> (Receiver<usize>, JoinHandle<bool>) {
        let (waiting, counted) = mpsc::channel();
        let settling = std::thread::spawn({
            let inflight = Arc::clone(inflight);
            move || {
                inflight.settle(|owed| waiting.send(owed.get()).expect("the test counts"));
                inflight.is_settled()
            }
        });
        (counted, settling)
    }

    #[test]
    fn a_settle_returns_once_the_last_owed_callback_is_answered() {
        let inflight = Arc::<InFlight>::default();
        let (first, _) = inflight.owe(1, None, Wait::Killable);
        let (second, _) = inflight.owe(2, None, Wait::Killable);
        let (counted, settling) = settle_on_a_thread(&inflight);
        assert_eq!(counted.recv(), Ok(2));
        drop(first);
        drop(second);
        assert!(
            settling.join().expect("the settling thread returns"),
            "`settle` returned while a callback was owed"
        );
    }

    #[test]
    fn a_settle_waits_for_a_callback_owed_after_it_began() {
        let inflight = Arc::<InFlight>::default();
        let (earlier, _) = inflight.owe(1, None, Wait::Killable);
        let (counted, settling) = settle_on_a_thread(&inflight);
        assert_eq!(counted.recv(), Ok(1));
        let (later, _) = inflight.owe(2, None, Wait::Killable);
        drop(earlier);
        drop(later);
        assert!(
            settling.join().expect("the settling thread returns"),
            "`settle` returned while the later callback was owed"
        );
    }

    #[test]
    fn a_dropped_callback_stops_being_owed() {
        let inflight = Arc::<InFlight>::default();
        let (first, _) = inflight.owe(1, None, Wait::Killable);
        let (second, _) = inflight.owe(2, None, Wait::Killable);
        assert!(!inflight.is_settled());
        drop(first);
        assert!(!inflight.is_settled());
        drop(second);
        assert!(inflight.is_settled());
    }

    #[test]
    fn the_ticket_of_a_replaced_callback_leaves_the_callback_that_replaced_it() {
        let inflight = Arc::<InFlight>::default();
        let (older, _) = inflight.owe(1, None, Wait::Killable);
        let (newer, _) = inflight.owe(1, None, Wait::Killable);
        drop(older);
        assert!(!inflight.is_settled(), "the newer request is still owed");
        drop(newer);
        assert!(inflight.is_settled());
    }

    #[test]
    fn an_interrupt_arrives_at_the_callback_of_its_request() {
        let inflight = Arc::<InFlight>::default();
        let (_first, first) = inflight.owe(1, None, Wait::Killable);
        let (_second, second) = inflight.owe(2, None, Wait::Killable);
        assert_eq!(inflight.interrupt(2, |_, _| true), Delivery::Raised);
        assert_eq!(
            inflight.interrupt(3, |_, _| true),
            Delivery::Unregistered,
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
        assert_eq!(inflight.interrupt(1, |_, _| false), Delivery::Declined);
        assert!(!interrupt.raised());
        assert_eq!(
            inflight.interrupt(1, |caller_thread, wait| {
                caller_thread == thread && wait == Wait::Interruptible
            }),
            Delivery::Raised
        );
        assert!(interrupt.raised());
    }

    #[tokio::test(start_paused = true)]
    async fn a_declined_interrupt_is_asked_for_again_only_while_its_request_is_owed() {
        let inflight = Arc::<InFlight>::default();
        let (owed, _) = inflight.owe(1, None, Wait::Killable);
        let mut asked = false;
        inflight.ask_again_while_owed(1, || asked = true).await;
        assert!(asked);
        drop(owed);
        let mut asked = false;
        inflight.ask_again_while_owed(1, || asked = true).await;
        assert!(!asked, "an answered request is not interrupted again");
    }
}
