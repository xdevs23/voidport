//! What a signal pending for a thread does to a system call in that thread,
//! read from `/proc/<thread>/status`, as on a local filesystem. A signal that
//! is neither blocked nor ignored ends a wait for a record lock when it runs a
//! handler or its default action ends the process. Every other call ends only
//! for a signal that ends the process.

use procfs::ProcError;
use procfs::process::{Process, Status};
use rustix::process::{Pid, Signal};

/// The signals whose default action is to ignore them or to stop the process:
/// `SIG_KERNEL_IGNORE_MASK` and `SIG_KERNEL_STOP_MASK` in
/// `include/linux/signal.h` (Linux 7.2), which match the table of default
/// actions in signal(7).
const DEFAULT_IGNORE_OR_STOP: SignalSet = SignalSet::of(&[
    Signal::CHILD,
    Signal::CONT,
    Signal::URG,
    Signal::WINCH,
    Signal::STOP,
    Signal::TSTP,
    Signal::TTIN,
    Signal::TTOU,
]);

/// The signals pending for one thread, and what the thread does with each.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SignalState {
    /// Pending for the thread itself or for the whole process.
    pending: SignalSet,
    blocked: SignalSet,
    ignored: SignalSet,
    caught: SignalSet,
}

impl SignalState {
    /// # Errors
    ///
    /// The [`ProcError`] of reading the status of `thread`.
    pub(crate) fn of(thread: Pid) -> Result<Self, ProcError> {
        let status = Process::new(thread.as_raw_pid())?.status()?;
        Ok(Self::from(&status))
    }

    /// Whether a signal pending for the thread ends a system call in that
    /// thread that waits as `wait`.
    pub(crate) fn ends_a_call(self, wait: Wait) -> bool {
        let delivered = self.pending.without(self.blocked).without(self.ignored);
        let left_running = match wait {
            Wait::Interruptible => DEFAULT_IGNORE_OR_STOP.without(self.caught),
            Wait::Killable => DEFAULT_IGNORE_OR_STOP.union(self.caught),
        };
        !delivered.without(left_running).is_empty()
    }
}

impl From<&Status> for SignalState {
    fn from(status: &Status) -> Self {
        Self {
            pending: SignalSet(status.sigpnd).union(SignalSet(status.shdpnd)),
            blocked: SignalSet(status.sigblk),
            ignored: SignalSet(status.sigign),
            caught: SignalSet(status.sigcgt),
        }
    }
}

/// How a system call waits, as the sleep states of a task in the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wait {
    /// Ended also by a signal that runs a handler, as a wait for a record lock.
    Interruptible,
    /// Ended only by a signal that ends the process.
    Killable,
}

/// A set of signals in the layout of `/proc/<pid>/status`: signal `n` at bit
/// `n - 1`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SignalSet(u64);

impl SignalSet {
    const fn of(signals: &[Signal]) -> Self {
        let mut bits = 0_u64;
        let mut index = 0;
        while index < signals.len() {
            bits |= 1 << (signals[index].as_raw() - 1);
            index += 1;
        }
        Self(bits)
    }

    const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_caught_signal_ends_only_a_lock_wait_and_a_fatal_one_ends_every_call() {
        let child = SignalSet::of(&[Signal::CHILD]);
        let term = SignalSet::of(&[Signal::TERM]);
        let int = SignalSet::of(&[Signal::INT]);
        let usr1 = SignalSet::of(&[Signal::USR1]);
        let stop = SignalSet::of(&[Signal::STOP]);
        let kill = SignalSet::of(&[Signal::KILL]);
        // Signal 34, the first real-time signal that glibc leaves to programs,
        // which rustix names only through an unsafe constructor.
        let real_time = SignalSet(1 << 33);
        let pending = |pending| SignalState {
            pending,
            ..SignalState::default()
        };
        let caught = |caught| SignalState {
            pending: caught,
            caught,
            ..SignalState::default()
        };
        // The case, the signal state, whether it ends a lock wait, and whether
        // it ends any other call.
        let cases = [
            ("nothing pending", SignalState::default(), false, false),
            ("a SIGCHLD, default action", pending(child), false, false),
            ("a SIGSTOP", pending(stop), false, false),
            ("a SIGCHLD with a handler", caught(child), true, false),
            ("a SIGUSR1 with a handler", caught(usr1), true, false),
            ("a SIGKILL", pending(kill), true, true),
            ("a SIGTERM, default action", pending(term), true, true),
            ("a real-time signal", pending(real_time), true, true),
            (
                "a blocked SIGTERM",
                SignalState {
                    blocked: term,
                    ..pending(term)
                },
                false,
                false,
            ),
            (
                "an ignored SIGINT",
                SignalState {
                    ignored: int,
                    ..pending(int)
                },
                false,
                false,
            ),
        ];
        for (case, state, ends_a_lock_wait, ends_any_other_call) in cases {
            assert_eq!(
                state.ends_a_call(Wait::Interruptible),
                ends_a_lock_wait,
                "{case}, in a lock wait"
            );
            assert_eq!(
                state.ends_a_call(Wait::Killable),
                ends_any_other_call,
                "{case}, in any other call"
            );
        }
    }
}
