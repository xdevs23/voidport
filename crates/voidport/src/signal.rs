//! What a signal pending for a thread does to a system call in that thread,
//! read from `/proc/<thread>/status`. A signal ends the call when it is neither
//! blocked nor ignored, and when it runs a handler or its default action ends
//! the process. Every other signal leaves the call running, and the kernel
//! restarts the call of a local filesystem after it.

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
    /// thread.
    pub(crate) fn ends_a_call(self) -> bool {
        let delivered = self.pending.without(self.blocked).without(self.ignored);
        let left_running = DEFAULT_IGNORE_OR_STOP.without(self.caught);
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
    fn only_a_signal_that_runs_a_handler_or_ends_the_process_ends_a_call() {
        let child = SignalSet::of(&[Signal::CHILD]);
        let term = SignalSet::of(&[Signal::TERM]);
        let int = SignalSet::of(&[Signal::INT]);
        let usr1 = SignalSet::of(&[Signal::USR1]);
        // Signal 34, the first real-time signal that glibc leaves to programs,
        // which rustix names only through an unsafe constructor.
        let real_time = SignalSet(1 << 33);
        let cases = [
            ("nothing pending", SignalState::default(), false),
            (
                "a SIGCHLD, default action",
                SignalState {
                    pending: child,
                    ..SignalState::default()
                },
                false,
            ),
            (
                "a SIGSTOP",
                SignalState {
                    pending: SignalSet::of(&[Signal::STOP]),
                    ..SignalState::default()
                },
                false,
            ),
            (
                "a SIGCHLD with a handler",
                SignalState {
                    pending: child,
                    caught: child,
                    ..SignalState::default()
                },
                true,
            ),
            (
                "a SIGUSR1 with a handler",
                SignalState {
                    pending: usr1,
                    caught: usr1,
                    ..SignalState::default()
                },
                true,
            ),
            (
                "a SIGKILL",
                SignalState {
                    pending: SignalSet::of(&[Signal::KILL]),
                    ..SignalState::default()
                },
                true,
            ),
            (
                "a real-time signal, default action",
                SignalState {
                    pending: real_time,
                    ..SignalState::default()
                },
                true,
            ),
            (
                "a blocked SIGTERM",
                SignalState {
                    pending: term,
                    blocked: term,
                    ..SignalState::default()
                },
                false,
            ),
            (
                "an ignored SIGINT",
                SignalState {
                    pending: int,
                    ignored: int,
                    ..SignalState::default()
                },
                false,
            ),
        ];
        for (case, state, ends) in cases {
            assert_eq!(state.ends_a_call(), ends, "{case}");
        }
    }
}
