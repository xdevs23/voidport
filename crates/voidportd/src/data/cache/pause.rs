//! What a try for the lease waits for before the next try, once an opener the
//! session cannot ask to give way blocks the lease ([`super::contend`]).
//! `F_SETLEASE` has no form that waits for the openers to close, and the
//! kernel reports a close before the file stops counting it as an opener
//! (`__fput` reports it before `put_write_access`), so the tries go on until
//! the lease is gained.

use std::time::Duration;

/// The shortest sleep that the timer of the runtime tells apart from none:
/// "Sleep operates at millisecond granularity"
/// (<https://docs.rs/tokio/1.53.1/tokio/time/fn.sleep.html>, checked on
/// 2026-12-04), and the timer rounds the deadline of every sleep up to its next
/// millisecond tick.
const TIMER_TICK: Duration = Duration::from_millis(1);

/// The first pause takes no time on the clock and leaves the timer alone: it
/// lets the other tasks of the runtime run once, which is all that the usual
/// close needs, whose opener `__fput` stops counting right after it reported
/// the close. Every pause after it is twice the one before, from one tick of
/// the timer, so an opener that stays open costs one try per doubling, and no
/// sleep is shorter than the tick that the timer rounds it up to.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Pause {
    #[default]
    Yield,
    Sleep(Duration),
}

impl Pause {
    /// The pause after the next try that finds the lease blocked.
    pub(super) fn longer(self) -> Self {
        match self {
            Self::Yield => Self::Sleep(TIMER_TICK),
            Self::Sleep(pause) => Self::Sleep(pause.saturating_mul(2)),
        }
    }

    pub(super) async fn wait(self) {
        match self {
            Self::Yield => tokio::task::yield_now().await,
            Self::Sleep(pause) => tokio::time::sleep(pause).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pauses_start_with_a_yield_and_then_double_from_one_millisecond() {
        let yielded = Pause::default();
        let first = yielded.longer();
        let second = first.longer();
        let third = second.longer();
        let fourth = third.longer();
        assert_eq!(
            [yielded, first, second, third, fourth],
            [
                Pause::Yield,
                Pause::Sleep(Duration::from_millis(1)),
                Pause::Sleep(Duration::from_millis(2)),
                Pause::Sleep(Duration::from_millis(4)),
                Pause::Sleep(Duration::from_millis(8)),
            ]
        );
    }
}
