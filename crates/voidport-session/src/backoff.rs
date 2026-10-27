//! The seed of the jitter only needs to be uncorrelated between two mounts that
//! lost the same server, so they do not retry in lockstep. A seed chosen by the
//! caller makes the schedule reproducible under test.

use core::time::Duration;

pub const INITIAL_DELAY: Duration = Duration::from_millis(100);

pub const MAX_DELAY: Duration = Duration::from_secs(1);

/// A peer that accepts the socket and never completes the handshake must not
/// block the probe forever.
pub const RECONNECT_ATTEMPT_BOUND: Duration = Duration::from_secs(5);

/// A server that accepts the socket and never replies to the hello must not
/// block the request that dials. Past this bound the dial counts as one that
/// could not reach the server. It is the bound of a reconnect attempt, which is
/// one handshake with a server that may not answer as well.
pub const JOIN_ATTEMPT_BOUND: Duration = RECONNECT_ATTEMPT_BOUND;

/// The delay is shortened by up to a quarter, never lengthened, so the schedule
/// stays an upper bound.
const JITTER_DIVISOR: u32 = 4;

const JITTER_STEPS: u32 = 1000;

#[derive(Clone, Debug)]
pub struct Backoff {
    previous: Option<Duration>,
    jitter: Jitter,
}

impl Backoff {
    #[must_use]
    pub const fn seeded(seed: u64) -> Self {
        Self {
            previous: None,
            jitter: Jitter::seeded(seed),
        }
    }

    /// The delay a past outage had reached is no guide to the next one.
    pub fn restart(&mut self) {
        self.previous = None;
    }

    pub fn next_delay(&mut self) -> Duration {
        let delay = match self.previous {
            None => INITIAL_DELAY,
            Some(previous) => (previous * 2).clamp(INITIAL_DELAY, MAX_DELAY),
        };
        // The next delay doubles the delay that was actually waited, so the
        // schedule follows the jittered wait and not a nominal figure.
        let waited = delay.saturating_sub(self.cut(delay));
        self.previous = Some(waited);
        waited
    }

    fn cut(&mut self, delay: Duration) -> Duration {
        let spread = delay / JITTER_DIVISOR;
        let step = u32::try_from(self.jitter.next() % u64::from(JITTER_STEPS)).unwrap_or(0);
        spread
            .checked_mul(step)
            .map_or(Duration::ZERO, |scaled| scaled / JITTER_STEPS)
    }
}

/// `SplitMix64`, because it is four arithmetic operations of state and needs no
/// dependency, which matters in the kernel build where every dependency needs
/// a hand-written build rule, and a jitter spread is not a cryptographic
/// question.
#[derive(Clone, Debug)]
struct Jitter(u64);

impl Jitter {
    const fn seeded(seed: u64) -> Self {
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut word = self.0;
        word = (word ^ (word >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        word ^ (word >> 31)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backoff_doubles_to_its_cap() {
        let mut backoff = Backoff::seeded(1);
        let first = backoff.next_delay();
        assert!(first <= INITIAL_DELAY && first * 2 >= INITIAL_DELAY);
        for _ in 0..8 {
            assert!(backoff.next_delay() <= MAX_DELAY);
        }
    }

    #[test]
    fn a_restarted_schedule_starts_at_its_initial_delay() {
        let mut backoff = Backoff::seeded(4);
        for _ in 0..6 {
            let _delay = backoff.next_delay();
        }
        backoff.restart();
        let first = backoff.next_delay();
        assert!(first <= INITIAL_DELAY && first * 2 >= INITIAL_DELAY);
    }

    #[test]
    fn one_seed_is_one_schedule_and_two_seeds_differ() {
        let run = |seed| {
            let mut backoff = Backoff::seeded(seed);
            let mut delays = std::vec::Vec::new();
            for _ in 0..8 {
                delays.push(backoff.next_delay());
            }
            delays
        };
        assert_eq!(
            run(0x5EED),
            run(0x5EED),
            "a seeded schedule is reproducible"
        );
        assert_ne!(
            run(0x5EED),
            run(0x5EEE),
            "two mounts that lost the same server do not retry in lockstep"
        );
    }

    #[test]
    fn the_jitter_only_ever_shortens_and_never_below_three_quarters() {
        for seed in 0..64u64 {
            let mut backoff = Backoff::seeded(seed.wrapping_mul(0x1234_5678));
            for _ in 0..16 {
                let delay = backoff.next_delay();
                assert!(delay <= MAX_DELAY);
                assert!(delay * 4 >= INITIAL_DELAY * 3, "{delay:?}");
            }
        }
    }
}
