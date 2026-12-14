use core::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pause(u16);

impl Pause {
    pub const NONE: Self = Self(0);

    #[must_use]
    pub fn duration(self) -> Duration {
        Duration::from_millis(u64::from(self.0))
    }

    #[must_use]
    pub const fn millis(self) -> u16 {
        self.0
    }

    #[must_use]
    pub fn left_after(self, elapsed: Duration) -> Self {
        let elapsed = u16::try_from(elapsed.as_millis()).unwrap_or(u16::MAX);
        Self(self.0.saturating_sub(elapsed))
    }
}

#[cfg(feature = "std")]
#[must_use]
pub fn entropy_seed() -> u64 {
    use std::hash::{BuildHasher as _, Hasher as _, RandomState};

    RandomState::new().build_hasher().finish()
}

#[derive(Clone, Debug)]
pub struct Pauses {
    width: u32,
    random: Jitter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrawnPause {
    pub pause: Pause,
    pub grew: bool,
}

impl Pauses {
    #[cfg(feature = "std")]
    #[must_use]
    pub fn from_entropy() -> Self {
        Self::seeded(entropy_seed())
    }

    #[must_use]
    pub const fn seeded(seed: u64) -> Self {
        Self {
            width: 0,
            random: Jitter::seeded(seed),
        }
    }

    pub fn restart(&mut self) {
        self.width = 0;
    }

    pub fn draw(&mut self) -> DrawnPause {
        let grew = self.width < u16::BITS;
        if grew {
            self.width += 1;
        }
        let top = 1u16 << (self.width - 1);
        let [low, high, ..] = self.random.next().to_le_bytes();
        let bits = u16::from_le_bytes([low, high]);
        DrawnPause {
            pause: Pause(top | (bits & (top - 1))),
            grew,
        }
    }
}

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
    fn each_pause_has_one_random_bit_more_up_to_the_width_of_u16() {
        for seed in 0..64u64 {
            let mut pauses = Pauses::seeded(seed.wrapping_mul(0x1234_5678));
            for attempt in 1..=40u32 {
                let DrawnPause { pause, grew } = pauses.draw();
                let top = 1u32 << (attempt.min(u16::BITS) - 1);
                assert!(
                    (top..2 * top).contains(&u32::from(pause.0)),
                    "pause {attempt} is {pause:?}"
                );
                assert_eq!(grew, attempt <= u16::BITS, "pause {attempt}");
            }
        }
    }

    #[test]
    fn a_restarted_pause_is_one_millisecond_again() {
        let mut pauses = Pauses::seeded(4);
        for _ in 0..20 {
            let _drawn = pauses.draw();
        }
        pauses.restart();
        assert_eq!(
            pauses.draw(),
            DrawnPause {
                pause: Pause(1),
                grew: true
            }
        );
    }

    #[test]
    fn remaining_pause_subtracts_elapsed_time_down_to_zero() {
        let pause = Pause(120);
        assert_eq!(pause.millis(), 120);
        assert_eq!(pause.left_after(Duration::from_millis(50)), Pause(70));
        assert_eq!(pause.left_after(Duration::from_millis(120)), Pause::NONE);
        assert_eq!(pause.left_after(Duration::from_secs(1000)), Pause::NONE);
    }

    #[test]
    fn one_seed_is_one_sequence_of_pauses_and_two_seeds_differ() {
        let run = |seed| {
            let mut pauses = Pauses::seeded(seed);
            (0..20).map(|_| pauses.draw()).collect::<std::vec::Vec<_>>()
        };
        assert_eq!(run(0x5EED), run(0x5EED));
        assert_ne!(
            run(0x5EED),
            run(0x5EEE),
            "two mounts that lost the same server do not retry in lockstep"
        );
    }
}
