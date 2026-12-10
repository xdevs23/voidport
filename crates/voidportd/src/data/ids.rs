// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const COUNTER_BITS: u32 = 24;

const COUNTER_MASK: u64 = (1 << COUNTER_BITS) - 1;

const GENERATION_BITS: u32 = u64::BITS - COUNTER_BITS;

const GENERATION_MASK: u64 = (1 << GENERATION_BITS) - 1;

pub(crate) const GENERATIONS_PER_TICK: u64 = 1 << 8;

static GENERATIONS: Generations = Generations {
    counter: AtomicU64::new(0),
};

#[derive(Debug)]
pub(crate) struct Generations {
    counter: AtomicU64,
}

impl Generations {
    #[must_use]
    pub(crate) fn seeded() -> &'static Self {
        let floor = seed();
        let previous = GENERATIONS.counter.fetch_max(floor, Ordering::Relaxed);
        tracing::trace!(previous, floor, "seeded id generations");
        &GENERATIONS
    }

    #[must_use]
    pub(crate) fn space(&'static self) -> IdSpace {
        IdSpace {
            generations: self,
            generation: self.take(),
            counter: 0,
        }
    }

    fn take(&self) -> u64 {
        loop {
            if let Some(generation) = generation_of(self.counter.fetch_add(1, Ordering::Relaxed)) {
                return generation;
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct IdSpace {
    generations: &'static Generations,
    generation: u64,
    counter: u64,
}

impl IdSpace {
    pub(crate) fn take(&mut self) -> u64 {
        if self.counter >= COUNTER_MASK {
            self.generation = self.generations.take();
            self.counter = 0;
        }
        self.counter += 1;
        (self.generation << COUNTER_BITS) | self.counter
    }
}

fn generation_of(raw: u64) -> Option<u64> {
    let generation = raw & GENERATION_MASK;
    (generation != 0).then_some(generation)
}

fn seed() -> u64 {
    seed_of(epoch())
}

fn seed_of(epoch: u64) -> u64 {
    (epoch * GENERATIONS_PER_TICK) & GENERATION_MASK
}

fn epoch() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        });
    (millis & u64::from(u32::MAX)).max(1)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::data::node::ROOT_NODE_ID;

    #[test]
    fn ids_are_monotonic_within_a_space_and_never_name_the_root() {
        let generations = Generations::seeded();
        let mut space = generations.space();
        let mut previous = 0;
        for _ in 0..1000 {
            let id = space.take();
            assert!(id > previous);
            assert_ne!(id, ROOT_NODE_ID);
            assert!(id > COUNTER_MASK);
            previous = id;
        }
    }

    #[test]
    fn two_spaces_of_one_server_never_share_an_id() {
        let generations = Generations::seeded();
        let mut first = generations.space();
        let mut second = generations.space();
        let mine: HashSet<u64> = (0..500).map(|_| first.take()).collect();
        for _ in 0..500 {
            assert!(!mine.contains(&second.take()));
        }
        assert_ne!(first.generation, second.generation);
    }

    #[test]
    fn a_restarted_server_hands_out_none_of_the_previous_lifetimes_ids() {
        let take = |generations: &'static Generations| {
            let mut nodes = generations.space();
            let mut handles = generations.space();
            (0..2000)
                .map(|index| {
                    if index % 2 == 0 {
                        nodes.take()
                    } else {
                        handles.take()
                    }
                })
                .collect::<HashSet<u64>>()
        };
        let before = take(Generations::seeded());
        for id in take(Generations::seeded()) {
            assert!(!before.contains(&id));
        }
    }

    #[test]
    fn an_exhausted_counter_takes_another_generation_instead_of_reusing_ids() {
        let generations = Generations::seeded();
        let mut space = generations.space();
        let first = space.generation;
        space.counter = COUNTER_MASK - 1;
        let last = space.take();
        assert_eq!(last, (first << COUNTER_BITS) | COUNTER_MASK);
        let rolled = space.take();
        assert_ne!(space.generation, first);
        assert!(rolled > last);
    }

    #[test]
    fn two_servers_built_before_either_allocates_still_share_no_id() {
        let first = Generations::seeded();
        let second = Generations::seeded();
        let mut mine = first.space();
        let mut theirs = second.space();
        let taken: HashSet<u64> = (0..500).map(|_| mine.take()).collect();
        for _ in 0..500 {
            assert!(!taken.contains(&theirs.take()));
        }
    }

    #[test]
    fn the_generation_field_never_wraps_onto_the_root() {
        assert_eq!(
            seed_of(u64::from(u32::MAX)),
            GENERATION_MASK - (GENERATIONS_PER_TICK - 1)
        );
        assert_eq!((0 << COUNTER_BITS) | 1, ROOT_NODE_ID);
        assert_eq!(generation_of(GENERATION_MASK), Some(GENERATION_MASK));
        assert_eq!(generation_of(GENERATION_MASK + 1), None);
        assert_eq!(generation_of(GENERATION_MASK + 2), Some(1));
    }

    #[test]
    fn a_new_server_starts_above_everything_this_process_has_allocated() {
        let first = Generations::seeded();
        let mut space = first.space();
        let mut highest = 0;
        for _ in 0..64 {
            highest = space.take();
        }
        let second = Generations::seeded();
        let mut fresh = second.space();
        assert!(fresh.take() > highest);
    }
}
