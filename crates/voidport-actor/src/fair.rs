// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::future::Future;

use crate::oom::{OomError, try_reserve_deque, try_reserve_map};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FairKey {
    #[default]
    Global,
    Session(u64),
    Connection(u64),
    Channel(u64),
}

#[derive(Debug)]
pub struct FairReservation {
    key: FairKey,
}

impl FairReservation {
    const fn into_key(self) -> FairKey {
        self.key
    }
}

#[derive(Clone, Copy)]
enum PushEnd {
    Front,
    Back,
}

tokio::task_local! {
    static CURRENT_FAIR_KEY: FairKey;
}

pub async fn with_fair_key<F: Future>(key: FairKey, fut: F) -> F::Output {
    CURRENT_FAIR_KEY.scope(key, fut).await
}

#[must_use]
pub fn current_fair_key() -> FairKey {
    CURRENT_FAIR_KEY
        .try_with(|key| *key)
        .unwrap_or(FairKey::Global)
}

#[derive(Debug)]
enum FairQueueInner<T> {
    Single {
        key: FairKey,
        items: VecDeque<T>,
    },
    Multi {
        order: VecDeque<FairKey>,
        buckets: HashMap<FairKey, VecDeque<T>>,
        len: usize,
        spare_bucket: VecDeque<T>,
    },
}

#[derive(Debug)]
pub struct FairQueue<T> {
    inner: FairQueueInner<T>,
    last_popped: Option<FairKey>,
}

impl<T> Default for FairQueue<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> FairQueue<T> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: FairQueueInner::Single {
                key: FairKey::Global,
                items: VecDeque::new(),
            },
            last_popped: None,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        match &self.inner {
            FairQueueInner::Single { items, .. } => items.len(),
            FairQueueInner::Multi { len, .. } => *len,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn try_reserve_one(&mut self, key: FairKey) -> Result<FairReservation, OomError> {
        match &mut self.inner {
            FairQueueInner::Single {
                key: existing_key,
                items,
            } => {
                if items.is_empty() || *existing_key == key {
                    try_reserve_deque(items, 1)?;
                    return Ok(FairReservation { key });
                }

                let mut order = VecDeque::new();
                try_reserve_deque(&mut order, 2)?;
                let mut buckets = HashMap::new();
                try_reserve_map(&mut buckets, 2)?;
                let mut spare_bucket = VecDeque::new();
                try_reserve_deque(&mut spare_bucket, 1)?;

                let moved_key = *existing_key;
                let moved_items = std::mem::take(items);
                let len = moved_items.len();
                order.push_back(moved_key);
                let prev = buckets.insert(moved_key, moved_items);
                debug_assert!(prev.is_none());

                self.inner = FairQueueInner::Multi {
                    order,
                    buckets,
                    len,
                    spare_bucket,
                };
                Ok(FairReservation { key })
            }
            FairQueueInner::Multi {
                order,
                buckets,
                spare_bucket,
                ..
            } => {
                if let Some(bucket) = buckets.get_mut(&key) {
                    try_reserve_deque(bucket, 1)?;
                } else {
                    try_reserve_deque(order, 1)?;
                    try_reserve_map(buckets, 1)?;
                    try_reserve_deque(spare_bucket, 1)?;
                }
                Ok(FairReservation { key })
            }
        }
    }

    fn push_reserved_at(&mut self, key: FairKey, item: T, end: PushEnd) {
        match &mut self.inner {
            FairQueueInner::Single {
                key: existing_key,
                items,
            } => {
                if items.is_empty() {
                    *existing_key = key;
                } else {
                    debug_assert_eq!(*existing_key, key);
                }
                match end {
                    PushEnd::Front => items.push_front(item),
                    PushEnd::Back => items.push_back(item),
                }
            }
            FairQueueInner::Multi {
                order,
                buckets,
                len,
                spare_bucket,
            } => {
                if let Some(bucket) = buckets.get_mut(&key) {
                    match end {
                        PushEnd::Front => bucket.push_front(item),
                        PushEnd::Back => bucket.push_back(item),
                    }
                } else {
                    let mut bucket = std::mem::take(spare_bucket);
                    bucket.push_back(item);
                    let prev = buckets.insert(key, bucket);
                    debug_assert!(prev.is_none());
                    let place_front = matches!(end, PushEnd::Front)
                        || (order.len() == 1 && order.front().copied() == self.last_popped);
                    if place_front {
                        order.push_front(key);
                    } else {
                        order.push_back(key);
                    }
                }
                *len += 1;
            }
        }
    }

    pub fn push_reserved(&mut self, reservation: FairReservation, item: T) {
        self.push_reserved_at(reservation.into_key(), item, PushEnd::Back);
    }

    pub fn try_push(&mut self, key: FairKey, item: T) -> Result<(), (OomError, T)> {
        let reservation = match self.try_reserve_one(key) {
            Ok(reservation) => reservation,
            Err(err) => return Err((err, item)),
        };
        self.push_reserved(reservation, item);
        Ok(())
    }

    pub fn try_push_front(&mut self, key: FairKey, item: T) -> Result<(), (OomError, T)> {
        let reservation = match self.try_reserve_one(key) {
            Ok(reservation) => reservation,
            Err(err) => return Err((err, item)),
        };
        self.push_reserved_at(reservation.into_key(), item, PushEnd::Front);
        Ok(())
    }

    pub fn pop_front_with_key(&mut self) -> Option<(FairKey, T)> {
        let popped = match &mut self.inner {
            FairQueueInner::Single { key, items } => items.pop_front().map(|item| (*key, item)),
            FairQueueInner::Multi {
                order,
                buckets,
                len,
                ..
            } => {
                let mut found = None;
                while let Some(key) = order.pop_front() {
                    let Entry::Occupied(mut entry) = buckets.entry(key) else {
                        continue;
                    };
                    let Some(item) = entry.get_mut().pop_front() else {
                        drop(entry.remove());
                        continue;
                    };
                    *len -= 1;
                    if entry.get().is_empty() {
                        drop(entry.remove());
                    } else {
                        order.push_back(key);
                    }
                    found = Some((key, item));
                    break;
                }
                if *len == 0 || found.is_none() {
                    self.inner = FairQueueInner::Single {
                        key: FairKey::Global,
                        items: VecDeque::new(),
                    };
                }
                found
            }
        };
        if let Some((key, _)) = &popped {
            self.last_popped = Some(*key);
        }
        popped
    }

    pub fn pop_front(&mut self) -> Option<T> {
        self.pop_front_with_key().map(|(_, item)| item)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, VecDeque};

    use super::{FairKey, FairQueue, FairQueueInner, current_fair_key, with_fair_key};

    #[test]
    fn single_key_preserves_fifo_without_entering_multi() {
        let mut queue = FairQueue::default();
        assert!(queue.is_empty());
        assert_eq!(queue.len(), 0);
        assert_eq!(queue.pop_front(), None);

        for i in 0usize..32 {
            assert_eq!(queue.try_push(FairKey::Session(7), i), Ok(()));
        }
        assert!(matches!(queue.inner, FairQueueInner::Single { .. }));
        assert_eq!(queue.len(), 32);
        assert!(!queue.is_empty());

        for i in 0usize..32 {
            assert_eq!(queue.pop_front_with_key(), Some((FairKey::Session(7), i)));
        }
        assert!(queue.is_empty());
        assert_eq!(queue.pop_front(), None);

        assert_eq!(queue.try_push(FairKey::Connection(9), 100), Ok(()));
        assert!(matches!(queue.inner, FairQueueInner::Single { .. }));
        assert_eq!(
            queue.pop_front_with_key(),
            Some((FairKey::Connection(9), 100))
        );
    }

    #[test]
    fn distinct_key_variants_with_same_id_do_not_collide() {
        let mut queue = FairQueue::new();
        assert_eq!(queue.try_push(FairKey::Global, 0usize), Ok(()));
        assert_eq!(queue.try_push(FairKey::Session(1), 1), Ok(()));
        assert_eq!(queue.try_push(FairKey::Connection(1), 2), Ok(()));
        assert_eq!(queue.try_push(FairKey::Channel(1), 3), Ok(()));
        assert_eq!(queue.try_push(FairKey::Session(1), 11), Ok(()));

        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Global, 0)));
        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Session(1), 1)));
        assert_eq!(
            queue.pop_front_with_key(),
            Some((FairKey::Connection(1), 2))
        );
        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Channel(1), 3)));
        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Session(1), 11)));
        assert!(queue.is_empty());
    }

    #[test]
    fn multi_key_round_robin_interleaves_contenders() {
        let mut queue = FairQueue::new();
        for i in 0usize..100 {
            assert_eq!(queue.try_push(FairKey::Session(1), i), Ok(()));
        }
        assert_eq!(queue.try_push(FairKey::Session(2), 1_000), Ok(()));
        assert_eq!(queue.try_push(FairKey::Session(2), 1_001), Ok(()));
        assert_eq!(queue.len(), 102);

        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Session(1), 0)));
        assert_eq!(
            queue.pop_front_with_key(),
            Some((FairKey::Session(2), 1_000))
        );
        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Session(1), 1)));
        assert_eq!(
            queue.pop_front_with_key(),
            Some((FairKey::Session(2), 1_001))
        );

        for expected in 2usize..100 {
            assert_eq!(
                queue.pop_front_with_key(),
                Some((FairKey::Session(1), expected))
            );
        }
        assert!(queue.is_empty());
        assert!(matches!(queue.inner, FairQueueInner::Single { .. }));
    }

    #[test]
    fn newly_arriving_key_goes_ahead_of_just_popped_sole_key() {
        let mut queue = FairQueue::new();
        assert_eq!(queue.try_push(FairKey::Session(1), 0usize), Ok(()));
        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Session(1), 0)));

        for i in 1usize..=20 {
            assert_eq!(queue.try_push(FairKey::Session(1), i), Ok(()));
        }
        assert_eq!(queue.try_push(FairKey::Session(2), 999), Ok(()));

        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Session(2), 999)));
        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Session(1), 1)));
    }

    #[test]
    fn key_draining_and_reentry_maintain_invariants() {
        let mut queue = FairQueue::new();
        assert_eq!(queue.try_push(FairKey::Session(1), 10usize), Ok(()));
        assert_eq!(queue.try_push(FairKey::Session(1), 11), Ok(()));
        assert_eq!(queue.try_push(FairKey::Connection(2), 20), Ok(()));
        assert_eq!(queue.try_push(FairKey::Channel(3), 30), Ok(()));

        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Session(1), 10)));
        assert_eq!(
            queue.pop_front_with_key(),
            Some((FairKey::Connection(2), 20))
        );
        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Channel(3), 30)));

        assert_eq!(queue.try_push(FairKey::Connection(2), 21), Ok(()));
        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Session(1), 11)));
        assert_eq!(
            queue.pop_front_with_key(),
            Some((FairKey::Connection(2), 21))
        );
        assert!(queue.is_empty());
        assert!(matches!(queue.inner, FairQueueInner::Single { .. }));
    }

    #[test]
    fn try_push_front_prioritizes_item_within_bucket_and_absent_key_at_front() {
        let mut single = FairQueue::new();
        assert_eq!(single.try_push_front(FairKey::Session(1), 10usize), Ok(()));
        assert_eq!(single.try_push(FairKey::Session(1), 20), Ok(()));
        assert_eq!(single.try_push_front(FairKey::Session(1), 5), Ok(()));
        assert!(matches!(single.inner, FairQueueInner::Single { .. }));
        assert_eq!(single.pop_front_with_key(), Some((FairKey::Session(1), 5)));
        assert_eq!(single.pop_front_with_key(), Some((FairKey::Session(1), 10)));
        assert_eq!(single.pop_front_with_key(), Some((FairKey::Session(1), 20)));
        assert!(single.is_empty());

        let mut promoted = FairQueue::new();
        assert_eq!(promoted.try_push(FairKey::Session(1), 1usize), Ok(()));
        assert_eq!(promoted.try_push_front(FairKey::Session(2), 99), Ok(()));
        assert_eq!(
            promoted.pop_front_with_key(),
            Some((FairKey::Session(2), 99))
        );
        assert_eq!(
            promoted.pop_front_with_key(),
            Some((FairKey::Session(1), 1))
        );

        let mut multi = FairQueue::new();
        assert_eq!(multi.try_push(FairKey::Session(1), 10usize), Ok(()));
        assert_eq!(multi.try_push(FairKey::Session(2), 20), Ok(()));
        assert_eq!(multi.try_push(FairKey::Session(2), 21), Ok(()));
        assert_eq!(multi.try_push_front(FairKey::Session(2), 19), Ok(()));
        assert_eq!(multi.try_push_front(FairKey::Session(3), 30), Ok(()));

        assert_eq!(multi.pop_front_with_key(), Some((FairKey::Session(3), 30)));
        assert_eq!(multi.pop_front_with_key(), Some((FairKey::Session(1), 10)));
        assert_eq!(multi.pop_front_with_key(), Some((FairKey::Session(2), 19)));
        assert_eq!(multi.pop_front_with_key(), Some((FairKey::Session(2), 20)));
        assert_eq!(multi.pop_front_with_key(), Some((FairKey::Session(2), 21)));
        assert!(multi.is_empty());
    }

    #[test]
    fn pop_front_skips_stale_or_empty_buckets_without_returning_none() {
        let mut buckets = HashMap::new();
        let prev_empty = buckets.insert(FairKey::Session(2), VecDeque::new());
        assert!(prev_empty.is_none());
        let mut valid_bucket = VecDeque::new();
        valid_bucket.push_back(42usize);
        let prev_valid = buckets.insert(FairKey::Session(3), valid_bucket);
        assert!(prev_valid.is_none());

        let mut order = VecDeque::new();
        order.push_back(FairKey::Session(1));
        order.push_back(FairKey::Session(2));
        order.push_back(FairKey::Session(3));

        let mut queue = FairQueue {
            inner: FairQueueInner::Multi {
                order,
                buckets,
                len: 1,
                spare_bucket: VecDeque::new(),
            },
            last_popped: None,
        };

        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Session(3), 42)));
        assert!(queue.is_empty());
        assert!(matches!(queue.inner, FairQueueInner::Single { .. }));
    }

    #[test]
    fn reservation_without_commit_and_oom_leave_queue_consistent() {
        type ImpossibleItem = [u8; 1 << 45];

        let mut queue = FairQueue::new();
        let unused_single = queue.try_reserve_one(FairKey::Session(1));
        assert!(unused_single.is_ok());
        drop(unused_single);
        assert!(queue.is_empty());

        assert_eq!(queue.try_push(FairKey::Session(1), 1usize), Ok(()));
        let unused_multi = queue.try_reserve_one(FairKey::Session(2));
        assert!(unused_multi.is_ok());
        drop(unused_multi);
        assert_eq!(queue.len(), 1);

        let reservation = queue.try_reserve_one(FairKey::Session(3));
        assert!(reservation.is_ok());
        assert_eq!(queue.len(), 1);
        if let Ok(token) = reservation {
            queue.push_reserved(token, 3);
        }
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Session(1), 1)));
        assert_eq!(queue.pop_front_with_key(), Some((FairKey::Session(3), 3)));
        assert!(queue.is_empty());

        let mut oom_queue = FairQueue::<ImpossibleItem>::new();
        assert!(oom_queue.try_reserve_one(FairKey::Session(1)).is_err());
        assert!(oom_queue.is_empty());
        assert_eq!(oom_queue.len(), 0);
    }

    #[tokio::test]
    async fn task_local_fair_key_defaults_to_global_and_supports_nesting() {
        assert_eq!(FairKey::default(), FairKey::Global);
        assert_eq!(current_fair_key(), FairKey::Global);

        let observed = with_fair_key(FairKey::Session(11), async {
            assert_eq!(current_fair_key(), FairKey::Session(11));
            let nested = with_fair_key(FairKey::Channel(22), async { current_fair_key() }).await;
            assert_eq!(nested, FairKey::Channel(22));
            assert_eq!(current_fair_key(), FairKey::Session(11));
            current_fair_key()
        })
        .await;

        assert_eq!(observed, FairKey::Session(11));
        assert_eq!(current_fair_key(), FairKey::Global);
    }
}
