//! A place is room for one element in collections that a lock guards, kept
//! spare for a caller that reserved it outside the lock, where it could still
//! park, and spends it under the lock, where it cannot.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::{Attempt, Memory, Refused};

#[derive(Debug)]
struct Ledger {
    /// Spare places promised to nobody.
    free: AtomicUsize,
    memory: Arc<Memory>,
}

impl Ledger {
    /// Takes `count` free places, or returns `None` when fewer are free.
    fn take(self: &Arc<Self>, count: usize) -> Option<Promise> {
        let _earlier = self
            .free
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |free| {
                free.checked_sub(count)
            })
            .ok()?;
        Some(Promise {
            ledger: Arc::clone(self),
            places: count,
        })
    }
}

/// Hands out free places without the lock of their collections.
#[derive(Clone, Debug)]
pub struct Places(Arc<Ledger>);

impl Places {
    /// `count` places: free ones, or else ones `promise` reserves under the
    /// lock of the collections, which parks while the host refuses them.
    /// Free places given back while it is parked end the park too.
    pub async fn promise(
        &self,
        count: usize,
        mut promise: impl FnMut(&Attempt<'_>) -> Result<Promise, Refused>,
    ) -> Promise {
        if let Some(free) = self.take(count) {
            return free;
        }
        self.0
            .memory
            .obtain(|attempt| self.take(count).map_or_else(|| promise(attempt), Ok))
            .await
    }

    /// [`Self::promise`] without waiting: `None` when the host refuses the
    /// room.
    pub fn optional(
        &self,
        count: usize,
        promise: impl FnOnce(&Attempt<'_>) -> Result<Promise, Refused>,
    ) -> Option<Promise> {
        self.take(count).or_else(|| self.0.memory.optional(promise))
    }

    /// `count` free places, or `None` while fewer are free.
    #[must_use]
    pub fn take(&self, count: usize) -> Option<Promise> {
        self.0.take(count)
    }
}

/// Kept with its collections, under their lock. It counts the free places and
/// every promised one, and the collections have at least that much spare room
/// whenever their lock is free.
#[derive(Debug)]
pub struct Spare {
    ledger: Arc<Ledger>,
    accounted: usize,
}

impl Spare {
    #[must_use]
    pub fn new(memory: &Arc<Memory>) -> Self {
        Self {
            ledger: Arc::new(Ledger {
                free: AtomicUsize::new(0),
                memory: Arc::clone(memory),
            }),
            accounted: 0,
        }
    }

    #[must_use]
    pub fn places(&self) -> Places {
        Places(Arc::clone(&self.ledger))
    }

    /// The memory whose allocations a given-back place wakes.
    #[must_use]
    pub fn memory(&self) -> &Arc<Memory> {
        &self.ledger.memory
    }

    /// The free and the promised places, which the collections keep spare.
    #[must_use]
    pub fn accounted(&self) -> usize {
        self.accounted
    }

    /// `count` places, free ones first. When fewer places are free than
    /// `count`, `reserve` grows every collection to spare room for the number
    /// of places it gets: every promised place plus `count`. `reserve` returns
    /// the spare room that every collection has after the growth. The free
    /// places are spare room already, so the growth counts them once.
    ///
    /// # Errors
    ///
    /// [`Refused`] when `reserve` returns [`Refused`], or when every promised
    /// place plus `count` overflows `usize`. Both leave the places unchanged.
    ///
    /// # Panics
    ///
    /// When `attempt` comes from another memory, more places are free than
    /// accounted, or `reserve` returns less spare room than it gets.
    pub fn promise(
        &mut self,
        attempt: &Attempt<'_>,
        count: usize,
        reserve: impl FnOnce(&Attempt<'_>, usize) -> Result<usize, Refused>,
    ) -> Result<Promise, Refused> {
        assert!(
            Arc::ptr_eq(attempt.memory, &self.ledger.memory),
            "places are reserved through the memory they wake"
        );
        if let Some(free) = self.ledger.take(count) {
            return Ok(free);
        }
        let mut taken = Taken::all(&self.ledger.free);
        if let Some(left) = taken.places.checked_sub(count) {
            taken.places = left;
            return Ok(Promise {
                ledger: Arc::clone(&self.ledger),
                places: count,
            });
        }
        let promised = self
            .accounted
            .checked_sub(taken.places)
            .expect("the free places are accounted");
        let wanted = promised.checked_add(count).ok_or(Refused)?;
        let spare = reserve(attempt, wanted)?;
        let surplus = spare
            .checked_sub(wanted)
            .expect("the collections have the spare room just reserved");
        taken.places = surplus;
        self.accounted = spare;
        Ok(Promise {
            ledger: Arc::clone(&self.ledger),
            places: count,
        })
    }

    /// One place of `promise`, for an element the caller puts into the
    /// collections now.
    ///
    /// # Errors
    ///
    /// [`Spent`] when every place of `promise` is spent.
    ///
    /// # Panics
    ///
    /// When `promise` is of other places.
    pub fn spend(&mut self, promise: &mut Promise) -> Result<(), Spent> {
        self.spend_many(promise, 1)
    }

    /// `count` places of `promise`, for elements the caller puts into the
    /// collections now. Either all of them are spent or none is.
    ///
    /// # Errors
    ///
    /// [`Spent`] when fewer than `count` places are left.
    ///
    /// # Panics
    ///
    /// When `promise` is of other places.
    pub fn spend_many(&mut self, promise: &mut Promise, count: usize) -> Result<(), Spent> {
        assert!(
            Arc::ptr_eq(&self.ledger, &promise.ledger),
            "a promise is spent in the collections that promised it"
        );
        let left = promise.places.checked_sub(count).ok_or(Spent)?;
        self.accounted = self
            .accounted
            .checked_sub(count)
            .expect("every promised place is accounted");
        promise.places = left;
        Ok(())
    }

    /// The spare room the collections must keep: every promised place. The
    /// free places are taken back first, so that a shrink may give their room
    /// back, and [`Self::credit`] frees what the collections have after it.
    ///
    /// # Panics
    ///
    /// When more places are free than accounted.
    pub fn kept(&mut self) -> usize {
        let free = self.ledger.free.swap(0, Ordering::SeqCst);
        self.accounted = self
            .accounted
            .checked_sub(free)
            .expect("the free places are accounted");
        self.accounted
    }

    /// Frees the spare room the collections have beyond the accounted places,
    /// which wakes the allocations parked on the memory.
    ///
    /// # Panics
    ///
    /// When `spare` is less than the accounted places.
    pub fn credit(&mut self, spare: usize) {
        let surplus = spare
            .checked_sub(self.accounted)
            .expect("the collections keep every accounted place spare");
        self.accounted = spare;
        if surplus > 0 {
            let _earlier = self.ledger.free.fetch_add(surplus, Ordering::SeqCst);
            self.ledger.memory.wake();
        }
    }
}

/// Free places that [`Spare::promise`] takes out of the ledger under the lock.
/// `drop` gives the places left in `places` back to the free places, also when
/// `reserve` returns [`Refused`] or unwinds.
struct Taken<'a> {
    free: &'a AtomicUsize,
    places: usize,
}

impl<'a> Taken<'a> {
    fn all(free: &'a AtomicUsize) -> Self {
        Self {
            free,
            places: free.swap(0, Ordering::SeqCst),
        }
    }
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        if self.places > 0 {
            let _earlier = self.free.fetch_add(self.places, Ordering::SeqCst);
        }
    }
}

/// Places promised to one caller. The places left unspent become free when it
/// is dropped, which wakes the allocations parked on the memory.
#[derive(Debug)]
pub struct Promise {
    ledger: Arc<Ledger>,
    places: usize,
}

impl Promise {
    #[must_use]
    pub fn places(&self) -> usize {
        self.places
    }

    #[must_use]
    pub fn is_spent(&self) -> bool {
        self.places == 0
    }

    /// Adds the places of `other`, which must be of the same collections.
    ///
    /// # Panics
    ///
    /// When `other` is of other places.
    pub fn join(&mut self, mut other: Self) {
        assert!(
            Arc::ptr_eq(&self.ledger, &other.ledger),
            "promises of one collection are joined"
        );
        self.places = self
            .places
            .checked_add(std::mem::take(&mut other.places))
            .expect("promised places fit the address space");
    }
}

impl Drop for Promise {
    fn drop(&mut self) {
        if self.places > 0 {
            let _earlier = self.ledger.free.fetch_add(self.places, Ordering::SeqCst);
            self.ledger.memory.wake();
        }
    }
}

/// Every place of a promise is spent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Spent;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Room;

    /// A collection guarded by its lock, with its places.
    struct Guarded {
        items: Vec<u64>,
        spare: Spare,
    }

    impl Guarded {
        fn promise(&mut self, attempt: &Attempt<'_>) -> Result<Promise, Refused> {
            let Self { items, spare } = self;
            spare.promise(attempt, 1, |attempt, places| {
                attempt.reserve(items, places)?;
                Ok(items.spare())
            })
        }

        fn put(&mut self, promise: &mut Promise, item: u64) -> Result<(), Spent> {
            self.spare.spend(promise)?;
            let spare = self.items.spare();
            self.items.push(item);
            assert_eq!(self.items.spare(), spare - 1, "the push did not grow");
            Ok(())
        }
    }

    /// Test collections that at least double `room` on every growth, as a hash
    /// map or a vector does, and record in `reserved` the room that every call
    /// of `reserve` asks for.
    struct Doubling {
        room: usize,
        reserved: Vec<usize>,
        spare: Spare,
    }

    impl Doubling {
        fn with_room(memory: &Arc<Memory>, room: usize) -> Self {
            let mut spare = Spare::new(memory);
            spare.credit(room);
            Self {
                room,
                reserved: Vec::new(),
                spare,
            }
        }

        fn promise(&mut self, attempt: &Attempt<'_>, count: usize) -> Result<Promise, Refused> {
            self.promise_calling_during_growth(attempt, count, || {})
        }

        /// [`Self::promise`], calling `during` inside `reserve`.
        fn promise_calling_during_growth(
            &mut self,
            attempt: &Attempt<'_>,
            count: usize,
            during: impl FnOnce(),
        ) -> Result<Promise, Refused> {
            let Self {
                room,
                reserved,
                spare,
            } = self;
            spare.promise(attempt, count, |_, wanted| {
                during();
                reserved.push(wanted);
                if *room < wanted {
                    *room = wanted.max(room.saturating_mul(2));
                }
                Ok(*room)
            })
        }

        fn promised(&mut self, count: usize) -> Promise {
            let memory = Arc::clone(self.spare.memory());
            memory
                .optional(|attempt| self.promise(attempt, count))
                .expect("places")
        }
    }

    /// Collections with four accounted places: two promised to the returned
    /// promise and two free.
    fn two_promised_two_free(memory: &Arc<Memory>) -> (Doubling, Promise) {
        let mut table = Doubling::with_room(memory, 0);
        let held = table.promised(2);
        drop(table.promised(2));
        assert_eq!(table.reserved, [2, 4]);
        (table, held)
    }

    /// Counts the free places by taking each one and giving every one back.
    fn free_places(places: &Places) -> usize {
        let taken: Vec<Promise> = std::iter::from_fn(|| places.take(1)).collect();
        taken.len()
    }

    fn guarded(memory: &Arc<Memory>) -> Guarded {
        Guarded {
            items: Vec::new(),
            spare: Spare::new(memory),
        }
    }

    #[test]
    fn a_promised_place_is_spent_once_and_taken_by_nobody_else() {
        let memory = Memory::host();
        let mut guarded = guarded(&memory);
        let mut promise = memory
            .optional(|attempt| guarded.promise(attempt))
            .expect("a place");
        let places = guarded.spare.places();
        let _others: Vec<Promise> = std::iter::from_fn(|| places.take(1)).collect();
        assert_eq!(guarded.put(&mut promise, 1), Ok(()));
        assert!(promise.is_spent());
        assert_eq!(guarded.put(&mut promise, 2), Err(Spent));
    }

    #[test]
    fn a_group_of_places_is_spent_whole_or_not_at_all() {
        let memory = Memory::host();
        let mut guarded = guarded(&memory);
        let mut promise = memory
            .optional(|attempt| {
                let Guarded { items, spare } = &mut guarded;
                spare.promise(attempt, 2, |attempt, places| {
                    attempt.reserve(items, places)?;
                    Ok(items.spare())
                })
            })
            .expect("two places");
        assert_eq!(guarded.spare.spend_many(&mut promise, 3), Err(Spent));
        assert!(!promise.is_spent());
        assert_eq!(guarded.spare.spend_many(&mut promise, 2), Ok(()));
        assert!(promise.is_spent());
        guarded.items.extend([1, 2]);
        assert_eq!(guarded.items, [1, 2]);
    }

    #[test]
    fn a_place_given_back_is_taken_without_the_collections() {
        let memory = Memory::host();
        let mut guarded = guarded(&memory);
        let promise = memory
            .optional(|attempt| guarded.promise(attempt))
            .expect("a place");
        let places = guarded.spare.places();
        let _surplus: Vec<Promise> = std::iter::from_fn(|| places.take(1)).collect();
        assert!(places.take(1).is_none());
        drop(promise);
        let mut again = places.take(1).expect("the place given back");
        assert_eq!(guarded.put(&mut again, 1), Ok(()));
    }

    #[test]
    #[should_panic(expected = "a promise is spent in the collections that promised it")]
    fn a_promise_of_other_collections_is_not_spent() {
        let memory = Memory::host();
        let (mut ours, mut theirs) = (guarded(&memory), guarded(&memory));
        let mut promise = memory
            .optional(|attempt| theirs.promise(attempt))
            .expect("a place");
        let _spent = ours.put(&mut promise, 1);
    }

    #[test]
    fn a_shrink_keeps_the_promised_places_and_credits_the_rest() {
        let memory = Memory::host();
        let mut guarded = guarded(&memory);
        let mut kept = memory
            .optional(|attempt| guarded.promise(attempt))
            .expect("a place");
        let places = guarded.spare.places();
        assert!(places.take(1).is_some(), "the growth left a surplus");
        assert_eq!(guarded.spare.kept(), 1);
        assert!(places.take(1).is_none(), "the free places are taken back");
        guarded.items.shrink_to(1);
        guarded.spare.credit(guarded.items.spare());
        assert_eq!(guarded.put(&mut kept, 1), Ok(()));
    }

    #[tokio::test]
    async fn a_given_back_place_wakes_a_parked_promise() {
        let memory = Memory::host();
        let guarded = std::sync::Mutex::new(guarded(&memory));
        let held = memory
            .optional(|attempt| guarded.lock().expect("unpoisoned").promise(attempt))
            .expect("a place");
        let places = guarded.lock().expect("unpoisoned").spare.places();
        let surplus: Vec<Promise> = std::iter::from_fn(|| places.take(1)).collect();
        let mut asked = std::pin::pin!(memory.obtain(|_| places.take(1).ok_or(Refused)));
        assert!(
            crate::tests::pending(asked.as_mut()).await,
            "every place is held"
        );
        drop(surplus);
        drop(held);
        assert!(!asked.as_mut().await.is_spent());
    }

    #[test]
    fn a_promise_takes_free_places_before_growing_the_collections() {
        let memory = Memory::host();
        let mut table = Doubling::with_room(&memory, 8);
        let promises: Vec<Promise> = (0..8).map(|_| table.promised(1)).collect();
        assert_eq!(promises.len(), 8);
        assert_eq!(
            table.reserved,
            [],
            "every promise came from the free places"
        );
        assert_eq!(table.room, 8);
        assert_eq!(table.spare.accounted(), 8);
    }

    #[test]
    fn contenders_queued_behind_the_lock_grow_the_collections_once() {
        const ROOM: usize = 64;
        const CONTENDERS: usize = 16;
        let memory = Memory::host();
        let table = std::sync::Mutex::new(Doubling::with_room(&memory, ROOM));
        let places = table.lock().expect("unpoisoned").spare.places();
        let held = places.take(ROOM).expect("every free place");
        let (report_miss, misses) = std::sync::mpsc::channel();
        let promises = std::thread::scope(|scope| {
            let locked = table.lock().expect("unpoisoned");
            let contenders: Vec<_> = (0..CONTENDERS)
                .map(|_| {
                    let (report_miss, places, table) = (report_miss.clone(), &places, &table);
                    scope.spawn(move || {
                        places.optional(1, |attempt| {
                            report_miss.send(()).expect("the test counts the misses");
                            table.lock().expect("unpoisoned").promise(attempt, 1)
                        })
                    })
                })
                .collect();
            drop(report_miss);
            for _ in 0..CONTENDERS {
                misses.recv().expect("every contender reports a miss");
            }
            drop(locked);
            contenders
                .into_iter()
                .map(|contender| contender.join().expect("the contender returns"))
                .collect::<Option<Vec<Promise>>>()
        })
        .expect("a place for every contender");
        let table = table.into_inner().expect("unpoisoned");
        assert_eq!(promises.len(), CONTENDERS);
        assert_eq!(
            table.reserved,
            [ROOM + 1],
            "the first contender grew the collections and the others took the surplus"
        );
        assert_eq!(table.spare.accounted(), table.room);
        assert_eq!(
            free_places(&places),
            table.room - held.places() - CONTENDERS
        );
    }

    #[test]
    fn a_growth_reserves_only_the_places_the_free_ones_lack() {
        let memory = Memory::host();
        let (mut table, held) = two_promised_two_free(&memory);
        let promise = table.promised(3);
        assert_eq!(
            table.reserved,
            [2, 4, held.places() + 3],
            "the room asked for counts the two free places once"
        );
        assert_eq!(table.spare.accounted(), table.room);
        assert_eq!(
            free_places(&table.spare.places()),
            table.room - held.places() - promise.places()
        );
    }

    #[test]
    fn a_refused_growth_gives_the_taken_free_places_back() {
        let memory = Memory::host();
        let (mut table, held) = two_promised_two_free(&memory);
        let refused =
            memory.optional(|attempt| table.spare.promise(attempt, 3, |_, _| Err(Refused)));
        assert!(refused.is_none());
        assert_eq!(table.spare.accounted(), 4);
        assert_eq!(free_places(&table.spare.places()), 2);
        drop(table.promised(3));
        assert_eq!(table.reserved, [2, 4, held.places() + 3]);
    }

    #[test]
    fn places_dropped_during_a_growth_stay_free_with_the_surplus() {
        let memory = Memory::host();
        let (mut table, held) = two_promised_two_free(&memory);
        let dropped = held.places();
        let mut held = Some(held);
        let promise = memory
            .optional(|attempt| {
                table.promise_calling_during_growth(attempt, 3, || drop(held.take()))
            })
            .expect("three places");
        assert!(held.is_none(), "the growth dropped the held places");
        let wanted = dropped + promise.places();
        assert_eq!(table.reserved, [2, 4, wanted]);
        assert_eq!(table.spare.accounted(), table.room);
        let surplus = table.room - wanted;
        assert_eq!(
            free_places(&table.spare.places()),
            dropped + surplus,
            "the dropped places and the surplus are free"
        );
    }

    #[test]
    fn places_dropped_during_a_refused_growth_stay_free_with_the_taken_ones() {
        let memory = Memory::host();
        let (mut table, held) = two_promised_two_free(&memory);
        let mut held = Some(held);
        let refused = memory.optional(|attempt| {
            table.spare.promise(attempt, 3, |_, _| {
                drop(held.take());
                Err(Refused)
            })
        });
        assert!(refused.is_none());
        assert!(held.is_none(), "the growth dropped the held places");
        assert_eq!(table.spare.accounted(), 4);
        assert_eq!(
            free_places(&table.spare.places()),
            4,
            "the two taken places and the two dropped places are free"
        );
    }

    #[test]
    fn a_promise_past_the_address_space_gives_the_taken_free_places_back() {
        let memory = Memory::host();
        let (mut table, held) = two_promised_two_free(&memory);
        let refused = memory.optional(|attempt| table.promise(attempt, usize::MAX));
        assert!(refused.is_none());
        assert_eq!(table.reserved, [2, 4], "nothing was reserved");
        assert_eq!(table.spare.accounted(), 4);
        assert_eq!(free_places(&table.spare.places()), 2);
        assert_eq!(held.places(), 2);
    }

    #[test]
    fn a_growth_that_unwinds_gives_the_taken_free_places_back() {
        let memory = Memory::host();
        let (mut table, held) = two_promised_two_free(&memory);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            memory.optional(|attempt| {
                table
                    .spare
                    .promise(attempt, 3, |_, _| panic!("the growth unwinds"))
            })
        }));
        assert!(unwound.is_err());
        assert_eq!(table.spare.accounted(), 4);
        assert_eq!(free_places(&table.spare.places()), 2);
        assert_eq!(held.places(), 2);
    }
}
