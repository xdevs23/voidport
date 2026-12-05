use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustix::io::Errno;
use voidport_control::NamespaceName;
use voidport_memory::{Attempt, Memory, Places, Promise, Refused, Room as _, Spare, Spent};
use voidport_rules::NamespacePath;

use crate::data::ids::{Generations, IdSpace};
use crate::data::node::{is_drained, shrunk};
use crate::host::HostIdentity;
use crate::reclaim::Releases;

/// Server-global: a table in a namespace snapshot would renumber every
/// unchanged directory on each mutation.
///
/// Every ino is taken from one [`IdSpace`] of the generations of the server, as
/// node ids are. A host entry and a synthesized directory therefore never share
/// an ino, and a restarted server hands out none of the inos of the previous
/// lifetime, so an ino that a guest cached before a restart never names a
/// different file after it.
///
/// A number is kept while a node or the root of a mount holds it, and after
/// that until memory runs short: a refused reservation and every memory
/// pressure drop the numbers nothing holds. A host `(dev, ino)` reused after a
/// deletion maps to the ino of the deleted entry while that number is kept.
///
/// A request reserves the room of the number it may take before its admission
/// ([`InoRoom`]), which parks while the host refuses it, so an admission does
/// not fail for want of memory for a number.
#[derive(Debug)]
pub struct InoAllocator {
    state: Mutex<State>,
    places: Places,
    /// The memory a room parks on.
    memory: Arc<Memory>,
    releases: Arc<Releases>,
}

#[derive(Debug)]
struct State {
    space: IdSpace,
    numbers: HashMap<Numbered, Number>,
    /// The room `numbers` has for numbers not taken yet, which an [`InoRoom`]
    /// is promised.
    spare: Spare,
}

/// What an ino numbers.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Numbered {
    Host {
        device: u64,
        inode: u64,
    },
    /// Keyed by namespace and path: one host directory grafted at two
    /// namespace paths is two directories with different children.
    Synthesized {
        namespace: NamespaceName,
        path: NamespacePath,
    },
}

impl Numbered {
    #[must_use]
    pub fn host(entry: HostIdentity) -> Self {
        Self::Host {
            device: entry.device,
            inode: entry.inode,
        }
    }

    #[must_use]
    pub fn synthesized(namespace: &NamespaceName, path: &NamespacePath) -> Self {
        Self::Synthesized {
            namespace: namespace.clone(),
            path: path.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Number {
    ino: u64,
    /// The [`InoHold`]s of the number. Without any, it is dropped once
    /// memory runs short.
    holders: usize,
}

impl Number {
    fn unheld(ino: u64) -> Self {
        Self { ino, holders: 0 }
    }
}

/// Places for numbers not taken yet. An admission runs where it cannot wait
/// for memory, so its place is reserved before. A place it does not spend
/// becomes free again when the room is dropped.
#[derive(Debug)]
pub struct InoRoom(Promise);

impl InoRoom {
    /// Adds the places of `more`, promised by the same allocator.
    pub fn widen(&mut self, more: Self) {
        self.0.join(more.0);
    }

    #[must_use]
    pub fn is_spent(&self) -> bool {
        self.0.is_spent()
    }
}

/// An ino, kept while this value lives. Every node has one, and so does the
/// root of a mount.
pub struct InoHold {
    allocator: Arc<InoAllocator>,
    numbered: Numbered,
    ino: u64,
}

impl InoHold {
    #[must_use]
    pub fn ino(&self) -> u64 {
        self.ino
    }
}

/// Leaves the allocator out, which would print every number it keeps.
impl fmt::Debug for InoHold {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InoHold")
            .field("ino", &self.ino)
            .finish_non_exhaustive()
    }
}

impl Drop for InoHold {
    /// A number nothing holds any more can be dropped for the room of a new
    /// one, so a room parked for want of memory tries again.
    fn drop(&mut self) {
        let unheld = {
            let mut state = self.allocator.locked();
            state.numbers.get_mut(&self.numbered).is_some_and(|number| {
                number.holders = number.holders.saturating_sub(1);
                number.holders == 0
            })
        };
        if unheld {
            self.allocator.memory.wake();
        }
    }
}

impl State {
    /// The ino of `numbered`, with one holder more, where it is kept.
    fn hold_kept(&mut self, numbered: &Numbered) -> Option<u64> {
        let number = self.numbers.get_mut(numbered)?;
        number.holders += 1;
        Some(number.ino)
    }

    /// `count` places, with room in the map for each. Where the host refuses
    /// the room, the numbers nothing holds are dropped and the room they leave
    /// is tried.
    fn promise(&mut self, attempt: &Attempt<'_>, count: usize) -> Result<Promise, Refused> {
        match self.reserve(attempt, count) {
            Err(Refused) if self.drop_unheld() => self.reserve(attempt, count),
            reserved => reserved,
        }
    }

    fn reserve(&mut self, attempt: &Attempt<'_>, count: usize) -> Result<Promise, Refused> {
        let Self { numbers, spare, .. } = self;
        spare.promise(attempt, count, |attempt, places| {
            attempt.reserve(numbers, places)?;
            Ok(numbers.spare())
        })
    }

    /// Whether any was dropped. The room they leave in the map stays with it
    /// for the numbers to come.
    fn drop_unheld(&mut self) -> bool {
        let before = self.numbers.len();
        self.numbers.retain(|_, number| number.holders > 0);
        self.numbers.len() < before
    }

    /// The map gives its memory back once it is at most a quarter full
    /// ([`is_drained`]), keeping room for every promised place. Giving memory
    /// back is optional work, skipped while the host refuses the smaller map.
    fn shrink_if_drained(&mut self) {
        if !is_drained(&self.numbers) {
            return;
        }
        let keep = self.spare.kept();
        let Self { numbers, spare, .. } = self;
        if spare
            .memory()
            .optional(|attempt| shrunk(attempt, numbers, keep))
            .is_none()
        {
            tracing::debug!(
                "allocation refused while shrinking inode map; keeping capacity until next reclaim"
            );
        }
    }

    /// Frees the room the map has beyond the places accounted.
    fn credit(&mut self) {
        let spare = self.numbers.spare();
        self.spare.credit(spare);
    }
}

impl InoAllocator {
    #[must_use]
    pub fn new(
        generations: &'static Generations,
        memory: &Arc<Memory>,
        releases: &Arc<Releases>,
    ) -> Self {
        let spare = Spare::new(memory);
        Self {
            places: spare.places(),
            memory: Arc::clone(memory),
            state: Mutex::new(State {
                space: generations.space(),
                numbers: HashMap::new(),
                spare,
            }),
            releases: Arc::clone(releases),
        }
    }

    /// `count` places for new numbers, which parks while the host refuses
    /// their room even after the numbers nothing holds are dropped.
    pub async fn room(&self, count: usize) -> InoRoom {
        let places = self
            .places
            .promise(count, |attempt| self.locked().promise(attempt, count))
            .await;
        InoRoom(places)
    }

    /// [`Self::room`] without waiting: `None` when the host refuses the room.
    #[must_use]
    pub fn try_room(&self, count: usize) -> Option<InoRoom> {
        self.places
            .optional(count, |attempt| self.locked().promise(attempt, count))
            .map(InoRoom)
    }

    /// The ino of `numbered`, kept until the returned value is dropped. A new
    /// number spends a place of `room`, or one taken without waiting once
    /// every place of `room` is spent.
    ///
    /// # Errors
    ///
    /// `ENOMEM` where every place of `room` is spent and the host refuses the
    /// room for one more even after the numbers nothing holds are dropped.
    pub fn hold(
        self: &Arc<Self>,
        numbered: Numbered,
        room: &mut InoRoom,
    ) -> Result<InoHold, Errno> {
        let ino = self.number(&numbered, room)?;
        Ok(InoHold {
            allocator: Arc::clone(self),
            numbered,
            ino,
        })
    }

    /// The ino of `numbered` where it is kept, held until the returned value
    /// is dropped. It takes no place, so `None` where it would need one.
    #[must_use]
    pub fn hold_known(self: &Arc<Self>, numbered: Numbered) -> Option<InoHold> {
        let ino = self.locked().hold_kept(&numbered)?;
        Some(InoHold {
            allocator: Arc::clone(self),
            numbered,
            ino,
        })
    }

    fn number(&self, numbered: &Numbered, room: &mut InoRoom) -> Result<u64, Errno> {
        let mut state = self.locked();
        if let Some(ino) = state.hold_kept(numbered) {
            return Ok(ino);
        }
        if state.spare.spend(&mut room.0).is_err() {
            let mut place = self
                .places
                .optional(1, |attempt| state.promise(attempt, 1))
                .ok_or(Errno::NOMEM)?;
            state
                .spare
                .spend(&mut place)
                .map_err(|Spent| Errno::NOMEM)?;
        }
        let State { space, numbers, .. } = &mut *state;
        // The map grows within the place just spent. The clone of a
        // synthesized key allocates its namespace name, which cannot return
        // an allocation error, so a refusal aborts the process.
        let number = numbers
            .entry(numbered.clone())
            .or_insert_with(|| Number::unheld(space.take()));
        number.holders += 1;
        Ok(number.ino)
    }

    /// Run once memory runs short: drops the numbers nothing holds and gives
    /// their memory back.
    pub fn reclaim(&self) {
        let mut state = self.locked();
        if !state.drop_unheld() {
            return;
        }
        state.shrink_if_drained();
        state.credit();
        drop(state);
        self.releases.released();
        self.memory.wake();
    }

    /// Ignores poisoning: a panicking caller can only have left the counter
    /// unincremented or a count of holders off by one.
    fn locked(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::host::FileKind;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn namespace(raw: &str) -> NamespaceName {
        NamespaceName::new(raw).expect("valid namespace name")
    }

    fn path(raw: &str) -> NamespacePath {
        NamespacePath::parse(raw).expect("valid namespace path")
    }

    fn host(device: u64, inode: u64) -> Numbered {
        Numbered::host(HostIdentity {
            device,
            inode,
            kind: FileKind::Regular,
        })
    }

    fn synthesized(raw_namespace: &str, raw_path: &str) -> Numbered {
        Numbered::synthesized(&namespace(raw_namespace), &path(raw_path))
    }

    fn allocator_of(memory: &Arc<Memory>) -> Arc<InoAllocator> {
        Arc::new(InoAllocator::new(
            Generations::seeded(),
            memory,
            &Arc::new(Releases::new()),
        ))
    }

    pub(crate) fn allocator() -> Arc<InoAllocator> {
        allocator_of(&Memory::host())
    }

    /// A memory that refuses every allocation once the flag is set.
    fn refusing() -> (Arc<Memory>, Arc<AtomicBool>) {
        let refusing = Arc::new(AtomicBool::new(false));
        let memory = Memory::refusing({
            let refusing = Arc::clone(&refusing);
            move |_| refusing.load(Ordering::SeqCst)
        });
        (memory, refusing)
    }

    /// The number of `numbered`, with a room reserved for it alone.
    pub(crate) fn held(allocator: &Arc<InoAllocator>, numbered: Numbered) -> InoHold {
        let mut room = allocator.try_room(1).expect("the host gives room");
        allocator
            .hold(numbered, &mut room)
            .expect("the place of the room")
    }

    #[test]
    fn a_host_inode_keeps_its_number() {
        let allocator = allocator();
        let first = held(&allocator, host(7, 11));
        assert_eq!(held(&allocator, host(7, 11)).ino(), first.ino());
        assert_ne!(held(&allocator, host(8, 11)).ino(), first.ino());
    }

    #[test]
    fn host_entries_and_synthesized_directories_never_share_an_ino() {
        let allocator = allocator();
        let host = held(&allocator, host(7, 11));
        let synthetic = held(&allocator, synthesized("p", "/a"));
        assert_ne!(host.ino(), synthetic.ino());
        assert_eq!(
            held(&allocator, synthesized("p", "/a")).ino(),
            synthetic.ino()
        );
        assert_ne!(
            held(&allocator, synthesized("other", "/a")).ino(),
            synthetic.ino()
        );
        assert_ne!(
            held(&allocator, synthesized("p", "/b")).ino(),
            synthetic.ino()
        );
    }

    #[test]
    fn allocation_is_monotonic_across_host_entries_and_synthesized_directories() {
        let allocator = allocator();
        let mut holds = Vec::new();
        for index in 0..4u64 {
            holds.push(held(&allocator, host(1, index)));
            holds.push(held(&allocator, synthesized("p", &format!("/{index}"))));
        }
        let seen: Vec<u64> = holds.iter().map(InoHold::ino).collect();
        assert!(
            seen.is_sorted_by(|earlier, later| earlier < later),
            "{seen:?}"
        );
    }

    /// The server numbers host inodes in the order a guest looks them up, so
    /// two lifetimes would give one ino to two files if they took the same
    /// numbers.
    #[test]
    fn a_restarted_server_hands_out_none_of_the_previous_lifetimes_inos() {
        let number = |allocator: &Arc<InoAllocator>| {
            (0..100u64)
                .map(|inode| held(allocator, host(1, inode)).ino())
                .collect::<Vec<u64>>()
        };
        let before = number(&allocator());
        let after = number(&allocator());
        for ino in after {
            assert!(
                !before.contains(&ino),
                "a restarted server handed out {ino}, which the previous lifetime had used"
            );
        }
    }

    /// A mount root and a synthesized directory hold their numbers as a node
    /// does, so the numbers of a session that ended, or of a namespace that
    /// was deleted, go at the next reclaim.
    #[test]
    fn a_number_survives_the_reclaim_while_held_and_goes_once_nothing_holds_it() {
        let allocator = allocator();
        let kept = held(&allocator, host(1, 1));
        let mount_root = held(&allocator, host(1, 2));
        let directory = held(&allocator, synthesized("deleted", "/a"));
        let (root_ino, directory_ino) = (mount_root.ino(), directory.ino());
        allocator.reclaim();
        assert_eq!(held(&allocator, host(1, 2)).ino(), root_ino, "still held");

        drop((mount_root, directory));
        allocator.reclaim();
        assert_eq!(held(&allocator, host(1, 1)).ino(), kept.ino());
        assert_ne!(
            held(&allocator, host(1, 2)).ino(),
            root_ino,
            "the root of the ended session was numbered again"
        );
        assert_ne!(
            held(&allocator, synthesized("deleted", "/a")).ino(),
            directory_ino,
            "the directory of the deleted namespace was numbered again"
        );
    }

    /// Holds a new number for every place the map has free, so the next new
    /// number asks the host. Called while no room of `allocator` is promised,
    /// which the map keeps free.
    pub(crate) fn fill(allocator: &Arc<InoAllocator>) -> Vec<InoHold> {
        let free = || {
            let state = allocator.locked();
            state.numbers.capacity() - state.numbers.len()
        };
        let mut holds = Vec::new();
        while free() > 0 {
            let inode = u64::try_from(holds.len()).expect("an inode");
            holds.push(held(allocator, host(2, inode)));
        }
        holds
    }

    #[test]
    fn a_refused_number_drops_the_unheld_ones_and_tries_again() {
        let refusals = Arc::new(AtomicUsize::new(0));
        let memory = Memory::refusing({
            let refusals = Arc::clone(&refusals);
            move |_| {
                refusals
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                        left.checked_sub(1)
                    })
                    .is_ok()
            }
        });
        let allocator = allocator_of(&memory);
        let kept = held(&allocator, host(1, 1));
        let unheld = held(&allocator, host(1, 2)).ino();
        let fillers = fill(&allocator);
        refusals.store(1, Ordering::SeqCst);

        let fresh = held(&allocator, host(1, 4));
        assert_eq!(
            refusals.load(Ordering::SeqCst),
            0,
            "the first try was refused"
        );
        assert_eq!(held(&allocator, host(1, 1)).ino(), kept.ino());
        assert_ne!(
            held(&allocator, host(1, 2)).ino(),
            unheld,
            "the refusal dropped the number nothing held"
        );
        assert_ne!(fresh.ino(), unheld);
        drop(fillers);
    }

    #[tokio::test]
    async fn a_room_refused_with_every_number_held_parks_until_a_reclaim_frees_one() {
        let (memory, refusing) = refusing();
        let allocator = allocator_of(&memory);
        let let_go = held(&allocator, host(1, 1));
        let fillers = fill(&allocator);
        refusing.store(true, Ordering::SeqCst);

        let pressure = memory.pressure();
        let mut asked = std::pin::pin!(allocator.room(1));
        assert!(
            crate::data::pending(&mut asked).await,
            "every number is held"
        );
        pressure.await;
        assert_eq!(memory.parked(), 1, "the room parks instead of failing");

        drop(let_go);
        allocator.reclaim();
        let mut room = asked.await;
        let fresh = allocator
            .hold(host(1, 2), &mut room)
            .expect("the place of the room");
        assert!(room.is_spent());
        assert!(fillers.iter().all(|filler| filler.ino() != fresh.ino()));
    }

    /// No reclaim runs: the hold let go of is all that frees the room.
    #[tokio::test]
    async fn a_room_refused_with_every_number_held_parks_until_a_hold_lets_go_of_one() {
        let (memory, refusing) = refusing();
        let allocator = allocator_of(&memory);
        let let_go = held(&allocator, host(1, 1));
        let fillers = fill(&allocator);
        refusing.store(true, Ordering::SeqCst);

        let pressure = memory.pressure();
        let mut asked = std::pin::pin!(allocator.room(1));
        assert!(
            crate::data::pending(&mut asked).await,
            "every number is held"
        );
        pressure.await;
        assert_eq!(memory.parked(), 1, "the room parks instead of failing");

        drop(let_go);
        let mut room = asked.await;
        let fresh = allocator
            .hold(host(1, 2), &mut room)
            .expect("the place of the room");
        assert!(room.is_spent());
        assert!(fillers.iter().all(|filler| filler.ino() != fresh.ino()));
    }

    #[test]
    fn a_kept_number_is_held_without_a_place_and_one_not_kept_is_not_taken() {
        let allocator = allocator();
        let first = held(&allocator, host(1, 1));
        let again = allocator.hold_known(host(1, 1)).expect("kept");
        assert_eq!(again.ino(), first.ino());
        drop(first);
        allocator.reclaim();
        assert_eq!(
            allocator.hold_known(host(1, 1)).map(|hold| hold.ino()),
            Some(again.ino()),
            "the known hold keeps it"
        );
        assert!(allocator.hold_known(host(1, 2)).is_none());
        assert!(
            !allocator.locked().numbers.contains_key(&host(1, 2)),
            "no number was taken"
        );
    }

    #[test]
    fn a_held_number_spends_no_place_and_a_new_one_spends_one() {
        let allocator = allocator();
        let known = held(&allocator, host(1, 1));
        let mut room = allocator.try_room(1).expect("a place");
        let again = allocator.hold(host(1, 1), &mut room).expect("known");
        assert_eq!(again.ino(), known.ino());
        assert!(!room.is_spent(), "a known number takes no place");
        let fresh = allocator.hold(host(1, 2), &mut room).expect("a new one");
        assert!(room.is_spent());
        let more = allocator
            .hold(host(1, 3), &mut room)
            .expect("one more taken without waiting");
        assert_ne!(fresh.ino(), more.ino());
    }

    /// A number past the places of its room takes its place without waiting.
    #[test]
    fn a_number_past_its_room_with_every_number_held_fails_with_enomem() {
        let (memory, refusing) = refusing();
        let allocator = allocator_of(&memory);
        let mut spent = allocator.try_room(1).expect("a place");
        let first = allocator
            .hold(host(1, 1), &mut spent)
            .expect("the place of the room");
        assert!(spent.is_spent());
        let fillers = fill(&allocator);
        refusing.store(true, Ordering::SeqCst);
        assert_eq!(
            allocator
                .hold(host(1, 2), &mut spent)
                .map(|hold| hold.ino()),
            Err(Errno::NOMEM)
        );
        assert_eq!(
            allocator
                .hold(synthesized("p", "/a"), &mut spent)
                .map(|hold| hold.ino()),
            Err(Errno::NOMEM)
        );
        assert_eq!(
            allocator
                .hold(host(1, 1), &mut spent)
                .map(|hold| hold.ino()),
            Ok(first.ino()),
            "a held number needs no room"
        );
        drop((first, fillers));
    }

    #[test]
    fn a_reclaim_gives_the_memory_of_a_drained_map_back() {
        let allocator = allocator();
        let holds: Vec<InoHold> = (0..64)
            .map(|inode| held(&allocator, host(1, inode)))
            .collect();
        let capacity = allocator.locked().numbers.capacity();
        drop(holds);
        allocator.reclaim();
        assert!(allocator.locked().numbers.capacity() < capacity);
    }
}
