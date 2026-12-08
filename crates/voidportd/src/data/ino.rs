use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::io;
use std::ops::DerefMut;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use rustix::io::Errno;
use voidport_control::NamespaceName;
use voidport_memory::{
    Attempt, FallibleBox, Memory, Places, Promise, Refused, Room as _, Spare, Spent,
};
use voidport_rules::NamespacePath;

use crate::data::node::{ROOT_NODE_ID, is_drained, shrunk};
use crate::host::HostIdentity;
use crate::random;
use crate::reclaim::Releases;

/// The bits below the slot in a numbered value. A host inode is numbered in
/// the slot assigned to the device, so the inode number must fit in these
/// bits. An inode number that does not fit is numbered from the counter for
/// kept numbers instead.
const INODE_BITS: u32 = 48;

/// The device slots, from 1 up. Slot 0 is used by the counter for kept
/// numbers.
const DEVICE_SLOTS: u64 = (1 << (u64::BITS - INODE_BITS)) - 1;

/// The end of the counter for kept numbers: every counted value is below the
/// first device slot.
const COUNTED: u64 = 1 << INODE_BITS;

/// 0 is not an inode number, and 1 is the id of the mount root. Neither a
/// number nor the id of another node is ever 1.
const FIRST_INO: u64 = ROOT_NODE_ID + 1;

/// Server-global: a table in a namespace snapshot would renumber every
/// unchanged directory on each mutation.
///
/// A host inode is numbered without a table: the device slot, assigned when the
/// server first sees the device, and the inode go through a permutation keyed
/// by random bytes read at server start ([`Scramble`]). The number of a host
/// inode is therefore the same for as long as the server runs, also after
/// every node of the file was forgotten, and uses no memory per file. A host
/// `(dev, ino)` reused after a deletion gets the number of the deleted entry,
/// as on the host.
///
/// A synthesized directory, and a host inode whose number does not fit
/// [`INODE_BITS`], is numbered from a counter through the same permutation, in
/// slot 0, which is never assigned to a device, so it never shares an ino with
/// a host inode numbered in a device slot. Such a number is kept while a node
/// or the root of a mount has an [`InoHold`] on it, and after that until
/// memory runs short: a refused reservation and every memory pressure drop the
/// numbers without a hold.
///
/// A restarted server has another key and so another permutation. An ino that
/// a guest cached before a restart therefore refers to a different file after
/// the restart only where the old and the new permutation give the two files
/// the same number. The key is not derived from any value the guest sees. The
/// round function is not a keyed pseudorandom function, so the inos are not
/// meant to hide the device slot or the host inode of a file from a guest that
/// analyses them.
///
/// A request reserves the room of the number it may take before its admission
/// ([`InoRoom`]), which parks while the host refuses it, so an admission does
/// not fail for want of memory for a number. One place in a room is memory for
/// one kept number or for the slot of one device seen for the first time.
#[derive(Debug)]
pub struct InoAllocator {
    state: Mutex<State>,
    /// The slot of each device seen. A slot is never freed. The map grows
    /// only while `state` is locked, because the places counted in `state`
    /// include the spare room of this map, and this lock is taken after the
    /// lock of `state`.
    devices: RwLock<HashMap<u64, u64>>,
    scramble: Scramble,
    places: Places,
    /// The memory a room parks on.
    memory: Arc<Memory>,
    releases: Arc<Releases>,
}

#[derive(Debug)]
struct State {
    /// The last value taken from the counter for kept numbers.
    counted: u64,
    /// The numbers of synthesized directories, and of host inodes that do not
    /// fit [`INODE_BITS`].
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

/// A host inode on a device that has no slot yet.
#[derive(Clone, Copy)]
struct UnseenDevice {
    device: u64,
    inode: u64,
}

/// How the ino of a [`Numbered`] is found.
enum Numbering {
    /// Permuted from the device slot and the inode, so numbered without a
    /// table.
    Slotted(u64),
    /// Taken from the counter for kept numbers and stored in
    /// `State::numbers`.
    Counted,
}

/// A permutation of the 64-bit numbers keyed per server lifetime: Feistel
/// rounds over the two 32-bit halves, so two values never get one number,
/// whatever the round function is. The keys are random bytes from the kernel.
#[derive(Debug)]
struct Scramble {
    keys: [u64; 4],
}

const HALF_BITS: u32 = u64::BITS / 2;

const HALF: u64 = (1 << HALF_BITS) - 1;

impl Scramble {
    /// # Errors
    ///
    /// The error of `getrandom`.
    fn random() -> io::Result<Self> {
        let mut keys = [0; 4];
        for key in &mut keys {
            *key = u64::from_ne_bytes(random::bytes()?);
        }
        Ok(Self { keys })
    }

    fn permute(&self, value: u64) -> u64 {
        let (left, right) = self
            .keys
            .iter()
            .fold((value >> HALF_BITS, value & HALF), |(left, right), key| {
                (right, left ^ (mix(right ^ key) & HALF))
            });
        (left << HALF_BITS) | right
    }

    /// The number of `value`, which is at least [`FIRST_INO`]. A permuted
    /// value below [`FIRST_INO`] is permuted again until it is not. Two values
    /// still get different numbers, since the walk ends at the latest at
    /// `value`.
    fn number(&self, value: u64) -> u64 {
        debug_assert!(value >= FIRST_INO, "a value the walk ends at");
        let mut number = self.permute(value);
        while number < FIRST_INO {
            number = self.permute(number);
        }
        number
    }
}

/// The finalizer of `SplitMix64`, as in the reference implementation at
/// <https://prng.di.unimi.it/splitmix64.c> (checked 2026-12-07).
fn mix(value: u64) -> u64 {
    let value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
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
pub struct InoHold(Holding);

/// Every node has one, so the rare kept number is boxed, which makes
/// `Holding` small for the common host number.
enum Holding {
    /// Of a host inode: the number is computed without a record.
    Host(u64),
    Kept(FallibleBox<KeptNumber>),
}

/// One holder of a kept number, counted in `State::numbers` until dropped.
struct KeptNumber {
    allocator: Arc<InoAllocator>,
    numbered: Numbered,
    ino: u64,
}

impl InoHold {
    #[must_use]
    pub fn ino(&self) -> u64 {
        match &self.0 {
            Holding::Host(ino) => *ino,
            Holding::Kept(kept) => kept.ino,
        }
    }

    /// The hold of a kept number whose holders already count this hold. Where
    /// the host refuses the box, the [`KeptNumber`] is dropped, and the drop
    /// decrements the count again.
    fn kept(allocator: &Arc<InoAllocator>, numbered: Numbered, ino: u64) -> Result<Self, Refused> {
        FallibleBox::try_new(KeptNumber {
            allocator: Arc::clone(allocator),
            numbered,
            ino,
        })
        .map(|kept| Self(Holding::Kept(kept)))
    }
}

/// Leaves the allocator out, which would print every number it keeps.
impl fmt::Debug for InoHold {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InoHold")
            .field("ino", &self.ino())
            .finish_non_exhaustive()
    }
}

impl Drop for KeptNumber {
    /// A number without holders can be dropped to free memory for a new
    /// number, so the drop of the last holder wakes a room parked for want of
    /// memory.
    fn drop(&mut self) {
        let Self {
            allocator,
            numbered,
            ..
        } = self;
        let unheld = {
            let mut state = allocator.locked();
            state.numbers.get_mut(numbered).is_some_and(|number| {
                number.holders = number.holders.saturating_sub(1);
                number.holders == 0
            })
        };
        if unheld {
            allocator.memory.wake();
        }
    }
}

/// See [`State::shrink_if_drained`]. Returns whether the capacity of `map`
/// shrank.
fn shrink_accounted_if_drained<K: Eq + Hash + 'static, V: 'static>(
    memory: &Arc<Memory>,
    map: &mut HashMap<K, V>,
    keep: usize,
) -> bool {
    if !is_drained(map) {
        return false;
    }
    let capacity = map.capacity();
    if memory
        .optional(|attempt| shrunk(attempt, map, keep))
        .is_none()
    {
        tracing::debug!(
            "allocation refused while shrinking inode map; keeping capacity until next reclaim"
        );
    }
    map.capacity() < capacity
}

/// The slot for the next new device, `None` once every slot is assigned.
fn next_slot(devices: &HashMap<u64, u64>) -> Option<u64> {
    u64::try_from(devices.len())
        .ok()
        .map(|taken| taken + 1)
        .filter(|slot| *slot <= DEVICE_SLOTS)
}

impl State {
    /// The ino of `numbered`, with one holder more, where it is kept.
    fn hold_kept(&mut self, numbered: &Numbered) -> Option<u64> {
        let number = self.numbers.get_mut(numbered)?;
        number.holders += 1;
        Some(number.ino)
    }

    /// `count` places, with room for each in `numbers` and in the map of
    /// device slots. Where the host refuses the memory and numbers without a
    /// holder exist, they are dropped and the reservation is tried once more.
    fn promise(
        &mut self,
        attempt: &Attempt<'_>,
        count: usize,
        devices: &mut HashMap<u64, u64>,
    ) -> Result<Promise, Refused> {
        match self.reserve(attempt, count, devices) {
            Err(Refused) if self.drop_unheld() => self.reserve(attempt, count, devices),
            reserved => reserved,
        }
    }

    fn reserve(
        &mut self,
        attempt: &Attempt<'_>,
        count: usize,
        devices: &mut HashMap<u64, u64>,
    ) -> Result<Promise, Refused> {
        let Self { numbers, spare, .. } = self;
        spare.promise(attempt, count, |attempt, places| {
            attempt.reserve(numbers, places)?;
            attempt.reserve(devices, places)?;
            Ok(numbers.spare().min(devices.spare()))
        })
    }

    /// Spends one place of `room`, or a place promised without waiting once
    /// every place of `room` is spent.
    ///
    /// # Errors
    ///
    /// `ENOMEM` where every place of `room` is spent and the host refuses the
    /// memory for one more place, even after the numbers without a holder are
    /// dropped.
    fn spend<D: DerefMut<Target = HashMap<u64, u64>>>(
        &mut self,
        places: &Places,
        room: &mut InoRoom,
        devices: impl FnOnce() -> D,
    ) -> Result<(), Errno> {
        if self.spare.spend(&mut room.0).is_ok() {
            return Ok(());
        }
        let mut devices = devices();
        let mut place = places
            .optional(1, |attempt| self.promise(attempt, 1, &mut devices))
            .ok_or(Errno::NOMEM)?;
        self.spare.spend(&mut place).map_err(|Spent| Errno::NOMEM)
    }

    /// Whether any was dropped. The room they leave in the map stays with it
    /// for the numbers to come.
    fn drop_unheld(&mut self) -> bool {
        let before = self.numbers.len();
        self.numbers.retain(|_, number| number.holders > 0);
        self.numbers.len() < before
    }

    /// Shrinks each map that is at most a quarter full ([`is_drained`]),
    /// leaving room for every promised place. Shrinking is optional work,
    /// skipped while the host refuses the memory for the smaller map. Returns
    /// whether either map shrank.
    fn shrink_if_drained(&mut self, devices: &mut HashMap<u64, u64>) -> bool {
        let keep = self.spare.kept();
        let numbers = shrink_accounted_if_drained(self.spare.memory(), &mut self.numbers, keep);
        let devices = shrink_accounted_if_drained(self.spare.memory(), devices, keep);
        numbers || devices
    }

    /// Frees the room the maps have beyond the places accounted.
    fn credit(&mut self, devices: &HashMap<u64, u64>) {
        let spare = self.numbers.spare().min(devices.spare());
        self.spare.credit(spare);
    }

    /// The next value of the counter for kept numbers, which
    /// [`InoAllocator::number`] stores once the place of the number is spent.
    ///
    /// # Errors
    ///
    /// `ENOSPC` once the next value would be in the first device slot.
    fn next_count(&self) -> Result<u64, Errno> {
        let next = self.counted + 1;
        if next >= COUNTED {
            return Err(Errno::NOSPC);
        }
        Ok(next)
    }
}

impl InoAllocator {
    /// # Errors
    ///
    /// The error of `getrandom` for the key of the permutation.
    pub fn new(memory: &Arc<Memory>, releases: &Arc<Releases>) -> io::Result<Self> {
        let spare = Spare::new(memory);
        Ok(Self {
            places: spare.places(),
            memory: Arc::clone(memory),
            state: Mutex::new(State {
                counted: FIRST_INO - 1,
                numbers: HashMap::new(),
                spare,
            }),
            devices: RwLock::default(),
            scramble: Scramble::random()?,
            releases: Arc::clone(releases),
        })
    }

    /// `count` places for new numbers, which parks while the host refuses
    /// their room even after the numbers nothing holds are dropped.
    pub async fn room(&self, count: usize) -> InoRoom {
        let places = self
            .places
            .promise(count, |attempt| self.promise(attempt, count))
            .await;
        InoRoom(places)
    }

    /// [`Self::room`] without waiting: `None` when the host refuses the room.
    #[must_use]
    pub fn try_room(&self, count: usize) -> Option<InoRoom> {
        self.places
            .optional(count, |attempt| self.promise(attempt, count))
            .map(InoRoom)
    }

    fn promise(&self, attempt: &Attempt<'_>, count: usize) -> Result<Promise, Refused> {
        let mut state = self.locked();
        state.promise(attempt, count, &mut self.write_devices())
    }

    /// The ino of `numbered`, held until the returned value is dropped. A host
    /// inode on a device that already has a slot does not spend a place. A new
    /// kept number, and the slot for a device seen for the first time, each
    /// spend a place of `room`, or a place promised without waiting once every
    /// place of `room` is spent.
    ///
    /// # Errors
    ///
    /// `ENOMEM` where a new kept number or slot needs a place, every place of
    /// `room` is spent, and the host refuses the memory for one more place even
    /// after the numbers without a holder are dropped. `ENOMEM` also where the
    /// host refuses the box of a kept number. `ENOSPC` once the counter for
    /// kept numbers has run out.
    pub fn hold(
        self: &Arc<Self>,
        numbered: Numbered,
        room: &mut InoRoom,
    ) -> Result<InoHold, Errno> {
        let numbering = match self.numbering(&numbered) {
            Ok(numbering) => numbering,
            Err(unseen) => self.take_slot(unseen, room)?,
        };
        match numbering {
            Numbering::Slotted(ino) => Ok(InoHold(Holding::Host(ino))),
            Numbering::Counted => {
                let ino = self.number(&numbered, room)?;
                InoHold::kept(self, numbered, ino).map_err(|Refused| Errno::NOMEM)
            }
        }
    }

    /// The ino of `numbered` where the ino is known without a new number or
    /// slot, held until the returned value is dropped. No place is spent, so
    /// `None` where the ino needs one, and where the host refuses the box of a
    /// kept number.
    #[must_use]
    pub fn hold_known(self: &Arc<Self>, numbered: Numbered) -> Option<InoHold> {
        match self.numbering(&numbered).ok()? {
            Numbering::Slotted(ino) => Some(InoHold(Holding::Host(ino))),
            Numbering::Counted => {
                let ino = self.locked().hold_kept(&numbered)?;
                InoHold::kept(self, numbered, ino).ok()
            }
        }
    }

    /// A host inode is numbered in the device slot, unless the inode does not
    /// fit [`INODE_BITS`] or every slot is assigned. The outcome for a file
    /// does not change while the server runs, so a file is never numbered both
    /// ways.
    ///
    /// # Errors
    ///
    /// [`UnseenDevice`] for a host inode on a device without a slot yet.
    fn numbering(&self, numbered: &Numbered) -> Result<Numbering, UnseenDevice> {
        let Numbered::Host { device, inode } = *numbered else {
            return Ok(Numbering::Counted);
        };
        if inode >> INODE_BITS != 0 {
            return Ok(Numbering::Counted);
        }
        let devices = self.read_devices();
        if let Some(slot) = devices.get(&device) {
            return Ok(self.slotted(*slot, inode));
        }
        if next_slot(&devices).is_none() {
            return Ok(Numbering::Counted);
        }
        Err(UnseenDevice { device, inode })
    }

    /// Assigns a slot to the device of `unseen`, spending a place of `room`,
    /// or numbers the inode from the counter once every slot is assigned.
    ///
    /// # Errors
    ///
    /// `ENOMEM` as [`State::spend`] returns it.
    fn take_slot(&self, unseen: UnseenDevice, room: &mut InoRoom) -> Result<Numbering, Errno> {
        let UnseenDevice { device, inode } = unseen;
        let mut state = self.locked();
        let mut devices = self.write_devices();
        if let Some(slot) = devices.get(&device) {
            return Ok(self.slotted(*slot, inode));
        }
        let Some(slot) = next_slot(&devices) else {
            return Ok(Numbering::Counted);
        };
        state.spend(&self.places, room, || &mut *devices)?;
        // The map grows within the place just spent.
        devices.extend([(device, slot)]);
        Ok(self.slotted(slot, inode))
    }

    fn slotted(&self, slot: u64, inode: u64) -> Numbering {
        Numbering::Slotted(self.scramble.number((slot << INODE_BITS) | inode))
    }

    /// Ignores poisoning: a panicking writer can only have left a slot
    /// unassigned.
    fn read_devices(&self) -> RwLockReadGuard<'_, HashMap<u64, u64>> {
        self.devices.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Locked only while `state` is locked, as the room in the map is
    /// accounted in `state`.
    fn write_devices(&self) -> RwLockWriteGuard<'_, HashMap<u64, u64>> {
        self.devices.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn number(&self, numbered: &Numbered, room: &mut InoRoom) -> Result<u64, Errno> {
        let mut state = self.locked();
        if let Some(ino) = state.hold_kept(numbered) {
            return Ok(ino);
        }
        let value = state.next_count()?;
        state.spend(&self.places, room, || self.write_devices())?;
        state.counted = value;
        // The map grows within the place just spent. The clone of a
        // synthesized key allocates the namespace name, which cannot return
        // an allocation error, so a refusal aborts the process.
        let number = state
            .numbers
            .entry(numbered.clone())
            .or_insert_with(|| Number::unheld(self.scramble.number(value)));
        number.holders += 1;
        Ok(number.ino)
    }

    /// Runs once memory runs short: drops the numbers without a holder and
    /// shrinks each drained map. This includes the map of device slots, which
    /// a burst of new devices can grow even while the map of kept numbers is
    /// empty.
    pub fn reclaim(&self) {
        let mut state = self.locked();
        let dropped = state.drop_unheld();
        let mut devices = self.write_devices();
        let shrunk = state.shrink_if_drained(&mut devices);
        state.credit(&devices);
        drop(devices);
        drop(state);
        if dropped || shrunk {
            self.releases.released();
            self.memory.wake();
        }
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
    use crate::tests::ALLOC;
    use std::alloc::Layout;
    use voidport_test_alloc::{Allocations, Refusal};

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
        Arc::new(
            InoAllocator::new(memory, &Arc::new(Releases::new()))
                .expect("random bytes for the key"),
        )
    }

    pub(crate) fn allocator() -> Arc<InoAllocator> {
        allocator_of(&Memory::host())
    }

    /// The tables of the numbers, which every growth of the map asks for.
    pub(crate) const NUMBER_TABLES: Allocations = Allocations::tables_of::<(Numbered, Number)>();

    /// Refuses every growth of the map of numbers on the thread of the test.
    fn refusing_numbers() -> Refusal {
        let refusal = ALLOC.refusal();
        refusal.refuse(&[NUMBER_TABLES]);
        refusal
    }

    /// The number of `numbered`, with a room reserved for it alone.
    pub(crate) fn held(allocator: &Arc<InoAllocator>, numbered: Numbered) -> InoHold {
        let mut room = allocator.try_room(1).expect("the host gives room");
        allocator
            .hold(numbered, &mut room)
            .expect("the place of the room")
    }

    /// An inode too wide for a device slot, numbered from the counter and kept
    /// as a synthesized directory is.
    fn wide(device: u64, inode: u64) -> Numbered {
        host(device, COUNTED + inode)
    }

    #[test]
    fn a_host_inode_keeps_its_number() {
        let allocator = allocator();
        let first = held(&allocator, host(7, 11));
        assert_eq!(held(&allocator, host(7, 11)).ino(), first.ino());
        assert_ne!(held(&allocator, host(8, 11)).ino(), first.ino());
        assert_ne!(held(&allocator, host(7, 12)).ino(), first.ino());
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

    /// Inodes of several devices at both ends of [`INODE_BITS`], wide inodes
    /// and synthesized directories, numbered side by side.
    #[test]
    fn no_two_entries_share_an_ino_and_none_is_zero_or_the_root() {
        let allocator = allocator();
        let mut holds = Vec::new();
        for index in 0..20_000u64 {
            holds.push(held(&allocator, host(index % 3, index)));
            holds.push(held(&allocator, host(9, (1 << INODE_BITS) - 1 - index)));
        }
        for index in 0..200u64 {
            holds.push(held(&allocator, wide(1, index)));
            holds.push(held(&allocator, synthesized("p", &format!("/{index}"))));
        }
        let mut seen = std::collections::HashSet::new();
        for hold in &holds {
            assert!(hold.ino() >= FIRST_INO, "{} is no number", hold.ino());
            assert!(
                seen.insert(hold.ino()),
                "{} was handed out twice",
                hold.ino()
            );
        }
    }

    /// The rounds of [`Scramble::permute`] backwards.
    fn unpermute(scramble: &Scramble, number: u64) -> u64 {
        let (left, right) = scramble.keys.iter().rev().fold(
            (number >> HALF_BITS, number & HALF),
            |(left, right), key| (right ^ (mix(left ^ key) & HALF), left),
        );
        (left << HALF_BITS) | right
    }

    /// The values whose permutation is 0 or 1 walk on to a number that no
    /// other value permutes to.
    #[test]
    fn the_permutation_walks_past_the_numbers_no_file_takes() {
        for seed in 0..64 {
            let scramble = Scramble {
                keys: std::array::from_fn(|round| mix(seed * 4 + round as u64)),
            };
            for low in 0..FIRST_INO {
                let value = unpermute(&scramble, low);
                assert_eq!(scramble.permute(value), low);
                if value < FIRST_INO {
                    continue;
                }
                let number = scramble.number(value);
                assert!(number >= FIRST_INO);
                assert!(
                    unpermute(&scramble, number) < FIRST_INO,
                    "{number} is the permutation of no other value"
                );
            }
        }
    }

    /// Each server lifetime keys the permutation with new random bytes, so two
    /// lifetimes give one ino to two files only where the two permutations
    /// give both files the same number. For these 200 numbers per lifetime the
    /// odds are vanishingly small.
    #[test]
    fn a_restarted_server_numbers_its_files_by_another_random_permutation() {
        let number = |allocator: &Arc<InoAllocator>| {
            (0..100u64)
                .map(|inode| held(allocator, host(1, inode)).ino())
                .chain(
                    (0..100u64)
                        .map(|index| held(allocator, synthesized("p", &format!("/{index}"))).ino()),
                )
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

    /// The number of a host inode is the same after every node for the inode
    /// was forgotten and memory ran short, as `git` expects of a file it saw.
    #[test]
    fn a_host_number_outlives_its_holds_and_the_reclaim() {
        let allocator = allocator();
        let ino = held(&allocator, host(1, 2)).ino();
        allocator.reclaim();
        assert_eq!(held(&allocator, host(1, 2)).ino(), ino);
        assert_eq!(
            allocator.hold_known(host(1, 2)).map(|hold| hold.ino()),
            Some(ino),
            "known without a place"
        );
    }

    /// A host number does not allocate once the device has a slot.
    #[test]
    fn a_host_number_needs_no_memory() {
        voidport_test_host::alone(|| {
            let allocator = allocator();
            let first = held(&allocator, host(1, 1));
            let mut room = allocator.try_room(0).expect("no place to take");
            let refusal = ALLOC.refusal();
            refusal.refuse(&[Allocations::Every]);
            let fresh = allocator.hold(host(1, 2), &mut room).map(|hold| hold.ino());
            refusal.lift();
            assert_eq!(refusal.refused(), 0);
            assert!(fresh.is_ok_and(|ino| ino != first.ino()));
        });
    }

    /// The slot for a device seen for the first time uses the place reserved
    /// in the room, so an admission does not fail for want of memory for the
    /// slot, and files on the device are not numbered from the counter.
    #[test]
    fn a_device_seen_for_the_first_time_takes_its_slot_in_the_place_of_its_room() {
        voidport_test_host::alone(|| {
            let allocator = allocator();
            let mut room = allocator.try_room(1).expect("a place");
            let refusal = ALLOC.refusal();
            refusal.refuse(&[Allocations::Every]);
            let unknown = allocator.hold_known(host(1, 1)).map(|hold| hold.ino());
            let slotted = allocator.hold(host(1, 1), &mut room).map(|hold| hold.ino());
            let known = allocator.hold_known(host(1, 1)).map(|hold| hold.ino());
            refusal.lift();
            assert_eq!(refusal.refused(), 0, "the slot grew within the place");
            assert_eq!(unknown, None, "a slot needs a place");
            let ino = slotted.expect("the place of the room");
            assert!(room.is_spent(), "the slot took the place");
            assert_eq!(known, Some(ino));
            assert!(allocator.locked().numbers.is_empty());
        });
    }

    /// A mount root and a synthesized directory hold their numbers as a node
    /// does, so the numbers of a session that ended, or of a namespace that
    /// was deleted, go at the next reclaim.
    #[test]
    fn a_kept_number_survives_the_reclaim_while_held_and_goes_once_nothing_holds_it() {
        let allocator = allocator();
        let kept = held(&allocator, wide(1, 1));
        let mount_root = held(&allocator, wide(1, 2));
        let directory = held(&allocator, synthesized("deleted", "/a"));
        let (root_ino, directory_ino) = (mount_root.ino(), directory.ino());
        allocator.reclaim();
        assert_eq!(held(&allocator, wide(1, 2)).ino(), root_ino, "still held");

        drop((mount_root, directory));
        allocator.reclaim();
        assert_eq!(held(&allocator, wide(1, 1)).ino(), kept.ino());
        assert_ne!(
            held(&allocator, wide(1, 2)).ino(),
            root_ino,
            "the root of the ended session was numbered again"
        );
        assert_ne!(
            held(&allocator, synthesized("deleted", "/a")).ino(),
            directory_ino,
            "the directory of the deleted namespace was numbered again"
        );
    }

    /// Creates a hold on a new kept number for every free entry in the map, so
    /// the next new number grows the map. Called while `allocator` has not
    /// promised any room, which the map keeps free.
    pub(crate) fn fill(allocator: &Arc<InoAllocator>) -> Vec<InoHold> {
        let free = || {
            let state = allocator.locked();
            state.numbers.capacity() - state.numbers.len()
        };
        let mut holds = Vec::new();
        while free() > 0 {
            let inode = u64::try_from(holds.len()).expect("an inode");
            holds.push(held(allocator, wide(2, inode)));
        }
        holds
    }

    #[test]
    fn a_refused_number_drops_the_unheld_ones_and_tries_again() {
        voidport_test_host::alone(|| {
            let allocator = allocator();
            let kept = held(&allocator, wide(1, 1));
            let unheld = held(&allocator, wide(1, 2)).ino();
            let fillers = fill(&allocator);
            let refusal = ALLOC.refusal();
            refusal.refuse_times(1, &[NUMBER_TABLES]);

            let fresh = held(&allocator, wide(1, 4));
            refusal.lift();
            assert_eq!(refusal.refused(), 1, "the first try was refused");
            assert_eq!(held(&allocator, wide(1, 1)).ino(), kept.ino());
            assert_ne!(
                held(&allocator, wide(1, 2)).ino(),
                unheld,
                "the refusal dropped the number nothing held"
            );
            assert_ne!(fresh.ino(), unheld);
            drop(fillers);
        });
    }

    /// Asks for a room while every number of the map is held and every growth
    /// of the map is refused, frees a number through `free`, and checks the
    /// room that the parked ask gets then, once the refusal is lifted.
    async fn room_parks_until_a_number_is_free(free: impl FnOnce(&InoAllocator, InoHold)) {
        let memory = Memory::host();
        let allocator = allocator_of(&memory);
        let let_go = held(&allocator, wide(1, 1));
        let fillers = fill(&allocator);
        let refusal = refusing_numbers();

        let mut asked = std::pin::pin!(allocator.room(1));
        let parks = crate::data::tests::pending(&mut asked).await;
        let parked = voidport_test_support::until_parked(&memory).await;

        free(allocator.as_ref(), let_go);
        let mut room = asked.await;
        let fresh = allocator.hold(wide(1, 2), &mut room);
        let spent = room.is_spent();
        refusal.lift();
        assert!(parks, "every number is held");
        assert_eq!(parked, 1, "the room parks instead of failing");
        let fresh = fresh.expect("the place of the room");
        assert!(spent);
        assert!(fillers.iter().all(|filler| filler.ino() != fresh.ino()));
        assert!(refusal.refused() > 0);
    }

    #[test]
    fn a_room_refused_with_every_number_held_parks_until_a_reclaim_frees_one() {
        voidport_test_host::alone_on_a_runtime(async || {
            room_parks_until_a_number_is_free(|allocator, let_go| {
                drop(let_go);
                allocator.reclaim();
            })
            .await;
        });
    }

    /// No reclaim runs: the hold let go of is all that frees the room.
    #[test]
    fn a_room_refused_with_every_number_held_parks_until_a_hold_lets_go_of_one() {
        voidport_test_host::alone_on_a_runtime(async || {
            room_parks_until_a_number_is_free(|_, let_go| drop(let_go)).await;
        });
    }

    #[test]
    fn a_kept_number_is_held_without_a_place_and_one_not_kept_is_not_taken() {
        let allocator = allocator();
        let first = held(&allocator, wide(1, 1));
        let again = allocator.hold_known(wide(1, 1)).expect("kept");
        assert_eq!(again.ino(), first.ino());
        drop(first);
        allocator.reclaim();
        assert_eq!(
            allocator.hold_known(wide(1, 1)).map(|hold| hold.ino()),
            Some(again.ino()),
            "the known hold keeps it"
        );
        assert!(allocator.hold_known(wide(1, 2)).is_none());
        assert!(
            !allocator.locked().numbers.contains_key(&wide(1, 2)),
            "no number was taken"
        );
    }

    #[test]
    fn a_held_number_spends_no_place_and_a_new_one_spends_one() {
        let allocator = allocator();
        let known = held(&allocator, wide(1, 1));
        let seen_device = held(&allocator, host(1, 0));
        let mut room = allocator.try_room(1).expect("a place");
        let again = allocator.hold(wide(1, 1), &mut room).expect("known");
        assert_eq!(again.ino(), known.ino());
        let host = allocator
            .hold(host(1, 1), &mut room)
            .expect("a host number");
        assert!(
            !room.is_spent(),
            "neither a kept nor a host number takes a place"
        );
        let fresh = allocator.hold(wide(1, 2), &mut room).expect("a new one");
        assert!(room.is_spent());
        let more = allocator
            .hold(wide(1, 3), &mut room)
            .expect("one more taken without waiting");
        assert_ne!(fresh.ino(), more.ino());
        assert_ne!(host.ino(), fresh.ino());
        assert_ne!(host.ino(), seen_device.ino());
    }

    /// A number past the places of its room takes its place without waiting.
    #[test]
    fn a_number_past_its_room_with_every_number_held_fails_with_enomem() {
        voidport_test_host::alone(|| {
            let allocator = allocator();
            let mut spent = allocator.try_room(1).expect("a place");
            let first = allocator
                .hold(wide(1, 1), &mut spent)
                .expect("the place of the room");
            assert!(spent.is_spent());
            let host_before = held(&allocator, host(1, 1));
            let fillers = fill(&allocator);
            let refusal = refusing_numbers();
            let new_wide = allocator
                .hold(wide(1, 2), &mut spent)
                .map(|hold| hold.ino());
            let new_synthesized = allocator
                .hold(synthesized("p", "/a"), &mut spent)
                .map(|hold| hold.ino());
            let known = allocator
                .hold(wide(1, 1), &mut spent)
                .map(|hold| hold.ino());
            let new_host = allocator
                .hold(host(1, 2), &mut spent)
                .map(|hold| hold.ino());
            refusal.lift();
            assert_eq!(new_wide, Err(Errno::NOMEM));
            assert_eq!(new_synthesized, Err(Errno::NOMEM));
            assert_eq!(known, Ok(first.ino()), "a held number needs no room");
            assert!(
                new_host.is_ok_and(|ino| ino != host_before.ino()),
                "a host number needs no room"
            );
            assert_eq!(refusal.refused(), 2, "each new kept number asked once");
            drop((first, fillers));
        });
    }

    /// A hold is counted among the holders of a kept number before the box
    /// for the hold is allocated, so where the host refuses the box, the count
    /// is decremented again.
    #[test]
    fn a_refused_box_of_a_kept_number_takes_the_holder_back() {
        voidport_test_host::alone(|| {
            let allocator = allocator();
            let first = held(&allocator, wide(1, 1));
            let mut room = allocator.try_room(1).expect("a place");
            let refusal = ALLOC.refusal();
            refusal.refuse(&[Allocations::Exactly(Layout::new::<[KeptNumber; 1]>())]);
            let again = allocator.hold(wide(1, 1), &mut room).map(|hold| hold.ino());
            let known = allocator.hold_known(wide(1, 1)).map(|hold| hold.ino());
            let fresh = allocator.hold(wide(1, 2), &mut room).map(|hold| hold.ino());
            refusal.lift();
            assert_eq!(again, Err(Errno::NOMEM));
            assert_eq!(known, None);
            assert_eq!(fresh, Err(Errno::NOMEM));
            assert_eq!(refusal.refused(), 3, "one box per hold");
            let holders = |numbered| {
                allocator
                    .locked()
                    .numbers
                    .get(&numbered)
                    .map(|number| number.holders)
            };
            assert_eq!(holders(wide(1, 1)), Some(1), "only the first hold counts");
            assert_eq!(holders(wide(1, 2)), Some(0), "the new number has no holder");
            drop(first);
            allocator.reclaim();
            assert!(
                allocator.locked().numbers.is_empty(),
                "neither number has a holder left"
            );
        });
    }

    /// The counter is checked before the place is spent.
    #[test]
    fn an_exhausted_counter_fails_with_enospc_and_leaves_the_place_of_the_room() {
        let allocator = allocator();
        allocator.locked().counted = COUNTED - 1;
        let mut room = allocator.try_room(1).expect("a place");
        let exhausted = allocator.hold(wide(1, 1), &mut room).map(|hold| hold.ino());
        assert_eq!(exhausted, Err(Errno::NOSPC));
        assert!(!room.is_spent(), "the place of the room is left");
    }

    /// Rooms for host inodes grow the map of numbers and the map of device
    /// slots, while a host inode on a device with a slot does not add an entry
    /// to the map of numbers.
    #[test]
    fn a_reclaim_shrinks_the_maps_a_burst_of_rooms_for_host_inodes_grew() {
        let allocator = allocator();
        let mut room = allocator.try_room(64).expect("places");
        let holds: Vec<InoHold> = (0..64)
            .map(|inode| {
                allocator
                    .hold(host(1, inode), &mut room)
                    .expect("a host number")
            })
            .collect();
        let capacities = || {
            (
                allocator.locked().numbers.capacity(),
                allocator.read_devices().capacity(),
            )
        };
        let grown = capacities();
        drop(room);
        allocator.reclaim();
        let reclaimed = capacities();
        assert!(allocator.locked().numbers.is_empty(), "no number was kept");
        assert!(reclaimed.0 < grown.0, "{reclaimed:?} after {grown:?}");
        assert!(reclaimed.1 < grown.1, "{reclaimed:?} after {grown:?}");
        assert_eq!(
            holds.iter().map(InoHold::ino).collect::<Vec<_>>(),
            (0..64)
                .map(|inode| held(&allocator, host(1, inode)).ino())
                .collect::<Vec<_>>(),
            "the host numbers are unchanged"
        );
    }

    #[test]
    fn a_reclaim_gives_the_memory_of_a_drained_map_back() {
        let allocator = allocator();
        let holds: Vec<InoHold> = (0..64)
            .map(|inode| held(&allocator, wide(1, inode)))
            .collect();
        let capacity = allocator.locked().numbers.capacity();
        drop(holds);
        allocator.reclaim();
        assert!(allocator.locked().numbers.capacity() < capacity);
    }
}
