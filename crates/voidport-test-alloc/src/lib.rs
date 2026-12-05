//! A global allocator for test binaries that refuses the allocations a test
//! names, so the fallible paths of the code under test meet a genuine refusal
//! of `try_reserve` with no hook in that code.
//!
//! A test binary installs it in its `mod tests`:
//!
//! ```ignore
//! #[global_allocator]
//! pub(crate) static ALLOC: voidport_test_alloc::TestAlloc =
//!     voidport_test_alloc::TestAlloc::new();
//! ```
//!
//! One [`Refusal`] is in place at a time, and it refuses only on the threads
//! enlisted in it, so the tests that run beside it allocate as before. A test
//! whose code under test allocates on threads it cannot enlist runs alone in a
//! child process of the test binary and refuses on every thread, where it
//! names only allocations of at least [`LARGE`] bytes.
//!
//! The allocator decides by reading atomics and thread locals without a
//! destructor, and counts a refusal in an atomic. It takes no lock, wakes no
//! task and allocates nothing of its own, so a test waits for what a refusal
//! does through the code under test, such as an allocation that parks.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fmt;
use std::hint::black_box;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Condvar, Mutex, PoisonError};

/// The most kinds of allocation one refusal refuses at once.
const KINDS: usize = 4;

/// The least size of every allocation a refusal on every thread refuses.
/// The runtime and the test harness allocate small blocks on their threads
/// where they cannot handle a refusal, so a refusal on every thread names
/// only large allocations that the code under test alone makes.
pub const LARGE: usize = 16 * 1024;

/// Hash tables put their control bytes in groups of this many bytes: 16 with
/// SSE2 or LSX, 8 with NEON, and one word in the generic group, as the
/// `control/group` module of hashbrown picks them (checked 2026-12-05).
const GROUP_WIDTH: usize = if cfg!(any(
    all(
        target_feature = "sse2",
        any(target_arch = "x86", target_arch = "x86_64")
    ),
    all(target_feature = "lsx", target_arch = "loongarch64")
)) {
    16
} else {
    size_of::<usize>()
};

/// Allocations that a [`Refusal`] refuses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Allocations {
    Every,
    Exactly(Layout),
    /// Every array of elements of this layout: as aligned as one, and a whole
    /// number of them long, as a `Vec` of them asks for.
    ArraysOf(Layout),
    /// Every hash table of entries of this layout, as a `HashMap` or a
    /// `HashSet` of them asks for.
    TablesOf(Layout),
    /// Every buffer of bytes longer than this many bytes.
    BytesOver(usize),
}

impl Allocations {
    /// The bytes of a buffer of `len` bytes, `None` past the address space.
    #[must_use]
    pub fn bytes(len: usize) -> Option<Self> {
        Layout::array::<u8>(len).ok().map(Self::Exactly)
    }

    #[must_use]
    pub const fn arrays_of<T>() -> Self {
        Self::ArraysOf(Layout::new::<T>())
    }

    /// The tables of a `HashMap<K, V>` take `T = (K, V)`, of a `HashSet<T>`
    /// take `T`.
    #[must_use]
    pub const fn tables_of<T>() -> Self {
        Self::TablesOf(Layout::new::<T>())
    }

    fn includes(self, asked: Layout) -> bool {
        match self {
            Self::Every => true,
            Self::Exactly(layout) => layout == asked,
            Self::ArraysOf(element) => is_array_of(element, asked),
            Self::TablesOf(entry) => is_table_of(entry, asked),
            Self::BytesOver(len) => asked.align() == 1 && asked.size() > len,
        }
    }

    /// Whether every allocation it names takes at least [`LARGE`] bytes.
    fn are_large(self) -> bool {
        match self {
            Self::Exactly(layout) => layout.size() >= LARGE,
            Self::BytesOver(len) => len >= LARGE,
            Self::Every | Self::ArraysOf(_) | Self::TablesOf(_) => false,
        }
    }
}

/// A table that a `HashMap` or `HashSet` grows into, and the entries the map
/// holds before: a map that holds that many grows into the table for one
/// entry more.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TableGrowth {
    pub table: Allocations,
    pub entries_before: usize,
}

impl TableGrowth {
    /// The growth into the smallest table of entries `T` that takes at least
    /// `bytes`. `None` past the address space.
    #[must_use]
    pub fn first_reaching<T>(bytes: usize) -> Option<Self> {
        let entry = Layout::new::<T>();
        let (buckets, size) = (3..usize::BITS)
            .map(|shift| 1usize << shift)
            .map_while(|buckets| Some((buckets, table_size(entry, buckets)?)))
            .find(|&(_, size)| size >= bytes)?;
        let table = Layout::from_size_align(size, table_align(entry)).ok()?;
        Some(Self {
            table: Allocations::Exactly(table),
            entries_before: capacity_of(buckets / 2),
        })
    }
}

fn is_array_of(element: Layout, asked: Layout) -> bool {
    asked.align() == element.align()
        && asked.size() > 0
        && asked
            .size()
            .checked_rem(element.size())
            .is_some_and(|rest| rest == 0)
}

/// A table of `buckets` entries is the entries, padded to the alignment of
/// the control bytes, then one control byte per bucket and one group more.
fn is_table_of(entry: Layout, asked: Layout) -> bool {
    asked.align() == table_align(entry)
        && (0..usize::BITS)
            .map_while(|shift| table_size(entry, 1usize << shift))
            .take_while(|&size| size <= asked.size())
            .any(|size| size == asked.size())
}

fn table_align(entry: Layout) -> usize {
    entry.align().max(GROUP_WIDTH)
}

/// The bytes of a table of `buckets` entries, `None` past the address space.
fn table_size(entry: Layout, buckets: usize) -> Option<usize> {
    let entries = entry.size().checked_mul(buckets)?;
    let control = entries.checked_next_multiple_of(table_align(entry))?;
    control.checked_add(buckets)?.checked_add(GROUP_WIDTH)
}

/// The entries a table of `buckets` buckets holds before it grows: all but
/// one below 8 buckets, and 7 of every 8 from there, as
/// `bucket_mask_to_capacity` of hashbrown computes it (checked 2026-12-05).
fn capacity_of(buckets: usize) -> usize {
    if buckets < 8 {
        buckets - 1
    } else {
        buckets / 8 * 7
    }
}

/// One kind of allocation refused, kept in atomics so that the allocator
/// reads it without allocating.
struct Kind {
    /// [`KIND_EVERY`], [`KIND_EXACTLY`], [`KIND_ARRAYS`], [`KIND_TABLES`] or
    /// [`KIND_BYTES_OVER`].
    tag: AtomicU8,
    size: AtomicUsize,
    align: AtomicUsize,
}

const KIND_EVERY: u8 = 0;
const KIND_EXACTLY: u8 = 1;
const KIND_ARRAYS: u8 = 2;
const KIND_TABLES: u8 = 3;
const KIND_BYTES_OVER: u8 = 4;

impl Kind {
    const fn new() -> Self {
        Self {
            tag: AtomicU8::new(KIND_EVERY),
            size: AtomicUsize::new(0),
            align: AtomicUsize::new(1),
        }
    }

    /// Called only inside [`TestAlloc::change`].
    fn store(&self, allocations: Allocations) {
        let (tag, size, align) = match allocations {
            Allocations::Every => (KIND_EVERY, 0, 1),
            Allocations::Exactly(layout) => (KIND_EXACTLY, layout.size(), layout.align()),
            Allocations::ArraysOf(element) => (KIND_ARRAYS, element.size(), element.align()),
            Allocations::TablesOf(entry) => (KIND_TABLES, entry.size(), entry.align()),
            Allocations::BytesOver(len) => (KIND_BYTES_OVER, len, 1),
        };
        self.tag.store(tag, Ordering::Relaxed);
        self.size.store(size, Ordering::Relaxed);
        self.align.store(align, Ordering::Relaxed);
    }

    fn load(&self) -> Option<Allocations> {
        let size = self.size.load(Ordering::Relaxed);
        let layout = || Layout::from_size_align(size, self.align.load(Ordering::Relaxed)).ok();
        match self.tag.load(Ordering::Relaxed) {
            KIND_EVERY => Some(Allocations::Every),
            KIND_EXACTLY => layout().map(Allocations::Exactly),
            KIND_ARRAYS => layout().map(Allocations::ArraysOf),
            KIND_TABLES => layout().map(Allocations::TablesOf),
            KIND_BYTES_OVER => Some(Allocations::BytesOver(size)),
            _ => None,
        }
    }
}

/// What the allocator does besides allocating.
const IDLE: u8 = 0;
const REFUSING: u8 = 1;
const RECORDING: u8 = 2;

thread_local! {
    /// The [`Scope`] the thread is enlisted in, 0 for none. Without a
    /// destructor, so the allocator reads it at any point of the life of a
    /// thread.
    static SCOPE: Cell<u64> = const { Cell::new(0) };

    /// Whether the thread runs the allocations of [`Refusal::layout_of`].
    /// Without a destructor, as [`SCOPE`].
    static RECORDS: Cell<bool> = const { Cell::new(false) };
}

/// A count of one generation of the refusal in place, packed with that
/// generation into one atomic: a thread that decided under an earlier
/// generation finds another one in it and leaves the count alone.
struct GenerationCount(AtomicU64);

impl GenerationCount {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Called only inside [`TestAlloc::change`], with the generation in place
    /// once the change ends.
    fn reset(&self, generation: u32, count: u32) {
        self.0
            .store(pack_count(generation, count), Ordering::Relaxed);
    }

    /// Moves the count as it is to `generation`, in one exchange with the
    /// steps: a step of the generation before that lands first is kept in
    /// the count moved, and one that comes after finds another generation and
    /// leaves the count alone. Called only inside [`TestAlloc::change`], as
    /// [`Self::reset`].
    fn retag(&self, generation: u32) {
        let mut packed = self.0.load(Ordering::Acquire);
        while let Err(current) = self.0.compare_exchange_weak(
            packed,
            pack_count(generation, unpack_count(packed).1),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            packed = current;
        }
    }

    /// Steps the count of `generation` by `step`. False when the count is of
    /// another generation, or `step` gives none.
    fn step(&self, generation: u32, step: fn(u32) -> Option<u32>) -> bool {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |packed| {
                let (counted, count) = unpack_count(packed);
                if counted != generation {
                    return None;
                }
                step(count).map(|stepped| pack_count(generation, stepped))
            })
            .is_ok()
    }

    fn count(&self) -> u32 {
        unpack_count(self.0.load(Ordering::Acquire)).1
    }
}

fn pack_count(generation: u32, count: u32) -> u64 {
    let [g0, g1, g2, g3] = generation.to_be_bytes();
    let [c0, c1, c2, c3] = count.to_be_bytes();
    u64::from_be_bytes([g0, g1, g2, g3, c0, c1, c2, c3])
}

/// The generation and the count of a packed count.
fn unpack_count(packed: u64) -> (u32, u32) {
    let [g0, g1, g2, g3, c0, c1, c2, c3] = packed.to_be_bytes();
    (
        u32::from_be_bytes([g0, g1, g2, g3]),
        u32::from_be_bytes([c0, c1, c2, c3]),
    )
}

/// The refusals left to a refusal that refuses until its count of refusals
/// is full.
const UNLIMITED: u32 = u32::MAX;

/// The allocator of the system, and the refusal in place.
pub struct TestAlloc {
    /// [`IDLE`], [`REFUSING`] or [`RECORDING`]. While idle, an allocation
    /// reads only this and `generation`.
    mode: AtomicU8,
    /// Odd while the refusal in place changes what it refuses, and two more
    /// after each change: a decision that read a change half made sees the
    /// generation move and lets its allocation through.
    generation: AtomicU32,
    /// The scope of the refusal in place, 0 for none.
    scope: AtomicU64,
    scopes: AtomicU64,
    every_thread: AtomicBool,
    kinds: [Kind; KINDS],
    kind_count: AtomicUsize,
    let_through: GenerationCount,
    /// The refusals left before the refusal lets everything through.
    left: GenerationCount,
    refused: GenerationCount,
    /// The first allocation of a recording, 0 in `recorded_align` for none.
    recorded_size: AtomicUsize,
    recorded_align: AtomicUsize,
    /// Whether a refusal is in place: the next one waits until it ends.
    taken: Mutex<bool>,
    freed: Condvar,
}

impl Default for TestAlloc {
    fn default() -> Self {
        Self::new()
    }
}

impl TestAlloc {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mode: AtomicU8::new(IDLE),
            generation: AtomicU32::new(0),
            scope: AtomicU64::new(0),
            scopes: AtomicU64::new(0),
            every_thread: AtomicBool::new(false),
            kinds: [const { Kind::new() }; KINDS],
            kind_count: AtomicUsize::new(0),
            let_through: GenerationCount::new(),
            left: GenerationCount::new(),
            refused: GenerationCount::new(),
            recorded_size: AtomicUsize::new(0),
            recorded_align: AtomicUsize::new(0),
            taken: Mutex::new(false),
            freed: Condvar::new(),
        }
    }

    /// A refusal that refuses nothing until [`Refusal::refuse`], with the
    /// calling thread enlisted. Waits until the refusal in place ends.
    ///
    /// # Panics
    ///
    /// When this allocator is not the global allocator of the process.
    #[must_use]
    pub fn refusal(&'static self) -> Refusal {
        let taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        let mut taken = self
            .freed
            .wait_while(taken, |taken| *taken)
            .unwrap_or_else(PoisonError::into_inner);
        *taken = true;
        drop(taken);
        let scope = Scope(self.scopes.fetch_add(1, Ordering::AcqRel) + 1);
        self.scope.store(scope.0, Ordering::Release);
        scope.enlist_current_thread();
        let refusal = Refusal { alloc: self, scope };
        let boxed = refusal.layout_of(|| Box::new(0u8));
        assert!(
            boxed.is_some_and(|layout| layout == Layout::new::<u8>()),
            "the test allocator is the global allocator of the test binary"
        );
        refusal
    }

    /// Changes what the refusal in place refuses through `write`, which
    /// stores into the atomics the allocator reads with relaxed loads, and is
    /// given the generation in place once the change ends for the counts it
    /// resets. Only the holder of the refusal calls it, so changes never
    /// overlap.
    fn change(&self, write: impl FnOnce(u32)) {
        let generation = self.generation.load(Ordering::Relaxed);
        self.generation
            .store(generation.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        let changed = generation.wrapping_add(2);
        write(changed);
        self.generation.store(changed, Ordering::Release);
    }

    fn is_enlisted(&self) -> bool {
        SCOPE.with(Cell::get) == self.scope.load(Ordering::Acquire)
    }

    /// Whether the allocation of `asked` on the calling thread is refused.
    fn refuses(&self, asked: Layout) -> bool {
        let generation = self.generation.load(Ordering::Acquire);
        match self.mode.load(Ordering::Acquire) {
            REFUSING if generation.is_multiple_of(2) => {
                let included = self.includes(asked);
                fence(Ordering::Acquire);
                included
                    && self.generation.load(Ordering::Relaxed) == generation
                    && self.counts_refusal(generation)
            }
            RECORDING => {
                if RECORDS.with(Cell::get) {
                    self.record(asked);
                }
                false
            }
            _ => false,
        }
    }

    fn includes(&self, asked: Layout) -> bool {
        (self.is_enlisted() || self.every_thread.load(Ordering::Relaxed))
            && self.kinds[..self.kind_count.load(Ordering::Relaxed).min(KINDS)]
                .iter()
                .filter_map(Kind::load)
                .any(|kind| kind.includes(asked))
    }

    /// Lets the allocation through while some are still to be let through,
    /// and otherwise counts it as refused while refusals are left. Every
    /// count steps only while it is of `generation`, the one the decision
    /// read: a count of a later refusal lets the allocation through.
    fn counts_refusal(&self, generation: u32) -> bool {
        !self
            .let_through
            .step(generation, |passed| passed.checked_sub(1))
            && self.left.step(generation, |left| left.checked_sub(1))
            && self
                .refused
                .step(generation, |refused| refused.checked_add(1))
    }

    fn record(&self, asked: Layout) {
        if self
            .recorded_align
            .compare_exchange(0, asked.align(), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.recorded_size.store(asked.size(), Ordering::Release);
        }
    }
}

// SAFETY: a global allocator is installed only through this trait, and
// refusing a genuine allocation needs one. Every method hands its arguments
// on to `System` unchanged, so `System` keeps the contract of `GlobalAlloc`
// for them. A refused allocation or growth returns null instead, which the
// contract allows: it allocates nothing, and a refused growth leaves the block
// it was asked to grow as it was. A shrink is never refused. Deciding a
// refusal reads atomics and a const thread local without a destructor, and
// counting one updates an atomic: it takes no lock, calls no code of the test
// or of a runtime, allocates nothing and cannot panic.
unsafe impl GlobalAlloc for TestAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if self.refuses(layout) {
            return ptr::null_mut();
        }
        // SAFETY: the caller keeps the contract of `alloc` for `layout`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if self.refuses(layout) {
            return ptr::null_mut();
        }
        // SAFETY: the caller keeps the contract of `alloc_zeroed` for `layout`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: the caller keeps the contract of `dealloc`: `block` came
        // from `System` through this allocator with `layout`.
        unsafe { System.dealloc(block, layout) }
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let grows = new_size > layout.size();
        if grows
            && Layout::from_size_align(new_size, layout.align())
                .is_ok_and(|grown| self.refuses(grown))
        {
            return ptr::null_mut();
        }
        // SAFETY: the caller keeps the contract of `realloc`: `block` came
        // from `System` through this allocator with `layout`, and `new_size`
        // is not zero and fits the alignment of `layout`.
        unsafe { System.realloc(block, layout, new_size) }
    }
}

/// The threads a [`Refusal`] refuses on. It can be copied into the threads
/// a test starts, also through the start hook of a runtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope(u64);

impl Scope {
    pub fn enlist_current_thread(self) {
        SCOPE.with(|scope| scope.set(self.0));
    }

    /// Takes the calling thread out of the scope it is enlisted in, for a
    /// test whose refused allocations are all made on threads it started.
    pub fn leave_current_thread() {
        SCOPE.with(|scope| scope.set(0));
    }
}

/// Refuses the allocations it is told on the threads of its [`Scope`], until
/// it is lifted or dropped. Every allocation it does not refuse goes to the
/// allocator of the system.
///
/// A test lifts it before every assertion: the message of a failed one
/// allocates, and a refusal of that allocation aborts the test binary.
pub struct Refusal {
    alloc: &'static TestAlloc,
    scope: Scope,
}

impl fmt::Debug for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Refusal")
            .field("scope", &self.scope)
            .field("refused", &self.refused())
            .finish_non_exhaustive()
    }
}

impl Refusal {
    #[must_use]
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// Refuses every allocation of `refused` from now on, and counts the
    /// refusals from zero.
    ///
    /// # Panics
    ///
    /// When `refused` names more kinds than a refusal holds, or, on every
    /// thread, an allocation of fewer than [`LARGE`] bytes.
    pub fn refuse(&self, refused: &[Allocations]) {
        self.arm(0, UNLIMITED, refused);
    }

    /// As [`Self::refuse`], but lets the first `passed` allocations of
    /// `refused` through.
    ///
    /// # Panics
    ///
    /// As [`Self::refuse`].
    pub fn refuse_after(&self, passed: u32, refused: &[Allocations]) {
        self.arm(passed, UNLIMITED, refused);
    }

    /// As [`Self::refuse`], but lets every allocation through once `times`
    /// were refused.
    ///
    /// # Panics
    ///
    /// As [`Self::refuse`].
    pub fn refuse_times(&self, times: u32, refused: &[Allocations]) {
        self.arm(0, times, refused);
    }

    fn arm(&self, passed: u32, times: u32, refused: &[Allocations]) {
        let alloc = self.alloc;
        alloc.mode.store(IDLE, Ordering::Release);
        assert!(refused.len() <= KINDS, "a refusal holds {KINDS} kinds");
        assert!(
            !alloc.every_thread.load(Ordering::Acquire)
                || refused.iter().all(|allocations| allocations.are_large()),
            "a refusal on every thread refuses only allocations of {LARGE} bytes or more"
        );
        alloc.change(|changed| {
            for (kind, allocations) in alloc.kinds.iter().zip(refused) {
                kind.store(*allocations);
            }
            alloc.kind_count.store(refused.len(), Ordering::Relaxed);
            alloc.let_through.reset(changed, passed);
            alloc.left.reset(changed, times);
            alloc.refused.reset(changed, 0);
        });
        alloc.mode.store(REFUSING, Ordering::Release);
    }

    /// Refuses on every thread of the process, not only on the enlisted
    /// ones, for allocations of threads that a test cannot enlist. Every
    /// thread includes those of the runtime and of the test harness, so the
    /// allocations refused are ones of at least [`LARGE`] bytes that only the
    /// code under test makes.
    ///
    /// # Panics
    ///
    /// When it is called after [`Self::refuse`]. The refusal is lifted
    /// before, so the message of the panic allocates.
    pub fn refuse_on_every_thread(&self) {
        let alloc = self.alloc;
        let before = alloc.mode.swap(IDLE, Ordering::AcqRel);
        assert_ne!(
            before, REFUSING,
            "a refusal turns to every thread before it refuses"
        );
        alloc.change(|_| alloc.every_thread.store(true, Ordering::Relaxed));
    }

    /// Refuses nothing until the next [`Self::refuse`], on any thread once it
    /// returns, and keeps the count of the refusals before it. A decision
    /// already under way counts against the generation it read, which the
    /// change moves every count away from.
    pub fn lift(&self) {
        let alloc = self.alloc;
        alloc.mode.store(IDLE, Ordering::Release);
        alloc.change(|changed| {
            alloc.let_through.reset(changed, 0);
            alloc.left.reset(changed, 0);
            alloc.refused.retag(changed);
        });
    }

    /// The allocations refused since the last [`Self::refuse`].
    #[must_use]
    pub fn refused(&self) -> u32 {
        self.alloc.refused.count()
    }

    /// The layout of the first allocation that `allocate` makes on the
    /// calling thread, which refuses nothing meanwhile: `None` when it makes
    /// none. The allocations of other threads meanwhile are not recorded.
    /// The result of `allocate` is kept until the layout is read, so the
    /// compiler cannot leave its allocation out.
    #[must_use]
    pub fn layout_of<R>(&self, allocate: impl FnOnce() -> R) -> Option<Layout> {
        let recording = Recording::start(self.alloc);
        let made = black_box(allocate());
        let recorded = recording.first();
        drop(made);
        drop(recording);
        recorded
    }

    /// The allocation an empty `Vec<T>` makes for its first element, sized
    /// as `Vec` sizes its growth. `None` for elements of no size.
    #[must_use]
    pub fn first_growth_of_vec<T>(&self) -> Option<Allocations> {
        self.layout_of(|| {
            let mut vec = Vec::<T>::new();
            vec.try_reserve(1).map(|()| vec)
        })
        .map(Allocations::Exactly)
    }
}

/// A recording of the first allocation of the calling thread, which refuses
/// nothing while it lasts. Its end puts back what the allocator did before,
/// also when the recorded code panics, so the thread records nothing after.
struct Recording {
    alloc: &'static TestAlloc,
    before: u8,
}

impl Recording {
    fn start(alloc: &'static TestAlloc) -> Self {
        let before = alloc.mode.swap(IDLE, Ordering::AcqRel);
        alloc.recorded_align.store(0, Ordering::Release);
        RECORDS.with(|records| records.set(true));
        alloc.mode.store(RECORDING, Ordering::Release);
        Self { alloc, before }
    }

    /// The layout of the first allocation recorded, `None` for none.
    fn first(&self) -> Option<Layout> {
        Layout::from_size_align(
            self.alloc.recorded_size.load(Ordering::Acquire),
            self.alloc.recorded_align.load(Ordering::Acquire),
        )
        .ok()
    }
}

impl Drop for Recording {
    fn drop(&mut self) {
        RECORDS.with(|records| records.set(false));
        self.alloc.mode.store(self.before, Ordering::Release);
    }
}

impl Drop for Refusal {
    fn drop(&mut self) {
        self.lift();
        let alloc = self.alloc;
        alloc.change(|_| alloc.every_thread.store(false, Ordering::Relaxed));
        alloc.scope.store(0, Ordering::Release);
        *alloc.taken.lock().unwrap_or_else(PoisonError::into_inner) = false;
        alloc.freed.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_array_is_a_whole_number_of_its_elements_as_aligned_as_one() {
        let element = Layout::new::<u64>();
        assert!(is_array_of(element, Layout::array::<u64>(4).expect("fits")));
        assert!(!is_array_of(
            element,
            Layout::array::<u32>(4).expect("fits")
        ));
        assert!(!is_array_of(
            element,
            Layout::array::<u8>(16).expect("fits")
        ));
        assert!(!is_array_of(Layout::new::<()>(), Layout::new::<u8>()));
    }

    #[test]
    fn a_table_is_its_entries_its_control_bytes_and_one_group() {
        let entry = Layout::new::<(u64, u64)>();
        let size = 4 * 16 + 4 + GROUP_WIDTH;
        let four = Layout::from_size_align(size, GROUP_WIDTH.max(8)).expect("fits");
        assert!(is_table_of(entry, four));
        let unaligned = Layout::from_size_align(size, 4).expect("fits");
        assert!(!is_table_of(entry, unaligned));
        assert!(!is_table_of(
            entry,
            Layout::array::<(u64, u64)>(4).expect("fits")
        ));
    }

    #[test]
    fn a_map_grows_into_the_first_table_reaching_a_size_once_its_half_is_full() {
        let entry = Layout::new::<(u64, u64)>();
        let sixteen =
            Layout::from_size_align(16 * 16 + 16 + GROUP_WIDTH, GROUP_WIDTH.max(8)).expect("fits");
        assert_eq!(
            TableGrowth::first_reaching::<(u64, u64)>(8 * 16 + 8 + GROUP_WIDTH + 1),
            Some(TableGrowth {
                table: Allocations::Exactly(sixteen),
                entries_before: 7,
            })
        );
        assert!(is_table_of(entry, sixteen));
    }

    #[test]
    fn a_table_of_eight_or_more_buckets_holds_seven_eighths_and_a_smaller_one_all_but_one() {
        assert_eq!(capacity_of(4), 3);
        assert_eq!(capacity_of(8), 7);
        assert_eq!(capacity_of(256), 224);
    }

    #[test]
    fn a_count_steps_only_for_the_generation_it_was_reset_for() {
        let left = GenerationCount::new();
        left.reset(u32::MAX, 1);
        assert!(
            !left.step(2, |count| count.checked_sub(1)),
            "a decision of another generation leaves the count alone"
        );
        assert_eq!(left.count(), 1);
        assert!(left.step(u32::MAX, |count| count.checked_sub(1)));
        assert_eq!(left.count(), 0);
        assert!(
            !left.step(u32::MAX, |count| count.checked_sub(1)),
            "nothing is left"
        );
        assert_eq!(unpack_count(pack_count(u32::MAX, 7)), (u32::MAX, 7));
    }

    #[test]
    fn a_retag_keeps_the_count_and_ends_the_steps_of_the_generation_before() {
        let refused = GenerationCount::new();
        refused.reset(2, 0);
        assert!(refused.step(2, |count| count.checked_add(1)));
        refused.retag(4);
        assert_eq!(refused.count(), 1, "the step before the retag is kept");
        assert!(
            !refused.step(2, |count| count.checked_add(1)),
            "a decision of the generation before leaves the count alone"
        );
        assert_eq!(refused.count(), 1);
        assert!(refused.step(4, |count| count.checked_add(1)));
        assert_eq!(refused.count(), 2);
    }

    #[test]
    fn a_dropped_refusal_ends_the_steps_of_the_generation_it_refused_under() {
        static ALLOC: TestAlloc = TestAlloc::new();
        let refusal = Refusal {
            alloc: &ALLOC,
            scope: Scope(1),
        };
        refusal.refuse(&[Allocations::Every]);
        let armed = ALLOC.generation.load(Ordering::Acquire);
        assert!(ALLOC.refused.step(armed, |count| count.checked_add(1)));
        drop(refusal);
        assert!(
            !ALLOC.left.step(armed, |left| left.checked_sub(1)),
            "a decision of the dropped refusal takes no refusal left"
        );
        assert!(
            !ALLOC.refused.step(armed, |count| count.checked_add(1)),
            "a decision of the dropped refusal counts no refusal"
        );
        assert_eq!(ALLOC.refused.count(), 1, "the drop keeps the count");
    }

    #[test]
    fn only_allocations_of_a_large_size_count_as_large() {
        assert!(Allocations::BytesOver(LARGE).are_large());
        assert!(!Allocations::BytesOver(LARGE - 1).are_large());
        assert!(Allocations::bytes(LARGE).expect("fits").are_large());
        assert!(!Allocations::tables_of::<(u64, u64)>().are_large());
        assert!(!Allocations::arrays_of::<u64>().are_large());
        assert!(!Allocations::Every.are_large());
    }
}
