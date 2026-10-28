//! Memory given back outside this process raises a wake only through a change
//! of a watched `memory.events` ([`cgroup`]). Any other memory freed outside
//! raises none, and a parked request then waits until [`Memory::wake`] is
//! called.

#![forbid(unsafe_code)]

pub mod cgroup;

use std::collections::{HashMap, TryReserveError, VecDeque};
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::hash::{BuildHasher, Hash};
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use tokio::sync::Notify;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the host refused the memory")
    }
}

impl std::error::Error for Refused {}

/// The error of an attempt that can fail for another cause than a refusal.
pub trait Failure {
    /// Every cause but a refusal.
    type Cause;

    /// # Errors
    ///
    /// [`Refused`] when the failure is a refusal.
    fn cause(self) -> Result<Self::Cause, Refused>;
}

impl Failure for Refused {
    type Cause = Infallible;

    fn cause(self) -> Result<Infallible, Refused> {
        Err(self)
    }
}

trait Host: Send + Sync {
    /// Asked before the allocator of the process is asked for `len` bytes.
    fn refuses(&self, len: usize) -> bool;
}

/// Leaves every refusal to the allocator of the process.
#[derive(Clone, Copy, Debug, Default)]
struct HostMemory;

impl Host for HostMemory {
    fn refuses(&self, _len: usize) -> bool {
        false
    }
}

pub trait Room {
    /// The size the host is asked for per element.
    const ELEMENT: usize;

    fn spare(&self) -> usize;

    /// # Errors
    ///
    /// The error of the reservation of the collection itself.
    fn try_grow(&mut self, additional: usize) -> Result<(), TryReserveError>;
}

impl<T> Room for Vec<T> {
    const ELEMENT: usize = size_of::<T>();

    fn spare(&self) -> usize {
        self.capacity() - self.len()
    }

    fn try_grow(&mut self, additional: usize) -> Result<(), TryReserveError> {
        self.try_reserve(additional)
    }
}

impl<T> Room for VecDeque<T> {
    const ELEMENT: usize = size_of::<T>();

    fn spare(&self) -> usize {
        self.capacity() - self.len()
    }

    fn try_grow(&mut self, additional: usize) -> Result<(), TryReserveError> {
        self.try_reserve(additional)
    }
}

impl<K: Eq + Hash, V, S: BuildHasher> Room for HashMap<K, V, S> {
    const ELEMENT: usize = size_of::<(K, V)>();

    fn spare(&self) -> usize {
        self.capacity() - self.len()
    }

    fn try_grow(&mut self, additional: usize) -> Result<(), TryReserveError> {
        self.try_reserve(additional)
    }
}

/// Every allocation of an attempt goes through the host of its [`Memory`].
/// Only [`Memory::obtain`] and [`Memory::optional`] make one, so each refusal
/// it reports raises the pressure signal there.
#[derive(Debug)]
pub struct Attempt<'a> {
    memory: &'a Arc<Memory>,
}

impl Attempt<'_> {
    /// # Errors
    ///
    /// [`Refused`] when the host fails to allocate the memory, or `len` and
    /// the room for the alignment pass the address space.
    pub fn buffer(&self, len: usize, alignment: usize) -> Result<Buffer, Refused> {
        let alignment = alignment.max(1);
        let total = len.checked_add(alignment - 1).ok_or(Refused)?;
        let mut bytes = self.room(total)?;
        // Within the reservation just made, so this cannot allocate again.
        bytes.resize(total, 0);
        let start = bytes.as_ptr() as usize;
        let offset = start.next_multiple_of(alignment) - start;
        Ok(Buffer {
            bytes,
            offset,
            len,
            _release: Release(Arc::clone(self.memory)),
        })
    }

    /// An empty vector with room for `len` elements.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host fails to allocate the room, or its bytes
    /// pass the address space.
    pub fn reserved<T>(&self, len: usize) -> Result<Reserved<T>, Refused> {
        Ok(Reserved {
            vec: self.room(len)?,
            _release: Some(Release(Arc::clone(self.memory))),
        })
    }

    /// `parts` one after the other, in one allocation.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host fails to allocate the memory, or the parts
    /// together pass the address space.
    pub fn concatenated(&self, parts: &[&[u8]]) -> Result<Buffer, Refused> {
        let len = parts
            .iter()
            .try_fold(0usize, |len, part| len.checked_add(part.len()))
            .ok_or(Refused)?;
        let mut bytes = self.room(len)?;
        for part in parts {
            // Within the reservation just made, so this cannot allocate again.
            bytes.extend_from_slice(part);
        }
        Ok(Buffer {
            bytes,
            offset: 0,
            len,
            _release: Release(Arc::clone(self.memory)),
        })
    }

    /// # Errors
    ///
    /// [`Refused`] when the host fails to allocate the memory.
    pub fn copied(&self, bytes: &[u8]) -> Result<Buffer, Refused> {
        self.concatenated(&[bytes])
    }

    /// The host is asked only when `room` has fewer than `additional` spare.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host fails to allocate the growth, or its bytes
    /// pass the address space.
    pub fn reserve<R: Room>(&self, room: &mut R, additional: usize) -> Result<(), Refused> {
        if room.spare() >= additional {
            return Ok(());
        }
        self.admit(additional.checked_mul(R::ELEMENT).ok_or(Refused)?)?;
        room.try_grow(additional).map_err(|_| Refused)
    }

    /// An empty vector with room for `len` elements.
    fn room<T>(&self, len: usize) -> Result<Vec<T>, Refused> {
        self.admit(len.checked_mul(size_of::<T>()).ok_or(Refused)?)?;
        let mut vec = Vec::new();
        vec.try_reserve_exact(len).map_err(|_| Refused)?;
        Ok(vec)
    }

    fn admit(&self, len: usize) -> Result<(), Refused> {
        if self.memory.host.refuses(len) {
            Err(Refused)
        } else {
            Ok(())
        }
    }
}

#[cfg(feature = "test-host")]
struct Refusing<F>(F);

#[cfg(feature = "test-host")]
impl<F: Fn(usize) -> bool + Send + Sync> Host for Refusing<F> {
    fn refuses(&self, len: usize) -> bool {
        (self.0)(len)
    }
}

pub struct Memory {
    host: Box<dyn Host>,
    released: Notify,
    pressed: Notify,
    parked: AtomicUsize,
}

impl fmt::Debug for Memory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Memory")
            .field("parked", &self.parked())
            .finish_non_exhaustive()
    }
}

impl Memory {
    #[must_use]
    fn new(host: Box<dyn Host>) -> Arc<Self> {
        Arc::new(Self {
            host,
            released: Notify::new(),
            pressed: Notify::new(),
            parked: AtomicUsize::new(0),
        })
    }

    #[must_use]
    pub fn host() -> Arc<Self> {
        Self::new(Box::new(HostMemory))
    }

    /// The memory of the host, except that every allocation of a length for
    /// which `refuses` returns `true` fails. The length is the one asked of
    /// the host, so a buffer aligned beyond one byte asks for its slack too,
    /// and a reservation asks for its elements in bytes.
    #[cfg(feature = "test-host")]
    #[must_use]
    pub fn refusing(refuses: impl Fn(usize) -> bool + Send + Sync + 'static) -> Arc<Self> {
        Self::new(Box::new(Refusing(refuses)))
    }

    pub async fn buffer(self: &Arc<Self>, len: usize, alignment: usize) -> Buffer {
        self.obtain(|attempt| attempt.buffer(len, alignment)).await
    }

    pub async fn reserved<T>(self: &Arc<Self>, len: usize) -> Reserved<T> {
        self.obtain(|attempt| attempt.reserved(len)).await
    }

    pub async fn copied(self: &Arc<Self>, bytes: &[u8]) -> Buffer {
        self.obtain(|attempt| attempt.copied(bytes)).await
    }

    pub async fn concatenated(self: &Arc<Self>, parts: &[&[u8]]) -> Buffer {
        self.obtain(|attempt| attempt.concatenated(parts)).await
    }

    /// `len` bytes that start with `prefix`.
    ///
    /// # Panics
    ///
    /// When `prefix` is longer than `len`.
    pub async fn buffer_from(
        self: &Arc<Self>,
        prefix: &[u8],
        len: usize,
        alignment: usize,
    ) -> Buffer {
        let mut buffer = self.buffer(len, alignment).await;
        buffer[..prefix.len()].copy_from_slice(prefix);
        buffer
    }

    /// `attempt` is called again on every wake, so a refused attempt must hold
    /// no lock while the call is parked.
    pub async fn obtain<T>(
        self: &Arc<Self>,
        attempt: impl FnMut(&Attempt<'_>) -> Result<T, Refused>,
    ) -> T {
        let obtained = self.try_obtain(attempt).await;
        obtained.unwrap_or_else(|never| match never {})
    }

    /// [`Self::obtain`] for an attempt that can also fail for another cause,
    /// which ends the call.
    ///
    /// # Errors
    ///
    /// The cause of the first failure that is not a refusal.
    pub async fn try_obtain<T, F: Failure>(
        self: &Arc<Self>,
        mut attempt: impl FnMut(&Attempt<'_>) -> Result<T, F>,
    ) -> Result<T, F::Cause> {
        let host = Attempt { memory: self };
        // `Err` is a refusal, after which the call tries again.
        let mut ended = || match attempt(&host) {
            Ok(obtained) => Ok(Ok(obtained)),
            Err(failure) => failure.cause().map(Err),
        };
        if let Ok(ended) = ended() {
            return ended;
        }
        let _parked = Parked::new(&self.parked);
        self.press();
        loop {
            // Registered before the retry: a wake raised between a refusal
            // and the wait below is kept by this future and ends the wait.
            let released = self.released.notified();
            if let Ok(ended) = ended() {
                return ended;
            }
            released.await;
        }
    }

    /// [`Self::obtain`] for a thread that no runtime drives: a refusal parks
    /// the calling thread, and only that one.
    pub fn obtain_blocking<T>(
        self: &Arc<Self>,
        attempt: impl FnMut(&Attempt<'_>) -> Result<T, Refused>,
    ) -> T {
        let waker = Waker::from(Arc::new(Unpark(thread::current())));
        let mut context = Context::from_waker(&waker);
        let mut obtaining = std::pin::pin!(self.obtain(attempt));
        loop {
            if let Poll::Ready(obtained) = obtaining.as_mut().poll(&mut context) {
                return obtained;
            }
            // A wake before this park makes it return at once, and a spurious
            // return polls again.
            thread::park();
        }
    }

    #[must_use]
    pub fn spare(self: &Arc<Self>, len: usize, alignment: usize) -> Option<Buffer> {
        self.optional(|attempt| attempt.buffer(len, alignment))
    }

    pub fn optional<T>(
        self: &Arc<Self>,
        attempt: impl FnOnce(&Attempt<'_>) -> Result<T, Refused>,
    ) -> Option<T> {
        attempt(&Attempt { memory: self })
            .inspect_err(|Refused| self.press())
            .ok()
    }

    /// Only while an allocation is parked. A parked allocation is counted
    /// before it tries again, so a release that counts none came before that
    /// try, which then finds the memory.
    pub fn wake(&self) {
        if self.parked() > 0 {
            self.released.notify_waiters();
        }
    }

    pub fn press(&self) {
        self.pressed.notify_waiters();
    }

    /// Completes at the first [`Self::press`] after this call, also when that
    /// comes before the first poll.
    pub fn pressure(&self) -> impl Future<Output = ()> + '_ {
        self.pressed.notified()
    }

    #[must_use]
    pub fn parked(&self) -> usize {
        self.parked.load(Ordering::SeqCst)
    }
}

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

struct Parked<'a>(&'a AtomicUsize);

impl<'a> Parked<'a> {
    fn new(parked: &'a AtomicUsize) -> Self {
        let _earlier = parked.fetch_add(1, Ordering::SeqCst);
        Self(parked)
    }
}

impl Drop for Parked<'_> {
    fn drop(&mut self) {
        let _earlier = self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Wakes the parked allocations of its memory when dropped. Declared last in
/// its owner, so it drops after the memory of the owner is freed.
struct Release(Arc<Memory>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.wake();
    }
}

pub struct Buffer {
    bytes: Vec<u8>,
    offset: usize,
    len: usize,
    _release: Release,
}

impl Buffer {
    pub fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }
}

impl fmt::Debug for Buffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Buffer")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl Deref for Buffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[self.offset..self.offset + self.len]
    }
}

impl DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[self.offset..self.offset + self.len]
    }
}

pub struct Reserved<T> {
    vec: Vec<T>,
    /// `None` in the empty reservation, which holds no memory.
    _release: Option<Release>,
}

impl<T> Default for Reserved<T> {
    fn default() -> Self {
        Self {
            vec: Vec::new(),
            _release: None,
        }
    }
}

impl<T> fmt::Debug for Reserved<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reserved")
            .field("len", &self.vec.len())
            .finish_non_exhaustive()
    }
}

impl<T> Deref for Reserved<T> {
    type Target = Vec<T>;

    fn deref(&self) -> &Vec<T> {
        &self.vec
    }
}

impl<T> DerefMut for Reserved<T> {
    fn deref_mut(&mut self) -> &mut Vec<T> {
        &mut self.vec
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    struct Allowing(Arc<AtomicUsize>);

    impl Host for Allowing {
        fn refuses(&self, len: usize) -> bool {
            len > self.0.load(Ordering::SeqCst)
        }
    }

    fn memory(allowed: usize) -> (Arc<Memory>, Arc<AtomicUsize>) {
        let allowing = Arc::new(AtomicUsize::new(allowed));
        (
            Memory::new(Box::new(Allowing(Arc::clone(&allowing)))),
            allowing,
        )
    }

    pub(crate) async fn pending<F: std::future::Future>(future: std::pin::Pin<&mut F>) -> bool {
        let mut future = future;
        std::future::poll_fn(|cx| std::task::Poll::Ready(future.as_mut().poll(cx).is_pending()))
            .await
    }

    #[tokio::test]
    async fn a_buffer_from_a_prefix_starts_with_it() {
        let buffer = Memory::host().buffer_from(b"head", 6, 1).await;
        assert_eq!(&buffer[..], b"head\0\0");
    }

    #[tokio::test]
    async fn a_buffer_is_as_long_and_as_aligned_as_it_was_asked_for() {
        let memory = Memory::host();
        for alignment in [1, 2, 512, 4096] {
            let mut buffer = memory.buffer(1000, alignment).await;
            assert_eq!(buffer.len(), 1000);
            assert_eq!(buffer.as_ptr() as usize % alignment, 0);
            buffer[999] = 7;
            buffer.truncate(10);
            assert_eq!(buffer.len(), 10);
        }
    }

    #[test]
    fn a_reservation_asks_the_host_only_beyond_the_spare_room() {
        let (memory, _allowing) = memory(0);
        let mut room: Vec<u64> = Vec::with_capacity(4);
        assert!(
            memory
                .optional(|attempt| attempt.reserve(&mut room, 4))
                .is_some(),
            "the spare room is enough"
        );
        assert!(
            memory
                .optional(|attempt| attempt.reserve(&mut room, 5))
                .is_none(),
            "the host refuses the growth"
        );
    }

    #[tokio::test]
    async fn a_refused_request_parks_and_is_served_when_the_refusal_ends() {
        let (memory, allowing) = memory(0);
        let mut asked = std::pin::pin!(memory.buffer(64, 1));
        assert!(pending(asked.as_mut()).await, "the host refuses");
        assert_eq!(memory.parked(), 1);
        allowing.store(64, Ordering::SeqCst);
        memory.wake();
        assert_eq!(asked.await.len(), 64);
        assert_eq!(memory.parked(), 0);
    }

    #[tokio::test]
    async fn a_released_buffer_serves_the_small_asker_and_keeps_the_large_one_parked() {
        let (memory, allowing) = memory(8);
        let held = memory.spare(8, 1).expect("the host gives the first");
        allowing.store(0, Ordering::SeqCst);
        let mut large = std::pin::pin!(memory.buffer(1024, 1));
        let mut small = std::pin::pin!(memory.buffer(16, 1));
        assert!(pending(large.as_mut()).await);
        assert!(pending(small.as_mut()).await);
        assert_eq!(memory.parked(), 2);

        allowing.store(16, Ordering::SeqCst);
        drop(held);
        assert_eq!(small.await.len(), 16);
        assert!(pending(large.as_mut()).await, "the large one stays parked");
        assert_eq!(memory.parked(), 1);
    }

    #[derive(Default)]
    struct Releasing {
        refusals: AtomicUsize,
        refusing: AtomicBool,
        held: Mutex<Option<Buffer>>,
    }

    /// Releases a held buffer on its second refusal, between the refused retry
    /// of the asker and its wait.
    struct ReleasingOnRetry(Arc<Releasing>);

    impl Host for ReleasingOnRetry {
        fn refuses(&self, _len: usize) -> bool {
            let shared = &self.0;
            if !shared.refusing.load(Ordering::SeqCst) {
                return false;
            }
            if shared.refusals.fetch_add(1, Ordering::SeqCst) == 1 {
                shared.refusing.store(false, Ordering::SeqCst);
                let released = shared.held.lock().expect("the held buffer").take();
                drop(released);
            }
            true
        }
    }

    #[tokio::test]
    async fn a_release_between_a_refused_retry_and_the_wait_serves_the_asker() {
        let shared = Arc::new(Releasing::default());
        let memory = Memory::new(Box::new(ReleasingOnRetry(Arc::clone(&shared))));
        *shared.held.lock().expect("the held buffer") = Some(memory.spare(8, 1).expect("given"));
        shared.refusing.store(true, Ordering::SeqCst);

        let mut asked = std::pin::pin!(memory.buffer(64, 1));
        assert!(
            !pending(asked.as_mut()).await,
            "the wake raised before the wait is not missed"
        );
        assert_eq!(shared.refusals.load(Ordering::SeqCst), 2);
        assert!(shared.held.lock().expect("the held buffer").is_none());
        assert_eq!(memory.parked(), 0);
    }

    #[tokio::test]
    async fn a_refused_attempt_parks_and_is_tried_again_on_a_wake() {
        let memory = Memory::host();
        let giving = AtomicBool::new(false);
        let tries = AtomicUsize::new(0);
        let mut asked = std::pin::pin!(memory.obtain(|_| {
            let _earlier = tries.fetch_add(1, Ordering::SeqCst);
            if giving.load(Ordering::SeqCst) {
                Ok(7)
            } else {
                Err(Refused)
            }
        }));
        assert!(pending(asked.as_mut()).await, "the attempt is refused");
        assert_eq!(memory.parked(), 1);
        assert_eq!(tries.load(Ordering::SeqCst), 2, "tried, and tried again");
        giving.store(true, Ordering::SeqCst);
        memory.wake();
        assert_eq!(asked.await, 7);
        assert_eq!(memory.parked(), 0);
    }

    #[tokio::test]
    async fn a_refused_optional_allocation_raises_pressure_and_is_skipped() {
        let (memory, _allowing) = memory(0);
        let mut pressure = std::pin::pin!(memory.pressure());
        assert!(pending(pressure.as_mut()).await, "nothing was refused");
        assert!(memory.spare(64, 1).is_none());
        assert_eq!(memory.parked(), 0, "a skipped allocation does not park");
        assert!(
            !pending(pressure.as_mut()).await,
            "the refusal raised pressure"
        );
    }

    #[tokio::test]
    async fn a_refused_required_allocation_raises_pressure_once_and_remains_parked() {
        let (memory, _allowing) = memory(0);
        let mut pressure = std::pin::pin!(memory.pressure());
        let mut asked = std::pin::pin!(memory.buffer(64, 1));
        assert!(pending(asked.as_mut()).await, "the host refuses");
        assert!(!pending(pressure.as_mut()).await, "parking raised pressure");

        let mut again = std::pin::pin!(memory.pressure());
        assert!(pending(again.as_mut()).await);
        memory.wake();
        assert!(pending(asked.as_mut()).await, "the retry is refused");
        assert_eq!(memory.parked(), 1);
        assert!(
            pending(again.as_mut()).await,
            "a refused retry raises nothing"
        );
    }

    #[tokio::test]
    async fn a_press_before_the_first_poll_of_a_pressure_is_seen() {
        let memory = Memory::host();
        let mut pressure = std::pin::pin!(memory.pressure());
        memory.press();
        assert!(!pending(pressure.as_mut()).await);
    }

    #[test]
    fn a_reservation_has_its_room_or_is_refused() {
        let memory = Memory::host();
        let reserved = memory.optional(|attempt| attempt.reserved::<u64>(4));
        assert!(reserved.expect("room").capacity() >= 4);
        assert!(
            memory
                .optional(|attempt| attempt.reserved::<u64>(usize::MAX))
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_dropped_reservation_wakes_a_parked_allocation() {
        let (memory, allowing) = memory(64);
        let held = memory.reserved::<u64>(8).await;
        allowing.store(0, Ordering::SeqCst);
        let mut asked = std::pin::pin!(memory.buffer(64, 1));
        assert!(pending(asked.as_mut()).await, "the host refuses");
        allowing.store(64, Ordering::SeqCst);
        drop(held);
        assert_eq!(asked.await.len(), 64);
    }

    #[tokio::test]
    async fn a_dropped_request_is_no_longer_parked() {
        let (memory, _allowing) = memory(0);
        {
            let mut asked = std::pin::pin!(memory.buffer(64, 1));
            assert!(pending(asked.as_mut()).await);
            assert_eq!(memory.parked(), 1);
        }
        assert_eq!(memory.parked(), 0);
    }

    #[tokio::test]
    async fn a_refused_blocking_attempt_parks_its_thread_until_a_wake() {
        let memory = Memory::host();
        let giving = Arc::new(AtomicBool::new(false));
        let parked = memory.pressure();
        let asked = std::thread::spawn({
            let (memory, giving) = (Arc::clone(&memory), Arc::clone(&giving));
            move || {
                memory.obtain_blocking(|_| {
                    if giving.load(Ordering::SeqCst) {
                        Ok(7)
                    } else {
                        Err(Refused)
                    }
                })
            }
        });
        parked.await;
        assert_eq!(memory.parked(), 1, "the thread is parked");
        giving.store(true, Ordering::SeqCst);
        memory.wake();
        assert_eq!(asked.join().expect("the thread does not panic"), 7);
        assert_eq!(memory.parked(), 0);
    }

    #[test]
    fn a_concatenation_has_every_part_in_order() {
        let memory = Memory::host();
        let joined = memory.optional(|attempt| attempt.concatenated(&[b"ab", b"", b"c"]));
        assert_eq!(joined.as_deref(), Some(&b"abc"[..]));
        let copy = memory.optional(|attempt| attempt.copied(b"xyz"));
        assert_eq!(copy.as_deref(), Some(&b"xyz"[..]));
    }

    enum Failed {
        Refusal,
        Other,
    }

    impl Failure for Failed {
        type Cause = ();

        fn cause(self) -> Result<(), Refused> {
            match self {
                Self::Refusal => Err(Refused),
                Self::Other => Ok(()),
            }
        }
    }

    #[tokio::test]
    async fn a_refused_attempt_is_tried_again_and_another_failure_ends_it() {
        let memory = Memory::host();
        let mut attempts = 0;
        let ended = memory
            .try_obtain(|_| {
                attempts += 1;
                Err::<(), _>(if attempts == 1 {
                    Failed::Refusal
                } else {
                    Failed::Other
                })
            })
            .await;
        assert_eq!(ended, Err(()));
        assert_eq!(
            attempts, 2,
            "the refusal is tried again, the other cause is not"
        );
        assert_eq!(memory.parked(), 0);
    }
}
