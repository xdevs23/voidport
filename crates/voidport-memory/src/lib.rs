mod arena;
mod cgroup;
mod fallible_box;
mod places;
mod psi;
mod sources;

use std::collections::{HashMap, HashSet, VecDeque};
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

use arena::{Arena, Lent};
pub use arena::{Discardable, Draining};
pub use fallible_box::FallibleBox;
pub use places::{Places, Promise, Spare, Spent};
pub use sources::PressuredMemory;

fn report_outside_pressure(memory: &Memory) {
    memory.press();
    memory.wake();
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the host refused the memory")
    }
}

impl std::error::Error for Refused {}

pub trait Failure {
    type Cause;

    fn cause(self) -> Result<Self::Cause, Refused>;
}

impl Failure for Refused {
    type Cause = Infallible;

    fn cause(self) -> Result<Infallible, Refused> {
        Err(self)
    }
}

pub trait Room {
    fn spare(&self) -> usize;

    fn try_grow(&mut self, additional: usize) -> Result<(), Refused>;
}

impl<T> Room for Vec<T> {
    fn spare(&self) -> usize {
        self.capacity() - self.len()
    }

    fn try_grow(&mut self, additional: usize) -> Result<(), Refused> {
        self.try_reserve(additional).map_err(|_| Refused)
    }
}

impl<T> Room for VecDeque<T> {
    fn spare(&self) -> usize {
        self.capacity() - self.len()
    }

    fn try_grow(&mut self, additional: usize) -> Result<(), Refused> {
        self.try_reserve(additional).map_err(|_| Refused)
    }
}

impl<K: Eq + Hash, V, S: BuildHasher> Room for HashMap<K, V, S> {
    fn spare(&self) -> usize {
        self.capacity() - self.len()
    }

    fn try_grow(&mut self, additional: usize) -> Result<(), Refused> {
        self.try_reserve(additional).map_err(|_| Refused)
    }
}

impl<T: Eq + Hash, S: BuildHasher> Room for HashSet<T, S> {
    fn spare(&self) -> usize {
        self.capacity() - self.len()
    }

    fn try_grow(&mut self, additional: usize) -> Result<(), Refused> {
        self.try_reserve(additional).map_err(|_| Refused)
    }
}

#[derive(Debug)]
pub struct Attempt<'a> {
    memory: &'a Arc<Memory>,
}

impl Attempt<'_> {
    #[must_use]
    pub fn memory(&self) -> &Arc<Memory> {
        self.memory
    }

    pub fn buffer(&self, len: usize, alignment: usize) -> Result<Buffer, Refused> {
        let alignment = alignment.max(1);
        let total = len.checked_add(alignment - 1).ok_or(Refused)?;
        let mut bytes = vec_with_room::<u8>(total)?;
        bytes.resize(total, 0);
        let start = bytes.as_ptr() as usize;
        let offset = start.next_multiple_of(alignment) - start;
        Ok(Buffer {
            storage: Storage::Heap { bytes, alignment },
            offset,
            len,
            release: Some(Release(Arc::clone(self.memory))),
        })
    }

    pub fn reserved<T>(&self, len: usize) -> Result<Reserved<T>, Refused> {
        Ok(Reserved {
            vec: vec_with_room(len)?,
            _release: Some(Release(Arc::clone(self.memory))),
        })
    }

    pub fn concatenated(&self, parts: &[&[u8]]) -> Result<Buffer, Refused> {
        let len = parts
            .iter()
            .try_fold(0usize, |len, part| len.checked_add(part.len()))
            .ok_or(Refused)?;
        let mut bytes = vec_with_room::<u8>(len)?;
        for part in parts {
            bytes.extend_from_slice(part);
        }
        Ok(Buffer {
            storage: Storage::Heap {
                bytes,
                alignment: 1,
            },
            offset: 0,
            len,
            release: Some(Release(Arc::clone(self.memory))),
        })
    }

    pub fn copied(&self, bytes: &[u8]) -> Result<Buffer, Refused> {
        self.concatenated(&[bytes])
    }

    pub fn reserve<R: Room>(&self, room: &mut R, additional: usize) -> Result<(), Refused> {
        if room.spare() >= additional {
            return Ok(());
        }
        room.try_grow(additional)
    }
}

fn vec_with_room<T>(len: usize) -> Result<Vec<T>, Refused> {
    let mut vec = Vec::new();
    vec.try_reserve_exact(len).map_err(|_| Refused)?;
    Ok(vec)
}

pub struct Memory {
    released: Notify,
    pressed: Notify,
    parked: AtomicUsize,
    arena: Arena,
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
    pub fn host() -> Arc<Self> {
        Arc::new(Self {
            released: Notify::new(),
            pressed: Notify::new(),
            parked: AtomicUsize::new(0),
            arena: Arena::default(),
        })
    }

    pub async fn buffer(self: &Arc<Self>, len: usize, alignment: usize) -> Buffer {
        self.obtain(|attempt| attempt.buffer(len, alignment)).await
    }

    pub async fn reserved<T: 'static>(self: &Arc<Self>, len: usize) -> Reserved<T> {
        self.obtain(|attempt| attempt.reserved(len)).await
    }

    pub async fn copied(self: &Arc<Self>, bytes: &[u8]) -> Buffer {
        self.obtain(|attempt| attempt.copied(bytes)).await
    }

    pub async fn concatenated(self: &Arc<Self>, parts: &[&[u8]]) -> Buffer {
        self.obtain(|attempt| attempt.concatenated(parts)).await
    }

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

    pub async fn obtain<T>(
        self: &Arc<Self>,
        attempt: impl FnMut(&Attempt<'_>) -> Result<T, Refused>,
    ) -> T {
        let obtained = self.try_obtain(attempt).await;
        obtained.unwrap_or_else(|never| match never {})
    }

    pub async fn try_obtain<T, F: Failure>(
        self: &Arc<Self>,
        mut attempt: impl FnMut(&Attempt<'_>) -> Result<T, F>,
    ) -> Result<T, F::Cause> {
        let host = Attempt { memory: self };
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
            let released = self.released.notified();
            if let Ok(ended) = ended() {
                return ended;
            }
            released.await;
        }
    }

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
            thread::park();
        }
    }

    #[must_use]
    pub fn spare(self: &Arc<Self>, len: usize, alignment: usize) -> Option<Buffer> {
        self.optional(|attempt| attempt.buffer(len, alignment))
    }

    #[must_use]
    pub fn spare_without_pressure(
        self: &Arc<Self>,
        len: usize,
        alignment: usize,
    ) -> Option<Buffer> {
        Attempt { memory: self }.buffer(len, alignment).ok()
    }

    pub fn optional<T>(
        self: &Arc<Self>,
        attempt: impl FnOnce(&Attempt<'_>) -> Result<T, Refused>,
    ) -> Option<T> {
        attempt(&Attempt { memory: self })
            .inspect_err(|Refused| self.press())
            .ok()
    }

    pub fn wake(&self) {
        if self.parked() > 0 {
            self.released.notify_waiters();
        }
    }

    pub fn press(&self) {
        self.arena.press();
        self.pressed.notify_waiters();
    }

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

struct Release(Arc<Memory>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.wake();
    }
}

pub struct Buffer {
    storage: Storage,
    offset: usize,
    len: usize,
    release: Option<Release>,
}

enum Storage {
    Heap { bytes: Vec<u8>, alignment: usize },
    Mapped(Lent),
}

impl Buffer {
    pub fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }

    pub fn shrink_to_fit(&mut self) {
        let Storage::Heap { bytes, alignment } = &mut self.storage else {
            return;
        };
        let slack = *alignment - 1;
        let held = bytes.capacity();
        bytes.truncate(self.offset + self.len);
        bytes.shrink_to(self.len + slack);
        if bytes.capacity() == held {
            return;
        }
        let start = bytes.as_ptr() as usize;
        let offset = start.next_multiple_of(*alignment) - start;
        if offset != self.offset {
            bytes.resize(self.len + slack, 0);
            bytes.copy_within(self.offset..self.offset + self.len, offset);
            self.offset = offset;
        }
        if let Some(release) = &self.release {
            release.0.wake();
        }
    }

    #[must_use]
    pub fn held(&self) -> usize {
        match &self.storage {
            Storage::Heap { bytes, .. } => bytes.capacity(),
            Storage::Mapped(lent) => lent.mapped_len(),
        }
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
        match &self.storage {
            Storage::Heap { bytes, .. } => &bytes[self.offset..self.offset + self.len],
            Storage::Mapped(lent) => lent.bytes(self.offset, self.len),
        }
    }
}

impl DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        match &mut self.storage {
            Storage::Heap { bytes, .. } => &mut bytes[self.offset..self.offset + self.len],
            Storage::Mapped(lent) => lent.bytes_mut(self.offset, self.len),
        }
    }
}

pub struct Reserved<T> {
    vec: Vec<T>,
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

impl<T> Reserved<T> {
    pub fn push_within(&mut self, value: T) -> Result<(), T> {
        if self.vec.len() == self.vec.capacity() {
            return Err(value);
        }
        self.vec.push(value);
        Ok(())
    }
}

impl From<Reserved<u8>> for Buffer {
    fn from(reserved: Reserved<u8>) -> Self {
        let Reserved {
            vec,
            _release: release,
        } = reserved;
        Self {
            len: vec.len(),
            storage: Storage::Heap {
                bytes: vec,
                alignment: 1,
            },
            offset: 0,
            release,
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
    use std::sync::atomic::AtomicBool;
    use voidport_test_alloc::{Allocations, Refusal, TestAlloc};
    use voidport_test_host::alone_on_a_runtime;

    #[global_allocator]
    pub(crate) static ALLOC: TestAlloc = TestAlloc::new();

    fn bytes(len: usize) -> Allocations {
        Allocations::bytes(len).expect("a length within the address space")
    }

    fn refusing_buffers_of(len: usize) -> Refusal {
        let refusal = ALLOC.refusal();
        refusal.refuse(&[bytes(len)]);
        refusal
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

    #[tokio::test]
    async fn a_shrunk_buffer_holds_its_bytes_aligned_as_asked_and_no_more_room() {
        let memory = Memory::host();
        for alignment in [1, 2, 512, 4096] {
            let mut buffer = memory.buffer(64 * 1024, alignment).await;
            buffer[..5].copy_from_slice(b"kept!");
            buffer.truncate(5);
            buffer.shrink_to_fit();
            assert_eq!(&buffer[..], b"kept!", "alignment {alignment}");
            assert_eq!(buffer.as_ptr() as usize % alignment, 0);
            assert!(
                buffer.held() < 5 + alignment,
                "alignment {alignment}: the room past the bytes is given back"
            );
        }
    }

    #[test]
    fn shrinking_a_buffer_wakes_a_parked_allocation() {
        alone_on_a_runtime(async || {
            let memory = Memory::host();
            let mut held = memory.spare(64, 1).expect("the host gives the first");
            let refusal = refusing_buffers_of(16);
            let mut asked = std::pin::pin!(memory.buffer(16, 1));
            let refused = pending(asked.as_mut()).await;
            refusal.lift();
            assert!(refused, "the host refuses");
            held.truncate(8);
            held.shrink_to_fit();
            assert!(
                !pending(asked.as_mut()).await,
                "the shrink woke the allocation"
            );
        });
    }

    #[test]
    fn a_reservation_asks_the_host_only_beyond_the_spare_room() {
        voidport_test_host::alone(|| {
            let memory = Memory::host();
            let mut room: Vec<u64> = Vec::with_capacity(4);
            let refusal = ALLOC.refusal();
            refusal.refuse(&[Allocations::Every]);
            let within = memory.optional(|attempt| attempt.reserve(&mut room, 4));
            let beyond = memory.optional(|attempt| attempt.reserve(&mut room, 5));
            refusal.lift();
            assert!(within.is_some(), "the spare room is enough");
            assert!(beyond.is_none(), "the host refuses the growth");
            assert_eq!(refusal.refused(), 1, "only the growth asked the host");
        });
    }

    #[test]
    fn a_refused_request_parks_and_is_served_when_the_refusal_ends() {
        alone_on_a_runtime(async || {
            let memory = Memory::host();
            let refusal = refusing_buffers_of(64);
            let mut asked = std::pin::pin!(memory.buffer(64, 1));
            let refused = pending(asked.as_mut()).await;
            let parked = memory.parked();
            refusal.lift();
            assert!(refused, "the host refuses");
            assert_eq!(parked, 1);
            memory.wake();
            assert_eq!(asked.await.len(), 64);
            assert_eq!(memory.parked(), 0);
        });
    }

    #[test]
    fn a_released_buffer_serves_the_small_asker_and_keeps_the_large_one_parked() {
        alone_on_a_runtime(async || {
            let memory = Memory::host();
            let held = memory.spare(8, 1).expect("the host gives the first");
            let refusal = ALLOC.refusal();
            refusal.refuse(&[bytes(1024), bytes(16)]);
            let mut large = std::pin::pin!(memory.buffer(1024, 1));
            let mut small = std::pin::pin!(memory.buffer(16, 1));
            let large_refused = pending(large.as_mut()).await;
            let small_refused = pending(small.as_mut()).await;
            let both_parked = memory.parked();

            refusal.refuse(&[bytes(1024)]);
            drop(held);
            let small_len = small.await.len();
            let large_still_refused = pending(large.as_mut()).await;
            let large_parked = memory.parked();
            refusal.lift();
            assert!(large_refused);
            assert!(small_refused);
            assert_eq!(both_parked, 2);
            assert_eq!(small_len, 16);
            assert!(large_still_refused, "the large one stays parked");
            assert_eq!(large_parked, 1);
        });
    }

    #[test]
    fn a_release_between_a_refused_retry_and_the_wait_serves_the_asker() {
        alone_on_a_runtime(async || {
            let memory = Memory::host();
            let mut held = Some(memory.spare(8, 1).expect("given"));
            let refusal = refusing_buffers_of(64);
            let mut tries = 0;
            let served = {
                let mut asked = std::pin::pin!(memory.obtain(|attempt| {
                    tries += 1;
                    let bought = attempt.buffer(64, 1);
                    if tries == 2 {
                        refusal.lift();
                        drop(held.take());
                    }
                    bought
                }));
                !pending(asked.as_mut()).await
            };
            refusal.lift();
            assert!(served, "the wake raised before the wait is not missed");
            assert_eq!(refusal.refused(), 2);
            assert_eq!(tries, 3, "tried, tried again, and served after the wake");
            assert!(held.is_none());
            assert_eq!(memory.parked(), 0);
        });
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

    #[test]
    fn a_refused_optional_allocation_raises_pressure_and_is_skipped() {
        alone_on_a_runtime(async || {
            let memory = Memory::host();
            let refusal = refusing_buffers_of(64);
            let mut pressure = std::pin::pin!(memory.pressure());
            let unpressed = pending(pressure.as_mut()).await;
            let spare = memory.spare(64, 1);
            refusal.lift();
            assert!(unpressed, "nothing was refused");
            assert!(spare.is_none());
            assert_eq!(refusal.refused(), 1);
            assert_eq!(memory.parked(), 0, "a skipped allocation does not park");
            assert!(
                !pending(pressure.as_mut()).await,
                "the refusal raised pressure"
            );
        });
    }

    #[test]
    fn a_refused_spare_without_pressure_is_skipped_and_raises_no_pressure() {
        alone_on_a_runtime(async || {
            let memory = Memory::host();
            let refusal = refusing_buffers_of(64);
            let mut pressure = std::pin::pin!(memory.pressure());
            let spare = memory.spare_without_pressure(64, 1);
            refusal.lift();
            assert!(spare.is_none());
            assert_eq!(refusal.refused(), 1);
            assert_eq!(memory.parked(), 0, "a skipped allocation does not park");
            assert!(
                pending(pressure.as_mut()).await,
                "the refusal raised no pressure"
            );
            assert!(memory.spare_without_pressure(64, 1).is_some());
        });
    }

    #[test]
    fn a_refused_required_allocation_raises_pressure_once_and_remains_parked() {
        alone_on_a_runtime(async || {
            let memory = Memory::host();
            let refusal = refusing_buffers_of(64);
            let mut pressure = std::pin::pin!(memory.pressure());
            let mut asked = std::pin::pin!(memory.buffer(64, 1));
            let refused = pending(asked.as_mut()).await;
            let pressed = !pending(pressure.as_mut()).await;

            let mut again = std::pin::pin!(memory.pressure());
            let unpressed = pending(again.as_mut()).await;
            memory.wake();
            let retry_refused = pending(asked.as_mut()).await;
            let parked = memory.parked();
            let pressed_again = !pending(again.as_mut()).await;
            refusal.lift();
            assert!(refused, "the host refuses");
            assert!(pressed, "parking raised pressure");
            assert!(unpressed);
            assert!(retry_refused, "the retry is refused");
            assert_eq!(
                refusal.refused(),
                3,
                "refused, refused before the wait, and after the wake"
            );
            assert_eq!(parked, 1);
            assert!(!pressed_again, "a refused retry raises nothing");
        });
    }

    #[tokio::test]
    async fn a_press_before_the_first_poll_of_a_pressure_is_seen() {
        let memory = Memory::host();
        let mut pressure = std::pin::pin!(memory.pressure());
        memory.press();
        assert!(!pending(pressure.as_mut()).await);
    }

    #[test]
    fn a_push_within_a_full_room_gives_the_value_back() {
        let mut room = Memory::host()
            .optional(|attempt| attempt.reserved::<u8>(1))
            .expect("room");
        let capacity = room.capacity();
        for byte in 0..capacity {
            assert_eq!(
                room.push_within(u8::try_from(byte % 256).expect("a byte")),
                Ok(())
            );
        }
        assert_eq!(room.push_within(7), Err(7));
        assert_eq!(room.capacity(), capacity, "the room did not grow");
    }

    #[test]
    fn a_refusal_of_one_element_type_leaves_another_of_the_same_bytes() {
        voidport_test_host::alone(|| {
            let memory = Memory::host();
            let refusal = ALLOC.refusal();
            refusal.refuse(&[Allocations::arrays_of::<u64>()]);
            let words = memory.optional(|attempt| attempt.reserved::<u64>(2));
            let halves = memory.optional(|attempt| attempt.reserved::<u32>(4));
            let buffer = memory.spare(16, 1);
            refusal.lift();
            assert!(words.is_none());
            assert!(halves.is_some());
            assert!(buffer.is_some(), "a buffer asks for bytes");
        });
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

    #[test]
    fn a_dropped_reservation_wakes_a_parked_allocation() {
        alone_on_a_runtime(async || {
            let memory = Memory::host();
            let held = memory.reserved::<u64>(8).await;
            let refusal = refusing_buffers_of(64);
            let mut asked = std::pin::pin!(memory.buffer(64, 1));
            let refused = pending(asked.as_mut()).await;
            refusal.lift();
            assert!(refused, "the host refuses");
            drop(held);
            assert_eq!(asked.await.len(), 64);
        });
    }

    #[test]
    fn a_buffer_from_a_reservation_keeps_its_bytes_and_wakes_a_parked_allocation() {
        alone_on_a_runtime(async || {
            let memory = Memory::host();
            let mut reserved = memory.reserved::<u8>(16).await;
            reserved.extend_from_slice(b"abc");
            let buffer = Buffer::from(reserved);
            assert_eq!(&buffer[..], b"abc", "the spare room is not part of it");
            let refusal = refusing_buffers_of(64);
            let mut asked = std::pin::pin!(memory.buffer(64, 1));
            let refused = pending(asked.as_mut()).await;
            refusal.lift();
            assert!(refused, "the host refuses");
            drop(buffer);
            assert_eq!(asked.await.len(), 64);
        });
    }

    #[test]
    fn a_dropped_request_is_no_longer_parked() {
        alone_on_a_runtime(async || {
            let memory = Memory::host();
            let refusal = refusing_buffers_of(64);
            let (refused, parked) = {
                let mut asked = std::pin::pin!(memory.buffer(64, 1));
                (pending(asked.as_mut()).await, memory.parked())
            };
            refusal.lift();
            assert!(refused);
            assert_eq!(refusal.refused(), 2);
            assert_eq!(parked, 1);
            assert_eq!(memory.parked(), 0);
        });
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
