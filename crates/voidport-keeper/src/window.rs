use std::collections::BTreeMap;
use std::io;
use std::ops::Range;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;

use rustix::io::Errno;
use vhost::vhost_user::message::{VhostUserMMap, VhostUserMMapFlags};
use vhost::vhost_user::{Backend, VhostUserFrontendReqHandler, VhostUserProtocolFeatures};
use voidport_vhost::device::FS_CACHE_SHMID;
use voidport_vhost::window_files::{FileId, WindowFiles};

use crate::channel::BackendChannel;

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("DAX window size ({len} bytes) must be a non-zero multiple of page size ({page} bytes)")]
pub struct WindowLenError {
    pub len: u64,
    pub page: u64,
}

pub fn check_window_len(len: u64) -> Result<(), WindowLenError> {
    let page = u64::try_from(rustix::param::page_size()).expect("a page size fits 64 bits");
    if len == 0 || !len.is_multiple_of(page) {
        return Err(WindowLenError { len, page });
    }
    Ok(())
}

pub(crate) struct Window {
    len: u64,
    qemu: Arc<QemuWindow>,
    relay: Option<BackendChannel>,
    retired: Vec<RetiredRelay>,
}

#[derive(Default)]
struct QemuWindow {
    shmem: Mutex<QemuShmem>,
    shmem_changed: Condvar,
    unmapping: Mutex<()>,
}

#[derive(Default)]
struct QemuShmem {
    qemu: Option<Backend>,
    running: bool,
    unmapping_ended: bool,
    starts: u64,
    generation: u64,
    mapped: MappedRanges,
    stale: MappedRanges,
    mapping: Vec<FileId>,
}

#[derive(Default)]
struct MappedRanges {
    ranges: BTreeMap<u64, MappedRange>,
    files: BTreeMap<FileId, usize>,
}

#[derive(Clone, Copy)]
struct MappedRange {
    end: u64,
    file: FileId,
}

struct MapInFlight<'window> {
    window: &'window QemuWindow,
    file: FileId,
}

struct ShmemProxy {
    len: u64,
    window: Arc<QemuWindow>,
}

struct Forward {
    qemu: Backend,
    generation: u64,
    range: Range<u64>,
}

struct StaleUnmap {
    qemu: Backend,
    range: Range<u64>,
    generation: u64,
    starts: u64,
}

pub(crate) struct WindowCleanup {
    window: Arc<QemuWindow>,
    retired: Vec<RetiredRelay>,
}

pub(crate) struct StaleUnmapping {
    window: Arc<QemuWindow>,
    thread: Option<JoinHandle<()>>,
}

struct RetiredRelay {
    relay: BackendChannel,
    leftovers: Leftovers,
}

enum Leftovers {
    Emptied,
    Mapped { generation: u64 },
}

impl WindowFiles for Window {
    fn maps(&self, file: FileId) -> bool {
        self.qemu.with_shmem(|shmem| shmem.maps(file))
    }
}

impl Window {
    pub(crate) fn new(len: u64) -> Self {
        Self {
            len,
            qemu: Arc::default(),
            relay: None,
            retired: Vec::new(),
        }
    }

    pub(crate) fn byte_len(&self) -> u64 {
        self.len
    }

    pub(crate) fn attach(&self, qemu: Backend, acked: VhostUserProtocolFeatures) {
        qemu.set_reply_ack_flag(acked.contains(VhostUserProtocolFeatures::REPLY_ACK));
        qemu.set_shmem_flag(acked.contains(VhostUserProtocolFeatures::SHMEM));
        self.qemu
            .with_shmem_waking_unmapping(|shmem| shmem.qemu = Some(qemu));
    }

    pub(crate) fn start(&self) {
        self.qemu.start();
    }

    pub(crate) fn stop(&self) {
        self.qemu.stop();
    }

    pub(crate) fn reset(&self) {
        self.qemu.reset();
    }

    pub(crate) fn relay(&mut self) -> io::Result<OwnedFd> {
        if let Some(relay) = self.relay.take() {
            self.retire(relay, Leftovers::Emptied);
        }
        let proxy = Arc::new(ShmemProxy {
            len: self.len,
            window: Arc::clone(&self.qemu),
        });
        let (relay, handed) = BackendChannel::serve(proxy, true, "voidport-keeper-shmem")?;
        self.relay = Some(relay);
        Ok(handed)
    }

    pub(crate) fn retire_relay(&mut self) {
        if let Some(relay) = self.relay.take() {
            let generation = self.qemu.with_shmem(|shmem| shmem.generation);
            self.retire(relay, Leftovers::Mapped { generation });
        }
    }

    fn retire(&mut self, relay: BackendChannel, leftovers: Leftovers) {
        relay.disconnect_peer();
        self.retired.push(RetiredRelay { relay, leftovers });
    }

    pub(crate) fn take_cleanup(&mut self) -> WindowCleanup {
        WindowCleanup {
            window: Arc::clone(&self.qemu),
            retired: std::mem::take(&mut self.retired),
        }
    }
}

impl WindowCleanup {
    pub(crate) fn run(self) {
        let Self { window, retired } = self;
        for RetiredRelay { relay, leftovers } in retired {
            relay.stop();
            match leftovers {
                Leftovers::Emptied => {}
                Leftovers::Mapped { generation } => window.set_aside(generation),
            }
        }
    }
}

impl StaleUnmapping {
    pub(crate) fn spawn(window: &Window) -> io::Result<Self> {
        let unmapped = Arc::clone(&window.qemu);
        let thread = std::thread::Builder::new()
            .name("voidport-keeper-unmap".to_owned())
            .spawn(move || unmapped.unmap_stale_until_ended())?;
        Ok(Self {
            window: Arc::clone(&window.qemu),
            thread: Some(thread),
        })
    }
}

impl Drop for StaleUnmapping {
    fn drop(&mut self) {
        self.window
            .with_shmem_waking_unmapping(|shmem| shmem.unmapping_ended = true);
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            tracing::error!("DAX stale-range unmap thread panicked");
        }
    }
}

impl QemuWindow {
    fn start(&self) {
        self.with_shmem_waking_unmapping(|shmem| {
            if !shmem.running {
                shmem.running = true;
                shmem.starts = shmem.starts.wrapping_add(1);
            }
        });
    }

    fn stop(&self) {
        self.with_shmem(|shmem| shmem.running = false);
    }

    fn reset(&self) {
        self.with_shmem(|shmem| {
            shmem.running = false;
            shmem.generation = shmem.generation.wrapping_add(1);
            shmem.mapped = MappedRanges::default();
            shmem.stale = MappedRanges::default();
        });
    }

    fn forwarding(&self, request: &VhostUserMMap, window_len: u64) -> io::Result<Forward> {
        let range = requested_range(request, window_len).ok_or(Errno::INVAL)?;
        self.unmap_stale();
        self.with_shmem(|shmem| -> io::Result<Forward> {
            let qemu = shmem.qemu.clone().ok_or(Errno::PIPE)?;
            if !shmem.running {
                return Err(Errno::NOTCONN.into());
            }
            if shmem.stale.overlaps(&range) {
                return Err(Errno::BUSY.into());
            }
            Ok(Forward {
                qemu,
                generation: shmem.generation,
                range,
            })
        })
    }

    fn map_in_flight(&self, file: FileId) -> MapInFlight<'_> {
        self.with_shmem(|shmem| shmem.mapping.push(file));
        MapInFlight { window: self, file }
    }

    fn record(&self, generation: u64, change: impl FnOnce(&mut MappedRanges)) {
        self.with_shmem(|shmem| {
            if shmem.generation == generation {
                change(&mut shmem.mapped);
            }
        });
    }

    fn set_aside(&self, generation: u64) {
        self.with_shmem_waking_unmapping(|shmem| {
            if shmem.generation == generation {
                let left = std::mem::take(&mut shmem.mapped);
                shmem.stale.absorb(left);
            }
        });
    }

    fn unmap_stale(&self) {
        let one_at_a_time = self
            .unmapping
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while let Some(unmap) = self.with_shmem(|shmem| shmem.next_stale()) {
            let unmapped = unmap.qemu.shmem_unmap(&unmap_request(&unmap.range));
            self.with_shmem(|shmem| shmem.settle_stale(&unmap, &unmapped));
        }
        drop(one_at_a_time);
    }

    fn unmap_stale_until_ended(&self) {
        while self.wait_for_stale_unmap() {
            self.unmap_stale();
        }
    }

    fn wait_for_stale_unmap(&self) -> bool {
        let shmem = self.shmem.lock().unwrap_or_else(PoisonError::into_inner);
        let shmem = self
            .shmem_changed
            .wait_while(shmem, |shmem| {
                !shmem.unmapping_ended && shmem.next_stale().is_none()
            })
            .unwrap_or_else(PoisonError::into_inner);
        !shmem.unmapping_ended
    }

    fn with_shmem<R>(&self, change: impl FnOnce(&mut QemuShmem) -> R) -> R {
        change(&mut self.shmem.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn with_shmem_waking_unmapping<R>(&self, change: impl FnOnce(&mut QemuShmem) -> R) -> R {
        let changed = self.with_shmem(change);
        self.shmem_changed.notify_all();
        changed
    }
}

impl Drop for MapInFlight<'_> {
    fn drop(&mut self) {
        self.window.with_shmem(|shmem| {
            if let Some(index) = shmem.mapping.iter().position(|file| *file == self.file) {
                let last = shmem.mapping.len() - 1;
                shmem.mapping.swap(index, last);
                shmem.mapping.truncate(last);
            }
        });
    }
}

impl QemuShmem {
    fn maps(&self, file: FileId) -> bool {
        self.mapping.contains(&file) || self.mapped.maps(file) || self.stale.maps(file)
    }

    fn next_stale(&self) -> Option<StaleUnmap> {
        if !self.running {
            return None;
        }
        Some(StaleUnmap {
            range: self.stale.first()?,
            qemu: self.qemu.clone()?,
            generation: self.generation,
            starts: self.starts,
        })
    }

    fn settle_stale(&mut self, unmap: &StaleUnmap, unmapped: &io::Result<u64>) {
        if self.generation != unmap.generation {
            return;
        }
        match unmapped {
            Ok(_acked_with_zero) => self.stale.remove(&unmap.range),
            Err(error) if self.running && self.starts == unmap.starts => {
                tracing::warn!(
                    %error,
                    offset = unmap.range.start,
                    len = unmap.range.end - unmap.range.start,
                    "QEMU failed to unmap stale DAX range"
                );
                self.stale.remove(&unmap.range);
            }
            Err(_failed_as_the_device_stopped) => {}
        }
    }
}

impl MappedRanges {
    fn insert(&mut self, mapped: Range<u64>, file: FileId) {
        self.remove(&mapped);
        self.put(mapped, file);
    }

    fn remove(&mut self, unmapped: &Range<u64>) {
        let covered: Vec<u64> = self
            .overlapping(unmapped)
            .map(|range| range.start)
            .collect();
        for start in covered {
            if let Some(MappedRange { end, file }) = self.take(start) {
                self.put(start..unmapped.start, file);
                self.put(unmapped.end..end, file);
            }
        }
    }

    fn absorb(&mut self, other: Self) {
        for (start, MappedRange { end, file }) in other.ranges {
            self.insert(start..end, file);
        }
    }

    fn maps(&self, file: FileId) -> bool {
        self.files.contains_key(&file)
    }

    fn overlaps(&self, range: &Range<u64>) -> bool {
        self.overlapping(range).next().is_some()
    }

    fn first(&self) -> Option<Range<u64>> {
        self.ranges
            .first_key_value()
            .map(|(&start, range)| start..range.end)
    }

    fn overlapping(&self, range: &Range<u64>) -> impl Iterator<Item = Range<u64>> {
        let (start, end) = (range.start, range.end);
        let reaching_in = self
            .ranges
            .range(..start)
            .next_back()
            .filter(move |&(_, mapped)| mapped.end > start);
        reaching_in
            .into_iter()
            .chain(self.ranges.range(start..end))
            .map(|(&mapped_start, mapped)| mapped_start..mapped.end)
    }

    fn put(&mut self, range: Range<u64>, file: FileId) {
        if range.is_empty() {
            return;
        }
        let mapped = MappedRange {
            end: range.end,
            file,
        };
        if let Some(replaced) = self.ranges.insert(range.start, mapped) {
            self.forget_file(replaced.file);
        }
        *self.files.entry(file).or_default() += 1;
    }

    fn take(&mut self, start: u64) -> Option<MappedRange> {
        let taken = self.ranges.remove(&start)?;
        self.forget_file(taken.file);
        Some(taken)
    }

    fn forget_file(&mut self, file: FileId) {
        if let Some(count @ 2..) = self.files.remove(&file) {
            *self.files.entry(file).or_default() = count - 1;
        }
    }
}

impl VhostUserFrontendReqHandler for ShmemProxy {
    fn shmem_map(&self, request: &VhostUserMMap, fd: &dyn AsRawFd) -> io::Result<u64> {
        let file = file_of(fd)?;
        let Forward {
            qemu,
            generation,
            range,
        } = self.window.forwarding(request, self.len)?;
        let in_flight = self.window.map_in_flight(file);
        let acked = qemu.shmem_map(request, fd)?;
        self.window
            .record(generation, |mapped| mapped.insert(range, file));
        drop(in_flight);
        Ok(acked)
    }

    fn shmem_unmap(&self, request: &VhostUserMMap) -> io::Result<u64> {
        let Forward {
            qemu,
            generation,
            range,
        } = self.window.forwarding(request, self.len)?;
        let acked = qemu.shmem_unmap(request)?;
        self.window
            .record(generation, |mapped| mapped.remove(&range));
        Ok(acked)
    }
}

fn file_of(fd: &dyn AsRawFd) -> io::Result<FileId> {
    // SAFETY: unavoidable, since vhost 0.17.0 lends the descriptor of a map
    // only through `AsRawFd`. The channel owns the descriptor until the
    // handler returns, so it stays open while it is borrowed here, which is
    // all `borrow_raw` requires.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd.as_raw_fd()) };
    Ok(FileId::of(borrowed)?)
}

fn requested_range(request: &VhostUserMMap, window_len: u64) -> Option<Range<u64>> {
    let (shmid, offset, len) = (request.shmid, request.shm_offset, request.len);
    let end = offset.checked_add(len).filter(|&end| end <= window_len)?;
    (shmid == FS_CACHE_SHMID && len != 0).then_some(offset..end)
}

fn unmap_request(range: &Range<u64>) -> VhostUserMMap {
    VhostUserMMap {
        shmid: FS_CACHE_SHMID,
        padding: [0; 7],
        fd_offset: 0,
        shm_offset: range.start,
        len: range.end - range.start,
        flags: VhostUserMMapFlags::empty().bits(),
    }
}

#[cfg(test)]
mod tests;
