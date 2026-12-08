//! The shared memory window of the device, which QEMU maps file ranges into
//! for voidportd.
//!
//! QEMU 11.1.2 reads the reply to each message it sends the device without
//! serving the backend channel meanwhile. So no message of QEMU waits for an
//! answer of QEMU on that channel: no lock a message of QEMU takes is held
//! across a request to QEMU, the thread of a relay voidportd let go of is
//! stopped by the link thread outside the lock of the device
//! ([`WindowCleanup`]), and the ranges it left are taken back by a thread of
//! their own ([`StaleUnmapping`]), which no dial of voidportd holds up. The
//! channel of a relay is cut for voidportd as the relay is retired, so a map
//! of voidportd that waits for QEMU ends at once, and voidportd lets go of the
//! device while a message of QEMU waits.
//!
//! QEMU 11.1.2 (`backend_read`) answers a map or an unmap that reaches it
//! after it dropped the device, while the device is stopped or reset, with a
//! failure. The keeper hands on a request of voidportd only while the device
//! runs, so it sends no request QEMU would fail. A stop that QEMU sends
//! between that check and the request is not seen, since holding the request
//! back would make the stop wait for QEMU before QEMU reads the reply to
//! `GET_VRING_BASE`. A reset empties the window of QEMU itself, so the keeper
//! forgets its ranges then without unmapping them, and records no range of a
//! request it handed on before.
//!
//! A stop keeps the window of QEMU as it is. The ranges a retired relay left
//! stay recorded until QEMU unmaps them, which it does only while the device
//! runs: they are unmapped as soon as it starts again, and before QEMU is
//! handed any other request of voidportd.
//!
//! Each range keeps the file it maps, and a map QEMU has not answered keeps
//! its file too, so the keeper leaves the region QEMU hands over for a range
//! unmapped ([`voidport_vhost::window_files`]).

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

/// A window length that is no nonzero multiple of the page size.
#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("DAX window size ({len} bytes) must be a non-zero multiple of page size ({page} bytes)")]
pub struct WindowLenError {
    pub len: u64,
    pub page: u64,
}

/// Checks that QEMU can map a window of `len` bytes into the guest.
///
/// # Errors
///
/// [`WindowLenError`] when `len` is zero or no multiple of the page size.
///
/// # Panics
///
/// On a machine whose page size does not fit 64 bits.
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
    /// Serves the backend channel handed to voidportd, while voidportd runs
    /// the device.
    relay: Option<BackendChannel>,
    /// The relays voidportd let go of, each with what is left to do for it.
    retired: Vec<RetiredRelay>,
}

/// The window as QEMU keeps it.
#[derive(Default)]
struct QemuWindow {
    shmem: Mutex<QemuShmem>,
    /// Signalled with `shmem` changed so that a stale range may have become
    /// one QEMU can unmap, or the unmapping ended.
    shmem_changed: Condvar,
    /// Held across each unmap of a range a retired relay left, so no two
    /// threads unmap the same range. No message of QEMU takes it.
    unmapping: Mutex<()>,
}

#[derive(Default)]
struct QemuShmem {
    qemu: Option<Backend>,
    running: bool,
    /// Set once the thread that unmaps stale ranges is to end.
    unmapping_ended: bool,
    /// Counts the starts of the device, so that an unmap QEMU failed because
    /// the device stopped meanwhile is told apart from one QEMU refused while
    /// the device ran.
    starts: u64,
    /// Counts the resets of the device, each of which emptied the window of
    /// QEMU.
    generation: u64,
    /// The ranges QEMU mapped for the relay voidportd holds.
    mapped: MappedRanges,
    /// The ranges QEMU keeps for the relays voidportd let go of.
    stale: MappedRanges,
    /// The file of each map handed to QEMU that QEMU has not answered yet.
    mapping: Vec<FileId>,
}

/// Disjoint byte ranges of the window, by start, each with its end and the
/// file it maps. A map replaces the bytes it covers and an unmap takes back
/// the bytes it covers, whatever ranges they fall in. Neighbouring ranges are
/// never joined: each keeps the bounds of the map that made it until a later
/// request covers part of it, so an unmap of it names a mapping QEMU made.
#[derive(Default)]
struct MappedRanges {
    ranges: BTreeMap<u64, MappedRange>,
    /// How many of `ranges` map each file.
    files: BTreeMap<FileId, usize>,
}

#[derive(Clone, Copy)]
struct MappedRange {
    end: u64,
    file: FileId,
}

/// A map handed to QEMU, whose file the window counts until QEMU answered.
struct MapInFlight<'window> {
    window: &'window QemuWindow,
    file: FileId,
}

/// Hands the requests voidportd sends on its backend channel to QEMU.
struct ShmemProxy {
    len: u64,
    window: Arc<QemuWindow>,
}

/// A request of voidportd QEMU can take now.
struct Forward {
    qemu: Backend,
    /// The generation the request is sent in.
    generation: u64,
    range: Range<u64>,
}

/// An unmap of a range a retired relay left, with the state of the device it
/// is sent in.
struct StaleUnmap {
    qemu: Backend,
    range: Range<u64>,
    generation: u64,
    starts: u64,
}

/// What the link thread does for the window outside the lock of the device:
/// it stops the relays voidportd let go of, and sets the ranges they left
/// aside for [`StaleUnmapping`].
pub(crate) struct WindowCleanup {
    window: Arc<QemuWindow>,
    retired: Vec<RetiredRelay>,
}

/// The thread that unmaps the ranges retired relays left, whenever QEMU can
/// unmap them: a start of the device, a relay set aside and an attached
/// channel of QEMU wake it at once, while the link thread may wait for
/// voidportd. Dropping it ends and joins the thread.
pub(crate) struct StaleUnmapping {
    window: Arc<QemuWindow>,
    thread: Option<JoinHandle<()>>,
}

/// A relay voidportd let go of. Its thread may wait for QEMU to answer a map,
/// so it is stopped, and the ranges it left are taken back, only where no
/// message of QEMU waits.
struct RetiredRelay {
    relay: BackendChannel,
    leftovers: Leftovers,
}

enum Leftovers {
    /// QEMU emptied its window when it reset the device.
    Emptied,
    /// The ranges mapped in `generation`, which QEMU keeps until it resets
    /// the device.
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

    /// The channel of QEMU, whose flags follow the protocol features `acked`.
    pub(crate) fn attach(&self, qemu: Backend, acked: VhostUserProtocolFeatures) {
        qemu.set_reply_ack_flag(acked.contains(VhostUserProtocolFeatures::REPLY_ACK));
        qemu.set_shmem_flag(acked.contains(VhostUserProtocolFeatures::SHMEM));
        self.qemu
            .with_shmem_waking_unmapping(|shmem| shmem.qemu = Some(qemu));
    }

    /// Wakes [`StaleUnmapping`], which unmaps the ranges retired relays left.
    pub(crate) fn start(&self) {
        self.qemu.start();
    }

    /// QEMU began to stop the device. The ranges stay mapped.
    pub(crate) fn stop(&self) {
        self.qemu.stop();
    }

    /// QEMU reset the device, which emptied its window.
    pub(crate) fn reset(&self) {
        self.qemu.reset();
    }

    /// Starts to serve a new backend channel for voidportd, and returns the
    /// end to hand to it. Only a reset replaces a relay voidportd still
    /// holds, so the window of the relay replaced is empty.
    ///
    /// # Errors
    ///
    /// The error of making the channel.
    pub(crate) fn relay(&mut self) -> io::Result<OwnedFd> {
        if let Some(relay) = self.relay.take() {
            self.retire(relay, Leftovers::Emptied);
        }
        let proxy = Arc::new(ShmemProxy {
            len: self.len,
            window: Arc::clone(&self.qemu),
        });
        // The keeper agrees on the reply acknowledgements with voidportd
        // whenever it runs the device.
        let (relay, handed) = BackendChannel::serve(proxy, true, "voidport-keeper-shmem")?;
        self.relay = Some(relay);
        Ok(handed)
    }

    /// voidportd let go of the device, so the ranges its relay mapped are
    /// taken back once the relay serves nothing any more.
    pub(crate) fn retire_relay(&mut self) {
        if let Some(relay) = self.relay.take() {
            let generation = self.qemu.with_shmem(|shmem| shmem.generation);
            self.retire(relay, Leftovers::Mapped { generation });
        }
    }

    /// Cuts the channel of `relay` for voidportd at once, without waiting
    /// for QEMU, and leaves the rest to [`WindowCleanup::run`].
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
    /// Waits until each retired relay serves nothing any more, so no map it
    /// hands on is recorded after its ranges are set aside.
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
    /// # Errors
    ///
    /// The error of starting the thread.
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

    /// Unmaps the ranges retired relays left first, so no request of
    /// voidportd reaches QEMU over a range QEMU still maps for another relay.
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

    /// Counts a map of `file` handed to QEMU until the returned guard drops.
    fn map_in_flight(&self, file: FileId) -> MapInFlight<'_> {
        self.with_shmem(|shmem| shmem.mapping.push(file));
        MapInFlight { window: self, file }
    }

    /// Applies `change` to the ranges of the relay voidportd holds, unless
    /// QEMU emptied its window since `generation`.
    fn record(&self, generation: u64, change: impl FnOnce(&mut MappedRanges)) {
        self.with_shmem(|shmem| {
            if shmem.generation == generation {
                change(&mut shmem.mapped);
            }
        });
    }

    /// Sets aside the ranges a retired relay mapped in `generation`, unless
    /// QEMU emptied its window since.
    fn set_aside(&self, generation: u64) {
        self.with_shmem_waking_unmapping(|shmem| {
            if shmem.generation == generation {
                let left = std::mem::take(&mut shmem.mapped);
                shmem.stale.absorb(left);
            }
        });
    }

    /// Unmaps the ranges retired relays left, one at a time, while the device
    /// runs. A range whose unmap failed as the device stopped stays, and is
    /// unmapped once the device starts again.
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

    /// The body of [`StaleUnmapping`].
    fn unmap_stale_until_ended(&self) {
        while self.wait_for_stale_unmap() {
            self.unmap_stale();
        }
    }

    /// Waits until QEMU can unmap a stale range or the unmapping ends, and
    /// returns false once the unmapping has ended. The lock of `shmem` is
    /// released on return, so the unmap takes `unmapping` first.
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

    /// Hands the ranges to `change` under their lock, which is never held
    /// across a request to QEMU. A thread that panicked while it had the lock
    /// left the ranges as they were before or after one change.
    fn with_shmem<R>(&self, change: impl FnOnce(&mut QemuShmem) -> R) -> R {
        change(&mut self.shmem.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// [`Self::with_shmem`] for a `change` that can give [`StaleUnmapping`]
    /// a range to unmap, or end it, which is woken after.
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

    /// A reset since the unmap emptied the window of QEMU and the stale
    /// ranges with it.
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

    /// Takes in the ranges of `other`, whose bytes replace the ones they
    /// cover.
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

    /// The ranges are disjoint, so only the last one that starts before
    /// `range` can reach into it.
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

    /// Records `range` of `file` where no range is, unless it is empty.
    fn put(&mut self, range: Range<u64>, file: FileId) {
        if range.is_empty() {
            return;
        }
        let mapped = MappedRange {
            end: range.end,
            file,
        };
        // A BTreeMap insert cannot return an error, so a refusal of its node
        // aborts the process.
        if let Some(replaced) = self.ranges.insert(range.start, mapped) {
            self.forget_file(replaced.file);
        }
        *self.files.entry(file).or_default() += 1;
    }

    /// Removes the range that starts at `start`.
    fn take(&mut self, start: u64) -> Option<MappedRange> {
        let taken = self.ranges.remove(&start)?;
        self.forget_file(taken.file);
        Some(taken)
    }

    /// Counts one range of `file` less, and forgets the file with its last
    /// range.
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

/// The file of a descriptor voidportd hands on with a map.
fn file_of(fd: &dyn AsRawFd) -> io::Result<FileId> {
    // SAFETY: unavoidable, since vhost 0.17.0 lends the descriptor of a map
    // only through `AsRawFd`. The channel owns the descriptor until the
    // handler returns, so it stays open while it is borrowed here, which is
    // all `borrow_raw` requires.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd.as_raw_fd()) };
    Ok(FileId::of(borrowed)?)
}

/// The bytes of the window `request` names, unless it names none, names
/// another region, or reaches past the window.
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
