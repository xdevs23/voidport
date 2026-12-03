//! The shared memory window of the device, which QEMU maps file ranges into
//! for voidportd.
//!
//! QEMU 11.1.2 reads the reply to each message it sends the device without
//! serving the backend channel meanwhile. So no message of QEMU waits for an
//! answer of QEMU on that channel: no lock is held across a request to QEMU,
//! and the thread of a relay voidportd let go of is stopped, and the ranges
//! it left are taken back, by the link thread outside the lock of the device
//! ([`WindowCleanup`]). The channel of a relay is cut for voidportd as the
//! relay is retired, so a map of voidportd that waits for QEMU ends at once,
//! and voidportd lets go of the device while a message of QEMU waits.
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

use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rustix::io::Errno;
use vhost::vhost_user::message::{VhostUserMMap, VhostUserMMapFlags};
use vhost::vhost_user::{Backend, VhostUserFrontendReqHandler, VhostUserProtocolFeatures};
use voidport_vhost::device::FS_CACHE_SHMID;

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
    retired: Vec<WindowCleanup>,
}

/// The window as QEMU keeps it.
#[derive(Default)]
struct QemuWindow {
    shmem: Mutex<QemuShmem>,
    running: AtomicBool,
    /// Counts the resets of the device, each of which emptied the window of
    /// QEMU.
    generation: AtomicU64,
}

#[derive(Default)]
struct QemuShmem {
    qemu: Option<Backend>,
    /// The ranges QEMU mapped for voidportd, by offset, with their lengths.
    mapped: BTreeMap<u64, u64>,
}

/// Hands the requests voidportd sends on its backend channel to QEMU.
struct ShmemProxy {
    len: u64,
    window: Arc<QemuWindow>,
}

/// A relay voidportd let go of. Its thread may wait for QEMU to answer a map,
/// so it is stopped, and the ranges it left are taken back, only where no
/// message of QEMU waits.
pub(crate) struct WindowCleanup {
    relay: BackendChannel,
    leftovers: Leftovers,
}

enum Leftovers {
    /// QEMU emptied its window when it reset the device.
    Emptied,
    /// The ranges mapped in `generation`, which QEMU keeps until it resets
    /// the device.
    Mapped {
        window: Arc<QemuWindow>,
        generation: u64,
    },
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
        self.qemu.with_shmem(|shmem| shmem.qemu = Some(qemu));
    }

    pub(crate) fn start(&self) {
        self.qemu.running.store(true, Ordering::Release);
    }

    /// QEMU began to stop the device. The ranges stay mapped.
    pub(crate) fn stop(&self) {
        self.qemu.running.store(false, Ordering::Release);
    }

    /// QEMU reset the device, which emptied its window.
    pub(crate) fn reset(&self) {
        let window = &self.qemu;
        window.with_shmem(|shmem| {
            window.running.store(false, Ordering::Release);
            let _emptied = window.generation.fetch_add(1, Ordering::AcqRel);
            shmem.mapped.clear();
        });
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
            let leftovers = Leftovers::Mapped {
                window: Arc::clone(&self.qemu),
                generation: self.qemu.generation.load(Ordering::Acquire),
            };
            self.retire(relay, leftovers);
        }
    }

    /// Cuts the channel of `relay` for voidportd at once, without waiting
    /// for QEMU, and leaves the rest to [`WindowCleanup::run`].
    fn retire(&mut self, relay: BackendChannel, leftovers: Leftovers) {
        relay.disconnect_peer();
        self.retired.push(WindowCleanup { relay, leftovers });
    }

    pub(crate) fn take_retired(&mut self) -> Vec<WindowCleanup> {
        std::mem::take(&mut self.retired)
    }
}

impl WindowCleanup {
    /// Waits until the relay serves nothing any more, so no map it hands on
    /// is recorded after the ranges are taken back.
    pub(crate) fn run(self) {
        let Self { relay, leftovers } = self;
        relay.stop();
        match leftovers {
            Leftovers::Emptied => {}
            Leftovers::Mapped { window, generation } => window.take_back(generation),
        }
    }
}

impl QemuWindow {
    /// The channel of QEMU, for a request QEMU can take now, and the
    /// generation the request is sent in.
    fn forwarding(&self, request: &VhostUserMMap, window_len: u64) -> io::Result<(Backend, u64)> {
        let (shmid, offset, len) = (request.shmid, request.shm_offset, request.len);
        if shmid != FS_CACHE_SHMID
            || len == 0
            || offset.checked_add(len).is_none_or(|end| end > window_len)
        {
            return Err(Errno::INVAL.into());
        }
        let qemu = self
            .with_shmem(|shmem| shmem.qemu.clone())
            .ok_or(Errno::PIPE)?;
        if !self.running.load(Ordering::Acquire) {
            return Err(Errno::NOTCONN.into());
        }
        Ok((qemu, self.generation.load(Ordering::Acquire)))
    }

    /// Applies `change` to the ranges, unless QEMU emptied its window since
    /// `generation`.
    fn record(&self, generation: u64, change: impl FnOnce(&mut BTreeMap<u64, u64>)) {
        self.with_shmem(|shmem| {
            if self.generation.load(Ordering::Acquire) == generation {
                change(&mut shmem.mapped);
            }
        });
    }

    /// Unmaps the ranges of `generation` for as long as the device runs in
    /// it.
    fn take_back(&self, generation: u64) {
        let taken = self.with_shmem(|shmem| {
            (self.generation.load(Ordering::Acquire) == generation)
                .then(|| (shmem.qemu.clone(), std::mem::take(&mut shmem.mapped)))
        });
        let Some((Some(qemu), mapped)) = taken else {
            return;
        };
        for (offset, len) in mapped {
            if !self.running.load(Ordering::Acquire)
                || self.generation.load(Ordering::Acquire) != generation
            {
                return;
            }
            if let Err(error) = qemu.shmem_unmap(&unmap_request(offset, len)) {
                tracing::warn!(%error, offset, len, "QEMU failed to unmap a range voidportd left");
            }
        }
    }

    /// Hands the ranges to `change` under their lock, which is never held
    /// across a request to QEMU. A thread that panicked while it had the lock
    /// left the ranges as they were before or after one change.
    fn with_shmem<R>(&self, change: impl FnOnce(&mut QemuShmem) -> R) -> R {
        change(&mut self.shmem.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl VhostUserFrontendReqHandler for ShmemProxy {
    fn shmem_map(&self, request: &VhostUserMMap, fd: &dyn AsRawFd) -> io::Result<u64> {
        let (qemu, generation) = self.window.forwarding(request, self.len)?;
        let acked = qemu.shmem_map(request, fd)?;
        self.window.record(generation, |mapped| {
            // A BTreeMap insert cannot return an error, so a refusal of its
            // node aborts the process.
            let _unmapped_before = mapped.insert(request.shm_offset, request.len);
        });
        Ok(acked)
    }

    fn shmem_unmap(&self, request: &VhostUserMMap) -> io::Result<u64> {
        let (qemu, generation) = self.window.forwarding(request, self.len)?;
        let acked = qemu.shmem_unmap(request)?;
        self.window.record(generation, |mapped| {
            let offset = request.shm_offset;
            let _unmapped = mapped.remove(&offset);
        });
        Ok(acked)
    }
}

fn unmap_request(offset: u64, len: u64) -> VhostUserMMap {
    VhostUserMMap {
        shmid: FS_CACHE_SHMID,
        padding: [0; 7],
        fd_offset: 0,
        shm_offset: offset,
        len,
        flags: VhostUserMMapFlags::empty().bits(),
    }
}
