//! The shared memory window of the device, which QEMU maps file ranges into
//! for voidportd.
//!
//! QEMU 11.1.2 dereferences the device it has dropped when a map or an unmap
//! reaches it while the device is stopped or reset, which ends QEMU. So the
//! keeper hands on a request of voidportd only while the device runs, and
//! decides that under the same lock that the messages of QEMU take to stop or
//! reset the device. The lock is held until QEMU has answered, so QEMU sees
//! no stop between the check and the request. A reset empties the window of
//! QEMU itself, so the keeper forgets its ranges then without unmapping them.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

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
    shmem: Arc<Mutex<QemuShmem>>,
    /// Serves the backend channel handed to voidportd, while voidportd runs
    /// the device.
    relay: Option<BackendChannel>,
}

#[derive(Default)]
struct QemuShmem {
    qemu: Option<Backend>,
    running: bool,
    /// The ranges QEMU mapped for voidportd, by offset, with their lengths.
    mapped: BTreeMap<u64, u64>,
}

/// Hands the requests voidportd sends on its backend channel to QEMU.
struct ShmemProxy {
    len: u64,
    shmem: Arc<Mutex<QemuShmem>>,
}

impl Window {
    pub(crate) fn new(len: u64) -> Self {
        Self {
            len,
            shmem: Arc::default(),
            relay: None,
        }
    }

    pub(crate) fn byte_len(&self) -> u64 {
        self.len
    }

    /// The channel of QEMU, whose flags follow the protocol features `acked`.
    pub(crate) fn attach(&self, qemu: Backend, acked: VhostUserProtocolFeatures) {
        qemu.set_reply_ack_flag(acked.contains(VhostUserProtocolFeatures::REPLY_ACK));
        qemu.set_shmem_flag(acked.contains(VhostUserProtocolFeatures::SHMEM));
        self.shmem().qemu = Some(qemu);
    }

    pub(crate) fn start(&self) {
        self.shmem().running = true;
    }

    /// QEMU began to stop the device. The ranges stay mapped.
    pub(crate) fn stop(&self) {
        self.shmem().running = false;
    }

    /// QEMU reset the device, which emptied its window.
    pub(crate) fn reset(&self) {
        let mut shmem = self.shmem();
        shmem.running = false;
        shmem.mapped.clear();
    }

    /// Starts to serve a new backend channel for voidportd, and returns the
    /// end to hand to it.
    ///
    /// # Errors
    ///
    /// The error of making the channel.
    pub(crate) fn relay(&mut self) -> io::Result<OwnedFd> {
        self.stop_relay();
        let proxy = Arc::new(ShmemProxy {
            len: self.len,
            shmem: Arc::clone(&self.shmem),
        });
        // The keeper agrees on the reply acknowledgements with voidportd
        // whenever it runs the device.
        let (relay, handed) = BackendChannel::serve(proxy, true, "voidport-keeper-shmem")?;
        self.relay = Some(relay);
        Ok(handed)
    }

    /// Waits until voidportd sends nothing any more, once it has let go of
    /// the device.
    pub(crate) fn stop_relay(&mut self) {
        if let Some(relay) = self.relay.take() {
            relay.stop();
        }
    }

    /// Takes back every range voidportd left mapped, once its channel is
    /// served no more.
    pub(crate) fn unmap_all(&self) {
        let mut shmem = self.shmem();
        let mapped = std::mem::take(&mut shmem.mapped);
        let Some(qemu) = shmem.qemu.as_ref().filter(|_| shmem.running) else {
            return;
        };
        for (offset, len) in mapped {
            if let Err(error) = qemu.shmem_unmap(&unmap_request(offset, len)) {
                tracing::warn!(%error, offset, len, "QEMU failed to unmap a range voidportd left");
            }
        }
    }

    fn shmem(&self) -> MutexGuard<'_, QemuShmem> {
        lock(&self.shmem)
    }
}

impl QemuShmem {
    /// The channel of QEMU, for a request QEMU can take now.
    fn forwarding(&self, request: &VhostUserMMap, window_len: u64) -> io::Result<&Backend> {
        let (shmid, offset, len) = (request.shmid, request.shm_offset, request.len);
        if shmid != FS_CACHE_SHMID
            || len == 0
            || offset.checked_add(len).is_none_or(|end| end > window_len)
        {
            return Err(Errno::INVAL.into());
        }
        let qemu = self.qemu.as_ref().ok_or(Errno::PIPE)?;
        if !self.running {
            return Err(Errno::NOTCONN.into());
        }
        Ok(qemu)
    }
}

impl VhostUserFrontendReqHandler for ShmemProxy {
    fn shmem_map(&self, request: &VhostUserMMap, fd: &dyn AsRawFd) -> io::Result<u64> {
        let mut shmem = lock(&self.shmem);
        let acked = shmem
            .forwarding(request, self.len)?
            .shmem_map(request, fd)?;
        // A BTreeMap insert cannot return an error, so a refusal of its node
        // aborts the process.
        let _unmapped_before = shmem.mapped.insert(request.shm_offset, request.len);
        Ok(acked)
    }

    fn shmem_unmap(&self, request: &VhostUserMMap) -> io::Result<u64> {
        let mut shmem = lock(&self.shmem);
        let acked = shmem.forwarding(request, self.len)?.shmem_unmap(request)?;
        let offset = request.shm_offset;
        let _unmapped = shmem.mapped.remove(&offset);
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

/// A thread that panicked while it had the lock left the window as it was
/// before or after one request.
fn lock(shmem: &Mutex<QemuShmem>) -> MutexGuard<'_, QemuShmem> {
    shmem.lock().unwrap_or_else(PoisonError::into_inner)
}
