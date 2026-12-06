// SPDX-License-Identifier: GPL-2.0
//! The queues of a device: room on a queue for a chain, making the chain
//! available, and giving each chain the device returns back to the channel
//! it belongs to.

use core::sync::atomic::Ordering::Acquire;

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex, MutexGuard};
use kernel::workqueue::{impl_has_work, new_work, Work, WorkItem};
use voidport_bindings as generated;
use voidport_proto::chain::ChainKind;

use super::chain::{Chain, Flight, Mailbox};
use super::Wait;

#[pin_data]
pub(super) struct Queue {
    vq: *mut generated::virtqueue,
    /// Every use of the queue is under this lock.
    #[pin]
    access: Mutex<Access>,
    /// Notified when the device returns chains, which frees their
    /// descriptors, when the device is being removed, when a channel is
    /// shut, and when a reservation ends.
    #[pin]
    room: CondVar,
    /// Gives the chains the device returned back to their channels.
    #[pin]
    work: Work<Queue>,
}

// SAFETY: the queue is used under its lock, and the queue callback, which the
// virtio core runs at any time, only reads the private pointer of the queue.
unsafe impl Send for Queue {}
// SAFETY: as above.
unsafe impl Sync for Queue {}

impl_has_work! {
    impl HasWork<Self> for Queue { self.work }
}

/// What the lock of a queue guards besides the queue.
struct Access {
    /// Whether the device is being removed.
    removed: bool,
    /// Whether a chain whose indirect table could not be allocated waits
    /// until a descriptor is free for each of its descriptors. Meanwhile no
    /// other chain gets room, so no task holds the lock of the queue while it
    /// waits for a lock that the waiting task holds.
    reserved: bool,
}

/// What a wait for free descriptors of a queue waits for.
#[derive(Clone, Copy)]
enum Need {
    /// Room for a chain: `slots` free descriptors, once no chain holds the
    /// reservation.
    Room { slots: usize },
    /// A descriptor free for each of the `descriptors` of the chain that
    /// holds the reservation.
    Direct { descriptors: usize },
}

impl Need {
    fn met(self, access: &Access, free: usize) -> bool {
        match self {
            Self::Room { slots } => !access.reserved && free >= slots,
            Self::Direct { descriptors } => free >= descriptors,
        }
    }
}

impl Queue {
    pub(super) fn new(vq: *mut generated::virtqueue) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                vq,
                access <- new_mutex!(Access {
                    removed: false,
                    reserved: false,
                }, "voidport::queue"),
                room <- new_condvar!("voidport::queue_room"),
                work <- new_work!("voidport::returned"),
            }),
            GFP_KERNEL,
        )
    }

    /// Room for a chain of `kind` of the channel of `mailbox`, once the queue
    /// has `slots` free descriptors, with the wait given by `wait`, as
    /// [`Queue::wait_free`] describes.
    pub(super) fn room<'a>(
        &'a self,
        mailbox: &'a Arc<Mailbox>,
        kind: ChainKind,
        slots: usize,
        wait: Wait,
    ) -> Result<Room<'a>> {
        let mut held = self.access.lock();
        self.wait_free(&mut held, mailbox, kind, Need::Room { slots }, wait)?;
        Ok(Room {
            queue: self,
            mailbox,
            held,
            wait,
        })
    }

    /// Room for a chain as [`Queue::room`] gives it, when the queue has the
    /// free descriptors for it now, and `None` without a wait otherwise. The
    /// lock of the queue is released before `None` returns, so a caller that
    /// tries several queues holds the lock of one at a time.
    pub(super) fn free_room<'a>(
        &'a self,
        mailbox: &'a Arc<Mailbox>,
        kind: ChainKind,
        slots: usize,
        wait: Wait,
    ) -> Result<Option<Room<'a>>> {
        let held = self.access.lock();
        if held.removed {
            return Err(ENODEV);
        }
        mailbox.admit(kind)?;
        // SAFETY: the lock is held, and the queue exists until the device is
        // removed.
        let free = unsafe { (*self.vq).num_free } as usize;
        if !(Need::Room { slots }).met(&held, free) {
            return Ok(None);
        }
        Ok(Some(Room {
            queue: self,
            mailbox,
            held,
            wait,
        }))
    }

    /// Waits with `wait` until the queue meets `need` for a chain of `kind`
    /// of the channel of `mailbox`. `ENODEV` once the device is being
    /// removed, and `ENOTCONN` once the channel no longer takes a chain of
    /// `kind`.
    fn wait_free(
        &self,
        held: &mut MutexGuard<'_, Access>,
        mailbox: &Mailbox,
        kind: ChainKind,
        need: Need,
        wait: Wait,
    ) -> Result {
        loop {
            if held.removed {
                return Err(ENODEV);
            }
            mailbox.admit(kind)?;
            // SAFETY: the lock is held, and the queue exists until the device
            // is removed.
            let free = unsafe { (*self.vq).num_free } as usize;
            if need.met(held, free) {
                return Ok(());
            }
            match wait {
                Wait::Interruptible => {
                    if self.room.wait_interruptible(held) {
                        return Err(ERESTARTSYS);
                    }
                }
                Wait::Always => self.room.wait(held),
            }
        }
    }

    /// Makes `chain` of the channel of `mailbox` available to the device.
    /// The indirect table of a chain is allocated without starting I/O, and
    /// when that fails the queue takes the chain only with a descriptor free
    /// for each of its descriptors, so this reserves the queue, waits with
    /// `wait` until that many are free and tries again. Fails as
    /// [`Queue::try_add`] and [`Queue::wait_free`] do.
    fn add(
        &self,
        held: &mut MutexGuard<'_, Access>,
        mailbox: &Arc<Mailbox>,
        mut chain: Chain,
        wait: Wait,
    ) -> Result {
        let added = loop {
            match self.try_add(held, mailbox, chain) {
                Ok(()) => break Ok(()),
                Err((error, refused)) if error == ENOSPC => {
                    held.reserved = true;
                    let need = Need::Direct {
                        descriptors: refused.descriptors(),
                    };
                    if let Err(error) = self.wait_free(held, mailbox, refused.kind(), need, wait) {
                        break Err(error);
                    }
                    chain = refused;
                }
                Err((error, _)) => break Err(error),
            }
        };
        if held.reserved {
            held.reserved = false;
            self.room.notify_all();
        }
        added
    }

    /// Makes `chain` of the channel of `mailbox` available to the device, or
    /// gives it back with the error of the queue. `ENOTCONN` when the channel
    /// is shut and `chain` is not the close chain of the channel, and
    /// `ENOSPC` when the queue has too few free descriptors for it.
    fn try_add(
        &self,
        held: &MutexGuard<'_, Access>,
        mailbox: &Arc<Mailbox>,
        chain: Chain,
    ) -> core::result::Result<(), (Error, Chain)> {
        if let Err(error) = mailbox.count(&chain) {
            return Err((error, chain));
        }
        let Chain(mut flight) = chain;
        flight.mailbox = Some(mailbox.clone());
        let (mut lists, writable) = flight.scatter();
        let token = KBox::into_raw(flight);
        // The indirect table of the chain is allocated without starting I/O:
        // reclaim that writes a page back could wait for a chain that waits
        // for this queue.
        let flags = generated::GFP_NOIO;
        // SAFETY: the lock is held, and the queue exists until the device is
        // removed. The lists contain pages that the flight owns or has a
        // reference to until the device returns its token.
        let added = to_result(unsafe {
            generated::virtqueue_add_sgs(
                self.vq,
                lists.as_mut_ptr(),
                1,
                writable,
                token.cast(),
                flags,
            )
        });
        if let Err(error) = added {
            // SAFETY: the queue did not accept the token, which is the box
            // made above.
            let flight = unsafe { KBox::from_raw(token) };
            if let Some(close) = mailbox.uncount(&flight) {
                self.add_close(held, mailbox, close);
            }
            return Err((error, Chain(flight)));
        }
        // The queue is deleted once its lock is free, so the device is
        // notified under the lock.
        // SAFETY: the lock is held, and the queue exists.
        if unsafe { generated::virtqueue_kick_prepare(self.vq) } {
            // SAFETY: as above.
            unsafe { generated::virtqueue_notify(self.vq) };
        }
        Ok(())
    }

    /// Makes `close`, the close chain of the channel of `mailbox`, available
    /// once it is due. A close chain the queue does not accept is logged:
    /// the session of the channel then remains open on the server until the
    /// next driver resets the device. A close chain has one descriptor,
    /// which the queue lists without an indirect table.
    fn add_close(&self, held: &MutexGuard<'_, Access>, mailbox: &Arc<Mailbox>, close: Chain) {
        if let Err((error, _)) = self.try_add(held, mailbox, close) {
            pr_warn!(
                "the close chain of a channel was not made available: {:?}\n",
                error
            );
        }
    }

    /// Gives every chain the device returned so far back to the channel it
    /// belongs to, and makes each close chain that falls due available,
    /// unless the device is being removed.
    fn reap(&self, held: &MutexGuard<'_, Access>) {
        let mut written = 0;
        loop {
            // SAFETY: the lock is held, and the queue exists until the device
            // is removed.
            let token = unsafe { generated::virtqueue_get_buf(self.vq, &mut written) };
            if token.is_null() {
                return;
            }
            // SAFETY: every token on the queue is a flight that `add` made
            // available, and the device returned this one.
            let Some((mailbox, close)) = (unsafe { give_back(token, written) }) else {
                continue;
            };
            // The chain just returned freed a descriptor for the close
            // chain. A device being removed has no channel left to end.
            if !held.removed {
                self.add_close(held, &mailbox, close);
            }
        }
    }

    /// Makes no chain available on the queue any more, and ends every wait
    /// for room on it.
    pub(super) fn retire(&self) {
        self.access.lock().removed = true;
        self.room.notify_all();
    }

    /// Wakes every wait for room on the queue, so that a wait for a chain of
    /// a channel that was shut ends. The lock is held while it notifies, so
    /// a waiter that checked its channel before the shut is asleep.
    pub(super) fn wake(&self) {
        let held = self.access.lock();
        self.room.notify_all();
        drop(held);
    }

    /// Gives every chain back to the channel it belongs to once the device is
    /// reset: the chains the device returned with what it wrote, and the
    /// others with nothing written.
    pub(super) fn give_back_all(&self) {
        // SAFETY: the work is part of the queue. The reset ended the queue
        // callbacks, so once the work queued last has run, no other runs.
        unsafe { bindings::flush_work(Work::raw_get(&self.work)) };
        let held = self.access.lock();
        self.reap(&held);
        loop {
            // SAFETY: the lock is held, and the device is reset.
            let token = unsafe { generated::virtqueue_detach_unused_buf(self.vq) };
            if token.is_null() {
                break;
            }
            // SAFETY: every token on the queue is a flight that `add` made
            // available, and the device will not use this one. The device
            // is being removed, so a close chain that falls due is dropped.
            drop(unsafe { give_back(token, 0) });
        }
        drop(held);
        self.room.notify_all();
    }

    /// Queues the work that gives every chain the device returned back to the
    /// channel it belongs to.
    pub(super) fn schedule(self: &Arc<Self>) {
        // The work uses no state of the CPU that queues it, and reclaim that
        // writes a page back can wait for it, so it runs on the unbound
        // workqueue allocated by the driver, which has a rescuer thread.
        // SAFETY: only the queue callback of a device of the driver calls
        // this, while the driver is registered. `Driver::register` stores the
        // workqueue before it registers the driver, and the drop of the driver
        // destroys it after the removal of every device ended the callbacks.
        let workqueue =
            unsafe { kernel::workqueue::Queue::from_raw(super::WORKQUEUE.load(Acquire)) };
        // Work already pending on the queue also gives back the chains the
        // device returned before this call.
        drop(workqueue.enqueue(self.clone()));
    }
}

impl WorkItem for Queue {
    type Pointer = Arc<Queue>;

    fn run(queue: Arc<Queue>) {
        let held = queue.access.lock();
        // A device being removed gives its chains back once it is reset.
        if held.removed {
            return;
        }
        loop {
            // SAFETY: the lock is held, and the queue exists until the device
            // is removed.
            unsafe { generated::virtqueue_disable_cb(queue.vq) };
            queue.reap(&held);
            // SAFETY: as above.
            if unsafe { generated::virtqueue_enable_cb(queue.vq) } {
                break;
            }
        }
        drop(held);
        queue.room.notify_all();
    }
}

/// Gives the flight `token` back to the channel it belongs to, with the
/// `written` bytes the device wrote into it. Returns the close chain of the
/// channel when that is due now, with the mailbox of the channel.
///
/// # Safety
///
/// `token` is a flight that a queue made available, which the device no
/// longer uses.
unsafe fn give_back(token: *mut c_void, written: c_uint) -> Option<(Arc<Mailbox>, Chain)> {
    // SAFETY: the device no longer uses `token`, as the caller promises,
    // and `add` made the box into the token.
    let mut flight = unsafe { KBox::from_raw(token.cast::<Flight>()) };
    flight.written = written;
    let mailbox = flight.mailbox.take()?;
    let close = mailbox.deliver(flight)?;
    Some((mailbox, close))
}

/// Room on a queue for one chain, under the lock of the queue until the chain
/// is made available.
pub struct Room<'a> {
    queue: &'a Queue,
    mailbox: &'a Arc<Mailbox>,
    held: MutexGuard<'a, Access>,
    /// The wait for room, also for a chain that needs a descriptor free for
    /// each of its descriptors.
    wait: Wait,
}

impl Room<'_> {
    /// Makes `chain` available to the device, which returns it to the
    /// channel of the room. `ENOTCONN` when the channel is shut and `chain`
    /// is not the close chain of the channel, and the errors of the wait for
    /// room when the queue lists the chain without an indirect table.
    pub fn make_available(mut self, chain: Chain) -> Result {
        self.queue
            .add(&mut self.held, self.mailbox, chain, self.wait)
    }

    /// Makes `close`, the close chain of the channel of the room, available
    /// to the device.
    pub(super) fn add_close(self, close: Chain) {
        self.queue.add_close(&self.held, self.mailbox, close);
    }
}
