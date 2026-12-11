// SPDX-License-Identifier: GPL-2.0

use core::sync::atomic::Ordering::Acquire;

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use kernel::sync::atomic::{Acquire as AtomicAcquire, Atomic, Full, Relaxed, Release};
use kernel::sync::barrier::smp_mb;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex, MutexGuard};
use kernel::workqueue::{impl_has_work, new_work, Work, WorkItem};
use voidport_bindings as generated;
use voidport_proto::chain::ChainKind;

use super::chain::{Chain, Flight, Mailbox};
use super::Wait;

#[pin_data]
pub(super) struct Queue {
    vq: *mut generated::virtqueue,
    notifying: Atomic<usize>,
    removed: Atomic<bool>,
    #[pin]
    access: Mutex<Access>,
    #[pin]
    room: CondVar,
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

struct Access {
    removed: bool,
    reserved: bool,
    pending_closes: KVec<(Arc<Mailbox>, Chain)>,
}

#[derive(Clone, Copy)]
enum Need {
    Room { slots: usize },
    Direct { descriptors: usize },
}

impl Need {
    fn met(self, access: &Access, free: usize) -> bool {
        match self {
            Self::Room { slots } => {
                !access.reserved && access.pending_closes.is_empty() && free >= slots
            }
            Self::Direct { descriptors } => free >= descriptors,
        }
    }
}

impl Queue {
    pub(super) fn new(vq: *mut generated::virtqueue) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                vq,
                notifying: Atomic::new(0),
                removed: Atomic::new(false),
                access <- new_mutex!(Access {
                    removed: false,
                    reserved: false,
                    pending_closes: KVec::new(),
                }, "voidport::queue"),
                room <- new_condvar!("voidport::queue_room"),
                work <- new_work!("voidport::returned"),
            }),
            GFP_KERNEL,
        )
    }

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

    fn add(
        &self,
        held: &mut MutexGuard<'_, Access>,
        mailbox: &Arc<Mailbox>,
        mut chain: Chain,
        wait: Wait,
        kick: &mut bool,
    ) -> Result {
        let added = loop {
            match self.try_add(held, mailbox, chain, kick) {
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

    fn try_add(
        &self,
        held: &mut MutexGuard<'_, Access>,
        mailbox: &Arc<Mailbox>,
        chain: Chain,
        kick: &mut bool,
    ) -> core::result::Result<(), (Error, Chain)> {
        if let Err(error) = mailbox.count(&chain) {
            return Err((error, chain));
        }
        let Chain(mut flight) = chain;
        flight.mailbox = Some(mailbox.clone());
        let (mut lists, writable) = flight.scatter();
        let token = KBox::into_raw(flight);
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
            let mut flight = unsafe { KBox::from_raw(token) };
            flight.mailbox = None;
            if let Some(close) = mailbox.uncount(&flight) {
                self.add_close(held, mailbox, close, kick);
            }
            return Err((error, Chain(flight)));
        }
        // SAFETY: the lock is held, and the queue exists.
        if unsafe { generated::virtqueue_kick_prepare(self.vq) } {
            *kick = true;
        }
        Ok(())
    }

    fn finish_add(&self, held: MutexGuard<'_, Access>, kick: bool) {
        if kick {
            self.notifying.fetch_add(1, Relaxed);
        }
        drop(held);
        if kick {
            // SAFETY: `notifying` was incremented under `self.access` while
            // `!removed`; `give_back_all` waits for `notifying == 0` before
            // `del_vqs` frees `self.vq`.
            unsafe { generated::virtqueue_notify(self.vq) };
            self.notifying.fetch_sub(1, Full);
            if self.removed.load(Relaxed) {
                let _held = self.access.lock();
                self.room.notify_all();
            }
        }
    }

    fn try_add_close(
        &self,
        held: &mut MutexGuard<'_, Access>,
        mailbox: &Arc<Mailbox>,
        close: Chain,
        kick: &mut bool,
    ) -> Option<Chain> {
        match self.try_add(held, mailbox, close, kick) {
            Ok(()) => None,
            Err((error, close)) if error == ENOSPC && !held.removed => Some(close),
            Err((error, _)) => {
                pr_warn!(
                    "the close chain of a channel was not made available: {:?}\n",
                    error
                );
                None
            }
        }
    }

    fn add_close(
        &self,
        held: &mut MutexGuard<'_, Access>,
        mailbox: &Arc<Mailbox>,
        close: Chain,
        kick: &mut bool,
    ) {
        if let Some(close) = self.try_add_close(held, mailbox, close, kick) {
            if let Err(error) = held
                .pending_closes
                .push((mailbox.clone(), close), GFP_KERNEL)
            {
                pr_warn!(
                    "the close chain of a channel could not be queued: {:?}\n",
                    error
                );
            }
        }
    }

    pub(super) fn try_enqueue_close(&self, mailbox: &Arc<Mailbox>, close: Chain) -> Option<Chain> {
        let mut held = self.access.lock();
        if held.removed {
            return None;
        }
        let mut kick = false;
        let remaining = self.try_add_close(&mut held, mailbox, close, &mut kick);
        self.finish_add(held, kick);
        remaining
    }

    pub(super) fn enqueue_close(&self, mailbox: &Arc<Mailbox>, close: Chain) {
        let mut held = self.access.lock();
        if held.removed {
            return;
        }
        let mut kick = false;
        self.add_close(&mut held, mailbox, close, &mut kick);
        self.finish_add(held, kick);
    }

    fn drain_pending_closes(&self, held: &mut MutexGuard<'_, Access>, kick: &mut bool) {
        while let Some((mailbox, close)) = held.pending_closes.pop() {
            if let Some(close) = self.try_add_close(held, &mailbox, close, kick) {
                if held
                    .pending_closes
                    .push_within_capacity((mailbox, close))
                    .is_err()
                {
                    pr_warn!("the close chain of a channel could not be re-queued\n");
                }
                return;
            }
        }
    }

    fn reap_into(&self, _held: &MutexGuard<'_, Access>, reaped: &mut Option<KBox<Flight>>) {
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
            let mut flight = unsafe { KBox::from_raw(token.cast::<Flight>()) };
            flight.written = written;
            flight.next = reaped.take();
            *reaped = Some(flight);
        }
    }

    fn deliver_reaped(&self, mut reaped: Option<KBox<Flight>>, allow_close: bool) {
        let mut next = None;
        while let Some(mut node) = reaped {
            reaped = node.next.take();
            node.next = next;
            next = Some(node);
        }
        while let Some(mut flight) = next {
            next = flight.next.take();
            let Some(mailbox) = flight.mailbox.take() else {
                continue;
            };
            let Some(close) = mailbox.deliver(flight) else {
                continue;
            };
            if allow_close {
                self.enqueue_close(&mailbox, close);
            }
        }
    }

    pub(super) fn retire(&self) {
        let mut held = self.access.lock();
        held.removed = true;
        self.removed.store(true, Release);
        smp_mb(Full);
        drop(held);
        self.room.notify_all();
    }

    pub(super) fn wake(&self) {
        let held = self.access.lock();
        self.room.notify_all();
        drop(held);
    }

    pub(super) fn give_back_all(&self) {
        // SAFETY: the work is part of the queue. The reset ended the queue
        // callbacks, so once the work queued last has run, no other runs.
        unsafe { bindings::flush_work(Work::raw_get(&self.work)) };
        let mut reaped = None;
        let mut held = self.access.lock();
        while self.notifying.load(AtomicAcquire) != 0 {
            self.room.wait(&mut held);
        }
        self.reap_into(&held, &mut reaped);
        loop {
            // SAFETY: the lock is held, and the device is reset.
            let token = unsafe { generated::virtqueue_detach_unused_buf(self.vq) };
            if token.is_null() {
                break;
            }
            // SAFETY: every token on the queue is a flight that `add` made
            // available, and the device will not use this one.
            let mut flight = unsafe { KBox::from_raw(token.cast::<Flight>()) };
            flight.written = 0;
            flight.next = reaped.take();
            reaped = Some(flight);
        }
        for (mailbox, Chain(mut flight)) in core::mem::take(&mut held.pending_closes) {
            flight.mailbox = Some(mailbox);
            flight.written = 0;
            flight.next = reaped.take();
            reaped = Some(flight);
        }
        drop(held);
        self.room.notify_all();
        self.deliver_reaped(reaped, false);
    }

    pub(super) fn schedule(self: &Arc<Self>) {
        // SAFETY: only the queue callback of a device of the driver calls
        // this, while the driver is registered. `Driver::register` stores the
        // workqueue before it registers the driver, and the drop of the driver
        // destroys it after the removal of every device ended the callbacks.
        let workqueue =
            unsafe { kernel::workqueue::Queue::from_raw(super::WORKQUEUE.load(Acquire)) };
        drop(workqueue.enqueue(self.clone()));
    }
}

impl WorkItem for Queue {
    type Pointer = Arc<Queue>;

    fn run(queue: Arc<Queue>) {
        let mut reaped = None;
        let mut held = queue.access.lock();
        if held.removed {
            return;
        }
        loop {
            // SAFETY: the lock is held, and the queue exists until the device
            // is removed.
            unsafe { generated::virtqueue_disable_cb(queue.vq) };
            queue.reap_into(&held, &mut reaped);
            // SAFETY: as above.
            if unsafe { generated::virtqueue_enable_cb(queue.vq) } {
                break;
            }
        }
        let mut kick = false;
        queue.drain_pending_closes(&mut held, &mut kick);
        queue.finish_add(held, kick);
        queue.room.notify_all();
        queue.deliver_reaped(reaped, true);
    }
}

pub struct Room<'a> {
    queue: &'a Queue,
    mailbox: &'a Arc<Mailbox>,
    held: MutexGuard<'a, Access>,
    wait: Wait,
}

impl Room<'_> {
    pub fn make_available(mut self, chain: Chain) -> Result {
        let mut kick = false;
        let added = self
            .queue
            .add(&mut self.held, self.mailbox, chain, self.wait, &mut kick);
        self.queue.finish_add(self.held, kick);
        added
    }
}
