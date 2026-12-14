// SPDX-License-Identifier: GPL-2.0

use core::ptr::NonNull;

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use kernel::revocable::Revocable;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex, MutexGuard};
use kernel::workqueue::{impl_has_work, new_work, Work, WorkItem};
use voidport_bindings as generated;
use voidport_proto::chain::ChainKind;

use super::chain::{Chain, DirectReturn, Flight, Mailbox};
use super::fair::{FairScheduler, FairTurn};
use super::Wait;
use crate::workqueue::OwnedWorkqueue;

struct Virtqueue(NonNull<generated::virtqueue>);

// SAFETY: access to the virtqueue is serialized by `Queue::access`, except for
// `virtqueue_notify`, which the virtio core allows concurrently while the
// `Revocable` wrapper keeps the virtqueue live.
unsafe impl Send for Virtqueue {}
// SAFETY: as above.
unsafe impl Sync for Virtqueue {}

impl Virtqueue {
    fn as_raw(&self) -> *mut generated::virtqueue {
        self.0.as_ptr()
    }
}

#[pin_data]
pub(super) struct Queue {
    #[pin]
    vq: Revocable<Virtqueue>,
    workqueue: Arc<OwnedWorkqueue>,
    fair: Option<Arc<FairScheduler>>,
    #[pin]
    access: Mutex<Access>,
    #[pin]
    room: CondVar,
    #[pin]
    work: Work<Queue>,
}

impl_has_work! {
    impl HasWork<Self> for Queue { self.work }
}

struct Access {
    reserved: bool,
    waiters: usize,
    pending_closes: KVec<(Arc<Mailbox>, Chain)>,
}

struct AddEffects {
    kick: bool,
    unreserved: bool,
    wake: Option<Arc<dyn DirectReturn>>,
}

impl AddEffects {
    fn new() -> Self {
        Self {
            kick: false,
            unreserved: false,
            wake: None,
        }
    }
}

struct Reaped {
    head: Option<KBox<Flight>>,
    count: usize,
}

impl Reaped {
    fn new() -> Self {
        Self {
            head: None,
            count: 0,
        }
    }

    fn push(&mut self, mut flight: KBox<Flight>) {
        if flight.request_slots != 0 {
            if let Some(mailbox) = flight.mailbox.as_deref() {
                mailbox.release_request_slots(flight.request_slots);
            }
            flight.request_slots = 0;
        }
        flight.next = self.head.take();
        self.head = Some(flight);
        self.count += 1;
    }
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
    pub(super) fn new(
        vq: *mut generated::virtqueue,
        workqueue: Arc<OwnedWorkqueue>,
        fair: Option<Arc<FairScheduler>>,
    ) -> Result<Arc<Self>> {
        let vq = Virtqueue(NonNull::new(vq).ok_or(EINVAL)?);
        Arc::pin_init(
            pin_init!(Self {
                vq <- Revocable::new(vq),
                workqueue,
                fair,
                access <- new_mutex!(Access {
                    reserved: false,
                    waiters: 0,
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
            slots,
            wait,
            turn: None,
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
        let free = {
            let vq = self.vq.try_access().ok_or(ENODEV)?;
            // SAFETY: `self.access` is held and `vq` is live while the guard is held.
            unsafe { (*vq.as_raw()).num_free as usize }
        };
        mailbox.admit(kind)?;
        if !(Need::Room { slots }).met(&held, free) {
            return Ok(None);
        }
        Ok(Some(Room {
            queue: self,
            mailbox,
            held,
            slots,
            wait,
            turn: None,
        }))
    }

    fn has_free(&self, held: &Access) -> bool {
        if held.reserved || !held.pending_closes.is_empty() {
            return false;
        }
        let Some(vq) = self.vq.try_access() else {
            return false;
        };
        // SAFETY: `self.access` is held and `vq` is live while the guard is held.
        unsafe { (*vq.as_raw()).num_free > 0 }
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
            let free = {
                let vq = self.vq.try_access().ok_or(ENODEV)?;
                // SAFETY: `self.access` is held and `vq` is live while the guard is held.
                unsafe { (*vq.as_raw()).num_free as usize }
            };
            mailbox.admit(kind)?;
            if need.met(held, free) {
                return Ok(());
            }
            held.waiters += 1;
            let interrupted = match wait {
                Wait::Interruptible => self.room.wait_interruptible(held),
                Wait::Always => {
                    self.room.wait(held);
                    false
                }
            };
            held.waiters -= 1;
            if interrupted {
                return Err(ERESTARTSYS);
            }
        }
    }

    fn add(
        &self,
        held: &mut MutexGuard<'_, Access>,
        mailbox: &Arc<Mailbox>,
        mut chain: Chain,
        mut slots: usize,
        wait: Wait,
        effects: &mut AddEffects,
    ) -> Result {
        let added = loop {
            match self.try_add(held, mailbox, chain, slots, effects) {
                Ok(()) => break Ok(()),
                Err((error, refused)) if error == ENOSPC => {
                    held.reserved = true;
                    let descriptors = refused.descriptors();
                    let need = Need::Direct { descriptors };
                    if let Err(error) = self.wait_free(held, mailbox, refused.kind(), need, wait) {
                        break Err(error);
                    }
                    slots = descriptors;
                    chain = refused;
                }
                Err((error, _)) => break Err(error),
            }
        };
        if held.reserved {
            held.reserved = false;
            effects.unreserved = true;
            if held.waiters > 0 {
                self.room.notify_all();
            }
        }
        added
    }

    fn try_add(
        &self,
        held: &mut MutexGuard<'_, Access>,
        mailbox: &Arc<Mailbox>,
        chain: Chain,
        slots: usize,
        effects: &mut AddEffects,
    ) -> core::result::Result<(), (Error, Chain)> {
        let Some(vq) = self.vq.try_access().map(|vq| vq.as_raw()) else {
            return Err((ENODEV, chain));
        };
        if let Err(error) = mailbox.count(&chain) {
            return Err((error, chain));
        }
        let tracked_slots = if self.fair.is_some() && chain.kind() == ChainKind::Frame {
            slots
        } else {
            0
        };
        let Chain(mut flight) = chain;
        flight.mailbox = Some(mailbox.clone());
        flight.request_slots = tracked_slots;
        let (mut lists, writable) = flight.scatter();
        let token = KBox::into_raw(flight);
        let flags = generated::GFP_NOIO;
        // SAFETY: `self.access` is held and `self.vq` was live on entry.
        // `Queue::retire` revokes `self.vq` and then locks `self.access`
        // before the device is reset or its queues are freed, so `vq` stays
        // live for this call. The lists contain pages that the flight owns or
        // has a reference to until the device returns its token.
        let added = to_result(unsafe {
            generated::virtqueue_add_sgs(vq, lists.as_mut_ptr(), 1, writable, token.cast(), flags)
        });
        if let Err(error) = added {
            // SAFETY: the queue did not accept the token, which is the box
            // made above.
            let mut flight = unsafe { KBox::from_raw(token) };
            flight.mailbox = None;
            flight.request_slots = 0;
            let uncounted = mailbox.uncount(&flight);
            if let Some(wake) = uncounted.wake {
                effects.wake = Some(wake);
            }
            if let Some(close) = uncounted.close {
                self.add_close(held, mailbox, close, effects);
            }
            return Err((error, Chain(flight)));
        }
        if tracked_slots != 0 {
            mailbox.acquire_request_slots(tracked_slots);
        }
        if let Some(vq) = self.vq.try_access() {
            // SAFETY: `self.access` is held and `vq` is live while the guard is held.
            if unsafe { generated::virtqueue_kick_prepare(vq.as_raw()) } {
                effects.kick = true;
            }
        }
        Ok(())
    }

    fn finish_add(&self, held: MutexGuard<'_, Access>, effects: AddEffects) {
        drop(held);
        if effects.kick {
            if let Some(vq) = self.vq.try_access() {
                // SAFETY: `vq` is live while the guard is held, and
                // `virtqueue_notify` does not sleep.
                unsafe { generated::virtqueue_notify(vq.as_raw()) };
            }
        }
        if effects.unreserved {
            if let Some(fair) = &self.fair {
                fair.notify_slots_available(1);
            }
        }
        if let Some(wake) = effects.wake {
            wake.on_deferred();
        }
    }

    fn is_revoked(&self) -> bool {
        self.vq.try_access().is_none()
    }

    fn try_add_close(
        &self,
        held: &mut MutexGuard<'_, Access>,
        mailbox: &Arc<Mailbox>,
        close: Chain,
        effects: &mut AddEffects,
    ) -> Option<Chain> {
        match self.try_add(held, mailbox, close, 0, effects) {
            Ok(()) => None,
            Err((error, close)) if error == ENOSPC && !self.is_revoked() => Some(close),
            Err((error, _)) => {
                if error != ENODEV {
                    pr_warn!(
                        "the close chain of a channel was not made available: {:?}\n",
                        error
                    );
                }
                None
            }
        }
    }

    fn add_close(
        &self,
        held: &mut MutexGuard<'_, Access>,
        mailbox: &Arc<Mailbox>,
        close: Chain,
        effects: &mut AddEffects,
    ) {
        if let Some(close) = self.try_add_close(held, mailbox, close, effects) {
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
        if self.is_revoked() {
            return None;
        }
        let mut effects = AddEffects::new();
        let remaining = self.try_add_close(&mut held, mailbox, close, &mut effects);
        self.finish_add(held, effects);
        remaining
    }

    pub(super) fn enqueue_close(&self, mailbox: &Arc<Mailbox>, close: Chain) {
        let mut held = self.access.lock();
        if self.is_revoked() {
            return;
        }
        let mut effects = AddEffects::new();
        self.add_close(&mut held, mailbox, close, &mut effects);
        self.finish_add(held, effects);
    }

    fn drain_pending_closes(&self, held: &mut MutexGuard<'_, Access>, effects: &mut AddEffects) {
        while let Some((mailbox, close)) = held.pending_closes.pop() {
            if let Some(close) = self.try_add_close(held, &mailbox, close, effects) {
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

    /// # Safety
    ///
    /// `self.access` is held and `vq` is live for the duration of the call.
    unsafe fn reap_into(&self, vq: *mut generated::virtqueue, reaped: &mut Reaped) {
        let mut written = 0;
        loop {
            // SAFETY: `self.access` is held and `vq` is live, as the caller
            // ensures.
            let token = unsafe { generated::virtqueue_get_buf(vq, &mut written) };
            if token.is_null() {
                return;
            }
            // SAFETY: every token on the queue is a flight that `add` made
            // available, and the device returned this one.
            let mut flight = unsafe { KBox::from_raw(token.cast::<Flight>()) };
            flight.written = written;
            reaped.push(flight);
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
        if !self.vq.revoke() {
            return;
        }
        let held = self.access.lock();
        drop(held);
        self.room.notify_all();
    }

    pub(super) fn wake(&self) {
        let held = self.access.lock();
        let notify = held.waiters > 0;
        drop(held);
        if notify {
            self.room.notify_all();
        }
    }

    /// # Safety
    ///
    /// `retire` has already returned, the device has been reset so no queue
    /// callback can run, and `bound` stays unrevoked until `del_vqs`.
    pub(super) unsafe fn give_back_all(
        &self,
        bound: &Revocable<super::BoundDevice>,
        index: usize,
    ) {
        // SAFETY: the work is part of the queue. The reset ended the queue
        // callbacks, so once the work queued last has run, no other runs.
        unsafe { bindings::flush_work(Work::raw_get(&self.work)) };
        let mut reaped = Reaped::new();
        let mut held = self.access.lock();
        if let Some(bound) = bound.try_access() {
            let vq = bound.vqs[index];
            // SAFETY: `self.access` is held and `bound` keeps `vq` live.
            unsafe { self.reap_into(vq, &mut reaped) };
            loop {
                // SAFETY: `self.access` is held, the device is reset, and
                // `bound` keeps `vq` live.
                let token = unsafe { generated::virtqueue_detach_unused_buf(vq) };
                if token.is_null() {
                    break;
                }
                // SAFETY: every token on the queue is a flight that `add` made
                // available, and the device will not use this one.
                let mut flight = unsafe { KBox::from_raw(token.cast::<Flight>()) };
                flight.written = 0;
                reaped.push(flight);
            }
        }
        for (mailbox, Chain(mut flight)) in core::mem::take(&mut held.pending_closes) {
            flight.mailbox = Some(mailbox);
            flight.written = 0;
            reaped.push(flight);
        }
        drop(held);
        self.room.notify_all();
        self.deliver_reaped(reaped.head, false);
    }

    pub(super) fn schedule(self: &Arc<Self>) {
        drop(self.workqueue.queue().enqueue(self.clone()));
    }
}

impl WorkItem for Queue {
    type Pointer = Arc<Queue>;

    fn run(queue: Arc<Queue>) {
        let mut reaped = Reaped::new();
        let mut held = queue.access.lock();
        let Some(vq) = queue.vq.try_access() else {
            return;
        };
        loop {
            // SAFETY: `self.access` is held and `vq` is live while the guard is held.
            unsafe { generated::virtqueue_disable_cb(vq.as_raw()) };
            // SAFETY: as above.
            unsafe { queue.reap_into(vq.as_raw(), &mut reaped) };
            // SAFETY: as above.
            if unsafe { generated::virtqueue_enable_cb(vq.as_raw()) } {
                break;
            }
        }
        drop(vq);
        let mut effects = AddEffects::new();
        queue.drain_pending_closes(&mut held, &mut effects);
        let notify = reaped.count > 0 && held.waiters > 0;
        queue.finish_add(held, effects);
        if notify {
            queue.room.notify_all();
        }
        if reaped.count > 0 {
            if let Some(fair) = &queue.fair {
                fair.notify_slots_available(reaped.count);
            }
        }
        queue.deliver_reaped(reaped.head, true);
    }
}

pub struct Room<'a> {
    queue: &'a Queue,
    mailbox: &'a Arc<Mailbox>,
    held: MutexGuard<'a, Access>,
    slots: usize,
    wait: Wait,
    turn: Option<FairTurn<'a>>,
}

impl<'a> Room<'a> {
    pub(super) fn with_turn(mut self, turn: FairTurn<'a>) -> Self {
        self.turn = Some(turn);
        self
    }

    pub fn make_available(self, chain: Chain) -> Result {
        let Self {
            queue,
            mailbox,
            mut held,
            slots,
            wait,
            turn,
        } = self;
        let mut effects = AddEffects::new();
        let added = queue.add(&mut held, mailbox, chain, slots, wait, &mut effects);
        let queue_has_free = queue.has_free(&held);
        queue.finish_add(held, effects);
        if let Some(turn) = turn {
            turn.finish(queue_has_free);
        }
        added
    }
}
