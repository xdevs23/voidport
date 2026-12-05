//! A queue that stopped is never accessed again. The chains it handed on may
//! still be in flight, so every read and write of guest memory they make first
//! checks the open flag of the queue ([`Started::access`]), and stopping clears
//! it: the stop waits for the accesses already under way, and every later one
//! finds the flag cleared and accesses nothing. The stop then puts back every
//! chain still in flight with nothing written into it, since the frontend has
//! the position of the queue from then on and the driver waits for each chain
//! it made available. A chain that finishes after the stop is not put back a
//! second time.

use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard};

use tokio::io::unix::AsyncFd;
use tokio::runtime::Handle;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use virtio_queue::{DescriptorChain, Queue, QueueOwnedT as _, QueueT as _};
use vm_memory::GuestMemoryMmap;
use voidport_memory::{Memory, Reserved};
use voidport_vhost::eventfd;
use voidport_vhost::inflight::Slot;
use voidport_vhost::queue::{self, Features, Layout};

use super::guest::{Chain, Mapped};
use crate::data::conn::Channels;

#[derive(Debug, thiserror::Error)]
pub(super) enum StartError {
    #[error("the queue was started before its size and layout were set")]
    Unset,
    #[error("the size or the layout of the queue does not make a queue")]
    Invalid(#[source] voidport_vhost::Error),
    #[error("the kick eventfd cannot be read without blocking")]
    Kick(#[source] io::Error),
}

#[derive(Debug, thiserror::Error)]
pub(super) enum StopError {
    #[error("a chain in flight could not be put back")]
    PutBack(#[source] virtio_queue::Error),
}

#[derive(Debug, Default)]
pub(super) struct Ring {
    size: Option<u16>,
    base: u16,
    layout: Option<Layout>,
    call: Arc<Notifier>,
    err: Arc<Notifier>,
    switch: Arc<Switch>,
    started: Option<Running>,
}

#[derive(Debug)]
struct Running {
    started: Arc<Started>,
    kicks: JoinHandle<()>,
}

impl Ring {
    pub(super) fn set_size(&mut self, size: u16) {
        self.size = Some(size);
    }

    pub(super) fn set_base(&mut self, base: u16) {
        self.base = base;
    }

    pub(super) fn set_layout(&mut self, layout: Layout) {
        self.layout = Some(layout);
    }

    pub(super) fn size(&self) -> Option<u16> {
        self.size
    }

    pub(super) fn set_call(&self, call: Option<File>) {
        self.call.set(call);
    }

    pub(super) fn set_err(&self, err: Option<File>) {
        self.err.set(err);
    }

    pub(super) fn enable(&self, enabled: bool) {
        self.switch.set(enabled);
    }

    /// The kick eventfd is made to read without blocking: it is the file
    /// description the frontend shares with the notifier of the guest, which
    /// only the device reads. A queue whose frontend did not negotiate the
    /// vhost-user protocol features handles the chains of the driver from its
    /// start, and one whose frontend did waits to be enabled.
    pub(super) fn start(
        &mut self,
        kick: File,
        mapped: &Arc<Mapped>,
        features: Features,
        serving: &Serving,
        in_flight: Option<Slot>,
    ) -> Result<(), StartError> {
        let Serving {
            channels,
            memory,
            runtime,
        } = serving;
        let kick = OwnedFd::from(kick);
        eventfd::read_without_blocking(&kick).map_err(StartError::Kick)?;
        let started = match self.started.take() {
            Some(running) => {
                running.kicks.abort();
                running.started
            }
            None => Arc::new(Started {
                tracked: Mutex::new(Tracked::new(
                    self.queue(&mapped.get(), features)?,
                    in_flight,
                )),
                open: RwLock::new(true),
                call: Arc::clone(&self.call),
                err: Arc::clone(&self.err),
                switch: Arc::clone(&self.switch),
            }),
        };
        if !features.enables {
            self.switch.set(true);
        }
        let _entered = runtime.enter();
        let kick = AsyncFd::new(kick).map_err(StartError::Kick)?;
        let kicks = runtime.spawn(serve_kicks(
            Arc::clone(&started),
            kick,
            Arc::clone(mapped),
            Arc::clone(channels),
            Arc::clone(memory),
        ));
        self.started = Some(Running { started, kicks });
        Ok(())
    }

    /// # Errors
    ///
    /// [`StopError`] when a chain in flight could not be put back. The record
    /// still marks it, and the queue is stopped all the same.
    pub(super) fn stop(&mut self, memory: &GuestMemoryMmap) -> Result<u16, StopError> {
        self.switch.set(false);
        let stopped = match self.started.take() {
            Some(running) => {
                running.kicks.abort();
                running.started.stop(memory).map(|base| self.base = base)
            }
            None => Ok(()),
        };
        self.call.set(None);
        stopped.map(|()| self.base)
    }

    fn queue(&self, memory: &GuestMemoryMmap, features: Features) -> Result<Queue, StartError> {
        let (Some(size), Some(layout)) = (self.size, self.layout) else {
            return Err(StartError::Unset);
        };
        queue::split(memory, size, layout, features, self.base).map_err(StartError::Invalid)
    }
}

/// What the kicks tasks of the queues of a device serve their chains with.
#[derive(Debug)]
pub(super) struct Serving {
    pub(super) channels: Arc<Channels>,
    /// The memory of the data plane, which the rooms of the queues come from.
    pub(super) memory: Arc<Memory>,
    pub(super) runtime: Handle,
}

/// An eventfd of a queue that the device signals: the call eventfd, through
/// which the driver learns of chains put back, or the err eventfd, through
/// which the frontend learns that the queue broke.
#[derive(Debug, Default)]
struct Notifier(Mutex<Option<File>>);

impl Notifier {
    fn set(&self, file: Option<File>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = file;
    }

    fn signal(&self) {
        let file = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(file) = file.as_ref()
            && let Err(error) = eventfd::signal(file)
        {
            tracing::warn!(%error, "an eventfd of a queue could not be signalled");
        }
    }
}

#[derive(Debug, Default)]
struct Switch {
    enabled: AtomicBool,
    changed: Notify,
}

impl Switch {
    fn set(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
        self.changed.notify_one();
    }

    fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }
}

type Chains = Reserved<DescriptorChain<Arc<GuestMemoryMmap>>>;

#[derive(Debug)]
struct Tracked {
    queue: Queue,
    /// Whether each descriptor heads a chain in flight. `None` until the
    /// kicks of the queue have obtained its room.
    pulled: Option<Reserved<bool>>,
    in_flight: Option<Slot>,
}

impl Tracked {
    fn new(queue: Queue, in_flight: Option<Slot>) -> Self {
        let in_flight = in_flight.map(|mut slot| {
            slot.start(queue.next_used());
            slot
        });
        Self {
            queue,
            pulled: None,
            in_flight,
        }
    }

    /// # Panics
    ///
    /// When the kicks of the queue have not obtained its record.
    fn pull(&mut self, head: u16) -> Result<(), virtio_queue::Error> {
        let pulled = self
            .pulled
            .as_mut()
            .expect("chains are pulled only after the record of the queue is made")
            .get_mut(usize::from(head))
            .ok_or(virtio_queue::Error::InvalidDescriptorIndex)?;
        *pulled = true;
        if let Some(slot) = &mut self.in_flight {
            slot.take(head);
        }
        Ok(())
    }

    fn put_back(
        &mut self,
        memory: &GuestMemoryMmap,
        head: u16,
        written: u32,
    ) -> Result<(), virtio_queue::Error> {
        if let Some(pulled) = self
            .pulled
            .as_mut()
            .and_then(|pulled| pulled.get_mut(usize::from(head)))
        {
            *pulled = false;
        }
        match &self.in_flight {
            Some(slot) => slot.put_back(&mut self.queue, memory, head, written),
            None => self.queue.add_used(memory, head, written),
        }
    }

    /// Pulls every chain available into `chains`, and returns whether more
    /// became available meanwhile.
    fn pull_available(
        &mut self,
        memory: &Arc<GuestMemoryMmap>,
        chains: &mut Chains,
    ) -> Result<bool, virtio_queue::Error> {
        self.queue.disable_notification(&**memory)?;
        for chain in self.queue.iter(Arc::clone(memory))? {
            // The queue yields at most as many chains as it has descriptors,
            // which is the room of `chains`.
            chains
                .push_within(chain)
                .map_err(|_| virtio_queue::Error::InvalidAvailRingIndex)?;
        }
        for chain in chains.iter() {
            self.pull(chain.head_index())?;
        }
        self.queue.enable_notification(&**memory)
    }

    /// Puts back every chain of `chains`, which were pulled and not handed
    /// on, with nothing written, and returns whether the driver is to be
    /// signalled. A head past the queue names no chain to put back.
    fn put_back_unhanded(
        &mut self,
        memory: &GuestMemoryMmap,
        chains: &mut Chains,
    ) -> Result<bool, virtio_queue::Error> {
        let size = self.queue.size();
        let mut any = false;
        for chain in chains.drain(..) {
            let head = chain.head_index();
            if head < size {
                self.put_back(memory, head, 0)?;
                any = true;
            }
        }
        Ok(any && self.queue.needs_notification(memory)?)
    }

    /// Whether a chain was in flight. A queue whose record is not made yet has
    /// pulled no chain.
    fn put_back_in_flight(
        &mut self,
        memory: &GuestMemoryMmap,
    ) -> Result<bool, virtio_queue::Error> {
        let mut any = false;
        for head in 0..self.queue.size() {
            let pulled = self.pulled.as_ref().map(|pulled| pulled[usize::from(head)]);
            if pulled == Some(true) {
                self.put_back(memory, head, 0)?;
                any = true;
            }
        }
        Ok(any)
    }
}

#[derive(Debug)]
pub(super) struct Started {
    tracked: Mutex<Tracked>,
    open: RwLock<bool>,
    call: Arc<Notifier>,
    err: Arc<Notifier>,
    switch: Arc<Switch>,
}

impl Started {
    pub(super) fn access(&self) -> Option<RwLockReadGuard<'_, bool>> {
        let open = self.open.read().unwrap_or_else(PoisonError::into_inner);
        (*open).then_some(open)
    }

    pub(super) fn finish(&self, memory: &GuestMemoryMmap, head: u16, written: u32) {
        let Some(_open) = self.access() else {
            return;
        };
        let signal = {
            let mut tracked = self.tracked();
            tracked
                .put_back(memory, head, written)
                .and_then(|()| tracked.queue.needs_notification(memory))
        };
        match signal {
            Ok(true) => self.call.signal(),
            Ok(false) => {}
            Err(error) => tracing::warn!(%error, "a finished chain could not be put back"),
        }
    }

    /// The chains are pulled during one access with the queue locked, and
    /// handed on once both are over: a chain that finishes at once puts itself
    /// back through both.
    /// `chains` has room for as many chains as the queue has descriptors,
    /// which bounds the chains available at once. A failure puts back the
    /// chains pulled and not handed on, with nothing written.
    fn hand_available_chains(
        self: &Arc<Self>,
        mapped: &Arc<Mapped>,
        channels: &Arc<Channels>,
        chains: &mut Chains,
    ) -> Result<(), virtio_queue::Error> {
        loop {
            let more = {
                let Some(_open) = self.access() else {
                    return Ok(());
                };
                let memory = mapped.get();
                let mut tracked = self.tracked();
                let pulled = tracked.pull_available(&memory, chains);
                if pulled.is_err() {
                    match tracked.put_back_unhanded(&memory, chains) {
                        Ok(true) => self.call.signal(),
                        Ok(false) => {}
                        Err(error) => tracing::warn!(
                            %error,
                            "a chain that was not handed on could not be put back"
                        ),
                    }
                }
                pulled?
            };
            for chain in chains.drain(..) {
                channels.serve(Chain::new(Arc::clone(self), Arc::clone(mapped), chain));
            }
            if !more {
                return Ok(());
            }
        }
    }

    /// A chain that cannot be put back leaves the slot marking the chains not
    /// put back, so the keeper takes the queue over and puts them back once
    /// the stop fails.
    fn stop(&self, memory: &GuestMemoryMmap) -> Result<u16, StopError> {
        *self.open.write().unwrap_or_else(PoisonError::into_inner) = false;
        let mut tracked = self.tracked();
        let signal = tracked
            .put_back_in_flight(memory)
            .and_then(|any| Ok(any && tracked.queue.needs_notification(memory)?))
            .map_err(StopError::PutBack)?;
        if signal {
            self.call.signal();
        }
        if let Some(slot) = &tracked.in_flight {
            slot.release();
        }
        Ok(tracked.queue.next_avail())
    }

    fn tracked(&self) -> MutexGuard<'_, Tracked> {
        self.tracked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Room for the chains of one kick, and the record of the chains in
    /// flight, which a queue started again already has. A kicks task of an
    /// earlier start may still run for a moment after its abort, so the
    /// record is set only where it is still missing, under one guard.
    async fn room(&self, memory: &Arc<Memory>) -> Chains {
        let size = usize::from(self.tracked().queue.size());
        if self.tracked().pulled.is_none() {
            let mut pulled = memory.reserved(size).await;
            pulled.resize(size, false);
            let _made_meanwhile = self.tracked().pulled.get_or_insert(pulled);
        }
        memory.reserved(size).await
    }
}

/// Signals the err eventfd of the queue once the queue is not handled any
/// more.
async fn serve_kicks(
    started: Arc<Started>,
    kick: AsyncFd<OwnedFd>,
    mapped: Arc<Mapped>,
    channels: Arc<Channels>,
    memory: Arc<Memory>,
) {
    handle_kicks_until_broken(&started, &kick, &mapped, &channels, &memory).await;
    started.err.signal();
}

/// Hands on the chains once at the start too, since chains may be waiting from
/// before it. Its room parks until the memory of the data plane gives it, and
/// the task handles a chain only after that wait ends. Returns once the queue
/// cannot be handled any more.
async fn handle_kicks_until_broken(
    started: &Arc<Started>,
    kick: &AsyncFd<OwnedFd>,
    mapped: &Arc<Mapped>,
    channels: &Arc<Channels>,
    memory: &Arc<Memory>,
) {
    let mut chains = started.room(memory).await;
    loop {
        if started.switch.enabled()
            && let Err(error) = started.hand_available_chains(mapped, channels, &mut chains)
        {
            tracing::warn!(%error, "a queue the driver broke is not handled any more");
            return;
        }
        tokio::select! {
            readable = kick.readable() => {
                let mut ready = match readable {
                    Ok(ready) => ready,
                    Err(error) => {
                        tracing::warn!(%error, "the kicks of a queue cannot be read");
                        return;
                    }
                };
                // A read resets the count of the eventfd, so the next read
                // finds it at zero and clears the readiness.
                loop {
                    match ready.try_io(|kick| eventfd::read(kick.get_ref())) {
                        Ok(Ok(_)) => {}
                        Ok(Err(error)) => {
                            tracing::warn!(%error, "the kicks of a queue cannot be read");
                            return;
                        }
                        Err(_empty) => break,
                    }
                }
            }
            () = started.switch.changed.notified() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::alloc::Layout;

    use voidport_test_alloc::Allocations;

    use super::*;
    use crate::tests::ALLOC;

    const SIZE: u16 = 16;

    fn started() -> Started {
        Started {
            tracked: Mutex::new(Tracked::new(Queue::new(SIZE).expect("a queue"), None)),
            open: RwLock::new(true),
            call: Arc::default(),
            err: Arc::default(),
            switch: Arc::default(),
        }
    }

    #[tokio::test]
    async fn a_parked_room_keeps_the_record_an_earlier_start_made_meanwhile() {
        let memory = Memory::host();
        let started = started();
        let record = Layout::array::<bool>(usize::from(SIZE)).expect("a record");
        let refusal = ALLOC.refusal();
        refusal.refuse(&[Allocations::Exactly(record)]);
        let mut room = std::pin::pin!(started.room(&memory));
        let room_pending = crate::data::tests::pending(&mut room).await;
        let parked = memory.parked();
        refusal.lift();
        assert!(room_pending, "the record parks");
        assert_eq!(parked, 1);

        let mut earlier = Memory::host()
            .optional(|attempt| attempt.reserved::<bool>(usize::from(SIZE)))
            .expect("a record");
        earlier.resize(usize::from(SIZE), false);
        earlier[3] = true;
        started.tracked().pulled = Some(earlier);
        memory.wake();
        let chains = room.await;
        assert_eq!(chains.capacity(), usize::from(SIZE));
        let tracked = started.tracked();
        let pulled = tracked.pulled.as_ref().expect("a record");
        assert!(
            pulled[3],
            "the chain the earlier start pulled is still in flight"
        );
    }
}
