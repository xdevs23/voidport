//! One queue of the device, as QEMU set it up, and as the keeper runs it while
//! voidportd is away. The keeper puts every chain back with nothing written into
//! it, which to the driver of the guest is a chain whose channel is not open, so
//! the session on the channel has ended as over a lost connection. The chains
//! voidportd had in flight are put back first, in the order in which it pulled
//! them.

use std::fs::File;
use std::sync::Arc;

use vhost::vhost_user::{Frontend, VhostUserFrontend as _};
use vhost::{VhostBackend as _, VringConfigData};
use virtio_queue::{Queue, QueueOwnedT as _, QueueT as _};
use vm_memory::GuestMemoryMmap;
use voidport_vhost::backend::Address;
use voidport_vhost::eventfd;
use voidport_vhost::inflight::Inflight;
use voidport_vhost::queue::{self, Features};

use crate::memory::Memory;
use crate::server::{HandOverError, eventfd_of};

#[derive(Debug, thiserror::Error)]
pub(crate) enum Broken {
    #[error("the queue does not lie in the guest memory")]
    Setup(#[from] voidport_vhost::Error),
    #[error("the driver broke the rings of the queue")]
    Rings(#[from] virtio_queue::Error),
    #[error("the queue was started before its size and address were set")]
    Unset,
    #[error("voidportd ran the queue without a record of the chains it had in flight")]
    Untracked,
}

#[derive(Debug, Default)]
pub(crate) struct Ring {
    size: Option<u16>,
    address: Option<Address>,
    kick: Option<File>,
    call: Option<File>,
    err: Option<File>,
    enabled: bool,
    tracked_in: Option<Arc<Inflight>>,
    runner: Runner,
}

/// Which side runs the queue.
#[derive(Debug)]
enum Runner {
    /// No side runs the queue, which goes on from `base` once it starts.
    Nobody {
        base: u16,
    },
    Keeper(Queue),
    /// voidportd went on from `base`. Only the used ring and the record show
    /// how far it got.
    Voidportd {
        base: u16,
    },
}

impl Default for Runner {
    fn default() -> Self {
        Self::Nobody { base: 0 }
    }
}

impl Runner {
    /// The position of the next chain to pull, as far as the keeper knows it.
    fn position(&self) -> u16 {
        match self {
            Self::Nobody { base } | Self::Voidportd { base } => *base,
            Self::Keeper(queue) => queue.next_avail(),
        }
    }
}

impl Ring {
    pub(crate) fn size(&self) -> Option<u16> {
        self.size
    }

    pub(crate) fn set_size(&mut self, size: u16) {
        self.size = Some(size);
    }

    pub(crate) fn set_address(&mut self, address: Address, memory: &Memory) -> bool {
        if address.layout(memory.translations()).is_none() {
            return false;
        }
        self.address = Some(address);
        true
    }

    pub(crate) fn config(&self) -> Option<VringConfigData> {
        let size = self.size.unwrap_or_default();
        self.address.map(|address| VringConfigData {
            queue_max_size: size,
            queue_size: size,
            flags: address.flags,
            desc_table_addr: address.descriptors,
            used_ring_addr: address.used,
            avail_ring_addr: address.available,
            log_addr: Some(address.log),
        })
    }

    /// A queue the keeper runs goes on from its own position.
    pub(crate) fn set_base(&mut self, base: u16) {
        match &mut self.runner {
            Runner::Nobody { base: position } | Runner::Voidportd { base: position } => {
                *position = base;
            }
            Runner::Keeper(_) => {}
        }
    }

    pub(crate) fn set_call(&mut self, call: Option<File>) {
        self.call = call;
    }

    pub(crate) fn set_err(&mut self, err: Option<File>) {
        self.err = err;
    }

    pub(crate) fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub(crate) fn served_kick(&self) -> Option<&File> {
        match self.runner {
            Runner::Keeper(_) => self.kick.as_ref(),
            Runner::Nobody { .. } | Runner::Voidportd { .. } => None,
        }
    }

    pub(crate) fn started(&self) -> bool {
        self.kick.is_some()
    }

    /// Starts the queue with `kick`, in `memory`, for the keeper to run. A
    /// queue the keeper runs already goes on from its own position.
    pub(crate) fn start(
        &mut self,
        kick: File,
        memory: &Memory,
        features: Features,
    ) -> Result<(), Broken> {
        let queue = self.started_queue(kick, memory, features)?;
        if !matches!(self.runner, Runner::Keeper(_)) {
            self.runner = Runner::Keeper(queue);
        }
        Ok(())
    }

    /// Starts the queue with `kick`, in `memory`, for voidportd to run.
    pub(crate) fn start_for_voidportd(
        &mut self,
        kick: File,
        memory: &Memory,
        features: Features,
    ) -> Result<(), Broken> {
        let _voidportd_runs_its_own = self.started_queue(kick, memory, features)?;
        self.runner = Runner::Voidportd {
            base: self.runner.position(),
        };
        Ok(())
    }

    /// Sets `kick` once the queue lies in `memory`, and returns the queue
    /// from the current position.
    fn started_queue(
        &mut self,
        kick: File,
        memory: &Memory,
        features: Features,
    ) -> Result<Queue, Broken> {
        let queue = self
            .queue(memory, features, self.runner.position())
            .ok_or(Broken::Unset)??;
        self.kick = Some(kick);
        Ok(queue)
    }

    pub(crate) fn track_in(&mut self, record: &Arc<Inflight>) {
        self.tracked_in = Some(Arc::clone(record));
    }

    pub(crate) fn release(&mut self, index: u8) {
        if let Some(slot) = self.slot(index) {
            slot.release();
        }
        self.tracked_in = None;
    }

    pub(crate) fn stop(&mut self) -> u16 {
        let base = self.runner.position();
        self.runner = Runner::Nobody { base };
        self.kick = None;
        self.call = None;
        self.enabled = false;
        base
    }

    pub(crate) fn break_off(&mut self) {
        let _position = self.stop();
    }

    pub(crate) fn replay(
        &mut self,
        index: u8,
        frontend: &mut Frontend,
        record: Option<&Arc<Inflight>>,
    ) -> Result<(), HandOverError> {
        let at = usize::from(index);
        if let Some(size) = self.size {
            frontend.set_vring_num(at, size)?;
            if let Some(config) = self.config() {
                frontend.set_vring_addr(at, &config)?;
            }
        }
        let base = self.runner.position();
        frontend.set_vring_base(at, base)?;
        if let Some(call) = &self.call {
            frontend.set_vring_call(at, &eventfd_of(call)?)?;
        }
        if let Some(err) = &self.err {
            frontend.set_vring_err(at, &eventfd_of(err)?)?;
        }
        if let Some(kick) = &self.kick {
            frontend.set_vring_kick(at, &eventfd_of(kick)?)?;
            self.tracked_in = record.cloned();
            self.runner = Runner::Voidportd { base };
        }
        if self.enabled {
            frontend.set_vring_enable(at, true)?;
        }
        Ok(())
    }

    /// Runs the queue at `index` in the keeper once voidportd, which ran it,
    /// has gone. Every chain pulled by voidportd is on the used ring or in
    /// flight, so the queue goes on from the used index plus the chains in
    /// flight. Each chain shown in flight by the record is put back first,
    /// with nothing written. A slot released by voidportd is empty, since
    /// voidportd releases it only once every chain pulled by voidportd is
    /// put back. A queue run by the keeper is left as it is, with its signal
    /// state.
    ///
    /// # Errors
    ///
    /// [`Broken`] when the queue does not lie in `memory`, the driver broke
    /// its rings, or the queue has no slot, so nothing shows the chains in
    /// flight, which going on from the used index would pull again.
    pub(crate) fn take_over(
        &mut self,
        index: u8,
        memory: &Memory,
        features: Features,
    ) -> Result<(), Broken> {
        let Runner::Voidportd { base } = self.runner else {
            return Ok(());
        };
        let Some(queue) = self.queue(memory, features, base) else {
            return Ok(());
        };
        let mut queue = queue?;
        let used = queue.next_used();
        let slot = self.slot(index).ok_or(Broken::Untracked)?;
        let heads = slot.in_flight(used).unwrap_or_default();
        queue.set_next_avail(
            heads
                .iter()
                .fold(used, |position, _| position.wrapping_add(1)),
        );
        for &head in &heads {
            queue.add_used(memory.mapped(), head, 0)?;
        }
        if !heads.is_empty() && queue.needs_notification(memory.mapped())? {
            self.signal();
        }
        slot.release();
        self.tracked_in = None;
        self.runner = Runner::Keeper(queue);
        Ok(())
    }

    pub(crate) fn serve(
        &mut self,
        memory: &GuestMemoryMmap,
        features: Features,
    ) -> Result<(), Broken> {
        let Runner::Keeper(queue) = &mut self.runner else {
            return Ok(());
        };
        if features.enables && !self.enabled {
            return Ok(());
        }
        if let Some(kick) = &self.kick
            && let Err(error) = eventfd::drain(kick)
        {
            tracing::warn!(%error, "the kicks of a queue cannot be read");
        }
        let mut finished = false;
        loop {
            queue.disable_notification(memory)?;
            let heads: Vec<u16> = queue
                .iter(memory)?
                .map(|chain| chain.head_index())
                .collect();
            for &head in &heads {
                queue.add_used(memory, head, 0)?;
            }
            finished |= !heads.is_empty();
            if !queue.enable_notification(memory)? {
                break;
            }
        }
        if finished && queue.needs_notification(memory)? {
            self.signal();
        }
        Ok(())
    }

    fn queue(
        &self,
        memory: &Memory,
        features: Features,
        base: u16,
    ) -> Option<Result<Queue, voidport_vhost::Error>> {
        let size = self.size?;
        let layout = self.address?.layout(memory.translations())?;
        Some(queue::split(memory.mapped(), size, layout, features, base))
    }

    fn slot(&self, index: u8) -> Option<voidport_vhost::inflight::Slot> {
        let record = self.tracked_in.as_ref()?;
        record.slot(u32::from(index), self.size?)
    }

    fn signal(&self) {
        if let Some(call) = &self.call
            && let Err(error) = eventfd::signal(call)
        {
            tracing::warn!(%error, "the driver could not be signalled");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use rustix::event::{EventfdFlags, eventfd};
    use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
    use vhost::vhost_user::message::VhostUserMemoryRegion;
    use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
    use virtio_queue::desc::RawDescriptor;
    use virtio_queue::desc::split::Descriptor;
    use virtio_queue::mock::{MockSplitQueue, UsedRing};
    use vm_memory::GuestAddress;
    use voidport_vhost::inflight::Slot;
    use voidport_vhost::window_files::NoWindow;

    use super::*;
    use crate::record::Record;

    const SIZE: u16 = 8;
    const MEMORY: u64 = 0x10_0000;
    const USED: u64 = 0x1000;
    /// The length voidportd writes into a chain it puts back in these tests.
    const WRITTEN: u32 = 0x10;

    /// `VRING_DESC_F_WRITE` in the 16 bits of the flags of a descriptor. A flag
    /// past them stops the build.
    const DEVICE_WRITES: u16 = {
        let [low, high, ..] = VRING_DESC_F_WRITE.to_le_bytes();
        let flag = u16::from_le_bytes([low, high]);
        assert!(flag as u32 == VRING_DESC_F_WRITE);
        flag
    };

    fn memory() -> Memory {
        let file = File::from(
            memfd_create("voidport-keeper-test", MemfdFlags::ALLOW_SEALING).expect("a memfd"),
        );
        file.set_len(MEMORY).expect("the memfd has its length");
        fcntl_add_seals(&file, SealFlags::SHRINK).expect("the memfd is sealed");
        Memory::map(
            &[VhostUserMemoryRegion::new(0, MEMORY, 0, 0)],
            vec![file],
            &NoWindow,
        )
        .expect("the memory maps")
    }

    fn make_available(queue: &MockSplitQueue<'_, GuestMemoryMmap>, heads: &[u16]) {
        for &head in heads {
            let descriptor =
                Descriptor::new(0x2000 + 0x100 * u64::from(head), 0x100, DEVICE_WRITES, 0);
            queue
                .desc_table()
                .store(head, RawDescriptor::from(descriptor))
                .expect("the table has room for it");
            let available = queue.avail().idx().load();
            queue
                .avail()
                .ring()
                .ref_at(usize::from(available % SIZE))
                .expect("the ring has room for it")
                .store(head);
            queue.avail().idx().store(available.wrapping_add(1));
        }
    }

    fn kick() -> File {
        File::from(eventfd(0, EventfdFlags::NONBLOCK).expect("an eventfd"))
    }

    fn address_of(queue: &MockSplitQueue<'_, GuestMemoryMmap>) -> Address {
        Address {
            flags: 0,
            descriptors: queue.desc_table_addr().0,
            used: USED,
            available: queue.avail_addr().0,
            log: 0,
        }
    }

    /// Returns the keeper's ring over the rings laid out by `queue`, which
    /// goes on from `base` once it starts.
    fn ring_at(memory: &Memory, queue: &MockSplitQueue<'_, GuestMemoryMmap>, base: u16) -> Ring {
        let mut ring = Ring::default();
        ring.set_size(SIZE);
        assert!(ring.set_address(address_of(queue), memory));
        ring.set_base(base);
        ring
    }

    /// Returns the queue run by voidportd from `base` on the rings laid out
    /// by `queue`.
    fn voidportd_at(
        memory: &Memory,
        queue: &MockSplitQueue<'_, GuestMemoryMmap>,
        base: u16,
    ) -> Queue {
        let layout = address_of(queue)
            .layout(memory.translations())
            .expect("the queue lies in the memory");
        queue::split(memory.mapped(), SIZE, layout, Features::default(), base).expect("a queue")
    }

    /// Returns the keeper's ring over the rings laid out by `queue`, handed to
    /// voidportd at `base` and tracked in `record`, and the queue run by
    /// voidportd on those rings.
    fn handed_ring(
        memory: &Memory,
        queue: &MockSplitQueue<'_, GuestMemoryMmap>,
        record: &Record,
        base: u16,
    ) -> (Ring, Queue) {
        let mut ring = ring_at(memory, queue, base);
        ring.start_for_voidportd(kick(), memory, Features::default())
            .expect("the queue starts");
        ring.track_in(record.inflight());
        (ring, voidportd_at(memory, queue, base))
    }

    fn pull(voidportd: &mut Queue, memory: &Memory, slot: &mut Slot) {
        for chain in voidportd
            .iter(memory.mapped())
            .expect("the rings are intact")
        {
            slot.take(chain.head_index());
        }
    }

    /// Returns the head and the length written for each chain on the used
    /// ring from position `from` on.
    fn finished(used: &UsedRing<'_, GuestMemoryMmap>, from: u16) -> Vec<(u32, u32)> {
        (0..used.idx().load().wrapping_sub(from))
            .map(|after| {
                let element = used
                    .ring()
                    .ref_at(usize::from(from.wrapping_add(after) % SIZE))
                    .expect("an entry")
                    .load();
                (element.id(), element.len())
            })
            .collect()
    }

    #[test]
    fn a_take_over_puts_back_the_chains_in_flight_and_goes_on_after_them() {
        let memory = memory();
        let queue = MockSplitQueue::create(memory.mapped(), GuestAddress(0), SIZE);
        let used = UsedRing::new(memory.mapped(), GuestAddress(USED), SIZE);
        let record = Record::create(1, SIZE).expect("a record");
        let (mut ring, mut voidportd) = handed_ring(&memory, &queue, &record, 0);

        // voidportd pulls 5, 2 and 7, and puts back 2.
        let mut slot = record.inflight().slot(0, SIZE).expect("a slot");
        slot.start(0);
        make_available(&queue, &[5, 2, 7]);
        pull(&mut voidportd, &memory, &mut slot);
        slot.put_back(&mut voidportd, memory.mapped(), 2, WRITTEN)
            .expect("the chain is put back");

        ring.take_over(0, &memory, Features::default())
            .expect("the queue is taken over");
        make_available(&queue, &[3]);
        ring.serve(memory.mapped(), Features::default())
            .expect("the queue is run");
        ring.serve(memory.mapped(), Features::default())
            .expect("the queue is run");

        assert_eq!(finished(&used, 0), [(2, WRITTEN), (5, 0), (7, 0), (3, 0)]);
        assert_eq!(slot.in_flight(4), None, "no backend tracks the queue");
    }

    #[test]
    fn a_take_over_of_a_queue_stopped_by_voidportd_goes_on_from_the_used_ring() {
        let memory = memory();
        let queue = MockSplitQueue::create(memory.mapped(), GuestAddress(0), SIZE);
        let used = UsedRing::new(memory.mapped(), GuestAddress(USED), SIZE);
        let record = Record::create(1, SIZE).expect("a record");
        let (mut ring, mut voidportd) = handed_ring(&memory, &queue, &record, 0);

        let mut slot = record.inflight().slot(0, SIZE).expect("a slot");
        slot.start(0);
        let heads = [5, 2, 7];
        make_available(&queue, &heads);
        pull(&mut voidportd, &memory, &mut slot);
        for head in heads {
            slot.put_back(&mut voidportd, memory.mapped(), head, WRITTEN)
                .expect("the chain is put back");
        }
        slot.release();

        ring.take_over(0, &memory, Features::default())
            .expect("the queue is taken over");
        make_available(&queue, &[3]);
        ring.serve(memory.mapped(), Features::default())
            .expect("the queue is run");

        assert_eq!(
            finished(&used, 0),
            [(5, WRITTEN), (2, WRITTEN), (7, WRITTEN), (3, 0)],
            "each chain is on the used ring once"
        );
    }

    #[test]
    fn a_hand_over_that_fails_after_the_kick_goes_on_from_where_voidportd_stopped() {
        let memory = memory();
        let queue = MockSplitQueue::create(memory.mapped(), GuestAddress(0), SIZE);
        let used = UsedRing::new(memory.mapped(), GuestAddress(USED), SIZE);
        let record = Record::create(1, SIZE).expect("a record");
        let mut ring = ring_at(&memory, &queue, 0);
        ring.start(kick(), &memory, Features::default())
            .expect("the queue starts");
        make_available(&queue, &[1]);
        ring.serve(memory.mapped(), Features::default())
            .expect("the queue is run");

        // The messages of the hand-over wait for no reply, so nobody reads
        // them.
        let (stream, _voidportd_end) = UnixStream::pair().expect("a socket pair");
        let mut frontend = Frontend::from_stream(stream, 1);
        ring.replay(0, &mut frontend, Some(record.inflight()))
            .expect("the queue is handed over");
        let mut voidportd = voidportd_at(&memory, &queue, 1);
        let mut slot = record.inflight().slot(0, SIZE).expect("a slot");
        slot.start(1);
        let heads = [5, 2, 7];
        make_available(&queue, &heads);
        pull(&mut voidportd, &memory, &mut slot);
        for head in heads {
            slot.put_back(&mut voidportd, memory.mapped(), head, WRITTEN)
                .expect("the chain is put back");
        }
        slot.release();

        ring.take_over(0, &memory, Features::default())
            .expect("the queue is taken over");
        make_available(&queue, &[3]);
        ring.serve(memory.mapped(), Features::default())
            .expect("the queue is run");

        assert_eq!(
            finished(&used, 0),
            [(1, 0), (5, WRITTEN), (2, WRITTEN), (7, WRITTEN), (3, 0)],
            "each chain is on the used ring once"
        );
    }

    #[test]
    fn a_take_over_counts_the_chains_in_flight_past_the_end_of_the_used_index() {
        let start = u16::MAX - 1;
        let memory = memory();
        let queue = MockSplitQueue::create(memory.mapped(), GuestAddress(0), SIZE);
        let used = UsedRing::new(memory.mapped(), GuestAddress(USED), SIZE);
        queue.avail().idx().store(start);
        used.idx().store(start);
        let record = Record::create(1, SIZE).expect("a record");
        let (mut ring, mut voidportd) = handed_ring(&memory, &queue, &record, start);

        let mut slot = record.inflight().slot(0, SIZE).expect("a slot");
        slot.start(start);
        make_available(&queue, &[5, 2, 7]);
        pull(&mut voidportd, &memory, &mut slot);
        slot.put_back(&mut voidportd, memory.mapped(), 2, WRITTEN)
            .expect("the chain is put back");

        ring.take_over(0, &memory, Features::default())
            .expect("the queue is taken over");
        make_available(&queue, &[3]);
        ring.serve(memory.mapped(), Features::default())
            .expect("the queue is run");

        assert_eq!(
            finished(&used, start),
            [(2, WRITTEN), (5, 0), (7, 0), (3, 0)]
        );
    }
}
