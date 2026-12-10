// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use virtio_queue::{DescriptorChain, Queue, QueueOwnedT as _, QueueT as _};
use vm_memory::GuestMemoryMmap;
use voidport_actor::{OomError, try_vec_with_capacity};
use voidport_vhost::inflight::Slot;

#[derive(Debug)]
pub(crate) struct Tracked {
    pub(crate) queue: Queue,
    pulled: Vec<bool>,
    pub(crate) in_flight: Option<Slot>,
}

impl Tracked {
    pub(crate) fn new(queue: Queue, in_flight: Option<Slot>) -> Result<Self, OomError> {
        let size = usize::from(queue.size());
        let mut pulled = try_vec_with_capacity::<bool>(size)?;
        pulled.resize(size, false);
        let in_flight = in_flight.map(|mut slot| {
            slot.start(queue.next_used());
            slot
        });
        Ok(Self {
            queue,
            pulled,
            in_flight,
        })
    }

    pub(crate) fn mark_pulled(&mut self, head: u16) -> Result<(), virtio_queue::Error> {
        let slot = self
            .pulled
            .get_mut(usize::from(head))
            .ok_or(virtio_queue::Error::InvalidDescriptorIndex)?;
        if *slot {
            return Err(virtio_queue::Error::InvalidDescriptorIndex);
        }
        *slot = true;
        if let Some(in_flight) = &mut self.in_flight {
            in_flight.take(head);
        }
        Ok(())
    }

    pub(crate) fn put_back(
        &mut self,
        memory: &GuestMemoryMmap,
        head: u16,
        written: u32,
    ) -> Result<(), virtio_queue::Error> {
        let slot = self
            .pulled
            .get_mut(usize::from(head))
            .ok_or(virtio_queue::Error::InvalidDescriptorIndex)?;
        if !*slot {
            return Ok(());
        }
        *slot = false;
        match &self.in_flight {
            Some(in_flight) => in_flight.put_back(&mut self.queue, memory, head, written),
            None => self.queue.add_used(memory, head, written),
        }
    }

    pub(crate) fn pull_available(
        &mut self,
        memory: &Arc<GuestMemoryMmap>,
        chains: &mut Vec<DescriptorChain<Arc<GuestMemoryMmap>>>,
        pulled_heads: &mut Vec<u16>,
    ) -> Result<bool, virtio_queue::Error> {
        let cap = usize::from(self.queue.size());
        pulled_heads.clear();
        self.queue.disable_notification(&**memory)?;
        for chain in self.queue.iter(Arc::clone(memory))? {
            if chains.len() >= cap {
                return Err(virtio_queue::Error::InvalidAvailRingIndex);
            }
            chains.push(chain);
        }
        for chain in chains.iter() {
            let head = chain.head_index();
            self.mark_pulled(head)?;
            pulled_heads.push(head);
        }
        self.queue.enable_notification(&**memory)
    }

    pub(crate) fn put_back_heads(
        &mut self,
        memory: &GuestMemoryMmap,
        heads: &mut Vec<u16>,
    ) -> Result<bool, virtio_queue::Error> {
        let mut any = false;
        for head in heads.drain(..) {
            self.put_back(memory, head, 0)?;
            any = true;
        }
        Ok(any && self.queue.needs_notification(memory)?)
    }

    pub(crate) fn put_back_in_flight(
        &mut self,
        memory: &GuestMemoryMmap,
    ) -> Result<bool, virtio_queue::Error> {
        let mut any = false;
        for head in 0..self.queue.size() {
            if self.pulled.get(usize::from(head)).copied() == Some(true) {
                self.put_back(memory, head, 0)?;
                any = true;
            }
        }
        Ok(any)
    }
}
