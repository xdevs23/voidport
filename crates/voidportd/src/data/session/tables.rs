use std::sync::{Arc, MutexGuard, PoisonError};

use rustix::io::Errno;
use voidport_memory::Promise;

use super::Session;
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::handle::HandleTable;
use crate::data::leases::Leases;
use crate::data::locks::{LockSets, SynthesizedFlocks};
use crate::data::node::{Node, NodeRoom, NodeTable};
use crate::data::recall::Recalls;

impl Session {
    pub fn nodes(&self) -> MutexGuard<'_, NodeTable> {
        self.nodes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `count` places in the node table, which parks while the host fails
    /// their reservation.
    pub async fn promise_nodes(&self, count: usize) -> Promise {
        self.node_places
            .promise(count, |attempt| self.nodes().promise(attempt, count))
            .await
    }

    /// `count` places in the node table without waiting.
    pub fn try_promise_nodes(&self, count: usize) -> Option<Promise> {
        self.node_places
            .optional(count, |attempt| self.nodes().promise(attempt, count))
    }

    /// A place in the node table for a request that admits a node, and the
    /// room of its number, which park while the host fails their reservation.
    pub async fn node_room(&self) -> NodeRoom {
        let nodes = self.promise_nodes(1).await;
        NodeRoom::new(nodes, self.ino.room(1).await)
    }

    /// One more place in `room`, without waiting. `false` when the host fails
    /// the reservation.
    pub fn widen_node_room(&self, room: &mut NodeRoom) -> bool {
        let (Some(nodes), Some(inos)) = (self.try_promise_nodes(1), self.ino.try_room(1)) else {
            return false;
        };
        room.widen(nodes, inos);
        true
    }

    /// A place in the handle table for a request that opens a handle, which
    /// parks while the host refuses its room.
    pub async fn handle_place(&self) -> Promise {
        self.handle_places
            .promise(1, |attempt| self.handles().promise(attempt))
            .await
    }

    /// A place in the lock sets for a request that joins one, which parks
    /// while the host refuses its room.
    pub async fn lock_set_place(&self) -> Promise {
        self.lock_set_places
            .promise(1, |attempt| self.locks.promise(attempt))
            .await
    }

    pub fn handles(&self) -> MutexGuard<'_, HandleTable> {
        self.handles.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// For an operation that opens a host descriptor of its own, which makes
    /// room in the node cache where the host has none left
    /// ([`DescriptorBudget::open_making_room`]).
    #[must_use]
    pub fn descriptor_budget(&self) -> &DescriptorBudget {
        &self.budget
    }

    pub fn recalls(&self) -> &Arc<Recalls> {
        &self.recalls
    }

    pub fn leases(&self) -> &Arc<Leases> {
        &self.leases
    }

    pub fn locks(&self) -> &Arc<LockSets> {
        &self.locks
    }

    pub fn synthesized_flocks(&self) -> &Arc<SynthesizedFlocks> {
        &self.synthesized_flocks
    }

    pub fn node(&self, id: u64) -> Result<Node, Errno> {
        self.nodes().get(id).ok_or(Errno::STALE)
    }

    pub fn directory(&self, id: u64) -> Result<Node, Errno> {
        let node = self.node(id)?;
        if node.is_directory() {
            Ok(node)
        } else {
            Err(Errno::NOTDIR)
        }
    }
}
