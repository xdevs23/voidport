use std::sync::{Arc, MutexGuard, PoisonError};

use rustix::io::Errno;
use voidport_memory::Promise;

use super::Session;
use crate::data::handle::HandleTable;
use crate::data::locks::LockSets;
use crate::data::node::{Node, NodeRoom, NodeTable};
use crate::data::recall::Recalls;

impl Session {
    pub fn nodes(&self) -> MutexGuard<'_, NodeTable> {
        self.nodes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place in the node table for a request that admits a node, which
    /// parks while the host refuses its room.
    pub async fn node_room(&self) -> NodeRoom {
        let places = self
            .node_places
            .promise(1, |attempt| self.nodes().promise(attempt, 1));
        NodeRoom::new(places.await)
    }

    /// One more place in `room`, without waiting. `false` when the host
    /// refuses it.
    pub fn widen_node_room(&self, room: &mut NodeRoom) -> bool {
        self.node_places
            .optional(1, |attempt| self.nodes().promise(attempt, 1))
            .map(|more| room.widen(more))
            .is_some()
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

    pub fn recalls(&self) -> &Arc<Recalls> {
        &self.recalls
    }

    pub fn locks(&self) -> &Arc<LockSets> {
        &self.locks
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
