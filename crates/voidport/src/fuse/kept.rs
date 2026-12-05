//! A reply that crosses a drop of what it shows caches nothing: the kernel
//! discards attributes requested before a drop of them (`attr_version` in
//! `fuse_change_attributes_i`, `fs/fuse/inode.c`), and a name looked up before
//! an expiry is stale after it (`fuse_lookup`, `fs/fuse/dir.c`). A lookup reply
//! caches no attributes: the kernel creates the inode of a lookup after the
//! reply, so a drop of its attributes before that finds no inode.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use voidport_proto::ops::recall::Grants;

use crate::fuse::invalidate::{DropError, Invalidate, Notifications, until_dropped};

/// Whether the kernel caches what a reply shows until the server recalls it,
/// or asks the server again at its next use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    UntilRecalled,
    Asked,
}

/// The lapses seen before a request was sent, or none during a lapse: a reply
/// to a request sent before a lapse caches nothing, since the lapse dropped
/// only what was cached when it started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Epoch(Option<u64>);

/// The attributes and names the kernel caches under the grants of the server.
#[derive(Debug)]
pub struct KeptGrants {
    notifications: Arc<Notifications>,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// The nodes whose attributes the kernel may cache until a recall, each
    /// with the count of [`State::keeps`] at which they were last kept, so that
    /// a drop leaves a node kept again meanwhile in place.
    attributes: HashMap<u64, u64>,
    keeps: u64,
    lapses: usize,
    lapses_started: u64,
}

/// Nothing is cached until it is dropped.
#[derive(Debug)]
pub struct KeptLapse {
    kept: Arc<KeptGrants>,
}

impl KeptGrants {
    pub(crate) fn new(notifications: Arc<Notifications>) -> Self {
        Self {
            notifications,
            state: Mutex::default(),
        }
    }

    /// Taken before the request whose reply may grant what it shows.
    pub fn epoch(&self) -> Epoch {
        let state = self.locked();
        Epoch((state.lapses == 0).then_some(state.lapses_started))
    }

    /// The guardian of the mount has to have node `node_id` before this is
    /// called, so that it drops the attributes if this client dies.
    pub(crate) fn keep_attributes(&self, node_id: u64, epoch: Epoch) -> Kept {
        let mut state = self.locked();
        if !state.current(epoch) {
            return Kept::Asked;
        }
        state.keeps += 1;
        let keep = state.keeps;
        let _kept_before = state.attributes.insert(node_id, keep);
        Kept::UntilRecalled
    }

    /// Without the expiry of names, a recall could not drop the name.
    pub fn keep_name(&self, epoch: Epoch, grants: Grants) -> Kept {
        if grants.contains(Grants::NAMES)
            && self.notifications.expires_names()
            && self.locked().current(epoch)
        {
            Kept::UntilRecalled
        } else {
            Kept::Asked
        }
    }

    /// A drop the kernel refuses for good is logged, and the recall is
    /// replied to all the same: no later try can drop the attributes.
    pub async fn drop_attributes(&self, node_id: u64) {
        let dropped = until_dropped(Some(node_id), || self.try_drop_attributes(node_id)).await;
        if let Err(error) = dropped
            && !error.is_teardown()
        {
            tracing::error!(node_id, %error, "the kernel refused to drop the attributes of a recalled file, so the guest may show stale ones");
        }
    }

    /// An expiry the kernel refuses for good is logged, as a refused drop of
    /// attributes is.
    pub async fn expire_names(&self) {
        if let Err(error) = until_dropped(None, || self.try_expire_names()).await
            && !error.is_teardown()
        {
            tracing::error!(%error, "the kernel refused to expire the names it caches, so the guest may show stale ones");
        }
    }

    /// The kernel has no inode of node `node_id` any more.
    pub fn forget(&self, node_id: u64) {
        let _was_kept = self.locked().attributes.remove(&node_id);
    }

    pub fn lapse(self: &Arc<Self>) -> KeptLapse {
        let mut state = self.locked();
        state.lapses += 1;
        state.lapses_started += 1;
        KeptLapse {
            kept: Arc::clone(self),
        }
    }

    /// Drops every attribute that is cached and expires every name. A node
    /// whose drop failed remains for the next try.
    pub async fn try_drop_all(&self) -> Result<(), DropError> {
        let nodes: Vec<u64> = self.locked().attributes.keys().copied().collect();
        for node_id in nodes {
            self.try_drop_attributes(node_id).await?;
        }
        self.try_expire_names().await
    }

    async fn try_drop_attributes(&self, node_id: u64) -> Result<(), DropError> {
        let keep = self.locked().attributes.get(&node_id).copied();
        self.notifications
            .notify(move |kernel| kernel.invalidate_attributes(node_id))
            .await?;
        let mut state = self.locked();
        if keep.is_some() && state.attributes.get(&node_id).copied() == keep {
            let _dropped = state.attributes.remove(&node_id);
        }
        Ok(())
    }

    /// Without the expiry, no name was cached.
    async fn try_expire_names(&self) -> Result<(), DropError> {
        if !self.notifications.expires_names() {
            return Ok(());
        }
        self.notifications.notify(Invalidate::expire_names).await
    }

    fn locked(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    fn current(&self, epoch: Epoch) -> bool {
        self.lapses == 0 && epoch == Epoch(Some(self.lapses_started))
    }
}

impl Drop for KeptLapse {
    fn drop(&mut self) {
        self.kept.locked().lapses -= 1;
    }
}

#[cfg(test)]
mod tests;
