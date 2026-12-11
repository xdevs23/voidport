use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use voidport_proto::ops::recall::Grants;

use crate::fuse::invalidate::{DropError, Invalidate, Notifications, until_dropped};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    UntilRecalled,
    Asked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Epoch(Option<u64>);

#[derive(Debug)]
pub struct KeptGrants {
    notifications: Arc<Notifications>,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    attributes: HashMap<u64, u64>,
    keeps: u64,
    lapses: usize,
    lapses_started: u64,
}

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

    pub fn epoch(&self) -> Epoch {
        let state = self.locked();
        Epoch((state.lapses == 0).then_some(state.lapses_started))
    }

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

    pub async fn drop_attributes(&self, node_id: u64) {
        let dropped = until_dropped(Some(node_id), || self.try_drop_attributes(node_id)).await;
        if let Err(error) = dropped
            && !error.is_teardown()
        {
            tracing::error!(node_id, %error, "the kernel refused to drop the attributes of a recalled file, so the guest may show stale ones");
        }
    }

    pub async fn expire_names(&self) {
        if let Err(error) = until_dropped(None, || self.try_expire_names()).await
            && !error.is_teardown()
        {
            tracing::error!(%error, "the kernel refused to expire the names it caches, so the guest may show stale ones");
        }
    }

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
