//! The notifications that drop what the guest kernel caches of the mount.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::SetOnce;
use tokio::task::JoinError;
use voidport_fuse::{Errno, Notifier};

pub trait Invalidate: Send + Sync + std::fmt::Debug + 'static {
    /// Drops the pages of node `node_id` in the byte range `offset` to
    /// `offset + len`, or to the end of the file for no `len`, and returns once
    /// the kernel has done so.
    fn invalidate(&self, node_id: u64, offset: u64, len: Option<u64>) -> Result<(), Errno>;

    /// Drops the attributes of node `node_id`, and returns once the kernel has
    /// done so.
    fn invalidate_attributes(&self, node_id: u64) -> Result<(), Errno>;

    /// Makes every name the kernel caches of the mount stale.
    fn expire_names(&self) -> Result<(), Errno>;

    /// Whether the kernel takes [`Self::expire_names`].
    fn expires_names(&self) -> bool;
}

impl Invalidate for Notifier {
    fn invalidate(&self, node_id: u64, offset: u64, len: Option<u64>) -> Result<(), Errno> {
        self.invalidate_pages(node_id, offset, len)
    }

    fn invalidate_attributes(&self, node_id: u64) -> Result<(), Errno> {
        Notifier::invalidate_attributes(self, node_id)
    }

    fn expire_names(&self) -> Result<(), Errno> {
        Notifier::expire_names(self)
    }

    fn expires_names(&self) -> bool {
        Notifier::expires_names(self)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DropError {
    #[error("the kernel rejected the drop")]
    Kernel(#[source] Errno),
    #[error("the thread that sent the drop ended without a result")]
    Thread(#[source] JoinError),
}

/// The notifier belongs to the session, and the session does not exist until
/// the filesystem is handed to it. The mount attaches the notifier before the
/// first dispatch loop starts, and a drop before that waits for it.
#[derive(Debug, Default)]
pub struct Notifications {
    notifier: SetOnce<Arc<dyn Invalidate>>,
}

impl Notifications {
    pub fn attach(&self, notifier: Arc<dyn Invalidate>) {
        if self.notifier.set(notifier).is_err() {
            tracing::error!("a second session notifier was attached and is ignored");
        }
    }

    /// Whether the kernel takes the expiry of names. Before the notifier is
    /// attached, no reply was sent that could have cached a name.
    pub fn expires_names(&self) -> bool {
        self.notifier
            .get()
            .is_some_and(|notifier| notifier.expires_names())
    }

    /// The notification goes out from a blocking thread. The kernel waits for
    /// the lock of every page it drops, and a locked page can be waiting for a
    /// read reply that a task of this runtime has to send, so a runtime worker
    /// that waited here could be the one that never sends it.
    pub async fn notify(
        &self,
        notification: impl FnOnce(&dyn Invalidate) -> Result<(), Errno> + Send + 'static,
    ) -> Result<(), DropError> {
        let notifier = Arc::clone(self.notifier.wait().await);
        tokio::task::spawn_blocking(move || notification(notifier.as_ref()))
            .await
            .map_err(DropError::Thread)?
            .map_err(DropError::Kernel)
    }
}

/// A drop the kernel fails is tried again until it succeeds, because a recall
/// is replied to only once what it covers is gone.
pub async fn until_dropped<F>(node_id: Option<u64>, mut drop: impl FnMut() -> F)
where
    F: Future<Output = Result<(), DropError>>,
{
    let mut failures = 0;
    while let Err(error) = drop().await {
        failures += 1;
        tracing::warn!(node_id, %error, "the kernel did not drop what it caches, so the drop is tried again");
        tokio::time::sleep(pause(failures)).await;
    }
}

fn pause(failures: u32) -> Duration {
    Duration::from_millis(10u64 << failures.min(7)).min(Duration::from_secs(1))
}
