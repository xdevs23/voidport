//! The notifications that drop what the guest kernel caches of the mount.

use std::future::Future;
use std::io;
use std::sync::Arc;

use tokio::sync::SetOnce;
use voidport_fuse::{Errno, Notifier};
use voidport_tasks::{BlockingPool, Unanswered};

use crate::fuse::jittered_pauses;

pub trait Invalidate: Send + Sync + std::fmt::Debug + 'static {
    /// Drops the pages of node `node_id` in the byte range `offset` to
    /// `offset + len`, or to the end of the file for no `len`, and returns once
    /// the kernel has done so.
    fn invalidate(&self, node_id: u64, offset: u64, len: Option<u64>) -> Result<(), Errno>;

    /// Drops the attributes of node `node_id`, and returns once the kernel has
    /// done so.
    fn invalidate_attributes(&self, node_id: u64) -> Result<(), Errno>;

    /// Drops the name `name` in the directory `parent_id` from the names the
    /// kernel caches.
    fn invalidate_entry(&self, parent_id: u64, name: &[u8]) -> Result<(), Errno>;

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

    fn invalidate_entry(&self, parent_id: u64, name: &[u8]) -> Result<(), Errno> {
        Notifier::invalidate_entry(self, parent_id, name)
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
    #[error("the kernel rejected the drop: {0}")]
    Kernel(#[source] Errno),
    #[error("cache invalidation was not sent: {0}")]
    Unsent(#[source] Unanswered),
}

impl DropError {
    /// Of the failures of the drop of a name, only the lack of memory for the
    /// name is temporary (`fuse_notify_inval_entry` in `fs/fuse/notify.c` and
    /// `fuse_reverse_inval_entry` in `fs/fuse/dir.c` of Linux 7.3-rc7, checked
    /// 2026-10-27). Every other failure of a notification fails each later
    /// try as well: one the kernel takes for invalid, one on a connection that
    /// has ended, and one that panicked or found the threads that send
    /// notifications closed.
    fn is_temporary(&self) -> bool {
        matches!(self, Self::Kernel(Errno::NOMEM))
    }

    /// Either the notification worker pool closed during mount teardown
    /// ([`Notifications::close`]), or the kernel FUSE device returned `ENODEV`
    /// because the mount is already unmounted (`!fc->connected`). Neither is a
    /// live mount left with stale cached state.
    pub fn is_teardown(&self) -> bool {
        matches!(
            self,
            Self::Unsent(Unanswered::Closed(_)) | Self::Kernel(Errno::NODEV)
        )
    }
}

/// The notifier belongs to the session, and the session does not exist until
/// the filesystem is handed to it. The mount attaches the notifier before the
/// first dispatch loop starts, and a drop before that waits for it.
#[derive(Debug)]
pub struct Notifications {
    notifier: SetOnce<Arc<dyn Invalidate>>,
    /// The threads the notifications go out from.
    senders: BlockingPool,
}

impl Notifications {
    /// # Errors
    ///
    /// The refusal of the host to start the first thread that sends
    /// notifications.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            notifier: SetOnce::new(),
            senders: BlockingPool::new("voidport-drops")?,
        })
    }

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

    /// The notification goes out from a thread of its own. The kernel waits
    /// for the lock of every page it drops, and a locked page can be waiting
    /// for a read reply that a task of this runtime has to send, so a runtime
    /// worker that waited here could be the one that never sends it. Every
    /// drop has a thread while the host starts one, so no drop waits behind
    /// another that waits for a page.
    pub async fn notify(
        &self,
        notification: impl FnOnce(&dyn Invalidate) -> Result<(), Errno> + Send + 'static,
    ) -> Result<(), DropError> {
        let notifier = Arc::clone(self.notifier.wait().await);
        self.senders
            .run(move || notification(notifier.as_ref()))
            .await
            .map_err(DropError::Unsent)?
            .map_err(DropError::Kernel)
    }

    /// Sends no notification from here on, and returns once every one in
    /// flight has returned.
    pub async fn close(&self) {
        self.senders.close().await;
    }
}

/// A drop that fails for a lack of memory in the kernel is tried again until
/// it succeeds, because a recall is replied to only once what it covers is
/// gone. The kernel tells no one when it has memory again, so each try waits
/// for the next pause of [`voidport_session::backoff::Pauses`] first.
///
/// # Errors
///
/// The first failure of `drop` that is not temporary
/// ([`DropError::is_temporary`]).
pub async fn until_dropped<F>(
    node_id: Option<u64>,
    mut drop: impl FnMut() -> F,
) -> Result<(), DropError>
where
    F: Future<Output = Result<(), DropError>>,
{
    let mut pauses = jittered_pauses();
    loop {
        match drop().await {
            Ok(()) => return Ok(()),
            Err(error) if error.is_temporary() => {
                tracing::warn!(node_id, %error, "kernel failed to invalidate cache; retrying");
                tokio::time::sleep(pauses.draw().pause.duration()).await;
            }
            Err(error) => return Err(error),
        }
    }
}
