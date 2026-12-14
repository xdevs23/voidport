use std::future::Future;
use std::io;
use std::sync::Arc;

use tokio::sync::SetOnce;
use voidport_fuse::{Errno, Notifier};
use voidport_session::backoff::Pauses;
use voidport_tasks::{BlockingPool, Unanswered};

pub trait Invalidate: Send + Sync + std::fmt::Debug + 'static {
    fn invalidate(&self, node_id: u64, offset: u64, len: Option<u64>) -> Result<(), Errno>;

    fn invalidate_attributes(&self, node_id: u64) -> Result<(), Errno>;

    fn invalidate_entry(&self, parent_id: u64, name: &[u8]) -> Result<(), Errno>;

    fn expire_names(&self) -> Result<(), Errno>;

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
    fn is_temporary(&self) -> bool {
        matches!(self, Self::Kernel(Errno::NOMEM))
    }

    pub fn is_teardown(&self) -> bool {
        matches!(
            self,
            Self::Unsent(Unanswered::Closed(_)) | Self::Kernel(Errno::NODEV)
        )
    }
}

#[derive(Debug)]
pub struct Notifications {
    notifier: SetOnce<Arc<dyn Invalidate>>,
    senders: BlockingPool,
}

impl Notifications {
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

    pub fn expires_names(&self) -> bool {
        self.notifier
            .get()
            .is_some_and(|notifier| notifier.expires_names())
    }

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

    pub async fn close(&self) {
        self.senders.close().await;
    }
}

pub async fn until_dropped<F>(
    node_id: Option<u64>,
    mut drop: impl FnMut() -> F,
) -> Result<(), DropError>
where
    F: Future<Output = Result<(), DropError>>,
{
    let mut pauses = Pauses::from_entropy();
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
