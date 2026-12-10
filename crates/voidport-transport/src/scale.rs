// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::{Notify, watch};
use voidport_host::out_of_descriptors;

pub type EvictionFuture = Pin<Box<dyn Future<Output = usize> + Send>>;

pub trait EvictionCallback: Send + Sync + 'static {
    fn evict_descriptors(&self) -> EvictionFuture;
}

#[derive(Debug, Default)]
pub struct NoopEviction;

impl EvictionCallback for NoopEviction {
    fn evict_descriptors(&self) -> EvictionFuture {
        Box::pin(std::future::ready(0))
    }
}

#[must_use]
pub fn is_transient_accept_error(error: &io::Error) -> bool {
    matches!(
        Errno::from_io_error(error),
        Some(
            Errno::CONNABORTED
                | Errno::PROTO
                | Errno::CONNRESET
                | Errno::NETDOWN
                | Errno::NOPROTOOPT
                | Errno::HOSTDOWN
                | Errno::NONET
                | Errno::HOSTUNREACH
                | Errno::OPNOTSUPP
                | Errno::NETUNREACH
                | Errno::AGAIN
                | Errno::INTR
        )
    )
}

#[derive(Clone)]
pub struct AcceptGate {
    evictor: Arc<dyn EvictionCallback>,
    released: Arc<Notify>,
}

impl std::fmt::Debug for AcceptGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptGate").finish_non_exhaustive()
    }
}

impl AcceptGate {
    #[must_use]
    pub fn new(evictor: Arc<dyn EvictionCallback>) -> Self {
        Self {
            evictor,
            released: Arc::new(Notify::new()),
        }
    }

    pub fn notify_released(&self) {
        self.released.notify_waiters();
    }

    /// # Errors
    /// Returns fatal non-transient listener errors (for example `EBADF`/`EINVAL`).
    pub async fn accept_with_recovery<T, F, Fut>(
        &self,
        mut stopped: watch::Receiver<bool>,
        mut accept_once: F,
    ) -> io::Result<Option<T>>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = io::Result<T>>,
    {
        loop {
            let result = tokio::select! {
                biased;
                _ = stopped.wait_for(|flag| *flag) => return Ok(None),
                res = accept_once() => res,
            };
            match result {
                Ok(accepted) => return Ok(Some(accepted)),
                Err(err) if is_transient_accept_error(&err) => {
                    tracing::debug!(%err, "ignoring transient accept error");
                }
                Err(err) if Errno::from_io_error(&err).is_some_and(out_of_descriptors) => {
                    let mut notified = std::pin::pin!(self.released.notified());
                    let already_notified = notified.as_mut().enable();
                    let evicted = self.evictor.evict_descriptors().await;
                    if evicted > 0 || already_notified {
                        continue;
                    }
                    tracing::warn!(
                        %err,
                        "descriptor table exhausted at accept; awaiting descriptor release"
                    );
                    tokio::select! {
                        biased;
                        _ = stopped.wait_for(|flag| *flag) => return Ok(None),
                        () = notified => {}
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }
}
