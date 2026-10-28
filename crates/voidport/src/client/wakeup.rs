use tokio::io::unix::AsyncFd;
use voidport_session::handshake::Failure;

use super::transport::{Stream, Watch, WatchError};
use crate::url::Endpoint;

/// What ends the pause after a failed dial before its timer does. Where
/// nothing can be watched, or the watch fails, the pause alone ends the wait.
#[derive(Debug, Default)]
pub(super) struct Wakeup(Option<AsyncFd<Watch>>);

impl Wakeup {
    /// Made before the dial, so an event between the failure and the pause
    /// ends that pause at once.
    pub(super) fn before_dial(endpoint: &Endpoint) -> Result<Self, WatchError> {
        let watch = Stream::watch(endpoint)?;
        Ok(Self(
            watch
                .map(AsyncFd::new)
                .transpose()
                .map_err(WatchError::Runtime)?,
        ))
    }

    /// Keeps the watch only where its report can let the next dial succeed
    /// after `failure`.
    pub(super) fn after(self, failure: Failure) -> Self {
        Self(
            self.0
                .filter(|watch| watch.get_ref().may_help_after(failure)),
        )
    }

    /// Returns once the watch reported, or with the error that ended it.
    /// Without a watch it never returns.
    pub(super) async fn fired(self) -> Result<(), WatchError> {
        if let Some(watch) = self.0 {
            loop {
                let mut ready = watch.readable().await.map_err(WatchError::Runtime)?;
                if watch.get_ref().reported()? {
                    return Ok(());
                }
                ready.clear_ready();
            }
        }
        std::future::pending().await
    }
}

/// Logs the first watch of a probe that cannot be made or read. The ones
/// after it fail for the same cause.
#[derive(Debug, Default)]
pub(super) struct WatchFailures {
    reported: bool,
}

impl WatchFailures {
    pub(super) fn report(&mut self, endpoint: &Endpoint, error: &WatchError) {
        if !std::mem::replace(&mut self.reported, true) {
            tracing::warn!(
                %endpoint,
                error = error as &(dyn std::error::Error + 'static),
                "The client cannot detect when voidportd becomes available. It will try again after each full pause. Fix the reported error so the next attempt can start as soon as voidportd is available."
            );
        }
    }
}
