use std::fmt;
use std::pin::Pin;

use voidport_session::backoff::Pause;

type Waiting = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Waits out the pause after a failed reconnect attempt, so a test can end a
/// pause without a timer.
pub(crate) struct Waiter(Box<dyn Fn(Pause) -> Waiting + Send + Sync>);

impl Waiter {
    pub(crate) fn new<F>(wait: impl Fn(Pause) -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        Self(Box::new(move |pause| Box::pin(wait(pause))))
    }

    #[must_use]
    pub(crate) fn timer() -> Self {
        Self::new(|pause: Pause| tokio::time::sleep(pause.duration()))
    }

    pub(super) fn wait(&self, pause: Pause) -> Waiting {
        (self.0)(pause)
    }
}

impl fmt::Debug for Waiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Waiter").finish_non_exhaustive()
    }
}
