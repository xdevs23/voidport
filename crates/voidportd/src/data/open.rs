use std::sync::Arc;

use tokio::sync::watch;

/// The data connections the server has accepted and not yet seen to their
/// end, which comes once the end of each was handled, its session left.
#[derive(Debug)]
pub struct OpenConnections(watch::Sender<usize>);

impl OpenConnections {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self(watch::Sender::new(0)))
    }

    /// The connection counts as open until the returned value is dropped.
    #[must_use]
    pub fn open(self: &Arc<Self>) -> OpenConnection {
        self.0.send_modify(|open| *open += 1);
        OpenConnection(Arc::clone(self))
    }

    pub async fn none(&self) {
        let mut open = self.0.subscribe();
        // `self` has the sender, so the wait ends on the count alone.
        drop(open.wait_for(|open| *open == 0).await);
    }
}

#[derive(Debug)]
pub struct OpenConnection(Arc<OpenConnections>);

impl Drop for OpenConnection {
    fn drop(&mut self) {
        self.0.0.send_modify(|open| *open -= 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::tests::pending;

    #[tokio::test]
    async fn the_wait_for_no_open_connection_ends_with_the_last_one() {
        let connections = OpenConnections::new();
        let (first, second) = (connections.open(), connections.open());
        let mut none = std::pin::pin!(connections.none());
        assert!(pending(&mut none).await);
        drop(first);
        assert!(pending(&mut none).await, "a connection is still open");
        drop(second);
        none.await;
    }
}
