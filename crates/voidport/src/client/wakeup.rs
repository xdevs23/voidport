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

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::pin::{Pin, pin};
    use std::task::Poll;

    use voidport_test_support::run;

    use super::*;

    /// Whether `fired` returns at its first poll.
    async fn fires_at_once<F: Future>(mut fired: Pin<&mut F>) -> bool {
        std::future::poll_fn(|context| Poll::Ready(fired.as_mut().poll(context).is_ready())).await
    }

    #[tokio::test]
    async fn the_socket_file_appearing_fires_the_watch_of_a_unix_endpoint() {
        let directory = voidport_test_support::TempDir::new("appears");
        let path = directory.join("data.sock");
        let wakeup = Wakeup::before_dial(&Endpoint::Unix { path: path.clone() })
            .expect("a watch of the socket file")
            .after(Failure::NothingListens);
        let mut fired = pin!(wakeup.fired());
        assert!(!fires_at_once(fired.as_mut()).await, "no file appeared yet");
        let published = voidportd::socket::UnixSocket::bind(&path).expect("the socket binds");
        fired.await.expect("the watch reports the socket file");
        drop(published);
    }

    /// Runs in a network namespace of its own, so the test can take away the
    /// address of the endpoint.
    #[test]
    fn a_network_change_fires_the_watch_of_a_tcp_endpoint() {
        voidport_test_client::run_in_own_network_namespace(
            &voidport_test_support::test_name!(a_network_change_fires_the_watch_of_a_tcp_endpoint),
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a runtime")
                    .block_on(fire_on_a_network_change());
            },
        );
    }

    async fn fire_on_a_network_change() {
        run("ip", &["link", "set", "lo", "up"]);
        let endpoint = Endpoint::Tcp {
            host: Ipv4Addr::LOCALHOST.to_string(),
            port: 1,
        };
        let wakeup = Wakeup::before_dial(&endpoint)
            .expect("a watch of the network")
            .after(Failure::Transport);
        let mut fired = pin!(wakeup.fired());
        assert!(
            !fires_at_once(fired.as_mut()).await,
            "the network did not change yet"
        );
        run("ip", &["address", "del", "127.0.0.1/8", "dev", "lo"]);
        fired.await.expect("the watch reports the change");
    }
}
