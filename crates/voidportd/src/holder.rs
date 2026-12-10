// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use std::future::Future;
use std::os::fd::OwnedFd;
use std::path::Path;

use voidport_control::Listener;
use voidport_socket::UnixSocket;
use voidport_state::launch::{Endpoint as LaunchEndpoint, LaunchSummary};
use voidport_transport::endpoint::{Endpoint, ListenerError};

pub use voidport_transport::holder::{
    Answer, END_BEFORE_READY, Ended, HandOver, Handed, Holder, HolderError, Launch,
    LockDescriptors, PairError, Ready, Serving, Stopped, ToHolder, UNEXPECTED_END, serve,
};

use crate::seed::Seed;

#[derive(Debug)]
pub struct Held(voidport_transport::holder::Held);

impl Held {
    /// # Errors
    /// Returns [`ListenerError`] on the first endpoint that fails to bind.
    pub fn bind(
        lock: LockDescriptors,
        control: UnixSocket,
        listeners: &[Listener],
    ) -> Result<Self, ListenerError> {
        voidport_transport::holder::Held::bind(lock, control, listeners).map(Self)
    }

    #[must_use]
    pub fn control_socket(&self) -> &Path {
        self.0.control_socket()
    }

    #[must_use]
    pub fn lock(&self) -> &LockDescriptors {
        self.0.lock()
    }

    #[must_use]
    pub fn endpoints(&self) -> Vec<Endpoint> {
        self.0.endpoints()
    }

    #[must_use]
    pub fn launch_summary(&self, seed: &Seed) -> LaunchSummary {
        let endpoints: Vec<LaunchEndpoint> = self
            .0
            .endpoints()
            .into_iter()
            .map(|ep| match ep {
                Endpoint::Tcp(addr) => LaunchEndpoint::Tcp(addr),
                Endpoint::Unix(path) => LaunchEndpoint::Unix(path),
                Endpoint::Vsock { cid, port } => LaunchEndpoint::Vsock { cid, port },
                Endpoint::VhostUser(path) => LaunchEndpoint::VhostUser(path),
            })
            .collect();
        LaunchSummary::new(seed.namespace(), &endpoints, self.0.control_socket())
    }
}

pub async fn hold(
    held: &mut Held,
    launch: &Launch<'_>,
    stop: impl Future<Output = ()>,
    ready: impl FnOnce(),
) -> Ended {
    voidport_transport::holder::hold(&mut held.0, launch, stop, ready).await
}

/// # Errors
/// Returns [`PairError`] if `pair` cannot be registered with Tokio.
pub async fn hold_in_process(
    held: &mut Held,
    pair: OwnedFd,
    ended: impl Future<Output = ()>,
    stop: impl Future<Output = ()>,
) -> Result<(), PairError> {
    voidport_transport::holder::hold_in_process(&mut held.0, pair, ended, stop).await
}
