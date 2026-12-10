// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use voidport_control::{ANY_CID, Listener, ListenerInfo, VsockPort};
pub use voidport_socket::HandedUnixSocket;
use voidport_socket::{BindError, UnixSocket, listen_at_system_maximum};

use crate::holder::HolderError;
use crate::vsock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transport {
    Tcp,
    Unix,
    Vsock,
    VhostUser,
}

impl Transport {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Unix => "unix",
            Self::Vsock => "vsock",
            Self::VhostUser => "vhost-user",
        }
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SocketTransport {
    Tcp,
    Unix,
    Vsock,
}

impl SocketTransport {
    pub const ALL: [Self; 3] = [Self::Tcp, Self::Unix, Self::Vsock];
}

impl From<SocketTransport> for Transport {
    fn from(transport: SocketTransport) -> Self {
        match transport {
            SocketTransport::Tcp => Self::Tcp,
            SocketTransport::Unix => Self::Unix,
            SocketTransport::Vsock => Self::Vsock,
        }
    }
}

impl fmt::Display for SocketTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Transport::from(*self).fmt(f)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Tcp(SocketAddr),
    Unix(PathBuf),
    Vsock { cid: u32, port: u32 },
    VhostUser(PathBuf),
}

impl Endpoint {
    #[must_use]
    pub const fn transport(&self) -> Transport {
        match self {
            Self::Tcp(_) => Transport::Tcp,
            Self::Unix(_) => Transport::Unix,
            Self::Vsock { .. } => Transport::Vsock,
            Self::VhostUser(_) => Transport::VhostUser,
        }
    }

    #[must_use]
    pub fn render(&self) -> String {
        match self {
            Self::Tcp(address) => address.to_string(),
            Self::Unix(path) | Self::VhostUser(path) => path.display().to_string(),
            Self::Vsock { cid, port } if *cid == ANY_CID => format!("any:{port}"),
            Self::Vsock { cid, port } => format!("{cid}:{port}"),
        }
    }

    #[must_use]
    pub fn info(&self) -> ListenerInfo {
        ListenerInfo::new(self.transport().as_str(), self.render())
    }
}

#[derive(Debug)]
pub enum Socket<U> {
    Tcp {
        listener: std::net::TcpListener,
        address: SocketAddr,
    },
    Unix(U),
    Vsock {
        listener: ::vsock::VsockListener,
        cid: u32,
        port: u32,
    },
    VhostUser(U),
}

pub type BoundSocket = Socket<UnixSocket>;
pub type BoundListener = Socket<HandedUnixSocket>;

impl<U: AsRef<Path>> Socket<U> {
    fn tcp(listener: std::net::TcpListener, configured: SocketAddr) -> Result<Self, ListenerError> {
        let address = listener.local_addr().map_err(|source| ListenerError::Tcp {
            address: configured,
            source,
        })?;
        Ok(Self::Tcp { listener, address })
    }

    fn vsock(
        listener: ::vsock::VsockListener,
        cid: u32,
        port: VsockPort,
    ) -> Result<Self, ListenerError> {
        let bound = listener
            .local_addr()
            .map_err(|source| ListenerError::Vsock { cid, port, source })?;
        Ok(Self::Vsock {
            listener,
            cid: bound.cid(),
            port: bound.port(),
        })
    }

    #[must_use]
    pub fn endpoint(&self) -> Endpoint {
        match self {
            Self::Tcp { address, .. } => Endpoint::Tcp(*address),
            Self::Unix(socket) => Endpoint::Unix(socket.as_ref().to_path_buf()),
            Self::VhostUser(socket) => Endpoint::VhostUser(socket.as_ref().to_path_buf()),
            Self::Vsock { cid, port, .. } => Endpoint::Vsock {
                cid: *cid,
                port: *port,
            },
        }
    }
}

impl BoundSocket {
    /// # Errors
    /// Returns [`ListenerError`] on the first endpoint that fails to bind,
    /// dropping every socket bound before it.
    pub fn bind_all(listeners: &[Listener]) -> Result<Vec<Self>, ListenerError> {
        listeners.iter().map(Self::bind).collect()
    }

    /// # Errors
    /// Returns [`ListenerError`] if binding or configuring the socket fails.
    pub fn bind(listener: &Listener) -> Result<Self, ListenerError> {
        match listener {
            Listener::Tcp { addr } => {
                let listener =
                    std::net::TcpListener::bind(addr).map_err(|source| ListenerError::Tcp {
                        address: *addr,
                        source,
                    })?;
                listener
                    .set_nonblocking(true)
                    .and_then(|()| listen_at_system_maximum(&listener))
                    .map_err(|source| ListenerError::Tcp {
                        address: *addr,
                        source,
                    })?;
                Self::tcp(listener, *addr)
            }
            Listener::Unix { path } => Ok(Self::Unix(UnixSocket::bind(path)?)),
            Listener::VhostUser { path } => Ok(Self::VhostUser(UnixSocket::bind(path)?)),
            Listener::Vsock { cid, port } => {
                let listener = vsock::bind(*cid, *port).map_err(|source| ListenerError::Vsock {
                    cid: *cid,
                    port: *port,
                    source,
                })?;
                Self::vsock(listener, *cid, *port)
            }
        }
    }
}

impl<U: AsFd> AsFd for Socket<U> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Tcp { listener, .. } => listener.as_fd(),
            Self::Unix(socket) | Self::VhostUser(socket) => socket.as_fd(),
            Self::Vsock { listener, .. } => listener.as_fd(),
        }
    }
}

impl BoundListener {
    /// # Errors
    /// Returns [`ListenerError`] if querying the bound socket address fails.
    pub fn adopt(config: &Listener, socket: OwnedFd) -> Result<Self, ListenerError> {
        match config {
            Listener::Tcp { addr } => Self::tcp(socket.into(), *addr),
            Listener::Unix { path } => Ok(Self::Unix(HandedUnixSocket::new(
                path.clone(),
                socket.into(),
            ))),
            Listener::VhostUser { path } => Ok(Self::VhostUser(HandedUnixSocket::new(
                path.clone(),
                socket.into(),
            ))),
            Listener::Vsock { cid, port } => Self::vsock(socket.into(), *cid, *port),
        }
    }
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ListenerError {
    #[error("cannot bind tcp data listener {address}")]
    Tcp {
        address: SocketAddr,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Unix(#[from] BindError),
    #[error("cannot bind vsock data listener cid {cid} port {port}")]
    Vsock {
        cid: u32,
        port: VsockPort,
        #[source]
        source: io::Error,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HeldId(u64);

impl HeldId {
    pub const FIRST: Self = Self(0);

    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0 + 1)
    }
}

#[derive(Debug)]
pub struct HeldListener {
    pub id: HeldId,
    pub config: Listener,
    pub bound: BoundListener,
}

impl HeldListener {
    /// # Errors
    /// Returns [`ListenerError`] if adopting the bound socket fails.
    pub fn adopt(id: HeldId, config: Listener, socket: OwnedFd) -> Result<Self, ListenerError> {
        let bound = BoundListener::adopt(&config, socket)?;
        Ok(Self { id, config, bound })
    }

    #[must_use]
    pub fn endpoint(&self) -> Endpoint {
        self.bound.endpoint()
    }
}

pub trait ListenerSockets: fmt::Debug + Send + Sync {
    /// # Errors
    /// Returns [`SocketsError`] if binding fails, the holder is stopping, or
    /// the IPC channel closes.
    fn bind(&self, config: &Listener) -> Result<HeldListener, SocketsError>;

    /// # Errors
    /// Returns [`SocketsError::Unanswered`] if the holder IPC closes.
    fn close(&self, id: HeldId) -> Result<(), SocketsError>;
}

#[derive(Debug, Error)]
pub enum SocketsError {
    #[error(transparent)]
    Bind(ListenerError),
    #[error("holder process is shutting down and cannot bind new listeners")]
    Stopping,
    #[error("holder process did not reply to a listener bind or close request")]
    Unanswered(#[source] HolderError),
}

/// # Errors
/// Returns the first [`SocketsError`] from closing or binding a listener.
pub fn reconcile(
    sockets: &dyn ListenerSockets,
    handed: Vec<HeldListener>,
    entries: &[Listener],
) -> Result<Vec<HeldListener>, SocketsError> {
    let mut unpaired: HashMap<Listener, VecDeque<HeldListener>> = HashMap::new();
    for listener in handed {
        unpaired
            .entry(listener.config.clone())
            .or_default()
            .push_back(listener);
    }

    let slots: Vec<Result<HeldListener, Listener>> = entries
        .iter()
        .map(
            |entry| match unpaired.get_mut(entry).and_then(VecDeque::pop_front) {
                Some(listener) => Ok(listener),
                None => Err(entry.clone()),
            },
        )
        .collect();

    let mut unlisted: Vec<HeldListener> = unpaired.into_values().flatten().collect();
    unlisted.sort_by_key(|listener| listener.id);
    for listener in unlisted {
        let id = listener.id;
        drop(listener);
        sockets.close(id)?;
    }

    let mut result = Vec::with_capacity(slots.len());
    let mut newly_bound = Vec::new();
    for slot in slots {
        match slot {
            Ok(listener) => result.push(listener),
            Err(config) => match sockets.bind(&config) {
                Ok(listener) => {
                    newly_bound.push(listener.id);
                    result.push(listener);
                }
                Err(error) => {
                    drop(result);
                    for id in newly_bound {
                        if let Err(close_err) = sockets.close(id) {
                            tracing::warn!(
                                ?id,
                                error = %close_err,
                                "failed to roll back newly bound listener after reconcile failure"
                            );
                        }
                    }
                    return Err(error);
                }
            },
        }
    }
    Ok(result)
}
