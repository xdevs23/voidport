//! Startup is all-or-nothing: every listener is bound before any of them is
//! served, so a server that comes up is reachable on every configured endpoint.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use voidport_control::{ANY_CID, Listener, ListenerInfo, VsockPort};

use super::vsock;
use crate::socket::{BindError, HandedUnixSocket, UnixSocket, listen_at_system_maximum};

mod held;
mod serve;

pub use held::{HeldId, HeldListener, ListenerSockets, SocketsError, reconcile};
pub use serve::{AddError, DataListeners};

/// The same set [`Listener`] tags itself with, so a session, a bound endpoint
/// and a configured listener cannot name a transport that does not exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transport {
    Tcp,
    Unix,
    Vsock,
    VhostUser,
}

impl Transport {
    #[must_use]
    pub fn as_str(self) -> &'static str {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

/// Distinct from the [`Listener`] it came from because the two disagree wherever
/// the kernel chose something: a tcp listener configured on port 0 has `:0` in
/// the state file and its real port here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Tcp(SocketAddr),
    Unix(PathBuf),
    Vsock { cid: u32, port: u32 },
    VhostUser(PathBuf),
}

impl Endpoint {
    #[must_use]
    pub fn transport(&self) -> Transport {
        match self {
            Self::Tcp(_) => Transport::Tcp,
            Self::Unix(_) => Transport::Unix,
            Self::Vsock { .. } => Transport::Vsock,
            Self::VhostUser(_) => Transport::VhostUser,
        }
    }

    /// A vsock endpoint is written as `cid:port` with the wildcard cid spelled
    /// `any`, because the number behind it (`4294967295`) tells an operator
    /// nothing.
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

/// A listening socket and where it bound. The holder process binds a
/// [`BoundSocket`] and has it open for its whole life, and the serving process
/// accepts on the [`BoundListener`] it is handed. Binding is synchronous, which
/// makes all-or-nothing startup possible and lets `listener-add` bind before it
/// persists.
#[derive(Debug)]
pub enum Socket<U> {
    Tcp {
        listener: std::net::TcpListener,
        address: SocketAddr,
    },
    Unix(U),
    Vsock {
        /// In its blocking form. It becomes asynchronous at serve time, when
        /// there is a runtime to register it with.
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

    /// The port asked for and the port bound differ for `VsockPort::Any`, so
    /// the bound address is reported, as the tcp arm does for `:0`.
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
    pub fn bind_all(listeners: &[Listener]) -> Result<Vec<Self>, ListenerError> {
        listeners.iter().map(Self::bind).collect()
    }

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

/// The listening socket, which the holder process hands to the serving
/// process.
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
    /// The socket the holder process bound for `config`.
    pub(crate) fn adopt(config: &Listener, socket: OwnedFd) -> Result<Self, ListenerError> {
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

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ListenerError {
    #[error("cannot bind tcp data listener {address}")]
    Tcp {
        address: SocketAddr,
        #[source]
        source: io::Error,
    },
    /// The same bind contract as the control socket.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::session::Peer;
    use voidport_test_host::TempDir;

    #[test]
    fn a_transport_is_spelled_the_way_the_configured_listener_tags_itself() {
        let cases = [
            (
                Transport::Tcp,
                "tcp",
                Listener::Tcp {
                    addr: "127.0.0.1:9000".parse().expect("valid address"),
                },
            ),
            (
                Transport::Unix,
                "unix",
                Listener::Unix {
                    path: PathBuf::from("/run/voidport/data.sock"),
                },
            ),
            (Transport::Vsock, "vsock", Listener::vsock(1024)),
            (
                Transport::VhostUser,
                "vhost-user",
                Listener::VhostUser {
                    path: PathBuf::from("/run/voidport/vhost-user.sock"),
                },
            ),
        ];
        for (transport, name, configured) in cases {
            assert_eq!(transport.as_str(), name);
            assert_eq!(transport.to_string(), name);
            assert_eq!(configured.transport(), name);
            assert_eq!(Peer::new(transport, "somewhere").transport, transport);
        }
    }

    #[test]
    fn a_vsock_listener_binds_and_reports_its_endpoint() {
        if !voidport_test_host::vsock::preflight() {
            return;
        }
        let bound = BoundSocket::bind_all(&[Listener::vsock(0)]).expect("the wildcard cid binds");

        let endpoint = bound[0].endpoint();
        let Endpoint::Vsock { cid, port } = endpoint else {
            panic!("a vsock listener reports a vsock endpoint");
        };
        assert_eq!(cid, ANY_CID);
        assert_ne!(
            VsockPort::from(port),
            VsockPort::Any,
            "the port that was bound is reported"
        );
        assert_eq!(endpoint.transport(), Transport::Vsock);
        assert_eq!(endpoint.render(), format!("any:{port}"));

        let taken = BoundSocket::bind(&Listener::vsock(port)).expect_err("the port is in use");
        assert!(matches!(taken, ListenerError::Vsock { .. }), "{taken}");
        assert!(
            taken.to_string().contains(&format!("port {port}")),
            "{taken}"
        );
    }

    #[test]
    fn one_failing_listener_leaves_nothing_bound() {
        let scratch = TempDir::new("listeners");
        let path = scratch.join("data.sock");
        let error = BoundSocket::bind_all(&[
            Listener::Unix { path: path.clone() },
            // A socket in a directory that does not exist: the second bind fails,
            // and the first must not survive it.
            Listener::Unix {
                path: scratch.join("nowhere").join("data.sock"),
            },
        ])
        .expect_err("the second entry fails startup");
        assert!(matches!(error, ListenerError::Unix(_)), "{error}");
        assert!(
            !path.exists(),
            "a listener bound before the failure must not survive it"
        );
    }

    /// The connects complete without an accept, so each one is queued on the
    /// listener.
    #[test]
    fn a_listener_queues_more_connections_than_the_library_default_of_128() {
        const CONNECTS: usize = 200;
        let maximum: usize = std::fs::read_to_string("/proc/sys/net/core/somaxconn")
            .expect("Linux publishes net.core.somaxconn")
            .trim()
            .parse()
            .expect("a number");
        assert!(maximum >= CONNECTS, "net.core.somaxconn is {maximum}");
        let bound = BoundSocket::bind(&Listener::Tcp {
            addr: "127.0.0.1:0".parse().expect("valid address"),
        })
        .expect("binds");
        let Endpoint::Tcp(address) = bound.endpoint() else {
            panic!("a tcp listener reports a tcp endpoint");
        };
        let queued: Vec<_> = (0..CONNECTS)
            .map(|_| std::net::TcpStream::connect(address).expect("the connect is queued"))
            .collect();
        assert_eq!(queued.len(), CONNECTS);
    }

    #[test]
    fn tcp_and_unix_bind_and_report_their_endpoints() {
        let scratch = TempDir::new("listeners");
        let path = scratch.join("data.sock");
        let bound = BoundSocket::bind_all(&[
            Listener::Tcp {
                addr: "127.0.0.1:0".parse().expect("valid address"),
            },
            Listener::Unix { path: path.clone() },
        ])
        .expect("both bind");

        let tcp = bound[0].endpoint();
        assert_eq!(tcp.transport(), Transport::Tcp);
        let Endpoint::Tcp(address) = tcp else {
            panic!("a tcp listener reports a tcp endpoint");
        };
        assert_ne!(address.port(), 0, "the ephemeral port is resolved");

        let unix = bound[1].endpoint();
        assert_eq!(unix, Endpoint::Unix(path.clone()));
        assert_eq!(unix.transport(), Transport::Unix);
        assert!(path.exists());
        assert_eq!(unix.render(), path.display().to_string());
        assert_eq!(
            unix.info(),
            ListenerInfo::new(Transport::Unix.as_str(), unix.render())
        );

        drop(bound);
        assert!(!path.exists(), "a dropped unix listener unlinks its path");
    }
}
