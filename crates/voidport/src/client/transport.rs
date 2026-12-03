//! `tokio::io::split` puts the whole stream behind one mutex that both halves
//! take on every poll. A reply being read and a request being written on the
//! same connection would share that mutex. `TcpStream` and `UnixStream` have a
//! lock-free split of their own. `voidport_vsock` splits a vsock stream.

use std::io::{self, IoSliceMut};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::pin::Pin;
use std::task::{Context, Poll};

use rustix::net::sockopt::set_socket_keepalive;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UnixStream, tcp, unix};
use tokio_vsock::{VsockAddr, VsockStream};
use voidport_inotify::{SocketWatch, SocketWatchError};
use voidport_session::handshake::Failure;

use super::network_watch::{NetworkWatch, NetworkWatchError};
use crate::url::Endpoint;

#[derive(Debug, thiserror::Error)]
#[error("virtio device {tag} has no userspace socket; mount it with the voidport kernel module")]
pub struct NoSocket {
    tag: String,
}

#[derive(Debug)]
pub enum Stream {
    Tcp(TcpStream),
    Unix(UnixStream),
    Vsock(VsockStream),
}

impl Stream {
    pub async fn connect(endpoint: &Endpoint) -> io::Result<Self> {
        match endpoint {
            Endpoint::Tcp { host, port } => {
                let stream = TcpStream::connect((host.as_str(), *port)).await?;
                // As the server does on its side: a request held back by Nagle
                // waiting for a delayed ACK turns a microsecond round trip into
                // forty milliseconds.
                stream.set_nodelay(true)?;
                // An idle connection has no writes whose retransmission could
                // detect a silent peer. The operating system owns the probe timing.
                set_socket_keepalive(&stream, true)?;
                Ok(Self::Tcp(stream))
            }
            Endpoint::Unix { path } => Ok(Self::Unix(UnixStream::connect(path).await?)),
            Endpoint::Vsock { cid, port } => Ok(Self::Vsock(
                // The grammar's port is 16-bit and the kernel's is 32-bit. The
                // listeners of the server are constrained to the range the
                // grammar can name, so the two agree.
                VsockStream::connect(VsockAddr::new(*cid, u32::from(*port))).await?,
            )),
            Endpoint::Virtio { tag } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                NoSocket { tag: tag.clone() },
            )),
        }
    }

    /// Watches for what can let a failed connect to `endpoint` succeed. Made
    /// before the connect, so an event after the connect started is not
    /// missed. `None` where Linux reports nothing: it does not report a new
    /// vsock listener, and the transport reset ends only connected sockets.
    pub fn watch(endpoint: &Endpoint) -> Result<Option<Watch>, WatchError> {
        Ok(match endpoint {
            Endpoint::Unix { path } => Some(Watch::SocketFile(SocketWatch::new(path)?)),
            Endpoint::Tcp { .. } => Some(Watch::Network(NetworkWatch::new()?)),
            Endpoint::Vsock { .. } | Endpoint::Virtio { .. } => None,
        })
    }

    /// `shutdown(2)` acts on the socket, not on the descriptor, so shutting this
    /// duplicate down aborts an in-flight write instead of queueing behind the
    /// task that owns the writing half. Unlike a raw descriptor number, a
    /// duplicate cannot name a recycled descriptor later.
    pub fn duplicate(&self) -> io::Result<std::os::fd::OwnedFd> {
        self.as_fd().try_clone_to_owned()
    }

    pub fn split(self) -> io::Result<(ReadHalf, WriteHalf)> {
        match self {
            Self::Tcp(stream) => {
                let (reader, writer) = stream.into_split();
                Ok((ReadHalf::Tcp(reader), WriteHalf::Tcp(writer)))
            }
            Self::Unix(stream) => {
                let (reader, writer) = stream.into_split();
                Ok((ReadHalf::Unix(reader), WriteHalf::Unix(writer)))
            }
            Self::Vsock(stream) => {
                let (reader, writer) = voidport_vsock::split(stream.as_fd())?;
                Ok((ReadHalf::Vsock(reader), WriteHalf::Vsock(writer)))
            }
        }
    }
}

/// Reports that a connect which failed may succeed now.
#[derive(Debug)]
pub enum Watch {
    /// The socket file of a unix endpoint appeared.
    SocketFile(SocketWatch),
    /// A link, an address or a route of the network changed.
    Network(NetworkWatch),
}

#[derive(Debug, thiserror::Error)]
pub enum WatchError {
    #[error(transparent)]
    SocketFile(#[from] SocketWatchError),
    #[error(transparent)]
    Network(#[from] NetworkWatchError),
    #[error("cannot register the reconnect watch with the runtime")]
    Runtime(#[source] io::Error),
}

impl Watch {
    /// Whether a report of the watch can let the next connect succeed after
    /// `failure`. A connect that nothing listened to has reached the host, so
    /// a change of the network does not make a listener appear there.
    pub fn may_help_after(&self, failure: Failure) -> bool {
        match self {
            Self::SocketFile(_) => true,
            Self::Network(_) => failure.network_change_may_help(),
        }
    }

    pub fn reported(&self) -> Result<bool, WatchError> {
        Ok(match self {
            Self::SocketFile(watch) => watch.may_have_appeared()?,
            Self::Network(watch) => watch.may_have_changed()?,
        })
    }
}

impl AsRawFd for Watch {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::SocketFile(watch) => watch.as_raw_fd(),
            Self::Network(watch) => watch.as_raw_fd(),
        }
    }
}

#[derive(Debug)]
pub enum ReadHalf {
    Tcp(tcp::OwnedReadHalf),
    Unix(unix::OwnedReadHalf),
    Vsock(voidport_vsock::ReadHalf),
}

#[derive(Debug)]
pub enum WriteHalf {
    Tcp(tcp::OwnedWriteHalf),
    Unix(unix::OwnedWriteHalf),
    Vsock(voidport_vsock::WriteHalf),
}

impl AsyncRead for ReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(reader) => Pin::new(reader).poll_read(context, buffer),
            Self::Unix(reader) => Pin::new(reader).poll_read(context, buffer),
            Self::Vsock(reader) => Pin::new(reader).poll_read(context, buffer),
        }
    }
}

pub trait ReadVectored: AsyncRead + Unpin + Send {
    /// Fills the parts in order with the bytes one read returns, where the
    /// transport reads into several buffers at once, and otherwise only the
    /// first part with room.
    fn read_vectored(
        &mut self,
        parts: &mut [IoSliceMut<'_>],
    ) -> impl Future<Output = io::Result<usize>> + Send {
        read_first(self, parts)
    }
}

async fn read_first<R: AsyncRead + Unpin + Send + ?Sized>(
    reader: &mut R,
    parts: &mut [IoSliceMut<'_>],
) -> io::Result<usize> {
    match parts.iter_mut().find(|part| !part.is_empty()) {
        Some(part) => reader.read(part).await,
        None => Ok(0),
    }
}

impl ReadVectored for ReadHalf {
    async fn read_vectored(&mut self, parts: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        loop {
            let read = match self {
                Self::Tcp(reader) => {
                    reader.readable().await?;
                    reader.try_read_vectored(parts)
                }
                Self::Unix(reader) => {
                    reader.readable().await?;
                    reader.try_read_vectored(parts)
                }
                Self::Vsock(reader) => return reader.read_vectored(parts).await,
            };
            match read {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                read => return read,
            }
        }
    }
}

impl ReadVectored for &[u8] {}

impl AsyncWrite for WriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(writer) => Pin::new(writer).poll_write(context, buffer),
            Self::Unix(writer) => Pin::new(writer).poll_write(context, buffer),
            Self::Vsock(writer) => Pin::new(writer).poll_write(context, buffer),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(writer) => Pin::new(writer).poll_flush(context),
            Self::Unix(writer) => Pin::new(writer).poll_flush(context),
            Self::Vsock(writer) => Pin::new(writer).poll_flush(context),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(writer) => Pin::new(writer).poll_shutdown(context),
            Self::Unix(writer) => Pin::new(writer).poll_shutdown(context),
            Self::Vsock(writer) => Pin::new(writer).poll_shutdown(context),
        }
    }
}

impl AsFd for Stream {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Tcp(stream) => stream.as_fd(),
            Self::Unix(stream) => stream.as_fd(),
            Self::Vsock(stream) => stream.as_fd(),
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(context, buffer),
            Self::Unix(stream) => Pin::new(stream).poll_read(context, buffer),
            Self::Vsock(stream) => Pin::new(stream).poll_read(context, buffer),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(context, buffer),
            Self::Unix(stream) => Pin::new(stream).poll_write(context, buffer),
            Self::Vsock(stream) => Pin::new(stream).poll_write(context, buffer),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(context),
            Self::Unix(stream) => Pin::new(stream).poll_flush(context),
            Self::Vsock(stream) => Pin::new(stream).poll_flush(context),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(context),
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(context),
            Self::Vsock(stream) => Pin::new(stream).poll_shutdown(context),
        }
    }
}
