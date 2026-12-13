// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, IoSlice};
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UnixStream, tcp, unix};

use super::{DataStream, Socket};
use crate::endpoint::Transport;
use crate::vsock;

#[derive(Debug)]
pub enum HandedStream {
    Tcp(TcpStream),
    Unix(UnixStream),
    Vsock(vsock::Connection),
}

#[derive(Debug)]
pub enum HandedReader {
    Tcp(tcp::OwnedReadHalf),
    Unix(unix::OwnedReadHalf),
    Vsock(voidport_vsock::ReadHalf),
}

#[derive(Debug)]
pub enum HandedWriter {
    Tcp(tcp::OwnedWriteHalf),
    Unix(unix::OwnedWriteHalf),
    Vsock(voidport_vsock::WriteHalf),
}

pub fn handed_stream_from_fd(transport: Transport, fd: OwnedFd) -> io::Result<HandedStream> {
    match transport {
        Transport::Tcp => {
            let std_stream = std::net::TcpStream::from(fd);
            std_stream.set_nonblocking(true)?;
            let stream = TcpStream::from_std(std_stream)?;
            if let Err(error) = stream.set_nodelay(true) {
                tracing::warn!(%error, "could not set TCP_NODELAY on handed data connection");
            }
            Ok(HandedStream::Tcp(stream))
        }
        Transport::Unix => {
            let std_stream = std::os::unix::net::UnixStream::from(fd);
            std_stream.set_nonblocking(true)?;
            Ok(HandedStream::Unix(UnixStream::from_std(std_stream)?))
        }
        Transport::Vsock => Ok(HandedStream::Vsock(vsock::Connection::from_fd(fd)?)),
        Transport::VhostUser => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vhost-user transport is not a framed data stream",
        )),
    }
}

impl AsyncRead for HandedReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(inner) => Pin::new(inner).poll_read(cx, buf),
            Self::Unix(inner) => Pin::new(inner).poll_read(cx, buf),
            Self::Vsock(inner) => Pin::new(inner).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for HandedWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(inner) => Pin::new(inner).poll_write(cx, buf),
            Self::Unix(inner) => Pin::new(inner).poll_write(cx, buf),
            Self::Vsock(inner) => Pin::new(inner).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(inner) => Pin::new(inner).poll_write_vectored(cx, bufs),
            Self::Unix(inner) => Pin::new(inner).poll_write_vectored(cx, bufs),
            Self::Vsock(inner) => Pin::new(inner).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(inner) => inner.is_write_vectored(),
            Self::Unix(inner) => inner.is_write_vectored(),
            Self::Vsock(inner) => inner.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(inner) => Pin::new(inner).poll_flush(cx),
            Self::Unix(inner) => Pin::new(inner).poll_flush(cx),
            Self::Vsock(inner) => Pin::new(inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(inner) => Pin::new(inner).poll_shutdown(cx),
            Self::Unix(inner) => Pin::new(inner).poll_shutdown(cx),
            Self::Vsock(inner) => Pin::new(inner).poll_shutdown(cx),
        }
    }
}

impl Socket for HandedWriter {
    async fn poll_writable(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(inner) => inner.poll_writable().await,
            Self::Unix(inner) => inner.poll_writable().await,
            Self::Vsock(inner) => inner.poll_writable().await,
        }
    }

    fn send_buffer_budget(&self) -> Option<usize> {
        match self {
            Self::Tcp(inner) => inner.send_buffer_budget(),
            Self::Unix(inner) => inner.send_buffer_budget(),
            Self::Vsock(inner) => inner.send_buffer_budget(),
        }
    }
}

impl AsyncRead for HandedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(inner) => Pin::new(inner).poll_read(cx, buf),
            Self::Unix(inner) => Pin::new(inner).poll_read(cx, buf),
            Self::Vsock(inner) => Pin::new(inner).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for HandedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(inner) => Pin::new(inner).poll_write(cx, buf),
            Self::Unix(inner) => Pin::new(inner).poll_write(cx, buf),
            Self::Vsock(inner) => Pin::new(inner).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(inner) => Pin::new(inner).poll_write_vectored(cx, bufs),
            Self::Unix(inner) => Pin::new(inner).poll_write_vectored(cx, bufs),
            Self::Vsock(inner) => Pin::new(inner).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(inner) => inner.is_write_vectored(),
            Self::Unix(inner) => inner.is_write_vectored(),
            Self::Vsock(inner) => inner.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(inner) => Pin::new(inner).poll_flush(cx),
            Self::Unix(inner) => Pin::new(inner).poll_flush(cx),
            Self::Vsock(inner) => Pin::new(inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(inner) => Pin::new(inner).poll_shutdown(cx),
            Self::Unix(inner) => Pin::new(inner).poll_shutdown(cx),
            Self::Vsock(inner) => Pin::new(inner).poll_shutdown(cx),
        }
    }
}

impl DataStream for HandedStream {
    type Reader = HandedReader;
    type Writer = HandedWriter;

    fn split(self) -> (Self::Reader, Self::Writer) {
        match self {
            Self::Tcp(stream) => {
                let (r, w) = stream.split();
                (HandedReader::Tcp(r), HandedWriter::Tcp(w))
            }
            Self::Unix(stream) => {
                let (r, w) = stream.split();
                (HandedReader::Unix(r), HandedWriter::Unix(w))
            }
            Self::Vsock(stream) => {
                let (r, w) = stream.split();
                (HandedReader::Vsock(r), HandedWriter::Vsock(w))
            }
        }
    }

    fn into_owned_fd(self) -> io::Result<OwnedFd> {
        match self {
            Self::Tcp(stream) => stream.into_owned_fd(),
            Self::Unix(stream) => stream.into_owned_fd(),
            Self::Vsock(stream) => stream.into_owned_fd(),
        }
    }
}
