// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::PathBuf;

use rustix::io::Errno;
use rustix::net::Shutdown;
use rustix::net::sockopt::socket_send_buffer_size;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use voidport_actor::try_vec_with_capacity;
use voidport_control::{Listener, VsockPort};
use voidport_socket::BindError;
use voidport_spawn::channel::{self, ChannelError, Datagram};

use super::payload::{read_memfd, write_memfd};
use crate::endpoint::{HeldId, ListenerError};

pub const HOLDER_MESSAGE_DESCRIPTORS: usize = 2;

const FALLBACK_SNDBUF_BYTES: usize = 4096;
const SNDBUF_OVERHEAD_BYTES: usize = 1024;
const MIN_INLINE_BYTES: usize = 1024;
const MEMFD_ENVELOPE_MAGIC: &[u8; 8] = b"\0VPMEMFD";
const MEMFD_ENVELOPE_LEN: usize = 16;

#[derive(Debug, Serialize, Deserialize)]
pub enum HandOver {
    Lock,
    Control,
    Listener(Handing),
    Handed,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Answer {
    Listener(Handing),
    BindFailed { failure: BindFailure },
    Stopping,
    Closed { id: HeldId },
    Stop,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Handing {
    pub id: HeldId,
    pub config: Listener,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ToHolder {
    Ready,
    Bind { config: Listener },
    Close { id: HeldId },
}

#[derive(Debug)]
pub struct Outgoing {
    bytes: Vec<u8>,
    descriptors: Vec<OwnedFd>,
}

impl Outgoing {
    /// # Errors
    /// Returns [`PairError`] if encoding fails or duplicating any descriptor fails.
    pub fn new<'fd>(
        message: &impl Serialize,
        descriptors: impl IntoIterator<Item = BorrowedFd<'fd>>,
    ) -> Result<Self, PairError> {
        Ok(Self {
            bytes: serde_json::to_vec(message).map_err(PairError::Encode)?,
            descriptors: descriptors
                .into_iter()
                .map(|descriptor| descriptor.try_clone_to_owned())
                .collect::<io::Result<_>>()
                .map_err(PairError::Copy)?,
        })
    }

    /// # Errors
    /// Returns [`PairError::Encode`] if encoding fails.
    pub fn from_owned(
        message: &impl Serialize,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Self, PairError> {
        Ok(Self {
            bytes: serde_json::to_vec(message).map_err(PairError::Encode)?,
            descriptors,
        })
    }
}

#[derive(Debug)]
pub struct PairEnd {
    socket: AsyncFd<OwnedFd>,
    max_inline_bytes: usize,
}

impl PairEnd {
    /// # Errors
    /// Returns [`PairError::Prepare`] if non-blocking or reactor setup fails.
    pub fn new(socket: OwnedFd) -> Result<Self, PairError> {
        rustix::io::ioctl_fionbio(&socket, true)
            .map_err(|errno| PairError::Prepare(errno.into()))?;
        let max_inline_bytes = derive_max_inline_bytes(&socket);
        let socket = AsyncFd::new(socket).map_err(PairError::Prepare)?;
        Ok(Self {
            socket,
            max_inline_bytes,
        })
    }

    #[must_use]
    pub const fn max_inline_bytes(&self) -> usize {
        self.max_inline_bytes
    }

    /// # Errors
    /// Returns [`PairError`] if waiting or sending fails.
    pub async fn send(&self, message: &Outgoing) -> Result<(), PairError> {
        if message.bytes.len() <= self.max_inline_bytes {
            let descriptors: Vec<_> = message
                .descriptors
                .iter()
                .map(std::os::fd::AsFd::as_fd)
                .collect();
            match self.send_raw(&message.bytes, &descriptors).await {
                Err(PairError::Channel(ChannelError::Socket(Errno::MSGSIZE))) => {}
                result => return result,
            }
        }
        self.send_via_memfd(message).await
    }

    async fn send_raw(
        &self,
        bytes: &[u8],
        descriptors: &[BorrowedFd<'_>],
    ) -> Result<(), PairError> {
        self.socket
            .async_io(Interest::WRITABLE, |socket| {
                would_block(channel::send(socket, &[IoSlice::new(bytes)], descriptors))
            })
            .await
            .map_err(PairError::Watch)?
            .map_err(PairError::Channel)
    }

    async fn send_via_memfd(&self, message: &Outgoing) -> Result<(), PairError> {
        let envelope = build_envelope(message.bytes.len())?;
        let memfd = write_memfd(&message.bytes).map_err(PairError::Envelope)?;
        let mut descriptors = try_vec_with_capacity(message.descriptors.len().saturating_add(1))
            .map_err(|err| {
                PairError::Envelope(io::Error::new(io::ErrorKind::OutOfMemory, err.to_string()))
            })?;
        descriptors.extend(message.descriptors.iter().map(std::os::fd::AsFd::as_fd));
        descriptors.push(memfd.as_fd());
        self.send_raw(&envelope, &descriptors).await
    }

    /// # Errors
    /// Returns [`PairError::ShutDown`] if `shutdown(2)` fails.
    pub fn shut_down(&self) -> Result<(), PairError> {
        rustix::net::shutdown(&self.socket, Shutdown::Both)
            .map_err(|errno| PairError::ShutDown(errno.into()))
    }

    /// # Errors
    /// Returns [`PairError`] if receiving or decoding fails.
    pub fn receive_queued<M: DeserializeOwned>(
        &self,
        descriptor_capacity: usize,
    ) -> Result<Option<(M, Vec<OwnedFd>)>, PairError> {
        let wire_capacity = descriptor_capacity.saturating_add(1);
        match receive_next(self.socket.get_ref(), wire_capacity) {
            Err(ChannelError::Socket(Errno::AGAIN)) => Ok(None),
            received => received
                .map_err(PairError::Channel)?
                .map(|datagram| decode(datagram, descriptor_capacity))
                .transpose(),
        }
    }

    /// # Errors
    /// Returns [`PairError`] if waiting, receiving, or decoding fails.
    pub async fn receive<M: DeserializeOwned>(
        &self,
        descriptor_capacity: usize,
    ) -> Result<Option<(M, Vec<OwnedFd>)>, PairError> {
        let wire_capacity = descriptor_capacity.saturating_add(1);
        let received = self
            .socket
            .async_io(Interest::READABLE, |socket| {
                would_block(receive_next(socket, wire_capacity))
            })
            .await
            .map_err(PairError::Watch)?
            .map_err(PairError::Channel)?;
        received
            .map(|datagram| decode(datagram, descriptor_capacity))
            .transpose()
    }
}

fn derive_max_inline_bytes(socket: &OwnedFd) -> usize {
    let sndbuf = socket_send_buffer_size(socket).unwrap_or(FALLBACK_SNDBUF_BYTES);
    (sndbuf / 2)
        .saturating_sub(SNDBUF_OVERHEAD_BYTES)
        .max(MIN_INLINE_BYTES)
}

fn build_envelope(len: usize) -> Result<[u8; MEMFD_ENVELOPE_LEN], PairError> {
    let len = u64::try_from(len).map_err(|_| {
        PairError::Envelope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "message length exceeds u64",
        ))
    })?;
    let mut envelope = [0u8; MEMFD_ENVELOPE_LEN];
    envelope[..MEMFD_ENVELOPE_MAGIC.len()].copy_from_slice(MEMFD_ENVELOPE_MAGIC);
    envelope[MEMFD_ENVELOPE_MAGIC.len()..].copy_from_slice(&len.to_le_bytes());
    Ok(envelope)
}

fn parse_envelope_len(bytes: &[u8]) -> Option<Result<usize, PairError>> {
    let rest = bytes.strip_prefix(MEMFD_ENVELOPE_MAGIC)?;
    let len_bytes: [u8; 8] = rest.try_into().ok()?;
    Some(usize::try_from(u64::from_le_bytes(len_bytes)).map_err(|_| {
        PairError::Envelope(io::Error::new(
            io::ErrorKind::InvalidData,
            "memfd envelope length out of range",
        ))
    }))
}

fn decode<M: DeserializeOwned>(
    Datagram {
        bytes,
        mut descriptors,
    }: Datagram,
    descriptor_capacity: usize,
) -> Result<(M, Vec<OwnedFd>), PairError> {
    if let Some(expected_len) = parse_envelope_len(&bytes) {
        let expected_len = expected_len?;
        let Some(memfd) = descriptors.pop() else {
            return Err(PairError::Envelope(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing memfd for message envelope",
            )));
        };
        if descriptors.len() > descriptor_capacity {
            return Err(PairError::UnexpectedDescriptors);
        }
        let unpacked = read_memfd(&memfd, expected_len).map_err(PairError::Envelope)?;
        let message = serde_json::from_slice(&unpacked).map_err(PairError::Decode)?;
        return Ok((message, descriptors));
    }
    if descriptors.len() > descriptor_capacity {
        return Err(PairError::UnexpectedDescriptors);
    }
    let message = serde_json::from_slice(&bytes).map_err(PairError::Decode)?;
    Ok((message, descriptors))
}

fn receive_next(
    socket: &OwnedFd,
    descriptor_capacity: usize,
) -> Result<Option<Datagram>, ChannelError> {
    match channel::next_length(socket).map_err(ChannelError::Socket)? {
        0 => Ok(None),
        length => channel::receive(socket, length, descriptor_capacity).map(Some),
    }
}

fn would_block<T>(result: Result<T, ChannelError>) -> io::Result<Result<T, ChannelError>> {
    match result {
        Err(ChannelError::Socket(Errno::AGAIN)) => Err(io::ErrorKind::WouldBlock.into()),
        result => Ok(result),
    }
}

#[derive(Debug, Error)]
pub enum PairError {
    #[error("the socket could not be prepared")]
    Prepare(#[source] io::Error),
    #[error("the socket could not be watched")]
    Watch(#[source] io::Error),
    #[error(transparent)]
    Channel(ChannelError),
    #[error("a message could not be encoded")]
    Encode(#[source] serde_json::Error),
    #[error("a descriptor for a message could not be copied")]
    Copy(#[source] io::Error),
    #[error("a message could not be decoded")]
    Decode(#[source] serde_json::Error),
    #[error("a memfd message envelope could not be processed")]
    Envelope(#[source] io::Error),
    #[error("a message included unexpected file descriptors")]
    UnexpectedDescriptors,
    #[error("the socket could not be shut down")]
    ShutDown(#[source] io::Error),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum BindFailure {
    Tcp {
        address: SocketAddr,
        cause: Cause,
    },
    UnixNoFileName {
        path: PathBuf,
    },
    UnixInUse {
        path: PathBuf,
    },
    UnixNotASocket {
        path: PathBuf,
    },
    UnixIo {
        path: PathBuf,
        cause: Cause,
    },
    Vsock {
        cid: u32,
        port: VsockPort,
        cause: Cause,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Cause {
    Os(i32),
    Other { kind: IoErrorKind, text: String },
}

macro_rules! io_error_kinds {
    ($($kind:ident),* $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        pub enum IoErrorKind {
            $($kind,)*
            Unlisted,
        }

        impl From<io::ErrorKind> for IoErrorKind {
            fn from(kind: io::ErrorKind) -> Self {
                match kind {
                    $(io::ErrorKind::$kind => Self::$kind,)*
                    _ => Self::Unlisted,
                }
            }
        }

        impl From<IoErrorKind> for io::ErrorKind {
            fn from(kind: IoErrorKind) -> Self {
                match kind {
                    $(IoErrorKind::$kind => Self::$kind,)*
                    IoErrorKind::Unlisted => Self::Other,
                }
            }
        }
    };
}

io_error_kinds!(
    NotFound,
    PermissionDenied,
    ConnectionRefused,
    ConnectionReset,
    HostUnreachable,
    NetworkUnreachable,
    ConnectionAborted,
    NotConnected,
    AddrInUse,
    AddrNotAvailable,
    NetworkDown,
    BrokenPipe,
    AlreadyExists,
    WouldBlock,
    NotADirectory,
    IsADirectory,
    DirectoryNotEmpty,
    ReadOnlyFilesystem,
    StaleNetworkFileHandle,
    InvalidInput,
    InvalidData,
    TimedOut,
    WriteZero,
    StorageFull,
    NotSeekable,
    QuotaExceeded,
    FileTooLarge,
    ResourceBusy,
    ExecutableFileBusy,
    Deadlock,
    CrossesDevices,
    TooManyLinks,
    InvalidFilename,
    ArgumentListTooLong,
    Interrupted,
    Unsupported,
    UnexpectedEof,
    OutOfMemory,
    Other,
);

impl From<ListenerError> for BindFailure {
    fn from(error: ListenerError) -> Self {
        match error {
            ListenerError::Tcp { address, source } => Self::Tcp {
                address,
                cause: source.into(),
            },
            ListenerError::Unix(BindError::NoFileName { path }) => Self::UnixNoFileName { path },
            ListenerError::Unix(BindError::InUse { path }) => Self::UnixInUse { path },
            ListenerError::Unix(BindError::NotASocket { path }) => Self::UnixNotASocket { path },
            ListenerError::Unix(BindError::Io { path, source }) => Self::UnixIo {
                path,
                cause: source.into(),
            },
            ListenerError::Vsock { cid, port, source } => Self::Vsock {
                cid,
                port,
                cause: source.into(),
            },
        }
    }
}

impl From<BindFailure> for ListenerError {
    fn from(failure: BindFailure) -> Self {
        match failure {
            BindFailure::Tcp { address, cause } => Self::Tcp {
                address,
                source: cause.into(),
            },
            BindFailure::UnixNoFileName { path } => Self::Unix(BindError::NoFileName { path }),
            BindFailure::UnixInUse { path } => Self::Unix(BindError::InUse { path }),
            BindFailure::UnixNotASocket { path } => Self::Unix(BindError::NotASocket { path }),
            BindFailure::UnixIo { path, cause } => Self::Unix(BindError::Io {
                path,
                source: cause.into(),
            }),
            BindFailure::Vsock { cid, port, cause } => Self::Vsock {
                cid,
                port,
                source: cause.into(),
            },
        }
    }
}

impl From<io::Error> for Cause {
    fn from(error: io::Error) -> Self {
        match error.raw_os_error() {
            Some(errno) => Self::Os(errno),
            None => Self::Other {
                kind: error.kind().into(),
                text: error.to_string(),
            },
        }
    }
}

impl From<Cause> for io::Error {
    fn from(cause: Cause) -> Self {
        match cause {
            Cause::Os(errno) => Self::from_raw_os_error(errno),
            Cause::Other { kind, text } => Self::new(kind.into(), text),
        }
    }
}
