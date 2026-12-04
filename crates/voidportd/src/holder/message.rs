//! The messages between the holder and a serving process, and the end of the
//! socket pair each of them sends them on.

use std::io::{self, IoSlice};
use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::net::Shutdown;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use voidport_control::Listener;
use voidport_spawn::channel::{self, ChannelError, Datagram};

use super::bind_failure::BindFailure;
use crate::data::listener::HeldId;

/// The most descriptors a message of the holder contains: the two locks of
/// the state file.
pub(super) const HOLDER_MESSAGE_DESCRIPTORS: usize = 2;

/// What the holder has open, sent in this order: `Lock`, `Control`, one
/// `Listener` per held listener and `Handed`.
#[derive(Debug, Serialize, Deserialize)]
pub(super) enum HandOver {
    /// Contains the sidecar lock and, where it is open, the lock of the state
    /// inode.
    Lock,
    Control,
    Listener(Handing),
    Handed,
}

/// Sent after the hand-over: the answers to `Bind` and `Close` in the order of
/// the requests, and `Stop` once the holder is asked to stop.
#[derive(Debug, Serialize, Deserialize)]
pub(super) enum Answer {
    Listener(Handing),
    BindFailed {
        failure: BindFailure,
    },
    /// The answer to a `Bind` once the holder is asked to stop, which then
    /// opens no listener.
    Stopping,
    Closed {
        id: HeldId,
    },
    Stop,
}

/// A held listener, whose socket is the one descriptor of the message.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Handing {
    pub(super) id: HeldId,
    pub(super) config: Listener,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) enum ToHolder {
    Ready,
    Bind { config: Listener },
    Close { id: HeldId },
}

/// A message encoded with copies of its descriptors, so it can wait to be sent
/// while the sockets it was made from close.
#[derive(Debug)]
pub(super) struct Outgoing {
    bytes: Vec<u8>,
    descriptors: Vec<OwnedFd>,
}

impl Outgoing {
    pub(super) fn new<'fd>(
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
}

/// One end of the socket pair between the holder and a serving process.
#[derive(Debug)]
pub(super) struct PairEnd(AsyncFd<OwnedFd>);

impl PairEnd {
    pub(super) fn new(socket: OwnedFd) -> Result<Self, PairError> {
        rustix::io::ioctl_fionbio(&socket, true)
            .map_err(|errno| PairError::Prepare(errno.into()))?;
        AsyncFd::new(socket).map(Self).map_err(PairError::Prepare)
    }

    pub(super) async fn send(&self, message: &Outgoing) -> Result<(), PairError> {
        let descriptors: Vec<_> = message
            .descriptors
            .iter()
            .map(std::os::fd::AsFd::as_fd)
            .collect();
        self.0
            .async_io(Interest::WRITABLE, |socket| {
                would_block(channel::send(
                    socket,
                    &[IoSlice::new(&message.bytes)],
                    &descriptors,
                ))
            })
            .await
            .map_err(PairError::Watch)?
            .map_err(PairError::Channel)
    }

    /// The other end then receives the end of the pair.
    pub(super) fn shut_down(&self) -> Result<(), PairError> {
        rustix::net::shutdown(&self.0, Shutdown::Both)
            .map_err(|errno| PairError::ShutDown(errno.into()))
    }

    /// The next message that is already queued, without waiting. `None` where
    /// nothing is queued and at the end of the pair.
    pub(super) fn receive_queued<M: DeserializeOwned>(
        &self,
        descriptor_capacity: usize,
    ) -> Result<Option<(M, Vec<OwnedFd>)>, PairError> {
        match receive_next(self.0.get_ref(), descriptor_capacity) {
            Err(ChannelError::Socket(Errno::AGAIN)) => Ok(None),
            received => received
                .map_err(PairError::Channel)?
                .map(decode)
                .transpose(),
        }
    }

    /// `None` at the end of the pair.
    pub(super) async fn receive<M: DeserializeOwned>(
        &self,
        descriptor_capacity: usize,
    ) -> Result<Option<(M, Vec<OwnedFd>)>, PairError> {
        let received = self
            .0
            .async_io(Interest::READABLE, |socket| {
                would_block(receive_next(socket, descriptor_capacity))
            })
            .await
            .map_err(PairError::Watch)?
            .map_err(PairError::Channel)?;
        received.map(decode).transpose()
    }
}

fn decode<M: DeserializeOwned>(
    Datagram { bytes, descriptors }: Datagram,
) -> Result<(M, Vec<OwnedFd>), PairError> {
    let message = serde_json::from_slice(&bytes).map_err(PairError::Decode)?;
    Ok((message, descriptors))
}

/// Every message is JSON, so a datagram of zero bytes is the end of the pair.
fn receive_next(
    socket: &OwnedFd,
    descriptor_capacity: usize,
) -> Result<Option<Datagram>, ChannelError> {
    match channel::next_length(socket).map_err(ChannelError::Socket)? {
        0 => Ok(None),
        length => channel::receive(socket, length, descriptor_capacity).map(Some),
    }
}

/// The pair is non-blocking, so a full or an empty socket fails with `EAGAIN`,
/// which the runtime retries.
fn would_block<T>(result: Result<T, ChannelError>) -> io::Result<Result<T, ChannelError>> {
    match result {
        Err(ChannelError::Socket(Errno::AGAIN)) => Err(io::ErrorKind::WouldBlock.into()),
        result => Ok(result),
    }
}

#[derive(Debug, thiserror::Error)]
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
    #[error("the socket could not be shut down")]
    ShutDown(#[source] io::Error),
}
