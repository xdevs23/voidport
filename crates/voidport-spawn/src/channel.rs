//! One datagram of a `SOCK_SEQPACKET` socket, with the descriptors it contains
//! through `SCM_RIGHTS`.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::io::{Errno, retry_on_intr};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType, recv, recvmsg,
    sendmsg, socketpair,
};

/// The most descriptors one `SCM_RIGHTS` message contains: `SCM_MAX_FD` in
/// `include/net/scm.h` of Linux 7.2.10, checked on 2026-10-28
/// (<https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/net/scm.h?h=v7.2.10#n18>).
pub const MOST_DESCRIPTORS: usize = 253;

/// Both ends are close-on-exec, so a child gets an end only as one of its
/// streams.
///
/// # Errors
///
/// The failure of `socketpair`.
pub fn pair() -> Result<(OwnedFd, OwnedFd), Errno> {
    socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
}

/// The end of a pair a child is given as its standard input.
///
/// # Errors
///
/// The failure of copying standard input.
pub fn from_stdin() -> io::Result<OwnedFd> {
    io::stdin().as_fd().try_clone_to_owned()
}

#[derive(Debug)]
pub struct Datagram {
    pub bytes: Vec<u8>,
    pub descriptors: Vec<OwnedFd>,
}

#[derive(Debug, thiserror::Error)]
pub enum ChannelError {
    #[error("an operation on the socket failed")]
    Socket(#[source] Errno),
    #[error("{0} descriptors do not fit into one message")]
    TooManyDescriptors(usize),
    #[error("{sent} of the {total} bytes of a message were sent")]
    Short { sent: usize, total: usize },
    #[error("the received message or its descriptors were truncated")]
    Truncated,
}

/// A `SOCK_SEQPACKET` socket sends the datagram whole or not at all, so a short
/// count is an error.
///
/// # Errors
///
/// [`ChannelError::TooManyDescriptors`] past [`MOST_DESCRIPTORS`], and the
/// failure of the send.
pub fn send(
    socket: impl AsFd,
    parts: &[IoSlice<'_>],
    descriptors: &[BorrowedFd<'_>],
) -> Result<(), ChannelError> {
    if descriptors.len() > MOST_DESCRIPTORS {
        return Err(ChannelError::TooManyDescriptors(descriptors.len()));
    }
    let mut space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(descriptors.len()))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(descriptors)) {
        return Err(ChannelError::TooManyDescriptors(descriptors.len()));
    }
    let sent =
        sendmsg(socket, parts, &mut control, SendFlags::NOSIGNAL).map_err(ChannelError::Socket)?;
    let total = parts.iter().map(|part| part.len()).sum();
    if sent != total {
        return Err(ChannelError::Short { sent, total });
    }
    Ok(())
}

/// Every descriptor received is close-on-exec. A datagram of zero bytes is the
/// end of the socket.
///
/// # Errors
///
/// [`ChannelError::Truncated`] for a datagram longer than `capacity` or with
/// more than `descriptor_capacity` descriptors, and the failure of the receive.
pub fn receive(
    socket: impl AsFd,
    capacity: usize,
    descriptor_capacity: usize,
) -> Result<Datagram, ChannelError> {
    let mut bytes = vec![0; capacity];
    let mut space =
        vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(descriptor_capacity))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = retry_on_intr(|| {
        recvmsg(
            &socket,
            &mut [IoSliceMut::new(&mut bytes)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )
    })
    .map_err(ChannelError::Socket)?;
    if received
        .flags
        .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
    {
        return Err(ChannelError::Truncated);
    }
    bytes.truncate(received.bytes);
    let descriptors: Vec<_> = control
        .drain()
        .filter_map(|message| match message {
            RecvAncillaryMessage::ScmRights(descriptors) => Some(descriptors),
            _ => None,
        })
        .flatten()
        .collect();
    // The space is aligned up, so it can fit more than was asked for.
    if descriptors.len() > descriptor_capacity {
        return Err(ChannelError::Truncated);
    }
    Ok(Datagram { bytes, descriptors })
}

/// The length of the next datagram, read without removing it from the socket.
///
/// # Errors
///
/// The failure of the receive.
pub fn next_length(socket: impl AsFd) -> Result<usize, Errno> {
    retry_on_intr(|| recv(&socket, &mut [0_u8; 0], RecvFlags::PEEK | RecvFlags::TRUNC))
        .map(|(_, length)| length)
}

#[cfg(test)]
mod tests {
    use rustix::fs::fstat;

    use super::*;

    fn socket_pair() -> (OwnedFd, OwnedFd) {
        pair().expect("a socket pair")
    }

    fn inode(descriptor: &OwnedFd) -> (u64, u64) {
        let stat = fstat(descriptor).expect("a stat");
        (stat.st_dev, stat.st_ino)
    }

    #[test]
    fn a_datagram_arrives_whole_with_its_descriptors_in_order() {
        let (sender, receiver) = socket_pair();
        let (first, second) = socket_pair();
        send(
            &sender,
            &[IoSlice::new(b"one "), IoSlice::new(b"message")],
            &[first.as_fd(), second.as_fd()],
        )
        .expect("sent");

        assert_eq!(next_length(&receiver).expect("a length"), 11);
        let datagram = receive(&receiver, 11, 2).expect("received");
        assert_eq!(datagram.bytes, b"one message");
        assert_eq!(
            datagram.descriptors.iter().map(inode).collect::<Vec<_>>(),
            [inode(&first), inode(&second)]
        );
    }

    #[test]
    fn a_datagram_longer_than_the_reader_can_hold_or_with_more_descriptors_is_refused() {
        let (sender, receiver) = socket_pair();
        send(&sender, &[IoSlice::new(b"long")], &[]).expect("sent");
        assert!(matches!(
            receive(&receiver, 3, 0),
            Err(ChannelError::Truncated)
        ));
        let (first, second) = socket_pair();
        send(
            &sender,
            &[IoSlice::new(b"two")],
            &[first.as_fd(), second.as_fd()],
        )
        .expect("sent");
        assert!(matches!(
            receive(&receiver, 3, 1),
            Err(ChannelError::Truncated)
        ));
    }

    #[test]
    fn the_end_of_the_socket_is_a_datagram_of_zero_bytes() {
        let (sender, receiver) = socket_pair();
        drop(sender);
        let datagram = receive(&receiver, 8, 0).expect("the end");
        assert_eq!(datagram.bytes, [] as [u8; 0]);
        assert!(datagram.descriptors.is_empty());
    }
}
