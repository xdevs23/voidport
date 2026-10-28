use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use rustix::io::{Errno, retry_on_intr};
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SocketFlags, SocketType};

/// A route to a TCP server comes with a change of a link, an address or a
/// route, and Linux announces each in one of these `NETLINK_ROUTE` groups
/// (rtnetlink(7)).
const NETLINK_GROUPS: libc::c_int = libc::RTMGRP_LINK
    | libc::RTMGRP_IPV4_IFADDR
    | libc::RTMGRP_IPV4_ROUTE
    | libc::RTMGRP_IPV6_IFADDR
    | libc::RTMGRP_IPV6_ROUTE;

#[derive(Debug, thiserror::Error)]
pub(super) enum NetworkWatchError {
    #[error("cannot open a NETLINK_ROUTE socket to watch for network changes")]
    Socket(#[source] Errno),
    #[error("cannot subscribe to link, address and route changes")]
    Bind(#[source] Errno),
    #[error("cannot read network change notifications")]
    Read(#[source] Errno),
}

/// Made before a dial, in the network namespace the client runs in, so a
/// change after the dial started is seen and one before it is not.
#[derive(Debug)]
pub(super) struct NetworkWatch(OwnedFd);

impl NetworkWatch {
    pub(super) fn new() -> Result<Self, NetworkWatchError> {
        let socket = rustix::net::socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .map_err(NetworkWatchError::Socket)?;
        rustix::net::bind(
            &socket,
            &SocketAddrNetlink::new(0, NETLINK_GROUPS.cast_unsigned()),
        )
        .map_err(NetworkWatchError::Bind)?;
        Ok(Self(socket))
    }

    /// `true` once any announcement arrived, and when some were lost to a
    /// full queue. The watch does not read what changed.
    pub(super) fn may_have_changed(&self) -> Result<bool, NetworkWatchError> {
        match retry_on_intr(|| rustix::net::recv(&self.0, &mut [0u8; 0], RecvFlags::TRUNC)) {
            Ok(_) | Err(Errno::NOBUFS) => Ok(true),
            Err(Errno::AGAIN) => Ok(false),
            Err(errno) => Err(NetworkWatchError::Read(errno)),
        }
    }
}

impl AsRawFd for NetworkWatch {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}
