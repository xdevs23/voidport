//! voidport-socket: the unix sockets voidportd and voidport-keeper serve at a
//! configured path, and the sidecar locks that claim such a path.

#![forbid(unsafe_code)]

pub mod lockfile;
mod unix_socket;

pub use self::unix_socket::{
    AcceptMode, BindError, HandedUnixSocket, SOCKET_MODE, UnixSocket, listen_at_system_maximum,
};
