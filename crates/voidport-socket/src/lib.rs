#![forbid(unsafe_code)]

pub mod lockfile;
mod unix_socket;

pub use self::unix_socket::{
    AcceptMode, BindError, HandedUnixSocket, SOCKET_MODE, UnixSocket, listen_at_system_maximum,
};
