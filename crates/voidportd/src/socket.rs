// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

pub use voidport_socket::lockfile;
pub use voidport_state::socket::{
    AcceptMode, BindError, CONTROL_SOCKET_MODE, ControlSocket, HandedUnixSocket, SOCKET_MODE,
    UnixSocket, listen_at_system_maximum,
};
