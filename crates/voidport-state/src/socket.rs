// SPDX-License-Identifier: AGPL-3.0-only

pub use voidport_socket::{
    AcceptMode, BindError, HandedUnixSocket, SOCKET_MODE, UnixSocket, listen_at_system_maximum,
};

pub type ControlSocket = UnixSocket;
pub const CONTROL_SOCKET_MODE: u32 = SOCKET_MODE;
