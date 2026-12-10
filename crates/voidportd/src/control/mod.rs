// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

pub mod service;

pub mod socket {
    pub use voidport_state::{BindError, CONTROL_SOCKET_MODE, ControlSocket};
}

pub use voidport_state::{CONTROL_SOCKET_MODE, ControlSocket};
