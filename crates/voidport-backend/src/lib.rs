// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod attr;
mod backend;
mod capabilities;
mod error;
mod types;
pub mod xattr;

pub use attr::{
    BackendAttr, ZERO_TIMESTAMP, host_mode_with_owner_floor, mode_bits, needs_virtual_mode,
};
pub use backend::{BackendObject, StorageBackend};
pub use capabilities::BackendCapabilities;
pub use error::StorageError;
pub use types::{BackendStatFs, DirChild, RenameFlags, SetTimestamps, TimeUpdate, XattrFlags};
