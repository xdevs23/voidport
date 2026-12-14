// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod backend;
mod handles;

#[cfg(test)]
mod tests;

pub use backend::PosixBackend;
pub use handles::{PosixObject, PosixOwnedObject};
