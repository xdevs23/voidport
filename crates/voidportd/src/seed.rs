// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

pub mod default_namespace;

pub mod shared_path {
    pub use voidport_state::seed::{SharedKind, SharedPath, SharedPathError};
}

pub use voidport_state::seed::{DEFAULT_NAMESPACE, Seed, SeedError};
