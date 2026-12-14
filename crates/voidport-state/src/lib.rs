// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod bridge;
pub mod build;
pub mod changes;
pub mod control_listener;
pub mod document;
pub mod launch;
pub mod load;
pub mod lock;
pub mod metadata;
mod mutations;
pub mod names_file;
pub mod namespace;
pub mod persist;
pub mod registry;
pub mod seed;
pub mod service;
pub mod share;
pub mod socket;
mod state_actor;
pub mod token;

#[cfg(test)]
mod tests;

pub use bridge::{
    AddListenerError, BridgeError, BridgeFuture, DescriptorCounts, NamespaceChange, NoopBridge,
    RuntimeBridge, RuntimeEvent,
};
pub use build::{
    NamespaceError, build_namespace, build_namespace_with_previous, build_ownership, build_rules,
    build_xattr_rules,
};
pub use changes::ControlChanges;
pub use control_listener::{FdEvictionFuture, FdEvictor, FdRecovery, serve};
pub use document::{
    Environment, ServerSettings, ServerSettingsError, StateDocument, containing_directory,
    render_error,
};
pub use launch::{Endpoint, LaunchSummary, MountCommand, SECURITY_SECTION, Transport};
pub use load::{
    LoadError, LoadedState, ServerChecked, load, load_document, load_server, rebuild_registry,
    validate,
};
pub use lock::{InstanceLock, LockError, lock_path};
pub use metadata::{
    MetadataBackendError, NamespaceMetadata, ResolvedMetadataBackend, default_sqlite_path,
    remove_owned_sqlite_files,
};
pub use names_file::{NamesFileError, read_child_names};
pub use namespace::{Namespace, PolicyModes};
pub use persist::{PersistError, STATE_FILE_MODE, create_if_missing, persist, sweep_orphans};
pub use registry::{Registry, summarize};
pub use seed::{DEFAULT_NAMESPACE, Seed, SeedError, SharedKind, SharedPath, SharedPathError};
pub use service::{ShareSubscription, Snapshot, StateConfig, StateService};
pub use share::{ShareEntry, ShareKind, ShareSet, share_set, shared_paths};
pub use socket::{
    AcceptMode, BindError, CONTROL_SOCKET_MODE, ControlSocket, HandedUnixSocket, SOCKET_MODE,
    UnixSocket, listen_at_system_maximum,
};
pub use token::{KeyError, Refused, Signer, WorkerSeed};
pub use voidport_control::Listener;
pub use voidport_host::{GraftError, Grafts};
