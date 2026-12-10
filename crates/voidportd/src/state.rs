// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

pub use voidport_state::{
    Environment, InstanceLock, Listener, LoadError, LoadedState, LockError, Namespace,
    NamespaceError, PersistError, PolicyModes, Registry, ServerChecked, ServerSettings,
    ServerSettingsError, StateDocument, containing_directory, create_if_missing, load,
    load_document, load_server, lock, persist, sweep_orphans, validate,
};
