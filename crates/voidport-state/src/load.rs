// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use voidport_control::NamespaceName;
use voidport_host::{MetadataError, RecordHome, SidecarMetadataStore};

use crate::build::{NamespaceError, build_namespace};
use crate::document::{Environment, ServerSettingsError, StateDocument};
use crate::registry::Registry;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadedState {
    pub document: StateDocument,
    pub registry: Registry,
}

/// # Errors
/// Returns [`LoadError`] if `path` does not end in a file name, cannot be read or parsed,
/// or fails validation.
pub fn load(path: &Path, environment: &Environment) -> Result<LoadedState, LoadError> {
    if path.file_name().is_none() {
        return Err(LoadError::InvalidPath {
            path: path.to_path_buf(),
        });
    }
    let checked = load_server(path)?;
    let home = RecordHome::for_state_file(path).map_err(|_| LoadError::InvalidPath {
        path: path.to_path_buf(),
    })?;
    let registry = validate(&checked, environment)?;
    for spec in &checked.document().namespaces {
        drop(
            SidecarMetadataStore::open(spec.name.as_str(), &home).map_err(|source| {
                LoadError::Records {
                    namespace: spec.name.clone(),
                    source,
                }
            })?,
        );
    }
    Ok(LoadedState {
        document: checked.into_document(),
        registry,
    })
}

/// # Errors
/// Returns [`LoadError`] if reading, parsing, or server settings validation fails.
pub fn load_server(path: &Path) -> Result<ServerChecked, LoadError> {
    ServerChecked::check(load_document(path)?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerChecked(StateDocument);

impl ServerChecked {
    /// # Errors
    /// Returns [`LoadError::ServerSettings`] if server settings are invalid.
    pub fn check(document: StateDocument) -> Result<Self, LoadError> {
        document
            .server
            .validate()
            .map_err(|source| LoadError::ServerSettings { source })?;
        Ok(Self(document))
    }

    #[must_use]
    pub fn document(&self) -> &StateDocument {
        &self.0
    }

    #[must_use]
    pub fn into_document(self) -> StateDocument {
        self.0
    }
}

/// # Errors
/// Returns [`LoadError::Io`] on read failure or [`LoadError::Parse`] on invalid TOML.
pub fn load_document(path: &Path) -> Result<StateDocument, LoadError> {
    let text = fs::read_to_string(path).map_err(|source| LoadError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    StateDocument::from_toml(&text).map_err(|source| LoadError::Parse {
        path: path.to_path_buf(),
        source: Box::new(source),
    })
}

/// # Errors
/// Returns [`LoadError::DuplicateNamespace`] if a namespace name appears more than once,
/// or [`LoadError::Namespace`] if building any namespace fails.
pub fn validate(
    document: &ServerChecked,
    environment: &Environment,
) -> Result<Registry, LoadError> {
    rebuild_registry(None, document.document(), environment)
}

/// # Errors
/// Returns [`LoadError::DuplicateNamespace`] if a namespace name appears more than once,
/// or [`LoadError::Namespace`] if building any namespace fails.
pub fn rebuild_registry(
    previous: Option<&Registry>,
    document: &StateDocument,
    environment: &Environment,
) -> Result<Registry, LoadError> {
    if let Some(name) = document.duplicate_namespace() {
        return Err(LoadError::DuplicateNamespace { name: name.clone() });
    }
    let mut registry = previous.map_or_else(Registry::new, Registry::with_rule_child_ids_of);
    for spec in &document.namespaces {
        let namespace =
            build_namespace(spec, environment).map_err(|source| LoadError::Namespace {
                namespace: spec.name.clone(),
                source,
            })?;
        let previous_ns = previous.and_then(|reg| reg.get(&spec.name));
        if registry
            .insert_after(namespace, previous_ns.as_deref())
            .is_some()
        {
            return Err(LoadError::DuplicateNamespace {
                name: spec.name.clone(),
            });
        }
    }
    Ok(registry)
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LoadError {
    #[error("state file path {} must end in a file name", path.display())]
    InvalidPath { path: PathBuf },
    #[error("cannot read state file {path}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("invalid state file {path}")]
    Parse {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error(transparent)]
    ServerSettings { source: ServerSettingsError },
    #[error("namespace \"{name}\" is declared twice")]
    DuplicateNamespace { name: NamespaceName },
    #[error("namespace \"{namespace}\"")]
    Namespace {
        namespace: NamespaceName,
        #[source]
        source: NamespaceError,
    },
    #[error("namespace \"{namespace}\"")]
    Records {
        namespace: NamespaceName,
        #[source]
        source: MetadataError,
    },
}
