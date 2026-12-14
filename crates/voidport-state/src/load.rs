// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use voidport_control::NamespaceName;

use crate::build::{NamespaceError, build_namespace_with_previous};
use crate::document::{Environment, ServerSettingsError, StateDocument};
use crate::metadata::{MetadataBackendError, ResolvedMetadataBackend};
use crate::registry::Registry;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadedState {
    pub document: StateDocument,
    pub registry: Registry,
}

pub fn load(path: &Path, environment: &Environment) -> Result<LoadedState, LoadError> {
    if path.file_name().is_none() {
        return Err(LoadError::InvalidPath {
            path: path.to_path_buf(),
        });
    }
    let checked = load_server(path)?;
    let registry = validate(&checked, environment)?;
    Ok(LoadedState {
        document: checked.into_document(),
        registry,
    })
}

pub fn load_server(path: &Path) -> Result<ServerChecked, LoadError> {
    ServerChecked::check(load_document(path)?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerChecked(StateDocument);

impl ServerChecked {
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

pub fn validate(
    document: &ServerChecked,
    environment: &Environment,
) -> Result<Registry, LoadError> {
    rebuild_registry(None, document.document(), environment)
}

pub fn rebuild_registry(
    previous: Option<&Registry>,
    document: &StateDocument,
    environment: &Environment,
) -> Result<Registry, LoadError> {
    if let Some(name) = document.duplicate_namespace() {
        return Err(LoadError::DuplicateNamespace { name: name.clone() });
    }
    let mut databases = BTreeMap::<PathBuf, NamespaceName>::new();
    for spec in &document.namespaces {
        let backend = ResolvedMetadataBackend::resolve(&spec.name, &spec.metadata, environment)
            .map_err(|source| LoadError::Namespace {
                namespace: spec.name.clone(),
                source: NamespaceError::Metadata(source),
            })?;
        if let Some(db_path) = backend.canonical_database_path()
            && let Some(other) = databases.insert(db_path.clone(), spec.name.clone())
        {
            return Err(LoadError::Namespace {
                namespace: spec.name.clone(),
                source: NamespaceError::Metadata(MetadataBackendError::SharedDatabase {
                    path: db_path,
                    other,
                }),
            });
        }
    }
    let mut registry = previous.map_or_else(Registry::new, Registry::with_rule_child_ids_of);
    for spec in &document.namespaces {
        let previous_ns = previous.and_then(|reg| reg.get(&spec.name));
        let namespace = build_namespace_with_previous(spec, environment, previous_ns.as_deref())
            .map_err(|source| LoadError::Namespace {
                namespace: spec.name.clone(),
                source,
            })?;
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
}
