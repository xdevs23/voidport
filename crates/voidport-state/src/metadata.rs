// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use voidport_control::{MetadataSpec, NamespaceName};
use voidport_meta::{MetadataError, MetadataStore, NullMetadataStore};
use voidport_meta_sqlite::SqliteMetadataStore;
use voidport_meta_xattr::XattrMetadataStore;

use crate::build::normalize_path;
use crate::document::Environment;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedMetadataBackend {
    Sqlite { path: PathBuf, owned: bool },
    Xattr,
    None,
}

impl ResolvedMetadataBackend {
    pub fn resolve(
        namespace: &NamespaceName,
        spec: &MetadataSpec,
        environment: &Environment,
    ) -> Result<Self, MetadataBackendError> {
        match spec {
            MetadataSpec::Sqlite { path: None } => Ok(Self::Sqlite {
                path: default_sqlite_path(namespace, environment),
                owned: true,
            }),
            MetadataSpec::Sqlite { path: Some(raw) } => {
                if raw.is_empty() {
                    return Err(MetadataBackendError::EmptyPath);
                }
                if raw.contains('\0') {
                    return Err(MetadataBackendError::NulInPath { path: raw.clone() });
                }
                let joined = if Path::new(raw).is_absolute() {
                    PathBuf::from(raw)
                } else {
                    environment.state_dir.join(raw)
                };
                Ok(Self::Sqlite {
                    path: normalize_path(&joined),
                    owned: false,
                })
            }
            MetadataSpec::Xattr {} => Ok(Self::Xattr),
            MetadataSpec::None {} => Ok(Self::None),
        }
    }

    #[must_use]
    pub fn database_path(&self) -> Option<&Path> {
        match self {
            Self::Sqlite { path, .. } => Some(path),
            Self::Xattr | Self::None => None,
        }
    }

    #[must_use]
    pub fn owned_database_path(&self) -> Option<&Path> {
        match self {
            Self::Sqlite { path, owned: true } => Some(path),
            Self::Sqlite { owned: false, .. } | Self::Xattr | Self::None => None,
        }
    }

    #[must_use]
    pub fn canonical_database_path(&self) -> Option<PathBuf> {
        self.database_path().map(canonical_path_for_dedup)
    }

    pub fn open(&self) -> Result<Arc<dyn MetadataStore>, MetadataBackendError> {
        Ok(match self {
            Self::Sqlite { path, .. } => {
                Arc::new(SqliteMetadataStore::open(path).map_err(|source| {
                    MetadataBackendError::Open {
                        path: path.clone(),
                        source,
                    }
                })?)
            }
            Self::Xattr => Arc::new(XattrMetadataStore::new()),
            Self::None => Arc::new(NullMetadataStore),
        })
    }
}

pub(crate) fn canonical_path_for_dedup(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    let mut tail = Vec::new();
    let mut cursor = path;
    while let (Some(name), Some(parent)) = (cursor.file_name(), cursor.parent()) {
        tail.push(name.to_os_string());
        cursor = parent;
        if let Ok(mut canonical) = fs::canonicalize(cursor) {
            for part in tail.into_iter().rev() {
                canonical.push(part);
            }
            return canonical;
        }
    }
    normalize_path(path)
}

#[must_use]
pub fn default_sqlite_path(namespace: &NamespaceName, environment: &Environment) -> PathBuf {
    normalize_path(
        &environment
            .state_dir
            .join("meta")
            .join(format!("{}.db", namespace.as_str())),
    )
}

#[derive(Debug)]
pub struct NamespaceMetadata {
    backend: ResolvedMetadataBackend,
    store: Arc<dyn MetadataStore>,
}

impl NamespaceMetadata {
    pub fn open(backend: ResolvedMetadataBackend) -> Result<Self, MetadataBackendError> {
        let store = backend.open()?;
        Ok(Self { backend, store })
    }

    #[must_use]
    pub fn backend(&self) -> &ResolvedMetadataBackend {
        &self.backend
    }

    #[must_use]
    pub fn store(&self) -> &dyn MetadataStore {
        self.store.as_ref()
    }

    #[must_use]
    pub fn store_arc(&self) -> Arc<dyn MetadataStore> {
        Arc::clone(&self.store)
    }
}

pub(crate) fn remove_owned_sqlite_if_replaced(
    removed: &ResolvedMetadataBackend,
    surviving: Option<&ResolvedMetadataBackend>,
) {
    let Some(owned_path) = removed.owned_database_path() else {
        return;
    };
    let same_database = surviving
        .and_then(ResolvedMetadataBackend::canonical_database_path)
        .is_some_and(|live| Some(live) == removed.canonical_database_path());
    if !same_database {
        remove_owned_sqlite_files(owned_path);
    }
}

pub fn remove_owned_sqlite_files(path: &Path) {
    let wal = append_suffix(path, "-wal");
    let shm = append_suffix(path, "-shm");
    for candidate in [path, wal.as_path(), shm.as_path()] {
        match fs::remove_file(candidate) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(
                    path = %candidate.display(),
                    %err,
                    "failed to remove owned metadata database file"
                );
            }
        }
    }
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MetadataBackendError {
    #[error("metadata database path is empty")]
    EmptyPath,
    #[error("metadata database path {path:?} contains a NUL byte")]
    NulInPath { path: String },
    #[error(
        "metadata database {} already belongs to namespace \"{other}\"",
        path.display()
    )]
    SharedDatabase { path: PathBuf, other: NamespaceName },
    #[error("cannot open metadata database {}", path.display())]
    Open {
        path: PathBuf,
        #[source]
        source: MetadataError,
    },
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn ns(raw: &str) -> Result<NamespaceName, Box<dyn std::error::Error>> {
        Ok(NamespaceName::new(raw)?)
    }

    #[test]
    fn resolve_handles_default_relative_absolute_and_invalid_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let env = Environment::new(1000, 100, "/srv/voidport");
        let name = ns("workspace")?;

        assert_eq!(
            ResolvedMetadataBackend::resolve(&name, &MetadataSpec::Sqlite { path: None }, &env)?,
            ResolvedMetadataBackend::Sqlite {
                path: PathBuf::from("/srv/voidport/meta/workspace.db"),
                owned: true,
            }
        );
        assert_eq!(
            ResolvedMetadataBackend::resolve(
                &name,
                &MetadataSpec::Sqlite {
                    path: Some("custom/ws.db".to_owned()),
                },
                &env,
            )?,
            ResolvedMetadataBackend::Sqlite {
                path: PathBuf::from("/srv/voidport/custom/ws.db"),
                owned: false,
            }
        );
        assert_eq!(
            ResolvedMetadataBackend::resolve(
                &name,
                &MetadataSpec::Sqlite {
                    path: Some("/var/lib/voidport/meta/ws.db".to_owned()),
                },
                &env,
            )?,
            ResolvedMetadataBackend::Sqlite {
                path: PathBuf::from("/var/lib/voidport/meta/ws.db"),
                owned: false,
            }
        );
        assert_eq!(
            ResolvedMetadataBackend::resolve(&name, &MetadataSpec::Xattr {}, &env)?,
            ResolvedMetadataBackend::Xattr
        );
        assert_eq!(
            ResolvedMetadataBackend::resolve(&name, &MetadataSpec::None {}, &env)?,
            ResolvedMetadataBackend::None
        );

        assert!(matches!(
            ResolvedMetadataBackend::resolve(
                &name,
                &MetadataSpec::Sqlite {
                    path: Some(String::new()),
                },
                &env,
            ),
            Err(MetadataBackendError::EmptyPath)
        ));
        assert!(matches!(
            ResolvedMetadataBackend::resolve(
                &name,
                &MetadataSpec::Sqlite {
                    path: Some("bad\0path.db".to_owned()),
                },
                &env,
            ),
            Err(MetadataBackendError::NulInPath { .. })
        ));
        Ok(())
    }

    #[test]
    fn remove_owned_sqlite_files_deletes_main_wal_and_shm() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = TempDir::new()?;
        let db = dir.path().join("meta").join("ws.db");
        let backend = ResolvedMetadataBackend::Sqlite {
            path: db.clone(),
            owned: true,
        };
        let store = backend.open()?;
        assert!(!store.is_noop());
        assert!(db.exists());
        let target = voidport_meta::MetadataTarget::new(
            voidport_meta::ObjectId::new(1, 2),
            voidport_meta::FileFingerprint::new(
                voidport_meta::FileKind::Regular,
                10,
                voidport_meta::Timestamp::new(1, 0).ok_or("valid timestamp")?,
                None,
            ),
        );
        assert_eq!(store.get(&target)?, None);
        store.put(
            &target,
            &voidport_meta::StoredMetadata {
                privileged_bits: voidport_meta::PrivilegedBits::new(true, false),
                ..voidport_meta::StoredMetadata::default()
            },
        )?;
        assert!(db.exists());
        drop(store);
        remove_owned_sqlite_files(&db);
        assert!(!db.exists());
        assert!(!append_suffix(&db, "-wal").exists());
        assert!(!append_suffix(&db, "-shm").exists());
        Ok(())
    }

    #[test]
    fn canonical_database_path_resolves_symlinked_ancestors()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let real = dir.path().join("real");
        fs::create_dir(&real)?;
        let link = dir.path().join("alias");
        std::os::unix::fs::symlink(&real, &link)?;

        let direct = ResolvedMetadataBackend::Sqlite {
            path: real.join("nested").join("shared.db"),
            owned: false,
        };
        let via_link = ResolvedMetadataBackend::Sqlite {
            path: link.join("nested").join("shared.db"),
            owned: false,
        };
        assert_eq!(
            direct.canonical_database_path(),
            via_link.canonical_database_path()
        );
        Ok(())
    }
}
