// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};

use voidport_control::{
    Listener, NamespaceName, NamespaceSpec, OwnershipSpec, Rule, RuleKey, ShareMode,
};
use voidport_rules::{PathError, RulePath};

use crate::document::StateDocument;

pub const DEFAULT_NAMESPACE: &str = "share";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedKind {
    Directory,
    Link,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedPath {
    path: PathBuf,
    kind: SharedKind,
}

impl SharedPath {
    /// # Errors
    /// Returns [`SharedPathError::Unreadable`] if canonicalization or `symlink_metadata` fails,
    /// or [`SharedPathError::NotShareable`] if the path is neither a directory nor a symlink.
    pub fn from_typed(typed: &Path, working_directory: &Path) -> Result<Self, SharedPathError> {
        let unreadable = |source| SharedPathError::Unreadable {
            typed: typed.to_path_buf(),
            source,
        };
        let joined = working_directory.join(typed);
        let path = if typed.as_os_str().is_empty() {
            typed.canonicalize().map_err(unreadable)?
        } else if asks_the_host(typed) {
            joined.canonicalize().map_err(unreadable)?
        } else {
            joined.components().collect()
        };
        let file_type = path.symlink_metadata().map_err(unreadable)?.file_type();
        let kind = if file_type.is_dir() {
            SharedKind::Directory
        } else if file_type.is_symlink() {
            SharedKind::Link
        } else {
            return Err(SharedPathError::NotShareable { path });
        };
        Ok(Self { path, kind })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn kind(&self) -> SharedKind {
        self.kind
    }

    #[must_use]
    pub fn notice(&self) -> Option<String> {
        match self.kind {
            SharedKind::Directory => None,
            SharedKind::Link => Some(format!(
                "{path} is a symbolic link and is shared as a link; share {path}/. to share \
                 the directory it points to",
                path = self.path.display()
            )),
        }
    }
}

fn asks_the_host(typed: &Path) -> bool {
    let text = typed.as_os_str().as_bytes();
    text == b"."
        || text.ends_with(b"/.")
        || text.ends_with(b"/")
        || typed
            .components()
            .any(|component| component == Component::ParentDir)
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SharedPathError {
    #[error("cannot share {typed}")]
    Unreadable {
        typed: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot share {path}: it is not a directory")]
    NotShareable { path: PathBuf },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seed {
    directory: PathBuf,
    path: String,
    namespace: NamespaceName,
    mode: ShareMode,
    listeners: Vec<Listener>,
}

impl Seed {
    /// # Errors
    /// Returns [`SeedError`] if `directory` is relative, non-UTF-8, not a literal rule path,
    /// or `listeners` is empty.
    pub fn new(
        directory: impl Into<PathBuf>,
        namespace: NamespaceName,
        mode: ShareMode,
        listeners: Vec<Listener>,
    ) -> Result<Self, SeedError> {
        let directory = directory.into();
        if !directory.is_absolute() {
            return Err(SeedError::RelativeDirectory { path: directory });
        }
        let path = shared_rule_path(&directory)?;
        if listeners.is_empty() {
            return Err(SeedError::NoListener);
        }
        Ok(Self {
            directory,
            path,
            namespace,
            mode,
            listeners,
        })
    }

    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    #[must_use]
    pub fn namespace(&self) -> &NamespaceName {
        &self.namespace
    }

    #[must_use]
    pub fn listeners(&self) -> &[Listener] {
        &self.listeners
    }

    #[must_use]
    pub fn rule_path(&self) -> &str {
        &self.path
    }

    #[must_use]
    pub fn rule(&self) -> Rule {
        Rule::new(self.rule_path(), self.mode).with_target(self.directory.display().to_string())
    }

    #[must_use]
    pub fn namespace_spec(&self) -> NamespaceSpec {
        let mut spec = NamespaceSpec::new(self.namespace.clone());
        spec.rules.push(self.rule());
        spec
    }

    /// # Errors
    /// Returns [`SeedError::NamespaceConflict`] or [`SeedError::RuleConflict`] without
    /// modifying `document` if an existing entry conflicts.
    pub fn apply(
        &self,
        document: &mut StateDocument,
        control_socket: Option<&Path>,
    ) -> Result<bool, SeedError> {
        let seeded = self.namespace_spec();
        if let Some(existing) = document.namespace(&self.namespace) {
            self.check_policy(existing)?;
            self.check_rule(existing)?;
        }

        let mut changed = false;
        if let Some(path) = control_socket
            && document.server.control_socket.is_none()
        {
            document.server.control_socket = Some(path.to_path_buf());
            changed = true;
        }
        for listener in &self.listeners {
            if !document.server.listeners.contains(listener) {
                document.server.listeners.push(listener.clone());
                changed = true;
            }
        }
        if let Some(existing) = document.namespace_mut(&self.namespace) {
            if !existing
                .rules
                .iter()
                .any(|rule| rule.keyed_by(RuleKey::of_path(self.rule_path())))
            {
                existing.rules.push(self.rule());
                changed = true;
            }
        } else {
            document.namespaces.push(seeded);
            changed = true;
        }
        Ok(changed)
    }

    fn check_policy(&self, existing: &NamespaceSpec) -> Result<(), SeedError> {
        let seeded = NamespaceSpec::new(self.namespace.clone());
        let checks = [
            (
                existing.permission != seeded.permission,
                "permission mode",
                existing.permission.to_string(),
                seeded.permission.to_string(),
            ),
            (
                existing.direct_io != seeded.direct_io,
                "direct-io posture",
                existing.direct_io.to_string(),
                seeded.direct_io.to_string(),
            ),
            (
                existing.auth != seeded.auth,
                "auth mode",
                existing.auth.to_string(),
                seeded.auth.to_string(),
            ),
            (
                existing.ownership != seeded.ownership,
                "ownership mode",
                existing.ownership.mode().to_string(),
                OwnershipSpec::default().mode().to_string(),
            ),
        ];
        for (differs, field, found, wanted) in checks {
            if differs {
                return Err(SeedError::NamespaceConflict {
                    namespace: self.namespace.clone(),
                    field,
                    found,
                    seeded: wanted,
                });
            }
        }
        Ok(())
    }

    fn check_rule(&self, existing: &NamespaceSpec) -> Result<(), SeedError> {
        let path = self.rule_path();
        let key = RuleKey::of_path(path);
        let Some(rule) = existing.rules.iter().find(|rule| rule.keyed_by(key)) else {
            return Ok(());
        };
        let seeded = self.rule();
        if *rule == seeded {
            return Ok(());
        }
        Err(SeedError::RuleConflict {
            namespace: self.namespace.clone(),
            path: path.to_owned(),
            found: describe_rule(rule),
            seeded: describe_rule(&seeded),
        })
    }
}

fn shared_rule_path(directory: &Path) -> Result<String, SeedError> {
    let Some(text) = directory.to_str() else {
        return Err(SeedError::NonUnicodeDirectory {
            path: directory.to_path_buf(),
        });
    };
    match RulePath::parse(text) {
        Ok(RulePath::Literal(_)) => Ok(text.to_owned()),
        Ok(RulePath::Wildcard(_) | RulePath::Pattern(_) | RulePath::Allowlist(_)) => {
            Err(SeedError::WildcardDirectory {
                path: directory.to_path_buf(),
            })
        }
        Err(source) => Err(SeedError::UnshareableDirectory {
            path: directory.to_path_buf(),
            source,
        }),
    }
}

fn describe_rule(rule: &Rule) -> String {
    match &rule.target {
        Some(target) => format!("mode = \"{}\", target = {target:?}", rule.mode),
        None => format!("mode = \"{}\"", rule.mode),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SeedError {
    #[error("cannot share {path}: directory must be an absolute path")]
    RelativeDirectory { path: PathBuf },
    #[error("cannot share {path}: path is not valid UTF-8")]
    NonUnicodeDirectory { path: PathBuf },
    #[error("cannot share {path}: path ending in `*` is reserved for wildcard rules")]
    WildcardDirectory { path: PathBuf },
    #[error("cannot share {path}: path is not a valid namespace path")]
    UnshareableDirectory {
        path: PathBuf,
        #[source]
        source: PathError,
    },
    #[error(
        "share requires at least one listener: pass --addr HOST:PORT, --unix PATH, or --vsock PORT"
    )]
    NoListener,
    #[error(
        "namespace {namespace:?} already exists with a different {field}: \
         state file has {found}, seed specifies {seeded}"
    )]
    NamespaceConflict {
        namespace: NamespaceName,
        field: &'static str,
        found: String,
        seeded: String,
    },
    #[error(
        "namespace {namespace:?} already defines rule {path}: \
         state file has {found}, seed specifies {seeded}"
    )]
    RuleConflict {
        namespace: NamespaceName,
        path: String,
        found: String,
        seeded: String,
    },
}
