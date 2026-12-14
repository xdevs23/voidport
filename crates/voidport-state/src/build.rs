// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use voidport_control::{
    HostId, IdSentinel, NamespaceSpec, OwnershipSpec, Rule, ShareMode, UnmappedPolicy, XattrRule,
    XattrVerdict,
};
use voidport_host::{GraftError, Grafts};
use voidport_linux_limits::LIMITS;
use voidport_proto::limits::Part;
use voidport_rules::{
    HostTarget, IdMap, IdMapError, IdMapping, Name, NamespacePath, Ownership, OwnershipError,
    OwnershipMode, RulePath, RuleSpec, RuleTable, ServerIdentity, SquashIds, TableError,
    XattrRules, XattrRulesError, XattrSpec,
};

use crate::document::Environment;
use crate::metadata::{MetadataBackendError, NamespaceMetadata, ResolvedMetadataBackend};
use crate::names_file::{NamesFileError, read_child_names};
use crate::namespace::{Namespace, PolicyModes};
use crate::share::shared_paths;

pub fn build_namespace(
    spec: &NamespaceSpec,
    environment: &Environment,
) -> Result<Namespace, NamespaceError> {
    build_namespace_with_previous(spec, environment, None)
}

pub fn build_namespace_with_previous(
    spec: &NamespaceSpec,
    environment: &Environment,
    previous: Option<&Namespace>,
) -> Result<Namespace, NamespaceError> {
    let ownership = build_ownership(&spec.ownership, environment)?;
    let rules = build_rules(&spec.rules, environment)?;
    let xattr = build_xattr_rules(&spec.xattr)?;
    let backend = ResolvedMetadataBackend::resolve(&spec.name, &spec.metadata, environment)
        .map_err(NamespaceError::Metadata)?;
    let metadata = match previous {
        Some(prev) if prev.metadata_backend() == &backend => Arc::clone(prev.metadata_handle()),
        _ => Arc::new(NamespaceMetadata::open(backend).map_err(NamespaceError::Metadata)?),
    };
    let grafts = Grafts::pin(&rules).map_err(NamespaceError::Graft)?;
    Ok(Namespace::new(
        spec.name.clone(),
        PolicyModes {
            permission: spec.permission,
            direct_io: spec.direct_io,
            auth: spec.auth,
            privileged_bits: spec.privileged_bits,
        },
        ownership,
        rules,
        xattr,
        grafts,
        metadata,
    ))
}

pub fn build_xattr_rules(rules: &[XattrRule]) -> Result<XattrRules, NamespaceError> {
    XattrRules::build(rules.iter().map(|rule| XattrSpec {
        matches: rule.r#match.clone(),
        read: rule.read.map(verdict),
        write: rule.write.map(verdict),
    }))
    .map_err(NamespaceError::XattrRules)
}

fn verdict(verdict: XattrVerdict) -> voidport_rules::XattrVerdict {
    match verdict {
        XattrVerdict::Allow => voidport_rules::XattrVerdict::Allow,
        XattrVerdict::Deny => voidport_rules::XattrVerdict::Deny,
    }
}

pub fn build_ownership(
    spec: &OwnershipSpec,
    environment: &Environment,
) -> Result<Ownership, NamespaceError> {
    let (mode, squash) = match spec {
        OwnershipSpec::Passthrough {} => (OwnershipMode::Passthrough, SquashIds::default()),
        OwnershipSpec::Static { uid, gid } => (
            OwnershipMode::Static {
                uid: *uid,
                gid: *gid,
            },
            SquashIds::default(),
        ),
        OwnershipSpec::Map {
            unmapped,
            squash_uid,
            squash_gid,
            uid_map,
            gid_map,
        } => (
            OwnershipMode::Map {
                uid: build_id_map(uid_map, "uid_map", environment)?,
                gid: build_id_map(gid_map, "gid_map", environment)?,
                unmapped: match unmapped {
                    UnmappedPolicy::Squash => voidport_rules::UnmappedPolicy::Squash,
                    UnmappedPolicy::Hide => voidport_rules::UnmappedPolicy::Hide,
                    UnmappedPolicy::Passthrough => voidport_rules::UnmappedPolicy::Passthrough,
                },
            },
            SquashIds::new(*squash_uid, *squash_gid),
        ),
    };
    let identity = ServerIdentity::new(environment.uid, environment.gid);
    Ownership::new(mode, identity, squash).map_err(NamespaceError::Ownership)
}

pub fn build_rules(rules: &[Rule], environment: &Environment) -> Result<RuleTable, NamespaceError> {
    let sole_allowlists = sole_allowlist_directories(rules);
    let specs = rules
        .iter()
        .map(|rule| {
            let target = rule
                .target
                .as_deref()
                .map(|target| resolve_target(target, environment))
                .transpose()?;
            let names = allowlisted_names(rule, target.as_ref(), &sole_allowlists, environment)?;
            Ok(RuleSpec {
                path: rule.path.clone(),
                mode: share_mode(rule.mode),
                matches: rule.r#match.clone(),
                target,
                names,
            })
        })
        .collect::<Result<Vec<_>, NamespaceError>>()?;
    let table = RuleTable::build(specs).map_err(NamespaceError::Rules)?;
    check_shared_path_lengths(&table)?;
    Ok(table)
}

fn check_shared_path_lengths(table: &RuleTable) -> Result<(), NamespaceError> {
    let Some(bound) = LIMITS.bound(Part::Path) else {
        return Ok(());
    };
    shared_paths(table)
        .filter(|path| !u32::try_from(path.canonical_len()).is_ok_and(|len| len <= bound))
        .min()
        .map_or(Ok(()), |path| {
            Err(NamespaceError::SharedPathTooLong {
                path: path.to_string(),
                len: path.canonical_len(),
                bound,
            })
        })
}

fn share_mode(mode: ShareMode) -> voidport_rules::ShareMode {
    match mode {
        ShareMode::Rw => voidport_rules::ShareMode::Rw,
        ShareMode::Ro => voidport_rules::ShareMode::Ro,
        ShareMode::Hidden => voidport_rules::ShareMode::Hidden,
        ShareMode::Immutable => voidport_rules::ShareMode::Immutable,
    }
}

fn allowlisted_names(
    rule: &Rule,
    target: Option<&HostTarget>,
    sole_allowlists: &BTreeSet<NamespacePath>,
    environment: &Environment,
) -> Result<Option<BTreeSet<Name>>, NamespaceError> {
    let Some(names_file) = &rule.names_file else {
        return Ok(None);
    };
    let buildable = rule.mode != ShareMode::Hidden
        && allowlist_directory(rule).is_some_and(|directory| sole_allowlists.contains(&directory));
    let Some(target) = target.filter(|_| buildable) else {
        return Ok(Some(BTreeSet::new()));
    };
    read_child_names(&environment.state_dir.join(names_file), target)
        .map(Some)
        .map_err(|source| NamespaceError::NamesFile {
            rule: rule.path.clone(),
            source: Box::new(source),
        })
}

fn allowlist_directory(rule: &Rule) -> Option<NamespacePath> {
    if rule.names_file.is_none() || rule.r#match.is_some() {
        return None;
    }
    RulePath::parse_allowlist(&rule.path)
        .ok()
        .map(|key| key.path().clone())
}

fn sole_allowlist_directories(rules: &[Rule]) -> BTreeSet<NamespacePath> {
    let mut allowlists_on = BTreeMap::<NamespacePath, usize>::new();
    for directory in rules.iter().filter_map(allowlist_directory) {
        *allowlists_on.entry(directory).or_default() += 1;
    }
    allowlists_on
        .into_iter()
        .filter(|(_, count)| *count == 1)
        .map(|(directory, _)| directory)
        .collect()
}

pub(crate) fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() && !path.is_absolute() {
                    normalized.push(component.as_os_str());
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    if normalized.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        normalized
    }
}

fn resolve_target(target: &str, environment: &Environment) -> Result<HostTarget, NamespaceError> {
    let raw = if Path::new(target).is_absolute() {
        PathBuf::from(target)
    } else {
        environment.state_dir.join(target)
    };
    let normalized = normalize_path(&raw);
    normalized
        .into_os_string()
        .into_string()
        .map(HostTarget::new)
        .map_err(|joined| NamespaceError::NonUtf8Target {
            target: target.to_owned(),
            state_dir: joined.to_string_lossy().into_owned(),
        })
}

fn build_id_map(
    mappings: &[voidport_control::IdMapping],
    table: &'static str,
    environment: &Environment,
) -> Result<IdMap, NamespaceError> {
    let resolved = mappings.iter().map(|mapping| {
        let host = match mapping.host {
            HostId::Numeric(id) => id,
            HostId::Sentinel(IdSentinel::Uid) => environment.uid,
            HostId::Sentinel(IdSentinel::Gid) => environment.gid,
        };
        IdMapping::new(host, mapping.guest)
    });
    IdMap::new(resolved).map_err(|source| NamespaceError::IdMap { table, source })
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NamespaceError {
    #[error("rule table")]
    Rules(#[source] TableError),
    #[error(transparent)]
    XattrRules(XattrRulesError),
    #[error("ownership {table}")]
    IdMap {
        table: &'static str,
        #[source]
        source: IdMapError,
    },
    #[error("ownership")]
    Ownership(#[source] OwnershipError),
    #[error(transparent)]
    Graft(GraftError),
    #[error("metadata")]
    Metadata(#[source] MetadataBackendError),
    #[error("host target {target:?} resolves to the non-UTF-8 path {state_dir:?}")]
    NonUtf8Target { target: String, state_dir: String },
    #[error("rule {rule}")]
    NamesFile {
        rule: String,
        #[source]
        source: Box<NamesFileError>,
    },
    #[error("rule {path}: shared path is {len} bytes, exceeding the {bound}-byte protocol limit")]
    SharedPathTooLong {
        path: String,
        len: usize,
        bound: u32,
    },
}
