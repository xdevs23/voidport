// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use voidport_control::{AuthMode, HostDirectIo, NamespaceName, PermissionMode};
use voidport_host::Grafts;
use voidport_meta::MetadataStore;
use voidport_rules::{Ownership, RuleChildIds, RuleTable, XattrRules};

use crate::metadata::{NamespaceMetadata, ResolvedMetadataBackend};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyModes {
    pub permission: PermissionMode,
    pub direct_io: HostDirectIo,
    pub auth: AuthMode,
    pub privileged_bits: bool,
}

#[derive(Clone, Debug)]
pub struct Namespace {
    name: NamespaceName,
    modes: PolicyModes,
    ownership: Ownership,
    rules: RuleTable,
    xattr: XattrRules,
    grafts: Arc<Grafts>,
    metadata: Arc<NamespaceMetadata>,
}

impl PartialEq for Namespace {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.modes == other.modes
            && self.ownership == other.ownership
            && self.rules == other.rules
            && self.xattr == other.xattr
            && self.grafts == other.grafts
            && self.metadata.backend() == other.metadata.backend()
    }
}

impl Eq for Namespace {}

impl Namespace {
    #[must_use]
    pub fn new(
        name: NamespaceName,
        modes: PolicyModes,
        ownership: Ownership,
        rules: RuleTable,
        xattr: XattrRules,
        grafts: Grafts,
        metadata: Arc<NamespaceMetadata>,
    ) -> Self {
        Self {
            name,
            modes,
            ownership,
            rules,
            xattr,
            grafts: Arc::new(grafts),
            metadata,
        }
    }

    #[must_use]
    pub fn metadata(&self) -> &dyn MetadataStore {
        self.metadata.store()
    }

    #[must_use]
    pub fn metadata_store(&self) -> Arc<dyn MetadataStore> {
        self.metadata.store_arc()
    }

    #[must_use]
    pub fn metadata_backend(&self) -> &ResolvedMetadataBackend {
        self.metadata.backend()
    }

    #[must_use]
    pub(crate) fn metadata_handle(&self) -> &Arc<NamespaceMetadata> {
        &self.metadata
    }

    #[must_use]
    pub fn privileged_bits(&self) -> bool {
        self.modes.privileged_bits
    }

    #[must_use]
    pub fn grafts(&self) -> &Grafts {
        &self.grafts
    }

    #[must_use]
    pub fn name(&self) -> &NamespaceName {
        &self.name
    }

    #[must_use]
    pub fn permission(&self) -> PermissionMode {
        self.modes.permission
    }

    #[must_use]
    pub fn direct_io(&self) -> HostDirectIo {
        self.modes.direct_io
    }

    #[must_use]
    pub fn auth(&self) -> AuthMode {
        self.modes.auth
    }

    #[must_use]
    pub fn ownership(&self) -> &Ownership {
        &self.ownership
    }

    #[must_use]
    pub fn rules(&self) -> &RuleTable {
        &self.rules
    }

    pub fn number_rule_children_after(&mut self, previous: Option<&Self>, ids: &mut RuleChildIds) {
        self.rules
            .number_children_after(previous.map(Self::rules), ids);
    }

    #[must_use]
    pub fn xattr(&self) -> &XattrRules {
        &self.xattr
    }
}
