// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use voidport_control::{Listener, NamespaceName, NamespaceSpec};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Environment {
    pub uid: u32,
    pub gid: u32,
    pub state_dir: PathBuf,
}

impl Environment {
    #[must_use]
    pub fn new(uid: u32, gid: u32, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            uid,
            gid,
            state_dir: state_dir.into(),
        }
    }

    #[must_use]
    pub fn for_state_file(state_file: &Path) -> Self {
        Self {
            uid: rustix::process::getuid().as_raw(),
            gid: rustix::process::getgid().as_raw(),
            state_dir: containing_directory(state_file).to_path_buf(),
        }
    }
}

#[must_use]
pub fn containing_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateDocument {
    #[serde(default)]
    pub server: ServerSettings,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub namespaces: Vec<NamespaceSpec>,
}

impl StateDocument {
    /// # Errors
    /// Returns the TOML parse error if the document is malformed or contains unknown fields.
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    /// # Errors
    /// Returns the TOML serialization error if encoding fails.
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    #[must_use]
    pub fn namespace(&self, name: &NamespaceName) -> Option<&NamespaceSpec> {
        self.namespaces
            .iter()
            .find(|namespace| &namespace.name == name)
    }

    #[must_use]
    pub fn namespace_mut(&mut self, name: &NamespaceName) -> Option<&mut NamespaceSpec> {
        self.namespaces
            .iter_mut()
            .find(|namespace| &namespace.name == name)
    }

    #[must_use]
    pub fn duplicate_namespace(&self) -> Option<&NamespaceName> {
        let mut seen = BTreeSet::new();
        self.namespaces
            .iter()
            .find(|namespace| !seen.insert(&namespace.name))
            .map(|namespace| &namespace.name)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_socket: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_descriptor_budget: Option<NonZeroUsize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listeners: Vec<Listener>,
}

impl ServerSettings {
    /// # Errors
    /// Returns [`ServerSettingsError::VsockPort`] when a vsock listener specifies the
    /// reserved kernel wildcard port (`u32::MAX`).
    pub fn validate(&self) -> Result<(), ServerSettingsError> {
        for listener in &self.listeners {
            if let Listener::Vsock { cid, port } = listener
                && port.is_kernel_wildcard()
            {
                return Err(ServerSettingsError::VsockPort {
                    cid: *cid,
                    port: u32::from(*port),
                });
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ServerSettingsError {
    #[error(
        "vsock listener cid {cid} port {port}: reserved kernel wildcard port; use 0 to pick a free port"
    )]
    VsockPort { cid: u32, port: u32 },
}

#[must_use]
pub fn render_error(error: &dyn std::error::Error) -> String {
    let mut rendered = error.to_string();
    let mut current = error.source();
    while let Some(cause) = current {
        rendered.push_str(": ");
        rendered.push_str(&cause.to_string());
        current = cause.source();
    }
    rendered
}
