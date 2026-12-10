// SPDX-License-Identifier: AGPL-3.0-only

mod table;

use rustix::io::Errno;
use voidport_host::{FileKind, HostIdentity, NodeIdentity};
use voidport_rules::{EffectiveMode, HostBacking, Name, NamespacePath};

use crate::data::SmallSet;
use crate::data::descriptor_budget::{PinId, Placement};
use crate::data::ino::InoHold;

pub use table::{NamespaceReconcile, NodeTable, PinPathUpdate};

pub const ROOT_NODE_ID: u64 = 1;
pub const GENERATION: u64 = 0;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum NodeKey {
    Directory(NamespacePath),
    Inode {
        device: u64,
        inode: u64,
        mode: EffectiveMode,
    },
}

impl NodeKey {
    #[must_use]
    pub fn of(path: &NamespacePath, identity: HostIdentity, mode: EffectiveMode) -> Self {
        if identity.kind.is_directory() {
            Self::Directory(path.clone())
        } else {
            Self::Inode {
                device: identity.device,
                inode: identity.inode,
                mode,
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GivenName {
    pub parent_id: u64,
    pub parent_host: HostIdentity,
    pub name: Name,
}

#[derive(Debug)]
pub enum NodeBacking {
    Synthesized {
        _ino_hold: InoHold,
    },
    Host {
        pin: PinId,
        identity: NodeIdentity,
        mode: EffectiveMode,
        _ino_hold: InoHold,
    },
}

impl NodeBacking {
    #[must_use]
    pub const fn pin(&self) -> Option<PinId> {
        match self {
            Self::Synthesized { .. } => None,
            Self::Host { pin, .. } => Some(*pin),
        }
    }
}

#[derive(Clone, Debug)]
pub struct NodeSnapshot {
    pub id: u64,
    pub ino: u64,
    pub path: NamespacePath,
    pub pin: Option<PinId>,
    pub identity: Option<NodeIdentity>,
    pub mode: Option<EffectiveMode>,
    pub kind: FileKind,
}

impl NodeSnapshot {
    #[must_use]
    pub const fn is_directory(&self) -> bool {
        self.kind.is_directory()
    }

    pub fn require_writable(&self) -> Result<(), Errno> {
        match self.mode {
            Some(mode) if mode.is_writable() => Ok(()),
            _ => Err(Errno::ROFS),
        }
    }
}

#[derive(Debug)]
pub struct NodeEntry {
    pub id: u64,
    pub ino: u64,
    pub nlookup: u64,
    pub path: NamespacePath,
    pub backing: NodeBacking,
    pub given_names: Option<Box<SmallSet<GivenName>>>,
    pub indexed: bool,
    pub unnamed: bool,
}

impl NodeEntry {
    #[must_use]
    pub fn snapshot(&self) -> NodeSnapshot {
        match &self.backing {
            NodeBacking::Synthesized { .. } => NodeSnapshot {
                id: self.id,
                ino: self.ino,
                path: self.path.clone(),
                pin: None,
                identity: None,
                mode: None,
                kind: FileKind::Directory,
            },
            NodeBacking::Host {
                pin,
                identity,
                mode,
                ..
            } => NodeSnapshot {
                id: self.id,
                ino: self.ino,
                path: self.path.clone(),
                pin: Some(*pin),
                identity: Some(*identity),
                mode: Some(*mode),
                kind: identity.kind,
            },
        }
    }

    #[must_use]
    pub const fn pin(&self) -> Option<PinId> {
        self.backing.pin()
    }

    #[must_use]
    pub const fn identity(&self) -> Option<NodeIdentity> {
        match &self.backing {
            NodeBacking::Synthesized { .. } => None,
            NodeBacking::Host { identity, .. } => Some(*identity),
        }
    }

    #[must_use]
    pub const fn is_directory(&self) -> bool {
        match &self.backing {
            NodeBacking::Synthesized { .. } => true,
            NodeBacking::Host { identity, .. } => identity.kind.is_directory(),
        }
    }

    #[must_use]
    pub fn node_key(&self) -> Option<NodeKey> {
        if !self.indexed {
            return None;
        }
        match &self.backing {
            NodeBacking::Synthesized { .. } => Some(NodeKey::Directory(self.path.clone())),
            NodeBacking::Host { identity, mode, .. } => {
                Some(NodeKey::of(&self.path, identity.host_identity(), *mode))
            }
        }
    }

    pub fn push_given_name(&mut self, given: GivenName) {
        match &mut self.given_names {
            Some(set) => set.push(given),
            None => self.given_names = Some(Box::new(SmallSet::one(given))),
        }
    }

    pub fn extract_given_names<R>(&mut self, pred: impl FnMut(&GivenName) -> Option<R>) -> Vec<R> {
        let Some(set) = &mut self.given_names else {
            return Vec::new();
        };
        let out = set.extract_if(pred);
        if set.is_empty() {
            self.given_names = None;
        }
        out
    }

    pub fn drain_given_names(&mut self) -> Vec<GivenName> {
        match self.given_names.take() {
            Some(mut set) => set.drain_all(),
            None => Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct NodeMove {
    pub entry: HostIdentity,
    pub old_host: Option<HostBacking>,
    pub new_host: HostBacking,
    pub old_place: Option<Placement>,
    pub new_place: Option<Placement>,
}
