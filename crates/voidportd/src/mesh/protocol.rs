// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::OwnedFd;

use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use voidport_control::{NamespaceName, SessionSummary};
use voidport_rules::{Name, NamespacePath};
use voidport_state::StateDocument;
use voidport_transport::{Outgoing, PairError, Transport};

use crate::data::ino::Numbered;

pub const MESH_MAX_FDS: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WorkerId(pub u64);

impl WorkerId {
    pub const LOCAL: Self = Self(0);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportWire {
    Tcp,
    Unix,
    Vsock,
    VhostUser,
}

impl From<Transport> for TransportWire {
    fn from(transport: Transport) -> Self {
        match transport {
            Transport::Tcp => Self::Tcp,
            Transport::Unix => Self::Unix,
            Transport::Vsock => Self::Vsock,
            Transport::VhostUser => Self::VhostUser,
        }
    }
}

impl From<TransportWire> for Transport {
    fn from(transport: TransportWire) -> Self {
        match transport {
            TransportWire::Tcp => Self::Tcp,
            TransportWire::Unix => Self::Unix,
            TransportWire::Vsock => Self::Vsock,
            TransportWire::VhostUser => Self::VhostUser,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NumberedWire {
    Host {
        device: u64,
        inode: u64,
    },
    Synthesized {
        namespace: NamespaceName,
        components: Vec<Vec<u8>>,
    },
}

impl From<&Numbered> for NumberedWire {
    fn from(numbered: &Numbered) -> Self {
        match numbered {
            Numbered::Host { device, inode } => Self::Host {
                device: *device,
                inode: *inode,
            },
            Numbered::Synthesized { namespace, path } => Self::Synthesized {
                namespace: namespace.clone(),
                components: path
                    .components()
                    .iter()
                    .map(|c| c.as_bytes().to_vec())
                    .collect(),
            },
        }
    }
}

impl TryFrom<NumberedWire> for Numbered {
    type Error = Errno;

    fn try_from(wire: NumberedWire) -> Result<Self, Self::Error> {
        match wire {
            NumberedWire::Host { device, inode } => Ok(Self::Host { device, inode }),
            NumberedWire::Synthesized {
                namespace,
                components,
            } => {
                let mut names = Vec::with_capacity(components.len());
                for raw in components {
                    names.push(Name::new(&raw).map_err(|_| Errno::INVAL)?);
                }
                Ok(Self::Synthesized {
                    namespace,
                    path: NamespacePath::from_components(names),
                })
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ToWorker {
    Init {
        worker_id: WorkerId,
        doc_version: u64,
        document: StateDocument,
        active_cuts: Vec<(u64, u64, u64, u64)>,
        scramble_keys: [u64; 4],
        synthesized_sec: i64,
        synthesized_nsec: u32,
        node_descriptor_budget: Option<usize>,
        max_token_len: usize,
    },
    HandOffStream {
        transport: TransportWire,
        address: String,
        request_id: u64,
        hello_bytes: Vec<u8>,
        assigned_session: Option<(u64, String)>,
        verified_join_session: Option<u64>,
    },
    HandOffVhostUser {
        address: String,
    },
    NamespacesChanged {
        version: u64,
        document: StateDocument,
    },
    NamespaceDeleted {
        version: u64,
        name: NamespaceName,
    },
    SessionAllocated {
        req_id: u64,
        result: Result<(u64, String), i32>,
    },
    JoinVerified {
        req_id: u64,
        result: Result<u64, i32>,
    },
    DeviceSlot {
        req_id: u64,
        result: Result<u64, i32>,
    },
    CountedIno {
        req_id: u64,
        result: Result<u64, i32>,
    },
    CountedInoBatch {
        req_id: u64,
        results: Result<Vec<Result<u64, i32>>, i32>,
    },
    MeshCutBegin {
        cut_id: u64,
        device: u64,
        inode: u64,
        new_size: u64,
    },
    MeshCutEnd {
        cut_id: u64,
    },
    MeshCutGranted {
        req_id: u64,
        result: Result<u64, i32>,
    },
    MeshGiveWay {
        device: u64,
        inode: u64,
        write: bool,
    },
    QuerySessions {
        req_id: u64,
    },
    QueryDescriptors {
        req_id: u64,
    },
    Stop,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum FromWorker {
    Ready {
        soft_nofile: u64,
    },
    AllocateSession {
        req_id: u64,
    },
    VerifyJoin {
        req_id: u64,
        token: Vec<u8>,
    },
    SessionAttached {
        session_id: u64,
    },
    SessionEnded {
        session_id: u64,
    },
    VhostConversationEnded,
    FdPressure {
        resident: usize,
        unnamed: usize,
        budget: Option<usize>,
        open_fds: usize,
        soft_nofile: u64,
        hit_emfile: bool,
    },
    ResolveDeviceSlot {
        req_id: u64,
        device: u64,
    },
    AllocateCountedIno {
        req_id: u64,
        numbered: NumberedWire,
    },
    AllocateCountedInoBatch {
        req_id: u64,
        numbered: Vec<NumberedWire>,
    },
    ReleaseCountedIno {
        numbered: NumberedWire,
    },
    MeshCutReady {
        cut_id: u64,
        result: Result<(), i32>,
    },
    MeshCutBegin {
        req_id: u64,
        device: u64,
        inode: u64,
        new_size: u64,
    },
    MeshCutEnd {
        cut_id: u64,
    },
    MeshGiveWay {
        device: u64,
        inode: u64,
        write: bool,
    },
    SessionsReply {
        req_id: u64,
        sessions: Vec<SessionSummary>,
    },
    DescriptorsReply {
        req_id: u64,
        resident: usize,
        unnamed: usize,
        budget: Option<usize>,
    },
}

pub(crate) fn encode_outgoing(
    message: &impl Serialize,
    fd: Option<OwnedFd>,
) -> Result<Outgoing, PairError> {
    let fds = fd.into_iter().collect();
    Outgoing::from_owned(message, fds)
}

#[must_use]
pub(crate) const fn errno_to_i32(errno: Errno) -> i32 {
    errno.raw_os_error()
}

#[must_use]
pub(crate) fn errno_from_i32(raw: i32) -> Errno {
    Errno::from_raw_os_error(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_document_and_numbered_round_trip_wire() -> Result<(), Box<dyn std::error::Error>> {
        let doc = StateDocument::default();
        let doc_json = serde_json::to_vec(&doc)?;
        assert_eq!(serde_json::from_slice::<StateDocument>(&doc_json)?, doc);

        let ns = NamespaceName::new("work")?;
        let synth = Numbered::synthesized(&ns, &NamespacePath::parse("/a/b")?);
        assert_eq!(Numbered::try_from(NumberedWire::from(&synth))?, synth);
        Ok(())
    }
}
