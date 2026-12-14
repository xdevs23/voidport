// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::OsStr;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;

use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use voidport_actor::OomError;
use voidport_control::{NamespaceName, SessionSummary};
use voidport_host::{
    Birth, FileKind, HostIdentity, HostLocator, MetadataError, NodeIdentity, PrivilegedBits,
    RecordMove, StripReason,
};
use voidport_rules::{Name, NamespacePath};
use voidport_state::StateDocument;
use voidport_transport::{Outgoing, PairError, Transport};

use crate::data::ino::Numbered;
use crate::data::metadata::PrivilegedMap;
use crate::data::put_map;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileKindWire {
    Directory,
    Symlink,
    Regular,
    Other,
}

impl From<FileKind> for FileKindWire {
    fn from(kind: FileKind) -> Self {
        match kind {
            FileKind::Directory => Self::Directory,
            FileKind::Symlink => Self::Symlink,
            FileKind::Regular => Self::Regular,
            FileKind::Other => Self::Other,
        }
    }
}

impl From<FileKindWire> for FileKind {
    fn from(kind: FileKindWire) -> Self {
        match kind {
            FileKindWire::Directory => Self::Directory,
            FileKindWire::Symlink => Self::Symlink,
            FileKindWire::Regular => Self::Regular,
            FileKindWire::Other => Self::Other,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BirthWire {
    pub seconds: i64,
    pub nanoseconds: u32,
}

impl From<Birth> for BirthWire {
    fn from(birth: Birth) -> Self {
        Self {
            seconds: birth.seconds(),
            nanoseconds: birth.nanoseconds(),
        }
    }
}

impl BirthWire {
    #[must_use]
    pub fn into_birth(self) -> Option<Birth> {
        Birth::new(self.seconds, self.nanoseconds)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIdentityWire {
    pub device: u64,
    pub inode: u64,
    pub kind: FileKindWire,
}

impl From<HostIdentity> for HostIdentityWire {
    fn from(id: HostIdentity) -> Self {
        Self {
            device: id.device,
            inode: id.inode,
            kind: id.kind.into(),
        }
    }
}

impl From<HostIdentityWire> for HostIdentity {
    fn from(id: HostIdentityWire) -> Self {
        Self {
            device: id.device,
            inode: id.inode,
            kind: id.kind.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeIdentityWire {
    pub device: u64,
    pub inode: u64,
    pub kind: FileKindWire,
    pub birth: Option<BirthWire>,
}

impl From<NodeIdentity> for NodeIdentityWire {
    fn from(id: NodeIdentity) -> Self {
        Self {
            device: id.device,
            inode: id.inode,
            kind: id.kind.into(),
            birth: id.birth.map(Into::into),
        }
    }
}

impl From<NodeIdentityWire> for NodeIdentity {
    fn from(id: NodeIdentityWire) -> Self {
        Self {
            device: id.device,
            inode: id.inode,
            kind: id.kind.into(),
            birth: id.birth.and_then(BirthWire::into_birth),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLocatorWire(pub Vec<u8>);

impl From<&HostLocator> for HostLocatorWire {
    fn from(locator: &HostLocator) -> Self {
        Self(locator.path().as_os_str().as_bytes().to_vec())
    }
}

impl TryFrom<HostLocatorWire> for HostLocator {
    type Error = MetadataError;

    fn try_from(wire: HostLocatorWire) -> Result<Self, Self::Error> {
        let path = PathBuf::from(OsStr::from_bytes(&wire.0));
        Self::from_path(path)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StripReasonWire {
    Write,
    Truncate,
    OpenTrunc,
    Chown { is_dir: bool },
}

impl From<StripReason> for StripReasonWire {
    fn from(reason: StripReason) -> Self {
        match reason {
            StripReason::Write => Self::Write,
            StripReason::Truncate => Self::Truncate,
            StripReason::OpenTrunc => Self::OpenTrunc,
            StripReason::Chown { is_dir } => Self::Chown { is_dir },
        }
    }
}

impl From<StripReasonWire> for StripReason {
    fn from(reason: StripReasonWire) -> Self {
        match reason {
            StripReasonWire::Write => Self::Write,
            StripReasonWire::Truncate => Self::Truncate,
            StripReasonWire::OpenTrunc => Self::OpenTrunc,
            StripReasonWire::Chown { is_dir } => Self::Chown { is_dir },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordMoveWire {
    pub entry: HostIdentityWire,
    pub from: Option<HostLocatorWire>,
    pub to: HostLocatorWire,
}

impl From<&RecordMove> for RecordMoveWire {
    fn from(mv: &RecordMove) -> Self {
        Self {
            entry: mv.entry.into(),
            from: mv.from.as_ref().map(Into::into),
            to: HostLocatorWire::from(&mv.to),
        }
    }
}

impl TryFrom<RecordMoveWire> for RecordMove {
    type Error = MetadataError;

    fn try_from(mv: RecordMoveWire) -> Result<Self, Self::Error> {
        Ok(Self {
            entry: mv.entry.into(),
            from: mv.from.map(HostLocator::try_from).transpose()?,
            to: HostLocator::try_from(mv.to)?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetadataErrorWire {
    Io(i32),
    Oom,
    Retired,
    Corrupt,
}

impl From<&MetadataError> for MetadataErrorWire {
    fn from(err: &MetadataError) -> Self {
        match err {
            MetadataError::Retired => Self::Retired,
            MetadataError::Oom(_) => Self::Oom,
            MetadataError::Errno(errno) => Self::Io(errno_to_i32(*errno)),
            MetadataError::Io { source, .. } | MetadataError::Committed { source, .. } => {
                Self::Io(source.raw_os_error().unwrap_or(errno_to_i32(Errno::IO)))
            }
            MetadataError::Parse { .. }
            | MetadataError::Serialize(_)
            | MetadataError::ConflictingRecord { .. }
            | MetadataError::InvalidLocator
            | MetadataError::InvalidStatePath => Self::Corrupt,
        }
    }
}

impl From<MetadataError> for MetadataErrorWire {
    fn from(err: MetadataError) -> Self {
        Self::from(&err)
    }
}

impl From<MetadataErrorWire> for MetadataError {
    fn from(wire: MetadataErrorWire) -> Self {
        match wire {
            MetadataErrorWire::Retired => Self::Retired,
            MetadataErrorWire::Oom => Self::Oom(OomError::new()),
            MetadataErrorWire::Io(raw) => Self::Io {
                path: PathBuf::new(),
                source: io::Error::from_raw_os_error(raw),
            },
            MetadataErrorWire::Corrupt => Self::InvalidLocator,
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
    PrivilegedUpdated {
        namespace: NamespaceName,
        version: u64,
        map: Vec<(NodeIdentityWire, u32)>,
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
    MetadataSubscribed {
        req_id: u64,
        result: Result<(u64, Vec<(NodeIdentityWire, u32)>), MetadataErrorWire>,
    },
    MetadataBool {
        req_id: u64,
        result: Result<bool, MetadataErrorWire>,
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
    MetadataSubscribe {
        req_id: u64,
        namespace: NamespaceName,
    },
    MetadataSet {
        req_id: u64,
        namespace: NamespaceName,
        identity: NodeIdentityWire,
        locators: Vec<HostLocatorWire>,
        bits: u32,
    },
    MetadataStrip {
        req_id: u64,
        namespace: NamespaceName,
        identity: NodeIdentityWire,
        locators: Vec<HostLocatorWire>,
        reason: StripReasonWire,
        guest_mode: u32,
    },
    MetadataRelocate {
        namespace: NamespaceName,
        moves: Vec<RecordMoveWire>,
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

pub(crate) fn encode_privileged_map(map: &PrivilegedMap) -> Vec<(NodeIdentityWire, u32)> {
    map.iter()
        .map(|(&id, &bits)| (NodeIdentityWire::from(id), bits.bits()))
        .collect()
}

pub(crate) fn decode_privileged_map(entries: Vec<(NodeIdentityWire, u32)>) -> PrivilegedMap {
    let mut map = PrivilegedMap::with_capacity(entries.len());
    for (id, bits) in entries {
        put_map(&mut map, NodeIdentity::from(id), PrivilegedBits::of(bits));
    }
    map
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
    fn state_document_and_privileged_map_round_trip_wire() -> Result<(), Box<dyn std::error::Error>>
    {
        let doc = StateDocument::default();
        let doc_json = serde_json::to_vec(&doc)?;
        assert_eq!(serde_json::from_slice::<StateDocument>(&doc_json)?, doc);

        let mut map = PrivilegedMap::new();
        for idx in 0..2000u64 {
            let id = NodeIdentity {
                device: 7,
                inode: idx,
                kind: FileKind::Regular,
                birth: Birth::new(1_700_000_000, 123_456),
            };
            put_map(
                &mut map,
                id,
                PrivilegedBits::new(idx % 2 == 0, idx % 3 == 0),
            );
        }
        let entries = encode_privileged_map(&map);
        let decoded = decode_privileged_map(entries);
        assert_eq!(decoded, map);
        Ok(())
    }

    #[test]
    fn wire_conversions_preserve_non_utf8_locators_and_reasons()
    -> Result<(), Box<dyn std::error::Error>> {
        let raw = PathBuf::from(OsStr::from_bytes(b"/srv/dir/\xffname"));
        let loc = HostLocator::from_path(raw)?;
        let round = HostLocator::try_from(HostLocatorWire::from(&loc))?;
        assert_eq!(round, loc);

        for reason in [
            StripReason::Write,
            StripReason::Truncate,
            StripReason::OpenTrunc,
            StripReason::Chown { is_dir: true },
            StripReason::Chown { is_dir: false },
        ] {
            let wire = StripReasonWire::from(reason);
            assert_eq!(StripReason::from(wire), reason);
        }

        assert_eq!(
            MetadataErrorWire::from(MetadataError::Retired),
            MetadataErrorWire::Retired
        );
        assert!(matches!(
            MetadataError::from(MetadataErrorWire::Retired),
            MetadataError::Retired
        ));
        assert_eq!(
            MetadataErrorWire::from(MetadataError::Oom(OomError::new())),
            MetadataErrorWire::Oom
        );
        assert!(matches!(
            MetadataError::from(MetadataErrorWire::Oom),
            MetadataError::Oom(_)
        ));
        let io_wire = MetadataErrorWire::from(MetadataError::Errno(Errno::NOSPC));
        assert_eq!(io_wire, MetadataErrorWire::Io(errno_to_i32(Errno::NOSPC)));
        assert!(matches!(
            MetadataError::from(io_wire),
            MetadataError::Io { ref source, .. }
                if source.raw_os_error() == Some(errno_to_i32(Errno::NOSPC))
        ));
        assert_eq!(
            MetadataErrorWire::from(MetadataError::InvalidLocator),
            MetadataErrorWire::Corrupt
        );

        let ns = NamespaceName::new("work")?;
        let synth = Numbered::synthesized(&ns, &NamespacePath::parse("/a/b")?);
        assert_eq!(Numbered::try_from(NumberedWire::from(&synth))?, synth);
        Ok(())
    }
}
