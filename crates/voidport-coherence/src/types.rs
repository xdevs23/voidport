// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt;
use std::future::Future;
use std::num::NonZeroUsize;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::OFlags;
use rustix::io::Errno;
use thiserror::Error;
use tokio::sync::Notify;
use voidport_actor::{ActorError, FairKey, IoPoolError, OomError, WeakActorHandle};
use voidport_host::{HostIdentity, LeaseKind, Transfer};
use voidport_proto::ops::dax::WindowAccess;
use voidport_proto::ops::recall::Grants;

use crate::msg::{CoherenceMsg, Key, send_to};
use crate::store::SharedFd;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SessionId(pub u64);

impl SessionId {
    pub(crate) const fn fair_key(self) -> FairKey {
        FairKey::Session(self.0)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ChannelId(pub u64);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Holding(pub u64);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Coverage {
    #[default]
    HostLease,
    Immutable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pages {
    Kept,
    Taken,
    Uncached,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    Possible,
    Pending,
    Impossible,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unleased {
    HostRefused,
    Retired,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum IdleLeaseKind {
    Ungranted,
    Granted,
    Pages,
}

impl IdleLeaseKind {
    pub(crate) const EVICTION_ORDER: [Self; 3] = [Self::Ungranted, Self::Granted, Self::Pages];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DelegationGrant {
    Attributes,
    EntryName { of_a_directory: bool },
    OwnName,
    Absence,
}

impl DelegationGrant {
    #[must_use]
    pub const fn grants(self) -> Grants {
        match self {
            Self::Attributes => Grants::ATTRIBUTES,
            Self::EntryName { .. } | Self::OwnName | Self::Absence => Grants::NAMES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Access {
    pub read: bool,
    pub write: bool,
}

impl Access {
    #[must_use]
    pub fn wanted(flags: OFlags) -> Self {
        let mut a = Self::of(flags);
        a.write |= flags.contains(OFlags::TRUNC);
        a
    }

    #[must_use]
    pub fn of(mode: OFlags) -> Self {
        Self {
            read: !mode.contains(OFlags::WRONLY),
            write: mode.intersects(OFlags::WRONLY | OFlags::RDWR),
        }
    }

    #[must_use]
    pub const fn covers(self, other: Self) -> bool {
        (self.read || !other.read) && (self.write || !other.write)
    }

    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        Self {
            read: self.read || other.read,
            write: self.write || other.write,
        }
    }

    #[must_use]
    pub const fn kind(self) -> LeaseKind {
        if self.write {
            LeaseKind::Write
        } else {
            LeaseKind::Read
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectMode {
    Any,
    Buffered,
    Direct,
}

impl DirectMode {
    #[must_use]
    pub const fn of(direct: bool) -> Self {
        if direct { Self::Direct } else { Self::Buffered }
    }

    #[must_use]
    pub(crate) const fn flag(self) -> Option<bool> {
        match self {
            Self::Any => None,
            Self::Buffered => Some(false),
            Self::Direct => Some(true),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Need {
    Open,
    Lease,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowRange {
    pub offset: u64,
    pub len: u64,
}

impl WindowRange {
    pub fn checked_end(self) -> Result<u64, Errno> {
        (self.len != 0)
            .then(|| self.offset.checked_add(self.len))
            .flatten()
            .ok_or(Errno::INVAL)
    }
}

#[derive(Debug)]
pub struct OpenFileRequest {
    pub session: SessionId,
    pub identity: HostIdentity,
    pub node_id: u64,
    pub coverage: Coverage,
    pub pinned: Arc<OwnedFd>,
    pub flags: OFlags,
    pub created: Option<OwnedFd>,
    pub transfer: Option<Transfer>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttrGrantPolicy {
    Never,
    IfNoAtime,
    Always,
}

impl AttrGrantPolicy {
    #[must_use]
    pub(crate) const fn allows(self, no_atime: bool) -> bool {
        match self {
            Self::Never => false,
            Self::IfNoAtime => no_atime,
            Self::Always => true,
        }
    }
}

#[derive(Debug)]
pub struct DelegationGrantRequest {
    pub session: SessionId,
    pub identity: HostIdentity,
    pub node_id: u64,
    pub coverage: Coverage,
    pub pinned: Arc<OwnedFd>,
    pub parent: Option<HostIdentity>,
    pub grant: DelegationGrant,
    pub require_no_atime: bool,
}

#[derive(Debug)]
pub struct LookupDelegationRequest {
    pub session: SessionId,
    pub parent: Option<(HostIdentity, Holding)>,
    pub child_identity: HostIdentity,
    pub child_node_id: u64,
    pub child_coverage: Coverage,
    pub child_pinned: Arc<OwnedFd>,
    pub child_is_directory: bool,
    pub child_attributes: AttrGrantPolicy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenedFile {
    pub pages: Pages,
    pub epoch: u64,
    pub access: OFlags,
    pub transfer: Transfer,
}

#[derive(Debug)]
pub struct DaxMapRequest {
    pub session: SessionId,
    pub channel: ChannelId,
    pub identity: HostIdentity,
    pub node_id: u64,
    pub file_offset: u64,
    pub window_offset: u64,
    pub len: u64,
    pub access: WindowAccess,
    pub handle_cached: bool,
    pub handle_readable: bool,
    pub handle_writable: bool,
    pub fallback_fd: Option<Arc<OwnedFd>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseSnapshot {
    Closed,
    Open,
    Acquiring,
    Held { kind: LeaseKind, covered: bool },
    Recalling { kind: LeaseKind },
    Waiting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoherenceStats {
    pub active_leases: usize,
    pub active_delegations: usize,
    pub idle_fds: usize,
    pub dax_ranges: usize,
    pub dax_maps_in_flight: usize,
    pub open_recalls: usize,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CoherenceError {
    #[error(transparent)]
    Errno(#[from] Errno),
    #[error(transparent)]
    Actor(#[from] ActorError),
    #[error(transparent)]
    Oom(#[from] OomError),
    #[error(transparent)]
    IoPool(#[from] IoPoolError),
    #[error("coherence service is stopping")]
    Stopping,
    #[error("writable DAX mapping requires an active write lease")]
    WriteLeaseRequired,
    #[error("lease recall in progress")]
    Recalling,
}

impl CoherenceError {
    #[must_use]
    pub const fn to_errno(self) -> Errno {
        match self {
            Self::Errno(e) => e,
            Self::Actor(_) | Self::Stopping => Errno::NODEV,
            Self::Oom(_) => Errno::NOMEM,
            Self::IoPool(_) => Errno::IO,
            Self::WriteLeaseRequired => Errno::ACCESS,
            Self::Recalling => Errno::AGAIN,
        }
    }
}

pub trait NoticeSink: Send + Sync + 'static {
    fn send_recall(&self, session_id: SessionId, recall_id: u64, node_id: u64, covers: Grants);
    fn send_window_recall(
        &self,
        session_id: SessionId,
        recall_id: u64,
        node_id: u64,
        from_offset: u64,
    );
}

impl<N: NoticeSink> NoticeSink for Arc<N> {
    fn send_recall(&self, s: SessionId, id: u64, node: u64, covers: Grants) {
        (**self).send_recall(s, id, node, covers);
    }
    fn send_window_recall(&self, s: SessionId, id: u64, node: u64, from: u64) {
        (**self).send_window_recall(s, id, node, from);
    }
}

pub trait PeerCoherence: Send + Sync + 'static {
    fn request_give_way(&self, file: HostIdentity, kind: LeaseKind);
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopPeerCoherence;

impl PeerCoherence for NoopPeerCoherence {
    fn request_give_way(&self, _file: HostIdentity, _kind: LeaseKind) {}
}

pub trait DaxWindowBackend: Send + Sync + 'static {
    fn map_region<'a>(
        &'a self,
        channel: ChannelId,
        shm_offset: u64,
        len: u64,
        fd: BorrowedFd<'a>,
        file_offset: u64,
        writable: bool,
    ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + 'a>>;

    fn unmap_region(
        &self,
        channel: ChannelId,
        shm_offset: u64,
        len: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + '_>>;
}

pub type BreakTimeReader = Arc<dyn Fn() -> std::io::Result<Duration> + Send + Sync>;

pub struct CoherenceConfig {
    pub break_time_reader: BreakTimeReader,
    pub shard_count: Option<NonZeroUsize>,
    pub fd_released: Option<Arc<Notify>>,
}

impl fmt::Debug for CoherenceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoherenceConfig")
            .field("shard_count", &self.shard_count)
            .finish_non_exhaustive()
    }
}

impl Default for CoherenceConfig {
    fn default() -> Self {
        Self {
            break_time_reader: Arc::new(voidport_host::lease::break_time),
            shard_count: None,
            fd_released: None,
        }
    }
}

pub struct IoGuard {
    fd: SharedFd,
    access: OFlags,
    release: Option<(Key, u64, WeakActorHandle<CoherenceMsg>)>,
}

impl fmt::Debug for IoGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoGuard")
            .field("access", &self.access)
            .finish_non_exhaustive()
    }
}

impl IoGuard {
    pub(crate) fn untracked(fd: SharedFd, access: OFlags) -> Self {
        Self {
            fd,
            access,
            release: None,
        }
    }

    pub(crate) fn tracked(
        fd: SharedFd,
        access: OFlags,
        key: Key,
        fd_gen: u64,
        actor: WeakActorHandle<CoherenceMsg>,
    ) -> Self {
        Self {
            fd,
            access,
            release: Some((key, fd_gen, actor)),
        }
    }

    #[must_use]
    pub fn as_fd(&self) -> Option<BorrowedFd<'_>> {
        self.fd.borrow()
    }

    #[must_use]
    pub fn fd_token(&self) -> u64 {
        self.fd.id()
    }

    #[must_use]
    pub const fn access(&self) -> OFlags {
        self.access
    }

    #[must_use]
    pub fn is_writable(&self) -> bool {
        Access::of(self.access).write
    }
}

impl Drop for IoGuard {
    fn drop(&mut self) {
        if let Some((key, fd_gen, actor)) = self.release.take() {
            send_to(&actor, CoherenceMsg::ReleaseIo(key, fd_gen));
        }
    }
}

#[derive(Debug)]
pub struct OwnChangeGuard {
    pub(crate) session: SessionId,
    pub(crate) identity: HostIdentity,
    pub(crate) node_id: u64,
    pub(crate) dropped_grants: Grants,
    pub(crate) self_invalidated: bool,
    pub(crate) committed: bool,
    pub(crate) actor: WeakActorHandle<CoherenceMsg>,
}

impl OwnChangeGuard {
    #[must_use]
    pub const fn dropped_grants(&self) -> Grants {
        self.dropped_grants
    }

    pub fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for OwnChangeGuard {
    fn drop(&mut self) {
        let rollback_recall = (!self.committed && !self.dropped_grants.is_empty())
            .then_some((self.node_id, self.dropped_grants));
        send_to(
            &self.actor,
            CoherenceMsg::EndOwnChange {
                key: (self.session, self.identity),
                self_invalidated: self.self_invalidated,
                rollback_recall,
            },
        );
    }
}

#[derive(Debug)]
pub struct CutGuard {
    pub(crate) file: HostIdentity,
    pub(crate) actor: WeakActorHandle<CoherenceMsg>,
}

impl CutGuard {
    #[must_use]
    pub const fn file(&self) -> HostIdentity {
        self.file
    }
}

impl Drop for CutGuard {
    fn drop(&mut self) {
        send_to(&self.actor, CoherenceMsg::EndCut(self.file));
    }
}

#[derive(Debug)]
pub struct ServerWriteGuard {
    pub(crate) identity: HostIdentity,
    pub(crate) actor: WeakActorHandle<CoherenceMsg>,
}

impl Drop for ServerWriteGuard {
    fn drop(&mut self) {
        send_to(&self.actor, CoherenceMsg::EndServerWrite(self.identity));
    }
}

#[derive(Debug)]
pub struct OwnDirWriteGuard {
    pub(crate) parent_own: OwnChangeGuard,
    pub(crate) parent_write: ServerWriteGuard,
    pub(crate) victim_own: Option<OwnChangeGuard>,
}

impl OwnDirWriteGuard {
    #[must_use]
    pub const fn dropped_grants(&self) -> (Grants, Option<Grants>) {
        let victim = match &self.victim_own {
            Some(v) => Some(v.dropped_grants),
            None => None,
        };
        (self.parent_own.dropped_grants, victim)
    }

    pub fn commit(self) {
        let Self {
            parent_own,
            parent_write,
            victim_own,
        } = self;
        parent_own.commit();
        if let Some(victim) = victim_own {
            victim.commit();
        }
        drop(parent_write);
    }
}
