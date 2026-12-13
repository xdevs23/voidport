// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::num::NonZeroUsize;
use std::os::fd::{OwnedFd, RawFd};
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::{oneshot, watch};
use voidport_actor::{
    Actor, ActorContext, Control, OomError, Reply, WeakActorHandle, try_reserve_map,
};
use voidport_host::{HostIdentity, LeaseKind, WatchId};

use crate::msg::{CoherenceMsg, SlotKey, send_to};
use crate::store::{
    del_map, del_set, put_btree, put_map, put_set, shrink_map_if_sparse, shrink_set_if_sparse,
};
use crate::types::{CoherenceError, SessionId};

fn exact_u64(val: usize) -> u64 {
    u64::try_from(val).unwrap_or_else(|_| unreachable!("usize fits in u64"))
}

fn exact_usize(val: u64) -> usize {
    usize::try_from(val).unwrap_or_else(|_| unreachable!("shard remainder fits in usize"))
}

#[must_use]
pub(crate) fn default_shard_count() -> NonZeroUsize {
    std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN)
}

#[must_use]
pub(crate) fn route_u64(value: u64, shard_count: NonZeroUsize) -> usize {
    exact_usize(value % exact_u64(shard_count.get()))
}

#[must_use]
pub(crate) fn shard_index(identity: HostIdentity, shard_count: NonZeroUsize) -> usize {
    let mut hasher = DefaultHasher::new();
    identity.device.hash(&mut hasher);
    identity.inode.hash(&mut hasher);
    route_u64(hasher.finish(), shard_count)
}

#[must_use]
pub(crate) fn recall_shard_index(recall_id: u64, shard_count: NonZeroUsize) -> usize {
    route_u64(recall_id.saturating_sub(1), shard_count)
}

#[must_use]
pub(crate) fn next_recall_id(
    local_seq: &mut u64,
    shard_id: usize,
    shard_count: NonZeroUsize,
) -> u64 {
    let count = exact_u64(shard_count.get());
    let shard = exact_u64(shard_id) % count;
    let max_seq = (u64::MAX - shard - 1) / count;
    let seq = *local_seq;
    *local_seq = if seq >= max_seq { 0 } else { seq + 1 };
    seq * count + shard + 1
}

#[derive(Clone, Copy)]
pub(crate) enum FdReg {
    Register(RawFd, usize),
    Unregister(RawFd, usize),
}

pub(crate) enum WatchCmd {
    Add {
        shard_id: usize,
        pin: Arc<OwnedFd>,
        kind: LeaseKind,
        reply: oneshot::Sender<Result<WatchId, Errno>>,
    },
    Remove {
        watch: WatchId,
        kind: LeaseKind,
    },
}

#[derive(Clone, Copy)]
struct DaxSlotEntry {
    len: u64,
    session: SessionId,
    file: HostIdentity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum UnmapLookup {
    Route(HostIdentity),
    Perm,
    Inval,
    None,
}

#[derive(Clone, Copy, Default)]
struct SessionLapseState {
    epoch: u64,
    lapsed: bool,
}

pub(crate) enum CoordMsg {
    InitPeers(Box<[WeakActorHandle<CoherenceMsg>]>),
    MarkStopping(Reply<()>),
    IsStopping(Reply<bool>),
    MarkSessionLapsed(SessionId),
    ClearSessionLapsed {
        session: SessionId,
        only_if_lapsed: bool,
        reply: Reply<Option<u64>>,
    },
    ClearSession(SessionId),
    BroadcastSessionDisconnect {
        origin_shard: usize,
        session: SessionId,
    },
    ReserveDaxSlot {
        slot: SlotKey,
        len: u64,
        session: SessionId,
        file: HostIdentity,
        reply: oneshot::Sender<Result<(), CoherenceError>>,
    },
    RemoveDaxSlot {
        slot: SlotKey,
        reply: Reply<()>,
    },
    RemoveDaxSlotFire(SlotKey),
    LookupUnmap {
        session: SessionId,
        slot: SlotKey,
        len: u64,
        end: u64,
        reply: Reply<UnmapLookup>,
    },
    ShrinkIfSparse,
}

pub(crate) struct CoherenceCoordActor {
    peers: Box<[WeakActorHandle<CoherenceMsg>]>,
    stopping: bool,
    lapse_states: HashMap<SessionId, SessionLapseState>,
    slots: BTreeMap<SlotKey, DaxSlotEntry>,
    file_counts: HashMap<HostIdentity, usize>,
    mapped_files: HashSet<HostIdentity>,
    mapped_files_tx: watch::Sender<Arc<HashSet<HostIdentity>>>,
}

impl CoherenceCoordActor {
    pub(crate) fn new(mapped_files_tx: watch::Sender<Arc<HashSet<HostIdentity>>>) -> Self {
        Self {
            peers: Box::new([]),
            stopping: false,
            lapse_states: HashMap::new(),
            slots: BTreeMap::new(),
            file_counts: HashMap::new(),
            mapped_files: HashSet::new(),
            mapped_files_tx,
        }
    }

    fn has_overlap_matching(
        &self,
        (ch, start): SlotKey,
        end: u64,
        pred: impl Fn(&DaxSlotEntry) -> bool,
    ) -> bool {
        self.slots
            .range((ch, 0)..(ch, start))
            .next_back()
            .is_some_and(|(&(_, prev), s)| prev.saturating_add(s.len) > start && pred(s))
            || self
                .slots
                .range((ch, start)..(ch, end))
                .any(|(_, s)| pred(s))
    }

    fn has_overlap(&self, slot: SlotKey, end: u64) -> bool {
        self.has_overlap_matching(slot, end, |_| true)
    }

    fn snapshot_with(
        &self,
        add: Option<HostIdentity>,
    ) -> Result<Arc<HashSet<HostIdentity>>, OomError> {
        let mut next = HashSet::new();
        next.try_reserve(self.mapped_files.len() + usize::from(add.is_some()))?;
        next.extend(self.mapped_files.iter().copied());
        if let Some(id) = add {
            put_set(&mut next, id);
        }
        Ok(Arc::new(next))
    }

    fn reserve_slot(
        &mut self,
        slot: SlotKey,
        len: u64,
        session: SessionId,
        file: HostIdentity,
    ) -> Result<(), CoherenceError> {
        let end = slot.1.saturating_add(len);
        if self.has_overlap(slot, end) {
            return Err(CoherenceError::Errno(Errno::BUSY));
        }
        let cur_count = self.file_counts.get(&file).copied().unwrap_or(0);
        let next_snapshot = if cur_count == 0 {
            try_reserve_map(&mut self.file_counts, 1)?;
            self.mapped_files
                .try_reserve(1)
                .map_err(|_| CoherenceError::Oom(OomError::new()))?;
            Some(self.snapshot_with(Some(file))?)
        } else {
            None
        };
        put_map(&mut self.file_counts, file, cur_count + 1);
        put_btree(&mut self.slots, slot, DaxSlotEntry { len, session, file });
        if let Some(snapshot) = next_snapshot {
            put_set(&mut self.mapped_files, file);
            drop(self.mapped_files_tx.send_replace(snapshot));
        }
        Ok(())
    }

    fn remove_slot(&mut self, slot: SlotKey) {
        let Some(entry) = self.slots.remove(&slot) else {
            return;
        };
        let file = entry.file;
        let next_count = self
            .file_counts
            .get(&file)
            .copied()
            .unwrap_or(0)
            .saturating_sub(1);
        if next_count == 0 {
            del_map(&mut self.file_counts, &file);
            del_set(&mut self.mapped_files, &file);
            match self.snapshot_with(None) {
                Ok(snapshot) => drop(self.mapped_files_tx.send_replace(snapshot)),
                Err(oom) => {
                    tracing::error!(error = %oom, "OOM publishing DAX mapped files update");
                }
            }
        } else {
            put_map(&mut self.file_counts, file, next_count);
        }
    }

    fn lookup_unmap(&self, session: SessionId, slot: SlotKey, len: u64, end: u64) -> UnmapLookup {
        if let Some(entry) = self.slots.get(&slot)
            && entry.len == len
            && entry.session == session
        {
            return UnmapLookup::Route(entry.file);
        }
        if self.has_overlap_matching(slot, end, |s| s.session != session) {
            UnmapLookup::Perm
        } else if self.has_overlap(slot, end) {
            UnmapLookup::Inval
        } else {
            UnmapLookup::None
        }
    }

    fn mark_session_lapsed(&mut self, session: SessionId) {
        let prev = self.lapse_states.get(&session).copied().unwrap_or_default();
        let next = SessionLapseState {
            epoch: prev.epoch.wrapping_add(1).max(1),
            lapsed: true,
        };
        if !self.lapse_states.contains_key(&session)
            && try_reserve_map(&mut self.lapse_states, 1).is_err()
        {
            tracing::error!(?session, "OOM tracking session lapse epoch");
        } else {
            put_map(&mut self.lapse_states, session, next);
        }
        for peer in &self.peers {
            send_to(
                peer,
                CoherenceMsg::SyncSessionLapsed {
                    session,
                    epoch: next.epoch,
                    lapsed: true,
                    reply: None,
                },
            );
        }
    }

    fn clear_session_lapsed(&mut self, session: SessionId, only_if_lapsed: bool) -> Option<u64> {
        let prev = self.lapse_states.get(&session).copied().unwrap_or_default();
        if only_if_lapsed && !prev.lapsed {
            return None;
        }
        let next = SessionLapseState {
            epoch: prev.epoch.wrapping_add(1).max(1),
            lapsed: false,
        };
        if self.lapse_states.contains_key(&session)
            || try_reserve_map(&mut self.lapse_states, 1).is_ok()
        {
            put_map(&mut self.lapse_states, session, next);
        }
        Some(next.epoch)
    }

    fn broadcast_session_disconnect(&mut self, origin_shard: usize, session: SessionId) {
        del_map(&mut self.lapse_states, &session);
        for (idx, peer) in self.peers.iter().enumerate() {
            if idx != origin_shard {
                send_to(peer, CoherenceMsg::SessionDisconnectedFire(session));
            }
        }
    }
}

impl Actor for CoherenceCoordActor {
    type Message = CoordMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        match msg {
            CoordMsg::InitPeers(peers) => self.peers = peers,
            CoordMsg::MarkStopping(reply) => {
                self.stopping = true;
                reply.send(());
            }
            CoordMsg::IsStopping(reply) => reply.send(self.stopping),
            CoordMsg::MarkSessionLapsed(session) => self.mark_session_lapsed(session),
            CoordMsg::ClearSessionLapsed {
                session,
                only_if_lapsed,
                reply,
            } => reply.send(self.clear_session_lapsed(session, only_if_lapsed)),
            CoordMsg::ClearSession(session) => del_map(&mut self.lapse_states, &session),
            CoordMsg::BroadcastSessionDisconnect {
                origin_shard,
                session,
            } => self.broadcast_session_disconnect(origin_shard, session),
            CoordMsg::ReserveDaxSlot {
                slot,
                len,
                session,
                file,
                reply,
            } => {
                if reply
                    .send(self.reserve_slot(slot, len, session, file))
                    .is_err()
                {
                    self.remove_slot(slot);
                }
            }
            CoordMsg::RemoveDaxSlot { slot, reply } => {
                self.remove_slot(slot);
                reply.send(());
            }
            CoordMsg::RemoveDaxSlotFire(slot) => self.remove_slot(slot),
            CoordMsg::LookupUnmap {
                session,
                slot,
                len,
                end,
                reply,
            } => reply.send(self.lookup_unmap(session, slot, len, end)),
            CoordMsg::ShrinkIfSparse => {
                shrink_map_if_sparse(&mut self.lapse_states);
                shrink_map_if_sparse(&mut self.file_counts);
                shrink_set_if_sparse(&mut self.mapped_files);
            }
        }
        ready(Control::Continue)
    }
}
