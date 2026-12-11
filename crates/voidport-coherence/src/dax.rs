// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::{mpsc, watch};
use voidport_actor::{OomError, Reply, try_push_vec, try_reserve_map};
use voidport_host::HostIdentity;
use voidport_proto::ops::dax::WindowAccess;

use crate::msg::{Key, SlotKey};
use crate::store::{
    del_map, del_set, put_btree, put_map, put_set, shrink_map_if_sparse, shrink_set_if_sparse,
    shrink_vec_if_sparse,
};
use crate::types::{ChannelId, CoherenceError, CutGuard, DaxMapRequest, SessionId, WindowRange};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum SlotStage {
    Mapping { op_id: u64 },
    Mapped,
    Unmapping { op_id: u64 },
}

pub(crate) struct WindowSlot {
    pub(crate) range_id: u64,
    pub(crate) slot: SlotKey,
    pub(crate) len: u64,
    pub(crate) key: Key,
    pub(crate) node_id: u64,
    pub(crate) file_range: Range<u64>,
    pub(crate) access: WindowAccess,
    pub(crate) stage: SlotStage,
}

#[derive(Clone, Copy)]
pub(crate) struct ActiveWindowRecall {
    pub(crate) session: SessionId,
    pub(crate) from: u64,
    pub(crate) recall_id: u64,
}

pub(crate) type ParkedDaxMap = (DaxMapRequest, Reply<Result<(), CoherenceError>>);
pub(crate) type ParkedCut = (u64, Reply<Result<CutGuard, CoherenceError>>);

#[derive(Default)]
pub(crate) struct DaxFileState {
    pub(crate) maps_in_flight: usize,
    pub(crate) cuts: usize,
    pub(crate) range_keys: Vec<(SlotKey, u64)>,
    pub(crate) recalls: Vec<ActiveWindowRecall>,
    pub(crate) parked_maps: VecDeque<ParkedDaxMap>,
    pub(crate) parked_cuts: VecDeque<ParkedCut>,
}

impl DaxFileState {
    fn is_empty(&self) -> bool {
        self.maps_in_flight == 0
            && self.cuts == 0
            && self.range_keys.is_empty()
            && self.recalls.is_empty()
            && self.parked_maps.is_empty()
            && self.parked_cuts.is_empty()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ForcedUnmap {
    pub(crate) slot: SlotKey,
    pub(crate) len: u64,
    pub(crate) range_id: u64,
    pub(crate) op_id: u64,
    pub(crate) key: Key,
}

pub(crate) enum DisconnectWaiter {
    Channel(ChannelId, Reply<()>),
    Session(SessionId, Reply<()>),
}

pub(crate) struct DaxState {
    pub(crate) page_size: u64,
    pub(crate) next_id: u64,
    pub(crate) total_maps_in_flight: usize,
    pub(crate) unmaps_in_flight: usize,
    pub(crate) ranges: BTreeMap<SlotKey, WindowSlot>,
    pub(crate) files: HashMap<HostIdentity, DaxFileState>,
    pub(crate) pending_unmaps: HashMap<u64, Reply<Result<(), CoherenceError>>>,
    pub(crate) disconnect_waiters: Vec<DisconnectWaiter>,
    pub(crate) orphan_unmap_tx: mpsc::UnboundedSender<(SlotKey, u64)>,
    pub(crate) orphan_unmap_rx: mpsc::UnboundedReceiver<(SlotKey, u64)>,
    mapped_files: HashSet<HostIdentity>,
    mapped_files_tx: watch::Sender<Arc<HashSet<HostIdentity>>>,
}

impl DaxState {
    pub(crate) fn new(mapped_files_tx: watch::Sender<Arc<HashSet<HostIdentity>>>) -> Self {
        let (orphan_unmap_tx, orphan_unmap_rx) = mpsc::unbounded_channel();
        Self {
            page_size: u64::try_from(rustix::param::page_size()).unwrap_or(1),
            next_id: 0,
            total_maps_in_flight: 0,
            unmaps_in_flight: 0,
            ranges: BTreeMap::new(),
            files: HashMap::new(),
            pending_unmaps: HashMap::new(),
            disconnect_waiters: Vec::new(),
            orphan_unmap_tx,
            orphan_unmap_rx,
            mapped_files: HashSet::new(),
            mapped_files_tx,
        }
    }

    pub(crate) fn next_id(&mut self) -> u64 {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.next_id
    }

    pub(crate) fn validate_range(
        &self,
        offset: u64,
        len: u64,
        file_off: Option<u64>,
    ) -> Result<u64, Errno> {
        let end = WindowRange { offset, len }.checked_end()?;
        let aligned = offset.is_multiple_of(self.page_size)
            && len.is_multiple_of(self.page_size)
            && file_off.is_none_or(|off| off.is_multiple_of(self.page_size));
        if !aligned || file_off.is_some_and(|off| off.checked_add(len).is_none()) {
            return Err(Errno::INVAL);
        }
        Ok(end)
    }

    pub(crate) fn has_overlap_matching(
        &self,
        (ch, start): SlotKey,
        end: u64,
        pred: impl Fn(&WindowSlot) -> bool,
    ) -> bool {
        self.ranges
            .range((ch, 0)..(ch, start))
            .next_back()
            .is_some_and(|(&(_, prev), s)| prev.saturating_add(s.len) > start && pred(s))
            || self
                .ranges
                .range((ch, start)..(ch, end))
                .any(|(_, s)| pred(s))
    }

    pub(crate) fn has_overlap(&self, slot: SlotKey, end: u64) -> bool {
        self.has_overlap_matching(slot, end, |_| true)
    }

    pub(crate) fn has_channel(&self, ch: ChannelId) -> bool {
        self.ranges.range((ch, 0)..=(ch, u64::MAX)).next().is_some()
    }

    pub(crate) fn has_session(&self, session: SessionId) -> bool {
        self.ranges.values().any(|s| s.key.0 == session)
    }

    pub(crate) fn is_channel_disconnecting(&self, ch: ChannelId) -> bool {
        self.disconnect_waiters
            .iter()
            .any(|w| matches!(w, DisconnectWaiter::Channel(c, _) if *c == ch))
    }

    pub(crate) fn drain_disconnect_waiters(&mut self) {
        let mut kept = Vec::with_capacity(self.disconnect_waiters.len());
        for waiter in std::mem::take(&mut self.disconnect_waiters) {
            match waiter {
                DisconnectWaiter::Channel(ch, w) if self.has_channel(ch) => {
                    kept.push(DisconnectWaiter::Channel(ch, w));
                }
                DisconnectWaiter::Session(s, w) if self.has_session(s) => {
                    kept.push(DisconnectWaiter::Session(s, w));
                }
                DisconnectWaiter::Channel(_, w) | DisconnectWaiter::Session(_, w) => w.send(()),
            }
        }
        self.disconnect_waiters = kept;
    }

    pub(crate) fn file_mut(&mut self, file: HostIdentity) -> Result<&mut DaxFileState, OomError> {
        if !self.files.contains_key(&file) {
            try_reserve_map(&mut self.files, 1)?;
            put_map(&mut self.files, file, DaxFileState::default());
        }
        self.files.get_mut(&file).ok_or_else(OomError::new)
    }

    pub(crate) fn prune_file(&mut self, file: HostIdentity) {
        if self.files.get(&file).is_some_and(DaxFileState::is_empty) {
            del_map(&mut self.files, &file);
        }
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

    pub(crate) fn reserve_slot(&mut self, ws: WindowSlot) -> Result<(), OomError> {
        let (slot, file) = (ws.slot, ws.key.1);
        let next_snapshot = if self
            .files
            .get(&file)
            .is_none_or(|f| f.range_keys.is_empty())
        {
            self.mapped_files.try_reserve(1)?;
            Some(self.snapshot_with(Some(file))?)
        } else {
            None
        };
        let fstate = self.file_mut(file)?;
        if let Err(oom) = try_push_vec(&mut fstate.range_keys, (slot, ws.range_id)) {
            self.prune_file(file);
            return Err(oom);
        }
        fstate.maps_in_flight += 1;
        self.total_maps_in_flight += 1;
        put_btree(&mut self.ranges, slot, ws);
        if let Some(snapshot) = next_snapshot {
            put_set(&mut self.mapped_files, file);
            drop(self.mapped_files_tx.send_replace(snapshot));
        }
        Ok(())
    }

    pub(crate) fn finish_map(
        &mut self,
        slot: SlotKey,
        range_id: u64,
        op_id: u64,
        ok: bool,
    ) -> bool {
        let Some(ws) = self.ranges.get_mut(&slot) else {
            return false;
        };
        if ws.range_id != range_id || ws.stage != (SlotStage::Mapping { op_id }) {
            return false;
        }
        let file = ws.key.1;
        if ok {
            ws.stage = SlotStage::Mapped;
        } else {
            self.remove_slot(slot, range_id);
        }
        self.total_maps_in_flight = self.total_maps_in_flight.saturating_sub(1);
        if let Some(f) = self.files.get_mut(&file) {
            f.maps_in_flight = f.maps_in_flight.saturating_sub(1);
        }
        self.prune_file(file);
        true
    }

    pub(crate) fn remove_slot(&mut self, slot: SlotKey, range_id: u64) {
        if self
            .ranges
            .get(&slot)
            .is_none_or(|s| s.range_id != range_id)
        {
            return;
        }
        let Some(ws) = self.ranges.remove(&slot) else {
            return;
        };
        let file = ws.key.1;
        let became_empty = self.files.get_mut(&file).is_some_and(|f| {
            let had_any = !f.range_keys.is_empty();
            f.range_keys
                .retain(|&(k, rid)| !(k == slot && rid == range_id));
            had_any && f.range_keys.is_empty()
        });
        if became_empty {
            del_set(&mut self.mapped_files, &file);
            match self.snapshot_with(None) {
                Ok(snapshot) => drop(self.mapped_files_tx.send_replace(snapshot)),
                Err(oom) => tracing::error!(error = %oom, "OOM publishing DAX mapped files update"),
            }
        }
        self.prune_file(file);
    }

    pub(crate) fn mark_unmapping_matching(
        &mut self,
        pred: impl Fn(&WindowSlot) -> bool,
    ) -> Vec<ForcedUnmap> {
        let keys: Vec<SlotKey> = self
            .ranges
            .iter()
            .filter(|(_, s)| s.stage == SlotStage::Mapped && pred(s))
            .map(|(&k, _)| k)
            .collect();
        let mut out = Vec::with_capacity(keys.len());
        for slot in keys {
            let op_id = self.next_id();
            if let Some(s) = self.ranges.get_mut(&slot)
                && s.stage == SlotStage::Mapped
            {
                s.stage = SlotStage::Unmapping { op_id };
                out.push(ForcedUnmap {
                    slot: s.slot,
                    len: s.len,
                    range_id: s.range_id,
                    op_id,
                    key: s.key,
                });
            }
        }
        out
    }

    pub(crate) fn has_slot_matching(
        &self,
        file: HostIdentity,
        pred: impl Fn(&WindowSlot) -> bool,
    ) -> bool {
        self.files.get(&file).is_some_and(|f| {
            f.range_keys.iter().any(|&(slot, rid)| {
                self.ranges
                    .get(&slot)
                    .is_some_and(|s| s.range_id == rid && pred(s))
            })
        })
    }

    pub(crate) fn sessions_past(&self, file: HostIdentity, from: u64) -> Vec<(SessionId, u64)> {
        let mut out: Vec<(SessionId, u64)> = Vec::new();
        if let Some(f) = self.files.get(&file) {
            for &(slot, rid) in &f.range_keys {
                if let Some(s) = self.ranges.get(&slot)
                    && s.range_id == rid
                    && !matches!(s.stage, SlotStage::Unmapping { .. })
                    && s.file_range.end > from
                    && !out.iter().any(|&(sid, _)| sid == s.key.0)
                {
                    out.push((s.key.0, s.node_id));
                }
            }
        }
        out
    }

    pub(crate) fn unique_file_sessions(&self) -> Vec<(Key, u64)> {
        let mut out: Vec<(Key, u64)> = Vec::new();
        for s in self.ranges.values() {
            if s.stage == SlotStage::Mapped && !out.iter().any(|&(k, _)| k == s.key) {
                out.push((s.key, s.node_id));
            }
        }
        out
    }

    pub(crate) fn fail_cuts_affected(
        &mut self,
        file: HostIdentity,
        slot_end: u64,
        err: CoherenceError,
    ) -> Vec<ParkedDaxMap> {
        let mut wake = Vec::new();
        if let Some(f) = self.files.get_mut(&file) {
            let (mut kept, mut failed) = (VecDeque::new(), 0usize);
            while let Some((new_size, reply)) = f.parked_cuts.pop_front() {
                if new_size < slot_end {
                    reply.send(Err(err));
                    failed += 1;
                } else {
                    kept.push_back((new_size, reply));
                }
            }
            f.parked_cuts = kept;
            f.cuts = f.cuts.saturating_sub(failed);
            if f.cuts == 0 {
                wake.extend(f.parked_maps.drain(..));
            }
        }
        self.prune_file(file);
        wake
    }

    pub(crate) fn fail_all_on_stop(&mut self) {
        for f in self.files.values_mut() {
            for (_, r) in f.parked_maps.drain(..) {
                r.send(Err(CoherenceError::Stopping));
            }
            for (_, r) in f.parked_cuts.drain(..) {
                r.send(Err(CoherenceError::Stopping));
            }
            f.cuts = 0;
        }
        for (_, r) in self.pending_unmaps.drain() {
            r.send(Err(CoherenceError::Stopping));
        }
        self.files.retain(|_, f| !f.is_empty());
    }

    pub(crate) fn shrink_if_sparse(&mut self) {
        shrink_map_if_sparse(&mut self.files);
        shrink_map_if_sparse(&mut self.pending_unmaps);
        shrink_vec_if_sparse(&mut self.disconnect_waiters);
        shrink_set_if_sparse(&mut self.mapped_files);
    }
}
