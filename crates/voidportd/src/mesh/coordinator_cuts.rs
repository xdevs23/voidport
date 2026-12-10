// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;

use rustix::io::Errno;
use voidport_actor::{ActorContext, Reply};
use voidport_coherence::{CoherenceError, CutGuard};
use voidport_host::HostIdentity;

use super::coordinator::CoordMsg;
use super::coordinator_actor::MeshCoordinatorActor;
use super::protocol::{ToWorker, WorkerId, errno_from_i32, errno_to_i32};
use crate::data::{ResultTraceExt as _, del_set, put_set};

pub(super) struct ActiveCut {
    pub(super) origin: WorkerId,
    pub(super) file: HostIdentity,
    pub(super) new_size: u64,
    pub(super) origin_req_id: Option<u64>,
    pub(super) primary_waiter: Option<Reply<Result<Option<u64>, Errno>>>,
    pub(super) primary_pending: bool,
    pub(super) primary_guard: Option<CutGuard>,
    pub(super) pending_peers: HashSet<WorkerId>,
    pub(super) active_peers: HashSet<WorkerId>,
    pub(super) first_error: Option<Errno>,
}

impl MeshCoordinatorActor {
    pub(super) fn snapshot_active_cuts_for_new_worker(
        &mut self,
        wid: WorkerId,
    ) -> Vec<(u64, u64, u64, u64)> {
        let mut out = Vec::new();
        for (&cut_id, cut) in &mut self.active_cuts {
            if cut.first_error.is_none() {
                put_set(&mut cut.active_peers, wid);
                out.push((cut_id, cut.file.device, cut.file.inode, cut.new_size));
            }
        }
        out
    }

    pub(super) fn handle_begin_cut_from_primary(
        &mut self,
        file: HostIdentity,
        new_size: u64,
        reply: Reply<Result<Option<u64>, Errno>>,
    ) {
        let peers = self.live_worker_ids(None);
        if peers.is_empty() {
            return reply.send(Ok(None));
        }
        let cut_id = self.alloc_cut_id();
        let (pending, active) = self.broadcast_cut_begin(cut_id, file, new_size, peers);
        if pending.is_empty() {
            return reply.send(Ok(None));
        }
        drop(self.active_cuts.insert(
            cut_id,
            ActiveCut {
                origin: WorkerId::LOCAL,
                file,
                new_size,
                origin_req_id: None,
                primary_waiter: Some(reply),
                primary_pending: false,
                primary_guard: None,
                pending_peers: pending,
                active_peers: active,
                first_error: None,
            },
        ));
    }

    pub(super) fn handle_begin_cut_from_worker(
        &mut self,
        origin: WorkerId,
        req_id: u64,
        file: HostIdentity,
        new_size: u64,
        ctx: &mut ActorContext<CoordMsg>,
    ) {
        if self.stopping_all {
            self.fire_to_worker(
                origin,
                &ToWorker::MeshCutGranted {
                    req_id,
                    result: Err(errno_to_i32(Errno::NODEV)),
                },
                None,
            );
            return;
        }
        let cut_id = self.alloc_cut_id();
        let peers = self.live_worker_ids(Some(origin));
        let (pending, active) = self.broadcast_cut_begin(cut_id, file, new_size, peers);
        drop(self.active_cuts.insert(
            cut_id,
            ActiveCut {
                origin,
                file,
                new_size,
                origin_req_id: Some(req_id),
                primary_waiter: None,
                primary_pending: true,
                primary_guard: None,
                pending_peers: pending,
                active_peers: active,
                first_error: None,
            },
        ));
        let coherence = self.coherence.clone();
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            let result = coherence
                .begin_cut(file, new_size)
                .await
                .map_err(CoherenceError::to_errno);
            if let Some(coord) = weak.upgrade() {
                coord
                    .send(CoordMsg::PrimaryCutReady { cut_id, result })
                    .or_trace("coord stopped before PrimaryCutReady");
            }
        });
    }

    fn broadcast_cut_begin(
        &self,
        cut_id: u64,
        file: HostIdentity,
        new_size: u64,
        peers: Vec<WorkerId>,
    ) -> (HashSet<WorkerId>, HashSet<WorkerId>) {
        let mut pending = HashSet::new();
        let mut active = HashSet::new();
        let msg = ToWorker::MeshCutBegin {
            cut_id,
            device: file.device,
            inode: file.inode,
            new_size,
        };
        for wid in peers {
            if self.send_to_worker(wid, &msg, None) {
                put_set(&mut pending, wid);
                put_set(&mut active, wid);
            }
        }
        (pending, active)
    }

    pub(super) fn handle_primary_cut_ready(
        &mut self,
        cut_id: u64,
        result: Result<CutGuard, Errno>,
    ) {
        if let Some(cut) = self.active_cuts.get_mut(&cut_id) {
            cut.primary_pending = false;
            match result {
                Ok(guard) => cut.primary_guard = Some(guard),
                Err(err) => {
                    if cut.first_error.is_none() {
                        cut.first_error = Some(err);
                    }
                }
            }
            self.maybe_finish_cut(cut_id);
        }
    }

    pub(super) fn handle_peer_cut_ready(
        &mut self,
        wid: WorkerId,
        cut_id: u64,
        result: Result<(), i32>,
    ) {
        if let Some(cut) = self.active_cuts.get_mut(&cut_id) {
            del_set(&mut cut.pending_peers, &wid);
            if let Err(raw) = result {
                del_set(&mut cut.active_peers, &wid);
                if cut.first_error.is_none() {
                    cut.first_error = Some(errno_from_i32(raw));
                }
            }
        }
        self.maybe_finish_cut(cut_id);
    }

    pub(super) fn maybe_finish_cut(&mut self, cut_id: u64) {
        let ready = self
            .active_cuts
            .get(&cut_id)
            .is_some_and(|cut| !cut.primary_pending && cut.pending_peers.is_empty());
        if !ready {
            return;
        }
        let Some(cut) = self.active_cuts.get_mut(&cut_id) else {
            return;
        };
        if let Some(err) = cut.first_error {
            if let Some(removed) = self.active_cuts.remove(&cut_id) {
                self.release_cut_peers(cut_id, &removed.active_peers);
                if let Some(waiter) = removed.primary_waiter {
                    waiter.send(Err(err));
                } else if let Some(req_id) = removed.origin_req_id {
                    self.fire_to_worker(
                        removed.origin,
                        &ToWorker::MeshCutGranted {
                            req_id,
                            result: Err(errno_to_i32(err)),
                        },
                        None,
                    );
                }
            }
            return;
        }
        if let Some(waiter) = cut.primary_waiter.take() {
            waiter.send(Ok(Some(cut_id)));
        } else if let Some(req_id) = cut.origin_req_id.take() {
            let origin = cut.origin;
            if !self.send_to_worker(
                origin,
                &ToWorker::MeshCutGranted {
                    req_id,
                    result: Ok(cut_id),
                },
                None,
            ) && let Some(removed) = self.active_cuts.remove(&cut_id)
            {
                self.release_cut_peers(cut_id, &removed.active_peers);
            }
        }
    }

    fn release_cut_peers(&self, cut_id: u64, peers: &HashSet<WorkerId>) {
        let msg = ToWorker::MeshCutEnd { cut_id };
        for &wid in peers {
            self.fire_to_worker(wid, &msg, None);
        }
    }

    pub(super) fn end_cut(&mut self, cut_id: u64, origin: WorkerId) {
        let matches = self
            .active_cuts
            .get(&cut_id)
            .is_some_and(|cut| cut.origin == origin);
        if matches && let Some(removed) = self.active_cuts.remove(&cut_id) {
            drop(removed.primary_guard);
            self.release_cut_peers(cut_id, &removed.active_peers);
        }
    }

    pub(super) fn cleanup_worker_cuts(&mut self, wid: WorkerId) {
        let origin_cuts: Vec<u64> = self
            .active_cuts
            .iter()
            .filter(|(_, cut)| cut.origin == wid)
            .map(|(&id, _)| id)
            .collect();
        for cut_id in origin_cuts {
            self.end_cut(cut_id, wid);
        }
        let peer_cuts: Vec<u64> = self.active_cuts.keys().copied().collect();
        for cut_id in peer_cuts {
            if let Some(cut) = self.active_cuts.get_mut(&cut_id) {
                del_set(&mut cut.pending_peers, &wid);
                del_set(&mut cut.active_peers, &wid);
            }
            self.maybe_finish_cut(cut_id);
        }
    }
}
