// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::{Notify, mpsc, watch};
use voidport_actor::{
    Actor, ActorContext, Control, IoPool, OomError, Reply, try_push_vec, try_reserve_map,
};
use voidport_coherence::CoherenceHandle;
use voidport_control::{NamespaceName, SessionSummary};
use voidport_host::{LeaseKind, SynthesizedTimes};
use voidport_state::{DescriptorCounts, Signer, StateService};
use voidport_transport::{Outgoing, Peer};

use super::coordinator::{CoordMsg, HandoffStreamArgs, MeshCoordinatorConfig, WorkerReservation};
use super::coordinator_cuts::ActiveCut;
use super::link::{WorkerOut, run_worker_link, spawn_worker_raw};
use super::protocol::{ToWorker, WorkerId, encode_outgoing, encode_privileged_map, errno_to_i32};
use crate::data::ino::{InoHandle, Numbered};
use crate::data::metadata::{MetadataHandle, PrivilegedMap};
use crate::data::sessions::SessionsHandle;
use crate::data::{ResultTraceExt as _, del_set, put_map, put_set};

pub(super) struct WorkerEntry {
    pub(super) tx: mpsc::UnboundedSender<WorkerOut>,
    pub(super) ready: bool,
    pub(super) soft_nofile: u64,
    pub(super) pressured: bool,
    pub(super) stopping: bool,
    pub(super) sessions: HashSet<u64>,
    pub(super) counted_inos: HashMap<Numbered, usize>,
    pub(super) reserved_handoffs: usize,
    pub(super) vhost_conversations: usize,
    pub(super) ready_waiters: Vec<Reply<Result<Option<u64>, Errno>>>,
}

impl WorkerEntry {
    fn load(&self) -> usize {
        self.sessions.len()
            + self.reserved_handoffs
            + self.vhost_conversations
            + self.ready_waiters.len()
    }

    fn is_idle(&self) -> bool {
        self.ready
            && !self.stopping
            && self.sessions.is_empty()
            && self.reserved_handoffs == 0
            && self.vhost_conversations == 0
            && self.ready_waiters.is_empty()
    }
}

pub(super) struct PendingSessionsQuery {
    pub(super) remaining: HashSet<WorkerId>,
    pub(super) collected: Vec<SessionSummary>,
    pub(super) reply: Reply<Vec<SessionSummary>>,
}

pub(super) struct PendingDescriptorsQuery {
    pub(super) remaining: HashSet<WorkerId>,
    pub(super) total: DescriptorCounts,
    pub(super) reply: Reply<DescriptorCounts>,
}

pub(super) struct MeshCoordinatorActor {
    pub(super) worker_program: Option<PathBuf>,
    pub(super) state_file: PathBuf,
    pub(super) state: StateService,
    pub(super) sessions: SessionsHandle,
    pub(super) coherence: CoherenceHandle,
    pub(super) ino: InoHandle,
    pub(super) metadata: MetadataHandle,
    pub(super) signer: Arc<Signer>,
    pub(super) io_pool: IoPool,
    pub(super) synthesized_times: SynthesizedTimes,
    pub(super) node_descriptor_budget: Option<usize>,
    pub(super) soft_nofile: u64,
    target_workers: usize,
    fd_released: Arc<Notify>,
    has_workers_tx: watch::Sender<bool>,
    session_owners_tx: watch::Sender<HashMap<u64, WorkerId>>,
    next_worker_id: u64,
    next_req_id: u64,
    next_cut_id: u64,
    next_reservation_token: u64,
    pub(super) doc_version: u64,
    pub(super) workers: HashMap<WorkerId, WorkerEntry>,
    pub(super) pending_reservations: HashMap<u64, WorkerId>,
    pub(super) active_cuts: HashMap<u64, ActiveCut>,
    pub(super) session_queries: HashMap<u64, PendingSessionsQuery>,
    pub(super) descriptor_queries: HashMap<u64, PendingDescriptorsQuery>,
    pub(super) stopping_all: bool,
    stop_waiters: Vec<Reply<()>>,
}

impl MeshCoordinatorActor {
    pub(super) fn new(
        config: MeshCoordinatorConfig,
        has_workers_tx: watch::Sender<bool>,
        session_owners_tx: watch::Sender<HashMap<u64, WorkerId>>,
    ) -> Self {
        Self {
            worker_program: config.worker_program,
            state_file: config.state_file,
            state: config.state,
            sessions: config.sessions,
            coherence: config.coherence,
            ino: config.ino,
            metadata: config.metadata,
            signer: config.signer,
            io_pool: config.io_pool,
            synthesized_times: config.synthesized_times,
            node_descriptor_budget: config.node_descriptor_budget,
            soft_nofile: config.soft_nofile,
            target_workers: std::thread::available_parallelism().map_or(1, NonZeroUsize::get),
            fd_released: config.fd_released,
            has_workers_tx,
            session_owners_tx,
            next_worker_id: 1,
            next_req_id: 1,
            next_cut_id: 1,
            next_reservation_token: 1,
            doc_version: 1,
            workers: HashMap::new(),
            pending_reservations: HashMap::new(),
            active_cuts: HashMap::new(),
            session_queries: HashMap::new(),
            descriptor_queries: HashMap::new(),
            stopping_all: false,
            stop_waiters: Vec::new(),
        }
    }

    fn alloc_req_id(&mut self) -> u64 {
        let id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1).max(1);
        id
    }

    fn alloc_reservation_token(&mut self) -> u64 {
        let id = self.next_reservation_token;
        self.next_reservation_token = self.next_reservation_token.wrapping_add(1).max(1);
        id
    }

    pub(super) fn next_doc_version(&mut self) -> u64 {
        self.doc_version = self.doc_version.saturating_add(1);
        self.doc_version
    }

    pub(super) fn alloc_cut_id(&mut self) -> u64 {
        let id = self.next_cut_id;
        self.next_cut_id = self.next_cut_id.wrapping_add(1).max(1);
        id
    }

    fn publish_has_workers(&self) {
        self.has_workers_tx
            .send_modify(|flag| *flag = !self.workers.is_empty());
    }

    pub(super) fn session_owner(&self, session_id: u64) -> Option<WorkerId> {
        self.session_owners_tx.borrow().get(&session_id).copied()
    }

    fn reserve_session_owner(&self, session_id: u64) -> bool {
        let mut reserved = false;
        let notified = self.session_owners_tx.send_if_modified(|owners| {
            reserved = owners.contains_key(&session_id) || try_reserve_map(owners, 1).is_ok();
            false
        });
        debug_assert!(!notified);
        reserved
    }

    pub(super) fn record_worker_session(
        &mut self,
        wid: WorkerId,
        session_id: u64,
    ) -> Result<(), OomError> {
        let Some(entry) = self.workers.get_mut(&wid) else {
            return Ok(());
        };
        if !entry.sessions.contains(&session_id) && entry.sessions.try_reserve(1).is_err() {
            return Err(OomError::new());
        }
        let mut inserted = false;
        if self.session_owners_tx.send_if_modified(|owners| {
            if !owners.contains_key(&session_id) && try_reserve_map(owners, 1).is_err() {
                return false;
            }
            let changed = owners.insert(session_id, wid) != Some(wid);
            inserted = true;
            changed
        }) {
            tracing::trace!(worker = wid.0, session_id, "recorded remote session owner");
        }
        if !inserted {
            return Err(OomError::new());
        }
        put_set(&mut entry.sessions, session_id);
        Ok(())
    }

    pub(super) fn remove_session_owner(&self, session_id: u64, wid: WorkerId) {
        if self.session_owners_tx.send_if_modified(|owners| {
            if owners.get(&session_id) != Some(&wid) {
                return false;
            }
            owners.remove(&session_id).is_some()
        }) {
            tracing::trace!(worker = wid.0, session_id, "removed remote session owner");
        }
    }

    fn remove_worker_session_owners(&self, sids: impl IntoIterator<Item = u64>, wid: WorkerId) {
        if self.session_owners_tx.send_if_modified(|owners| {
            let mut changed = false;
            for sid in sids {
                if owners.get(&sid) == Some(&wid) && owners.remove(&sid).is_some() {
                    changed = true;
                }
            }
            changed
        }) {
            tracing::trace!(worker = wid.0, "cleared exited worker session owners");
        }
    }

    pub(super) fn park_worker_reservation(&mut self, wid: WorkerId) -> Result<u64, Errno> {
        if try_reserve_map(&mut self.pending_reservations, 1).is_err() {
            return Err(Errno::NOMEM);
        }
        let Some(entry) = self.workers.get_mut(&wid) else {
            return Err(Errno::AGAIN);
        };
        entry.reserved_handoffs += 1;
        let token = self.alloc_reservation_token();
        put_map(&mut self.pending_reservations, token, wid);
        Ok(token)
    }

    pub(super) fn send_to_worker(
        &self,
        wid: WorkerId,
        msg: &ToWorker,
        fd: Option<OwnedFd>,
    ) -> bool {
        let Some(entry) = self.workers.get(&wid) else {
            return false;
        };
        match encode_outgoing(msg, fd) {
            Ok(outgoing) => entry.tx.send(WorkerOut::Msg(outgoing)).is_ok(),
            Err(error) => {
                tracing::warn!(worker = wid.0, %error, "failed to encode message for worker");
                false
            }
        }
    }

    pub(super) fn fire_to_worker(&self, wid: WorkerId, msg: &ToWorker, fd: Option<OwnedFd>) {
        if !self.send_to_worker(wid, msg, fd) {
            tracing::trace!(worker = wid.0, "worker unavailable for mesh message");
        }
    }

    pub(super) fn kill_worker(&mut self, wid: WorkerId) {
        if let Some(entry) = self.workers.get_mut(&wid) {
            entry.stopping = true;
            entry
                .tx
                .send(WorkerOut::Kill)
                .or_trace("worker channel closed before Kill");
        }
    }

    pub(super) fn broadcast_critical_update(&mut self, msg: &ToWorker, label: &'static str) {
        for wid in self.all_worker_ids() {
            if !self.send_to_worker(wid, msg, None) {
                tracing::error!(
                    worker = wid.0,
                    update = label,
                    "failed to deliver critical mesh update; terminating stale worker"
                );
                self.kill_worker(wid);
            }
        }
    }

    pub(super) fn live_worker_ids(&self, exclude: Option<WorkerId>) -> Vec<WorkerId> {
        self.workers
            .iter()
            .filter(|&(&wid, entry)| !entry.stopping && Some(wid) != exclude)
            .map(|(&wid, _)| wid)
            .collect()
    }

    pub(super) fn all_worker_ids(&self) -> Vec<WorkerId> {
        self.workers.keys().copied().collect()
    }

    fn best_ready_target(&self, preferred: WorkerId) -> Option<WorkerId> {
        if self
            .workers
            .get(&preferred)
            .is_some_and(|w| w.ready && !w.stopping)
        {
            return Some(preferred);
        }
        self.workers
            .iter()
            .filter(|(_, w)| w.ready && !w.stopping && !w.pressured)
            .min_by_key(|(_, w)| w.load())
            .map(|(&wid, _)| wid)
            .or_else(|| {
                self.workers
                    .iter()
                    .filter(|(_, w)| w.ready && !w.stopping)
                    .min_by_key(|(_, w)| w.load())
                    .map(|(&wid, _)| wid)
            })
    }

    pub(super) fn maybe_retire_idle(&mut self, wid: WorkerId) {
        if let Some(entry) = self.workers.get_mut(&wid)
            && entry.is_idle()
        {
            entry.stopping = true;
            if let Ok(stop_msg) = encode_outgoing(&ToWorker::Stop, None) {
                entry
                    .tx
                    .send(WorkerOut::Stop(stop_msg))
                    .or_trace("worker channel closed before idle Stop");
            }
        }
    }

    fn handle_reserve_spillover_token(
        &mut self,
        reply: Reply<Result<Option<u64>, Errno>>,
        ctx: &mut ActorContext<CoordMsg>,
    ) {
        if reply.is_closed() {
            return;
        }
        if self.stopping_all {
            return reply.send(Ok(None));
        }
        let Some(program) = self.worker_program.clone() else {
            return reply.send(Ok(None));
        };
        let idle = self
            .workers
            .iter()
            .filter(|(_, w)| !w.stopping && !w.pressured && w.ready && w.load() == 0)
            .min_by_key(|(wid, _)| wid.0)
            .map(|(&wid, _)| wid);
        if let Some(wid) = idle {
            return reply.send(self.park_worker_reservation(wid).map(Some));
        }
        let active_workers = self.workers.values().filter(|w| !w.stopping).count();
        if active_workers < self.target_workers {
            return self.spawn_new_worker(program, reply, ctx);
        }
        let candidate = self
            .workers
            .iter()
            .filter(|(_, w)| !w.stopping && !w.pressured)
            .min_by_key(|(wid, w)| (w.load(), wid.0))
            .map(|(&wid, _)| wid);
        if let Some(wid) = candidate {
            if self.workers.get(&wid).is_some_and(|entry| entry.ready) {
                return reply.send(self.park_worker_reservation(wid).map(Some));
            }
            if let Some(entry) = self.workers.get_mut(&wid) {
                if try_push_vec(&mut entry.ready_waiters, reply).is_err() {
                    tracing::warn!(worker = wid.0, "OOM queuing worker ready waiter");
                }
                return;
            }
        }
        self.spawn_new_worker(program, reply, ctx);
    }

    fn spawn_new_worker(
        &mut self,
        program: PathBuf,
        reply: Reply<Result<Option<u64>, Errno>>,
        ctx: &mut ActorContext<CoordMsg>,
    ) {
        let wid = WorkerId(self.next_worker_id);
        self.next_worker_id = self.next_worker_id.wrapping_add(1).max(1);
        let (tx, rx) = mpsc::unbounded_channel();
        drop(self.workers.insert(
            wid,
            WorkerEntry {
                tx,
                ready: false,
                soft_nofile: self.soft_nofile,
                pressured: false,
                stopping: false,
                sessions: HashSet::new(),
                counted_inos: HashMap::new(),
                reserved_handoffs: 0,
                vhost_conversations: 0,
                ready_waiters: vec![reply],
            },
        ));
        self.publish_has_workers();

        let init_doc_version = self.doc_version;
        let document = self.state.latest_snapshot().document.clone();
        let active_cuts = self.snapshot_active_cuts_for_new_worker(wid);
        let state_file = self.state_file.clone();
        let io_pool = self.io_pool.clone();
        let scramble_keys = self.ino.scramble_keys();
        let ts = self.synthesized_times.timestamp();
        let (synth_sec, synth_nanos) = (ts.sec.get(), ts.nsec.get());
        let node_descriptor_budget = self.node_descriptor_budget;
        let max_token_len = self.signer.longest();
        let coord_weak = ctx.weak_self();

        ctx.spawn(async move {
            let init_msg = match encode_outgoing(
                &ToWorker::Init {
                    worker_id: wid,
                    doc_version: init_doc_version,
                    document,
                    active_cuts,
                    scramble_keys,
                    synthesized_sec: synth_sec,
                    synthesized_nsec: synth_nanos,
                    node_descriptor_budget,
                    max_token_len,
                },
                None,
            ) {
                Ok(msg) => msg,
                Err(error) => {
                    tracing::error!(worker = wid.0, %error, "failed to encode worker Init");
                    return notify_failed_start(&coord_weak, wid);
                }
            };
            let spawned = io_pool
                .spawn(move || spawn_worker_raw(&program, &state_file))
                .await
                .map_err(std::io::Error::other)
                .and_then(|res| res);
            match spawned {
                Ok(raw) => run_worker_link(wid, raw, init_msg, rx, coord_weak).await,
                Err(error) => {
                    tracing::error!(worker = wid.0, %error, "failed to spawn spillover worker");
                    notify_failed_start(&coord_weak, wid);
                }
            }
        });
    }

    fn handle_reserve_join_worker(&mut self, session_id: u64, reply: Reply<Option<u64>>) {
        if reply.is_closed() {
            return;
        }
        let Some(wid) = self.session_owner(session_id) else {
            return reply.send(None);
        };
        let valid = self.workers.get(&wid).is_some_and(|entry| {
            entry.ready && !entry.stopping && entry.sessions.contains(&session_id)
        });
        if !valid {
            return reply.send(None);
        }
        reply.send(self.park_worker_reservation(wid).ok());
    }

    fn handle_take_reservation(
        &mut self,
        token: u64,
        reply: Reply<Option<WorkerReservation>>,
        ctx: &ActorContext<CoordMsg>,
    ) {
        let wid = self.pending_reservations.remove(&token);
        reply.send(wid.map(|w| WorkerReservation::new(w, ctx.weak_self())));
    }

    fn handle_cancel_reservation(&mut self, token: u64) {
        if let Some(wid) = self.pending_reservations.remove(&token) {
            self.handle_release_reservation(wid);
        }
    }

    fn handle_release_reservation(&mut self, wid: WorkerId) {
        if let Some(entry) = self.workers.get_mut(&wid) {
            entry.reserved_handoffs = entry.reserved_handoffs.saturating_sub(1);
        }
        self.maybe_retire_idle(wid);
    }

    fn handle_handoff_stream(
        &mut self,
        reservation: WorkerReservation,
        args: HandoffStreamArgs,
        reply: Reply<Result<(), Errno>>,
    ) {
        let reserved_wid = reservation.consume();
        if let Some(entry) = self.workers.get_mut(&reserved_wid) {
            entry.reserved_handoffs = entry.reserved_handoffs.saturating_sub(1);
        }
        if let Some(token) = args.token {
            let Some(wid) = self.best_ready_target(reserved_wid) else {
                self.maybe_retire_idle(reserved_wid);
                return reply.send(Err(Errno::AGAIN));
            };
            let reserved_owner = self.reserve_session_owner(args.session_id);
            let reserved_entry = self.workers.get_mut(&wid).is_some_and(|entry| {
                entry.sessions.contains(&args.session_id) || entry.sessions.try_reserve(1).is_ok()
            });
            if !reserved_owner || !reserved_entry {
                self.maybe_retire_idle(reserved_wid);
                return reply.send(Err(Errno::NOMEM));
            }
            let msg = ToWorker::HandOffStream {
                transport: args.peer.transport().into(),
                address: args.peer.address().to_owned(),
                request_id: args.request_id,
                hello_bytes: args.hello_bytes,
                assigned_session: Some((args.session_id, token)),
                verified_join_session: None,
            };
            if !self.send_to_worker(wid, &msg, Some(args.fd)) {
                self.maybe_retire_idle(reserved_wid);
                return reply.send(Err(Errno::AGAIN));
            }
            if let Some(entry) = self.workers.get_mut(&wid) {
                put_set(&mut entry.sessions, args.session_id);
            }
            if wid != reserved_wid {
                self.maybe_retire_idle(reserved_wid);
            }
            if self
                .session_owners_tx
                .send_if_modified(|owners| owners.insert(args.session_id, wid) != Some(wid))
            {
                tracing::trace!(
                    worker = wid.0,
                    session_id = args.session_id,
                    "recorded handed-off session owner"
                );
            }
            reply.send(Ok(()));
        } else {
            let wid = self.session_owner(args.session_id).unwrap_or(reserved_wid);
            let can_send = self
                .workers
                .get(&wid)
                .is_some_and(|w| w.ready && !w.stopping && w.sessions.contains(&args.session_id));
            if !can_send {
                self.maybe_retire_idle(reserved_wid);
                return reply.send(Err(Errno::NOENT));
            }
            let msg = ToWorker::HandOffStream {
                transport: args.peer.transport().into(),
                address: args.peer.address().to_owned(),
                request_id: args.request_id,
                hello_bytes: args.hello_bytes,
                assigned_session: None,
                verified_join_session: Some(args.session_id),
            };
            let sent = self.send_to_worker(wid, &msg, Some(args.fd));
            if wid != reserved_wid {
                self.maybe_retire_idle(reserved_wid);
            }
            if sent {
                reply.send(Ok(()));
            } else {
                self.maybe_retire_idle(wid);
                reply.send(Err(Errno::NOENT));
            }
        }
    }

    fn handle_handoff_vhost_user(
        &mut self,
        reservation: WorkerReservation,
        peer: &Peer,
        fd: OwnedFd,
        reply: Reply<Result<(), Errno>>,
    ) {
        let reserved_wid = reservation.consume();
        if let Some(entry) = self.workers.get_mut(&reserved_wid) {
            entry.reserved_handoffs = entry.reserved_handoffs.saturating_sub(1);
        }
        let Some(wid) = self.best_ready_target(reserved_wid) else {
            self.maybe_retire_idle(reserved_wid);
            return reply.send(Err(Errno::AGAIN));
        };
        let msg = ToWorker::HandOffVhostUser {
            address: peer.address().to_owned(),
        };
        if !self.send_to_worker(wid, &msg, Some(fd)) {
            self.maybe_retire_idle(reserved_wid);
            return reply.send(Err(Errno::AGAIN));
        }
        if let Some(entry) = self.workers.get_mut(&wid) {
            entry.vhost_conversations += 1;
        }
        if wid != reserved_wid {
            self.maybe_retire_idle(reserved_wid);
        }
        reply.send(Ok(()));
    }

    fn handle_notify_namespace_deleted(&mut self, name: &NamespaceName) {
        if self.workers.is_empty() {
            return;
        }
        let version = self.next_doc_version();
        let msg = ToWorker::NamespaceDeleted {
            version,
            name: name.clone(),
        };
        self.broadcast_critical_update(&msg, "NamespaceDeleted");
    }

    fn handle_broadcast_privileged(
        &mut self,
        namespace: NamespaceName,
        version: u64,
        map: &PrivilegedMap,
    ) {
        if self.workers.is_empty() {
            return;
        }
        let msg = ToWorker::PrivilegedUpdated {
            namespace,
            version,
            map: encode_privileged_map(map),
        };
        self.broadcast_critical_update(&msg, "PrivilegedUpdated");
    }

    fn handle_aggregate_sessions(
        &mut self,
        mut local: Vec<SessionSummary>,
        reply: Reply<Vec<SessionSummary>>,
    ) {
        let peers = self.all_worker_ids();
        let req_id = self.alloc_req_id();
        let mut remaining = HashSet::new();
        for wid in peers {
            if self.send_to_worker(wid, &ToWorker::QuerySessions { req_id }, None)
                || self.workers.get(&wid).is_some_and(|w| w.tx.is_closed())
            {
                put_set(&mut remaining, wid);
            }
        }
        if remaining.is_empty() {
            local.sort_by_key(|s| s.id);
            reply.send(local);
        } else {
            drop(self.session_queries.insert(
                req_id,
                PendingSessionsQuery {
                    remaining,
                    collected: local,
                    reply,
                },
            ));
        }
    }

    fn handle_aggregate_descriptors(
        &mut self,
        local: DescriptorCounts,
        reply: Reply<DescriptorCounts>,
    ) {
        let peers = self.all_worker_ids();
        let req_id = self.alloc_req_id();
        let mut remaining = HashSet::new();
        for wid in peers {
            if self.send_to_worker(wid, &ToWorker::QueryDescriptors { req_id }, None)
                || self.workers.get(&wid).is_some_and(|w| w.tx.is_closed())
            {
                put_set(&mut remaining, wid);
            }
        }
        if remaining.is_empty() {
            reply.send(local);
        } else {
            drop(self.descriptor_queries.insert(
                req_id,
                PendingDescriptorsQuery {
                    remaining,
                    total: local,
                    reply,
                },
            ));
        }
    }

    fn handle_session_allocated_for_worker(
        &mut self,
        worker_id: WorkerId,
        req_id: u64,
        result: Result<(u64, String), Errno>,
    ) {
        let wire_res = match result {
            Ok((id, token)) => {
                if self.record_worker_session(worker_id, id).is_ok() {
                    Ok((id, token))
                } else {
                    Err(errno_to_i32(Errno::NOMEM))
                }
            }
            Err(err) => Err(errno_to_i32(err)),
        };
        self.fire_to_worker(
            worker_id,
            &ToWorker::SessionAllocated {
                req_id,
                result: wire_res,
            },
            None,
        );
    }

    fn handle_counted_ino_allocated(
        &mut self,
        worker_id: WorkerId,
        req_id: u64,
        numbered: Option<Numbered>,
        result: Result<u64, Errno>,
    ) {
        let wire_res = match (result, numbered) {
            (Ok(ino), Some(num)) => {
                if let Some(entry) = self.workers.get_mut(&worker_id) {
                    let count = entry.counted_inos.entry(num).or_insert(0);
                    *count = count.saturating_add(1);
                    Ok(ino)
                } else {
                    self.ino.release_counted_remote(vec![num]);
                    return;
                }
            }
            (Ok(ino), None) => Ok(ino),
            (Err(err), _) => Err(errno_to_i32(err)),
        };
        self.fire_to_worker(
            worker_id,
            &ToWorker::CountedIno {
                req_id,
                result: wire_res,
            },
            None,
        );
    }

    fn handle_counted_ino_batch_allocated(
        &mut self,
        worker_id: WorkerId,
        req_id: u64,
        entries: Result<Vec<super::coordinator::CountedInoBatchEntry>, Errno>,
    ) {
        let entries = match entries {
            Ok(entries) => entries,
            Err(err) => {
                self.fire_to_worker(
                    worker_id,
                    &ToWorker::CountedInoBatch {
                        req_id,
                        results: Err(errno_to_i32(err)),
                    },
                    None,
                );
                return;
            }
        };
        let Some(worker) = self.workers.get_mut(&worker_id) else {
            let to_release: Vec<Numbered> = entries
                .into_iter()
                .filter_map(|(num, res)| res.ok().and(num))
                .collect();
            self.ino.release_counted_remote(to_release);
            return;
        };
        let Ok(mut wire_results) = voidport_actor::try_vec_with_capacity(entries.len()) else {
            let to_release: Vec<Numbered> = entries
                .into_iter()
                .filter_map(|(num, res)| res.ok().and(num))
                .collect();
            self.ino.release_counted_remote(to_release);
            self.fire_to_worker(
                worker_id,
                &ToWorker::CountedInoBatch {
                    req_id,
                    results: Err(errno_to_i32(Errno::NOMEM)),
                },
                None,
            );
            return;
        };
        let mut to_release = Vec::new();
        for (numbered, result) in entries {
            match (result, numbered) {
                (Ok(ino), Some(num)) => {
                    if !worker.counted_inos.contains_key(&num)
                        && voidport_actor::try_reserve_map(&mut worker.counted_inos, 1).is_err()
                    {
                        to_release.push(num);
                        wire_results.push(Err(errno_to_i32(Errno::NOMEM)));
                        continue;
                    }
                    let count = worker.counted_inos.entry(num).or_insert(0);
                    *count = count.saturating_add(1);
                    wire_results.push(Ok(ino));
                }
                (Ok(ino), None) => wire_results.push(Ok(ino)),
                (Err(err), _) => wire_results.push(Err(errno_to_i32(err))),
            }
        }
        if !to_release.is_empty() {
            self.ino.release_counted_remote(to_release);
        }
        self.fire_to_worker(
            worker_id,
            &ToWorker::CountedInoBatch {
                req_id,
                results: Ok(wire_results),
            },
            None,
        );
    }

    fn handle_worker_exited(&mut self, wid: WorkerId) {
        let Some(entry) = self.workers.remove(&wid) else {
            return;
        };
        if !entry.counted_inos.is_empty() {
            let mut released = Vec::new();
            for (num, count) in entry.counted_inos {
                for _ in 0..count {
                    released.push(num.clone());
                }
            }
            self.ino.release_counted_remote(released);
        }
        self.pending_reservations.retain(|_, &mut w| w != wid);
        self.publish_has_workers();
        for waiter in entry.ready_waiters {
            waiter.send(Err(Errno::IO));
        }
        self.remove_worker_session_owners(entry.sessions, wid);
        self.fd_released.notify_waiters();
        self.cleanup_worker_cuts(wid);
        let done_session_queries: Vec<u64> = self
            .session_queries
            .iter_mut()
            .filter_map(|(&id, q)| {
                del_set(&mut q.remaining, &wid);
                q.remaining.is_empty().then_some(id)
            })
            .collect();
        for req_id in done_session_queries {
            if let Some(mut query) = self.session_queries.remove(&req_id) {
                query.collected.sort_by_key(|s| s.id);
                query.reply.send(query.collected);
            }
        }
        let done_descriptor_queries: Vec<u64> = self
            .descriptor_queries
            .iter_mut()
            .filter_map(|(&id, q)| {
                del_set(&mut q.remaining, &wid);
                q.remaining.is_empty().then_some(id)
            })
            .collect();
        for req_id in done_descriptor_queries {
            if let Some(query) = self.descriptor_queries.remove(&req_id) {
                query.reply.send(query.total);
            }
        }
        if self.stopping_all && self.workers.is_empty() {
            for waiter in self.stop_waiters.drain(..) {
                waiter.send(());
            }
        }
    }

    fn handle_begin_stop(&mut self) {
        self.stopping_all = true;
        self.pending_reservations.clear();
        for entry in self.workers.values_mut() {
            for waiter in entry.ready_waiters.drain(..) {
                waiter.send(Ok(None));
            }
            if !entry.stopping {
                entry.stopping = true;
                if let Ok(msg) = encode_outgoing(&ToWorker::Stop, None) {
                    entry
                        .tx
                        .send(WorkerOut::Stop(msg))
                        .or_trace("worker stopped before Stop");
                }
            }
        }
    }

    fn handle_stop_all(&mut self, reply: Reply<()>) {
        self.handle_begin_stop();
        if self.workers.is_empty() {
            return reply.send(());
        }
        self.stop_waiters.push(reply);
    }
    fn broadcast_give_way(
        &self,
        origin: WorkerId,
        file: voidport_host::HostIdentity,
        kind: LeaseKind,
    ) {
        let wire = ToWorker::MeshGiveWay {
            device: file.device,
            inode: file.inode,
            write: matches!(kind, LeaseKind::Write),
        };
        for wid in self.live_worker_ids(Some(origin)) {
            self.fire_to_worker(wid, &wire, None);
        }
    }

    fn send_batch_to_worker(&self, worker_id: WorkerId, outgoing: Vec<Outgoing>) {
        if let Some(entry) = self.workers.get(&worker_id) {
            for msg in outgoing {
                entry
                    .tx
                    .send(WorkerOut::Msg(msg))
                    .or_trace("worker channel closed before SendBatchToWorker");
            }
        }
    }
}

fn notify_failed_start(coord_weak: &voidport_actor::WeakActorHandle<CoordMsg>, wid: WorkerId) {
    if let Some(coord) = coord_weak.upgrade() {
        coord
            .send(CoordMsg::WorkerExited { worker_id: wid })
            .or_trace("coord stopped before failed worker start notification");
    }
}

impl Actor for MeshCoordinatorActor {
    type Message = CoordMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        match msg {
            CoordMsg::ReserveSpilloverToken { reply } => {
                self.handle_reserve_spillover_token(reply, ctx);
            }
            CoordMsg::ReserveJoinWorker { session_id, reply } => {
                self.handle_reserve_join_worker(session_id, reply);
            }
            CoordMsg::TakeReservation { token, reply } => {
                self.handle_take_reservation(token, reply, ctx);
            }
            CoordMsg::CancelReservation { token } => {
                self.handle_cancel_reservation(token);
            }
            CoordMsg::ReleaseReservation { worker_id } => {
                self.handle_release_reservation(worker_id);
            }
            CoordMsg::HandoffStream {
                reservation,
                args,
                reply,
            } => self.handle_handoff_stream(reservation, args, reply),
            CoordMsg::HandoffVhostUser {
                reservation,
                peer,
                fd,
                reply,
            } => self.handle_handoff_vhost_user(reservation, &peer, fd, reply),
            CoordMsg::BeginCutFromPrimary {
                file,
                new_size,
                reply,
            } => self.handle_begin_cut_from_primary(file, new_size, reply),
            CoordMsg::PrimaryCutReady { cut_id, result } => {
                self.handle_primary_cut_ready(cut_id, result);
            }
            CoordMsg::EndPrimaryCut { cut_id } => self.end_cut(cut_id, WorkerId::LOCAL),
            CoordMsg::BroadcastGiveWay { origin, file, kind } => {
                self.broadcast_give_way(origin, file, kind);
            }
            CoordMsg::NotifyNamespacesChanged => self.trigger_doc_sync(),
            CoordMsg::NotifyNamespaceDeleted { name } => {
                self.handle_notify_namespace_deleted(&name);
            }
            CoordMsg::BroadcastPrivilegedUpdated {
                namespace,
                version,
                map,
            } => self.handle_broadcast_privileged(namespace, version, &map),
            CoordMsg::AggregateSessions { local, reply } => {
                self.handle_aggregate_sessions(local, reply);
            }
            CoordMsg::AggregateDescriptors { local, reply } => {
                self.handle_aggregate_descriptors(local, reply);
            }
            CoordMsg::SessionAllocatedForWorker {
                worker_id,
                req_id,
                result,
            } => self.handle_session_allocated_for_worker(worker_id, req_id, result),
            CoordMsg::CountedInoAllocated {
                worker_id,
                req_id,
                numbered,
                result,
            } => self.handle_counted_ino_allocated(worker_id, req_id, numbered, result),
            CoordMsg::CountedInoBatchAllocated {
                worker_id,
                req_id,
                entries,
            } => self.handle_counted_ino_batch_allocated(worker_id, req_id, entries),
            CoordMsg::SendToWorker {
                worker_id,
                outgoing,
            } => self.send_batch_to_worker(worker_id, vec![outgoing]),
            CoordMsg::SendBatchToWorker {
                worker_id,
                outgoing,
            } => self.send_batch_to_worker(worker_id, outgoing),
            CoordMsg::KillWorker { worker_id } => self.kill_worker(worker_id),
            CoordMsg::FromWorker {
                worker_id,
                msg,
                fds,
            } => self.handle_from_worker(worker_id, msg, fds, ctx),
            CoordMsg::WorkerExited { worker_id } => self.handle_worker_exited(worker_id),
            CoordMsg::BeginStop => self.handle_begin_stop(),
            CoordMsg::StopAll { reply } => self.handle_stop_all(reply),
        }
        std::future::ready(Control::Continue)
    }
}
