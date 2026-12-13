// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::io::Errno;
use voidport_actor::{ActorContext, try_push_vec, try_vec_with_capacity};
use voidport_control::{NamespaceName, SessionSummary};
use voidport_host::{
    FileKind, HostIdentity, HostLocator, LeaseKind, NodeIdentity, PrivilegedBits, RecordMove,
    StripReason,
};
use voidport_state::{DescriptorCounts, Refused};

use super::coordinator::{CoordMsg, WorkerReservation};
use super::coordinator_actor::MeshCoordinatorActor;
use super::protocol::{
    FromWorker, HostLocatorWire, MetadataErrorWire, NodeIdentityWire, NumberedWire,
    StripReasonWire, ToWorker, WorkerId, encode_outgoing, encode_privileged_map, errno_to_i32,
};
use super::should_spill_local;
use crate::data::ino::{InoHandle, Numbered};
use crate::data::{ResultTraceExt as _, del_map, del_set, put_map, put_set};

struct MetadataSetArgs {
    wid: WorkerId,
    req_id: u64,
    namespace: NamespaceName,
    identity: NodeIdentityWire,
    locators: Vec<HostLocatorWire>,
    bits: u32,
}

struct MetadataStripArgs {
    wid: WorkerId,
    req_id: u64,
    namespace: NamespaceName,
    identity: NodeIdentityWire,
    locators: Vec<HostLocatorWire>,
    reason: StripReasonWire,
    guest_mode: u32,
}

impl MeshCoordinatorActor {
    pub(super) fn trigger_doc_sync(&mut self) {
        if self.workers.is_empty() {
            return;
        }
        let version = self.next_doc_version();
        let document = self.state.latest_snapshot().document.clone();
        self.broadcast_critical_update(
            &ToWorker::NamespacesChanged { version, document },
            "NamespacesChanged",
        );
    }

    pub(super) fn handle_from_worker(
        &mut self,
        wid: WorkerId,
        msg: FromWorker,
        _fds: Vec<OwnedFd>,
        ctx: &mut ActorContext<CoordMsg>,
    ) {
        match msg {
            FromWorker::Ready { soft_nofile } => self.handle_worker_ready(wid, soft_nofile, ctx),
            FromWorker::AllocateSession { req_id } => self.spawn_allocate_session(wid, req_id, ctx),
            FromWorker::VerifyJoin { req_id, token } => {
                let result = self
                    .signer
                    .verify(&token)
                    .map_err(|r: Refused| errno_to_i32(r.errno()));
                self.fire_to_worker(wid, &ToWorker::JoinVerified { req_id, result }, None);
            }
            FromWorker::SessionAttached { session_id } => {
                self.handle_session_attached(wid, session_id);
            }
            FromWorker::SessionEnded { session_id } => self.handle_session_ended(wid, session_id),
            FromWorker::VhostConversationEnded => {
                if let Some(entry) = self.workers.get_mut(&wid) {
                    entry.vhost_conversations = entry.vhost_conversations.saturating_sub(1);
                }
                self.maybe_retire_idle(wid);
            }
            FromWorker::FdPressure {
                resident,
                unnamed,
                budget,
                open_fds,
                soft_nofile,
                hit_emfile,
            } => self.handle_fd_pressure(
                wid,
                DescriptorCounts {
                    resident,
                    unnamed,
                    budget,
                },
                open_fds,
                soft_nofile,
                hit_emfile,
            ),
            FromWorker::ResolveDeviceSlot { req_id, device } => {
                self.spawn_device_slot(wid, req_id, device, ctx);
            }
            FromWorker::AllocateCountedIno { req_id, numbered } => {
                self.spawn_counted_ino(wid, req_id, numbered, ctx);
            }
            FromWorker::AllocateCountedInoBatch { req_id, numbered } => {
                self.spawn_counted_ino_batch(wid, req_id, numbered, ctx);
            }
            FromWorker::ReleaseCountedIno { numbered } => {
                self.handle_release_counted_ino(wid, numbered);
            }
            FromWorker::MetadataSubscribe { .. }
            | FromWorker::MetadataSet { .. }
            | FromWorker::MetadataStrip { .. }
            | FromWorker::MetadataRelocate { .. } => self.handle_worker_metadata(wid, msg, ctx),
            FromWorker::MeshCutReady { cut_id, result } => {
                self.handle_peer_cut_ready(wid, cut_id, result);
            }
            FromWorker::MeshCutBegin {
                req_id,
                device,
                inode,
                new_size,
            } => self.handle_begin_cut_from_worker(
                wid,
                req_id,
                HostIdentity {
                    device,
                    inode,
                    kind: FileKind::Regular,
                },
                new_size,
                ctx,
            ),
            FromWorker::MeshCutEnd { cut_id } => self.end_cut(cut_id, wid),
            FromWorker::MeshGiveWay {
                device,
                inode,
                write,
            } => self.handle_worker_give_way(wid, device, inode, write),
            FromWorker::SessionsReply { req_id, sessions } => {
                self.handle_sessions_reply(wid, req_id, sessions);
            }
            FromWorker::DescriptorsReply {
                req_id,
                resident,
                unnamed,
                budget,
            } => self.handle_descriptors_reply(wid, req_id, resident, unnamed, budget),
        }
    }

    fn handle_worker_metadata(
        &self,
        wid: WorkerId,
        msg: FromWorker,
        ctx: &mut ActorContext<CoordMsg>,
    ) {
        match msg {
            FromWorker::MetadataSubscribe { req_id, namespace } => {
                self.spawn_metadata_subscribe(wid, req_id, namespace, ctx);
            }
            FromWorker::MetadataSet {
                req_id,
                namespace,
                identity,
                locators,
                bits,
            } => self.spawn_metadata_set(
                MetadataSetArgs {
                    wid,
                    req_id,
                    namespace,
                    identity,
                    locators,
                    bits,
                },
                ctx,
            ),
            FromWorker::MetadataStrip {
                req_id,
                namespace,
                identity,
                locators,
                reason,
                guest_mode,
            } => self.spawn_metadata_strip(
                MetadataStripArgs {
                    wid,
                    req_id,
                    namespace,
                    identity,
                    locators,
                    reason,
                    guest_mode,
                },
                ctx,
            ),
            FromWorker::MetadataRelocate { namespace, moves } => {
                self.handle_metadata_relocate(namespace, moves);
            }
            _ => {}
        }
    }

    fn handle_fd_pressure(
        &mut self,
        wid: WorkerId,
        counts: DescriptorCounts,
        open_fds: usize,
        soft_nofile: u64,
        hit_emfile: bool,
    ) {
        if let Some(entry) = self.workers.get_mut(&wid) {
            entry.soft_nofile = soft_nofile;
            entry.pressured = should_spill_local(counts, open_fds, soft_nofile, hit_emfile);
        }
    }

    fn handle_worker_ready(
        &mut self,
        wid: WorkerId,
        soft_nofile: u64,
        ctx: &ActorContext<CoordMsg>,
    ) {
        if let Some(entry) = self.workers.get_mut(&wid) {
            entry.ready = true;
            entry.soft_nofile = soft_nofile;
            let weak = ctx.weak_self();
            for waiter in entry.ready_waiters.drain(..) {
                entry.reserved_handoffs += 1;
                waiter.send(Ok(Some(WorkerReservation::new(wid, weak.clone()))));
            }
        }
        self.maybe_retire_idle(wid);
    }

    fn spawn_allocate_session(&self, wid: WorkerId, req_id: u64, ctx: &mut ActorContext<CoordMsg>) {
        let sessions = self.sessions.clone();
        let signer = Arc::clone(&self.signer);
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            let result = async {
                let id = sessions.allocate_id().await?;
                let token = signer.mint(id)?;
                Ok((id, token))
            }
            .await;
            if let Some(coord) = weak.upgrade() {
                coord
                    .send(CoordMsg::SessionAllocatedForWorker {
                        worker_id: wid,
                        req_id,
                        result,
                    })
                    .or_trace("coord stopped before SessionAllocatedForWorker");
            }
        });
    }

    fn handle_session_attached(&mut self, wid: WorkerId, session_id: u64) {
        if let Some(entry) = self.workers.get_mut(&wid) {
            put_set(&mut entry.sessions, session_id);
        }
        put_map(&mut self.session_owners, session_id, wid);
        self.publish_session_owners();
    }

    fn handle_session_ended(&mut self, wid: WorkerId, session_id: u64) {
        if let Some(entry) = self.workers.get_mut(&wid) {
            del_set(&mut entry.sessions, &session_id);
        }
        if self.session_owners.get(&session_id) == Some(&wid) {
            del_map(&mut self.session_owners, &session_id);
            self.publish_session_owners();
        }
        self.maybe_retire_idle(wid);
    }

    fn spawn_device_slot(
        &self,
        wid: WorkerId,
        req_id: u64,
        device: u64,
        ctx: &mut ActorContext<CoordMsg>,
    ) {
        let ino = self.ino.clone();
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            let result = ino.device_slot(device).await.map_err(errno_to_i32);
            if let Ok(outgoing) = encode_outgoing(&ToWorker::DeviceSlot { req_id, result }, None)
                && let Some(coord) = weak.upgrade()
            {
                coord
                    .send(CoordMsg::SendToWorker {
                        worker_id: wid,
                        outgoing,
                    })
                    .or_trace("coord stopped before DeviceSlot");
            }
        });
    }

    fn spawn_counted_ino(
        &self,
        wid: WorkerId,
        req_id: u64,
        numbered: NumberedWire,
        ctx: &mut ActorContext<CoordMsg>,
    ) {
        let ino = self.ino.clone();
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            let (num_opt, result) = match Numbered::try_from(numbered) {
                Ok(num) => {
                    let res = ino.hold_counted_remote(num.clone()).await;
                    (Some(num), res)
                }
                Err(err) => (None, Err(err)),
            };
            if let Some(coord) = weak.upgrade() {
                coord
                    .send(CoordMsg::CountedInoAllocated {
                        worker_id: wid,
                        req_id,
                        numbered: num_opt,
                        result,
                    })
                    .or_trace("coord stopped before CountedInoAllocated");
            } else if result.is_ok()
                && let Some(num) = num_opt
            {
                ino.release_counted_remote(vec![num]);
            }
        });
    }

    fn spawn_counted_ino_batch(
        &self,
        wid: WorkerId,
        req_id: u64,
        numbered: Vec<NumberedWire>,
        ctx: &mut ActorContext<CoordMsg>,
    ) {
        let ino = self.ino.clone();
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            let entries = resolve_counted_ino_batch_remote(&ino, numbered).await;
            if let Some(coord) = weak.upgrade() {
                coord
                    .send(CoordMsg::CountedInoBatchAllocated {
                        worker_id: wid,
                        req_id,
                        entries,
                    })
                    .or_trace("coord stopped before CountedInoBatchAllocated");
            } else if let Ok(entries) = entries {
                let to_release: Vec<Numbered> = entries
                    .into_iter()
                    .filter_map(|(num, res)| res.ok().and(num))
                    .collect();
                ino.release_counted_remote(to_release);
            }
        });
    }

    fn handle_release_counted_ino(&mut self, wid: WorkerId, numbered: NumberedWire) {
        let Ok(num) = Numbered::try_from(numbered) else {
            tracing::warn!(
                worker = wid.0,
                "ignoring malformed ReleaseCountedIno from worker"
            );
            return;
        };
        let released = if let Some(entry) = self.workers.get_mut(&wid)
            && let Some(count) = entry.counted_inos.get_mut(&num)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                del_map(&mut entry.counted_inos, &num);
            }
            true
        } else {
            false
        };
        if released {
            self.ino.release_counted_remote(vec![num]);
        }
    }

    fn handle_metadata_relocate(
        &self,
        namespace: NamespaceName,
        moves: Vec<super::protocol::RecordMoveWire>,
    ) {
        let converted: Result<Vec<RecordMove>, _> =
            moves.into_iter().map(RecordMove::try_from).collect();
        match converted {
            Ok(moves) => self.metadata.relocate(namespace, moves),
            Err(error) => {
                tracing::warn!(%error, "ignoring malformed MetadataRelocate from worker");
            }
        }
    }

    fn handle_worker_give_way(&self, wid: WorkerId, device: u64, inode: u64, write: bool) {
        let file = HostIdentity {
            device,
            inode,
            kind: FileKind::Regular,
        };
        let kind = if write {
            LeaseKind::Write
        } else {
            LeaseKind::Read
        };
        self.coherence.give_way_external(file, kind);
        let wire = ToWorker::MeshGiveWay {
            device,
            inode,
            write,
        };
        for peer in self.live_worker_ids(Some(wid)) {
            self.fire_to_worker(peer, &wire, None);
        }
    }

    fn handle_sessions_reply(&mut self, wid: WorkerId, req_id: u64, sessions: Vec<SessionSummary>) {
        let done = if let Some(query) = self.session_queries.get_mut(&req_id) {
            query.collected.extend(sessions);
            del_set(&mut query.remaining, &wid);
            query.remaining.is_empty()
        } else {
            false
        };
        if done && let Some(mut query) = self.session_queries.remove(&req_id) {
            query.collected.sort_by_key(|s| s.id);
            query.reply.send(query.collected);
        }
    }

    fn handle_descriptors_reply(
        &mut self,
        wid: WorkerId,
        req_id: u64,
        resident: usize,
        unnamed: usize,
        budget: usize,
    ) {
        let done = if let Some(query) = self.descriptor_queries.get_mut(&req_id) {
            query.total.resident = query.total.resident.saturating_add(resident);
            query.total.unnamed = query.total.unnamed.saturating_add(unnamed);
            query.total.budget = query.total.budget.saturating_add(budget);
            del_set(&mut query.remaining, &wid);
            query.remaining.is_empty()
        } else {
            false
        };
        if done && let Some(query) = self.descriptor_queries.remove(&req_id) {
            query.reply.send(query.total);
        }
    }

    fn spawn_metadata_subscribe(
        &self,
        wid: WorkerId,
        req_id: u64,
        namespace: NamespaceName,
        ctx: &mut ActorContext<CoordMsg>,
    ) {
        let metadata = self.metadata.clone();
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            let result = match metadata.subscribe_namespace_versioned(namespace).await {
                Ok((version, map)) => Ok((version, encode_privileged_map(&map))),
                Err(err) => Err(MetadataErrorWire::from(err)),
            };
            match encode_outgoing(&ToWorker::MetadataSubscribed { req_id, result }, None) {
                Ok(outgoing) => {
                    if let Some(coord) = weak.upgrade() {
                        coord
                            .send(CoordMsg::SendToWorker {
                                worker_id: wid,
                                outgoing,
                            })
                            .or_trace("coord stopped before MetadataSubscribed");
                    }
                }
                Err(error) => {
                    tracing::error!(
                        worker = wid.0,
                        %error,
                        "failed to encode MetadataSubscribed; terminating worker"
                    );
                    if let Some(coord) = weak.upgrade() {
                        coord
                            .send(CoordMsg::KillWorker { worker_id: wid })
                            .or_trace("coord stopped before KillWorker");
                    }
                }
            }
        });
    }

    fn spawn_metadata_set(&self, args: MetadataSetArgs, ctx: &mut ActorContext<CoordMsg>) {
        let metadata = self.metadata.clone();
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            let result = match args
                .locators
                .into_iter()
                .map(HostLocator::try_from)
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(locs) => metadata
                    .set_privileged(
                        args.namespace.clone(),
                        NodeIdentity::from(args.identity),
                        locs,
                        PrivilegedBits::of(args.bits),
                    )
                    .await
                    .map_err(MetadataErrorWire::from),
                Err(err) => Err(MetadataErrorWire::from(err)),
            };
            deliver_metadata_bool_reply(
                args.wid,
                args.req_id,
                args.namespace,
                result,
                &metadata,
                &weak,
            )
            .await;
        });
    }

    fn spawn_metadata_strip(&self, args: MetadataStripArgs, ctx: &mut ActorContext<CoordMsg>) {
        let metadata = self.metadata.clone();
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            let result = match args
                .locators
                .into_iter()
                .map(HostLocator::try_from)
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(locs) => metadata
                    .strip_privileged(
                        args.namespace.clone(),
                        NodeIdentity::from(args.identity),
                        locs,
                        StripReason::from(args.reason),
                        args.guest_mode,
                    )
                    .await
                    .map_err(MetadataErrorWire::from),
                Err(err) => Err(MetadataErrorWire::from(err)),
            };
            deliver_metadata_bool_reply(
                args.wid,
                args.req_id,
                args.namespace,
                result,
                &metadata,
                &weak,
            )
            .await;
        });
    }
}

async fn deliver_metadata_bool_reply(
    worker_id: WorkerId,
    req_id: u64,
    namespace: NamespaceName,
    result: Result<bool, MetadataErrorWire>,
    metadata: &crate::data::metadata::MetadataHandle,
    weak: &voidport_actor::WeakActorHandle<CoordMsg>,
) {
    let mut batch = Vec::with_capacity(2);
    if matches!(result, Ok(true)) {
        let encoded = match metadata
            .subscribe_namespace_versioned(namespace.clone())
            .await
        {
            Ok((version, map)) => encode_outgoing(
                &ToWorker::PrivilegedUpdated {
                    namespace,
                    version,
                    map: encode_privileged_map(&map),
                },
                None,
            )
            .map_err(|err| err.to_string()),
            Err(err) => Err(err.to_string()),
        };
        match encoded {
            Ok(update) => batch.push(update),
            Err(error) => {
                tracing::error!(
                    worker = worker_id.0,
                    %error,
                    "failed to build PrivilegedUpdated for mutating worker; terminating stale worker"
                );
                if let Some(coord) = weak.upgrade() {
                    coord
                        .send(CoordMsg::KillWorker { worker_id })
                        .or_trace("coord stopped before KillWorker");
                }
                return;
            }
        }
    }
    match encode_outgoing(&ToWorker::MetadataBool { req_id, result }, None) {
        Ok(reply) => batch.push(reply),
        Err(error) => {
            tracing::error!(
                worker = worker_id.0,
                %error,
                "failed to encode MetadataBool reply; terminating worker"
            );
            if let Some(coord) = weak.upgrade() {
                coord
                    .send(CoordMsg::KillWorker { worker_id })
                    .or_trace("coord stopped before KillWorker");
            }
            return;
        }
    }
    if let Some(coord) = weak.upgrade() {
        coord
            .send(CoordMsg::SendBatchToWorker {
                worker_id,
                outgoing: batch,
            })
            .or_trace("coord stopped before MetadataBool batch");
    }
}

async fn resolve_counted_ino_batch_remote(
    ino: &InoHandle,
    numbered: Vec<NumberedWire>,
) -> Result<Vec<super::coordinator::CountedInoBatchEntry>, Errno> {
    let mut parsed = try_vec_with_capacity(numbered.len()).map_err(|_| Errno::NOMEM)?;
    let mut entries = try_vec_with_capacity(numbered.len()).map_err(|_| Errno::NOMEM)?;
    let mut valid = Vec::new();
    for wire in numbered {
        match Numbered::try_from(wire) {
            Ok(num) => {
                try_push_vec(&mut valid, num.clone()).map_err(|_| Errno::NOMEM)?;
                parsed.push(Ok(num));
            }
            Err(err) => parsed.push(Err(err)),
        }
    }
    let batch_results = if valid.is_empty() {
        Ok(Vec::new())
    } else {
        ino.hold_counted_remote_batch(valid).await
    };
    let mut results_iter = match batch_results {
        Ok(res) => Ok(res.into_iter()),
        Err(err) => Err(err),
    };
    for item in parsed {
        match item {
            Ok(num) => {
                let res = match &mut results_iter {
                    Ok(iter) => iter.next().unwrap_or(Err(Errno::IO)),
                    Err(err) => Err(*err),
                };
                entries.push((Some(num), res));
            }
            Err(err) => entries.push((None, Err(err))),
        }
    }
    Ok(entries)
}
