// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::{mpsc, oneshot, watch};
use voidport_actor::{
    Actor, ActorContext, Control, PressureLevel, Reply, try_reserve_map, try_vec_with_capacity,
};
use voidport_coherence::CoherenceHandle;
use voidport_control::SessionSummary;
use voidport_locks::{LockHandle, SessionId};
use voidport_proto::ops::handshake::{Mutability, RemovedNames};
use voidport_rules::NamespacePath;
use voidport_state::{ControlChanges, Namespace, ShareSubscription};
use voidport_transport::subscribe::{NotificationQueue, namespace_removed_frame};

use super::conn::{ConnectionSlot, NoticeAck, NoticePump, convert_share_set};
use super::msg::{
    AttachedConnection, BatchInternItem, ForgetTicket, RevisitCandidate, SessionInit, SessionMsg,
};
use super::read_view::{SessionReadView, SessionReadWriter};
use super::{CancelTarget, OpenHandle};
use crate::data::descriptor_budget::{DescriptorBudget, PinId};
use crate::data::ids::IdSpace;
use crate::data::node::{NamespaceReconcile, NodeSnapshot, NodeTable};
use crate::data::{ResultTraceExt as _, put_map, shrink_map_if_sparse, shrink_set_if_sparse};
use crate::reclaim::ReleaseSignal;

#[derive(Clone, Copy, Debug)]
enum ImmutableCloseReason {
    NamespaceRemoved,
    PreviouslyRemoved,
    NoLongerImmutable,
    SubtreeOrPolicyChanged,
}

impl ImmutableCloseReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::NamespaceRemoved => "namespace removed",
            Self::PreviouslyRemoved => "namespace was previously removed",
            Self::NoLongerImmutable => "subpath is no longer immutable",
            Self::SubtreeOrPolicyChanged => "namespace policy or rules affecting subpath changed",
        }
    }
}

fn immutable_subtree_unchanged(
    previous: &Namespace,
    next: &Namespace,
    subpath: &NamespacePath,
) -> bool {
    previous.name() == next.name()
        && previous.permission() == next.permission()
        && previous.direct_io() == next.direct_io()
        && previous.auth() == next.auth()
        && previous.privileged_bits() == next.privileged_bits()
        && previous.ownership() == next.ownership()
        && previous.xattr() == next.xattr()
        && previous.metadata_backend() == next.metadata_backend()
        && previous.rules().subtree_unchanged(next.rules(), subpath)
}

pub(super) struct SessionActor {
    summary: SessionSummary,
    subpath: NamespacePath,
    current_ns: Option<Arc<Namespace>>,
    ns_tx: watch::Sender<Arc<Namespace>>,
    tombstoned_tx: watch::Sender<bool>,
    pub(super) removed_names: RemovedNames,
    mutability: Mutability,
    pub(super) nodes: NodeTable,
    pub(super) read_writer: SessionReadWriter,
    handle_ids: IdSpace,
    pub(super) next_conn: u64,
    open_conns: usize,
    pub(super) connections: HashMap<u64, ConnectionSlot>,
    pub(super) subscriber_conn: Option<u64>,
    subscribe_ready: bool,
    share_stop: Option<oneshot::Sender<()>>,
    ended: bool,
    pub(super) in_flight_cancels: HashMap<(u64, u64), CancelTarget>,
    pub(super) pending_cancels: HashSet<(u64, u64)>,
    budget: DescriptorBudget,
    releases: ReleaseSignal,
    changes: ControlChanges,
    pub(super) notices: NoticePump,
    ack_rx: Option<mpsc::UnboundedReceiver<NoticeAck>>,
}

impl SessionActor {
    pub(super) fn new(
        init: SessionInit,
        ns_tx: watch::Sender<Arc<Namespace>>,
        tombstoned_tx: watch::Sender<bool>,
        notices: NoticePump,
        ack_rx: mpsc::UnboundedReceiver<NoticeAck>,
    ) -> Result<(Self, SessionReadView), Errno> {
        let mut nodes = NodeTable::new(init.ids);
        let root_snap = init.root.snapshot();
        let root_indexed = init.root.indexed && !init.root.unnamed;
        nodes.insert_root(init.root).map_err(|_| Errno::NOMEM)?;
        let (mut read_writer, read_view) = SessionReadWriter::new();
        read_writer.insert_root(root_snap, root_indexed)?;
        let summary = SessionSummary {
            id: init.id,
            namespace: init.name,
            subpath: init.subpath.to_string(),
            transport: init.peer.transport().as_str().to_owned(),
            peer: init.peer.address().to_owned(),
            connections: 0,
            nodes: nodes.len(),
            handles: read_writer.handle_count(),
            subscribed: false,
        };
        Ok((
            Self {
                summary,
                subpath: init.subpath,
                current_ns: Some(init.namespace),
                ns_tx,
                tombstoned_tx,
                removed_names: init.removed_names,
                mutability: init.mutability,
                nodes,
                read_writer,
                handle_ids: init.ids,
                next_conn: 0,
                open_conns: 0,
                connections: HashMap::new(),
                subscriber_conn: None,
                subscribe_ready: false,
                share_stop: None,
                ended: false,
                in_flight_cancels: HashMap::new(),
                pending_cancels: HashSet::new(),
                budget: init.budget,
                releases: init.releases,
                changes: init.changes,
                notices,
                ack_rx: Some(ack_rx),
            },
            read_view,
        ))
    }

    fn notify_if_viewed_changed(&mut self) {
        let SessionSummary {
            id: _,
            namespace: _,
            subpath: _,
            transport: _,
            peer: _,
            connections,
            nodes,
            handles,
            subscribed,
        } = &mut self.summary;
        let next_connections = self.open_conns;
        let next_nodes = self.nodes.len();
        let next_handles = self.read_writer.handle_count();
        let next_subscribed = self.subscriber_conn.is_some();
        let changed = *connections != next_connections
            || *nodes != next_nodes
            || *handles != next_handles
            || *subscribed != next_subscribed;
        if changed {
            *connections = next_connections;
            *nodes = next_nodes;
            *handles = next_handles;
            *subscribed = next_subscribed;
            self.changes.changed();
        }
    }

    pub(super) fn active_queue(&self) -> Option<NotificationQueue> {
        if !self.subscribe_ready {
            return None;
        }
        self.subscriber_conn
            .and_then(|cid| self.connections.get(&cid))
            .filter(|slot| slot.open)
            .map(|slot| slot.queue.clone())
    }

    pub(super) fn attach_slot(&mut self) -> Result<AttachedConnection, Errno> {
        if self.ended {
            return Err(Errno::NOENT);
        }
        if try_reserve_map(&mut self.connections, 1).is_err() {
            return Err(Errno::NOMEM);
        }
        self.next_conn = self.next_conn.wrapping_add(1).max(1);
        let cid = self.next_conn;
        let (queue, queue_runner) = NotificationQueue::spawn();
        let (close_tx, close_rx) = watch::channel(false);
        let (ended_tx, _) = watch::channel(false);
        let provider = self.notices.provider();
        put_map(
            &mut self.connections,
            cid,
            ConnectionSlot {
                open: true,
                closing: false,
                queue: queue.clone(),
                queue_runner: Some(queue_runner),
                close_tx,
                ended_tx,
                last_read: None,
                completed_watermark: None,
                in_flight_settled: HashSet::new(),
                kept_replies: HashMap::new(),
                not_started: HashSet::new(),
            },
        );
        self.open_conns += 1;
        self.notify_if_viewed_changed();
        Ok(AttachedConnection {
            connection_id: cid,
            queue,
            provider,
            close: close_rx,
        })
    }

    fn stop_share_task(&mut self, clean_unsubscribe: bool) {
        self.subscribe_ready = false;
        if clean_unsubscribe {
            self.notices.acknowledge_all_sent();
        }
        self.notices.reset_route();
        drop(self.share_stop.take());
        if let Some(cid) = self.subscriber_conn.take()
            && let Some(slot) = self.connections.get(&cid)
        {
            slot.queue.unsubscribe_now();
        }
        self.notify_if_viewed_changed();
    }

    fn intern_item(
        &mut self,
        item: BatchInternItem,
        mut on_drop_pin: impl FnMut(PinId),
    ) -> Result<NodeSnapshot, Errno> {
        let host_path = item.host_path;
        let read_writer = &self.read_writer;
        let (interned, prepared) = match self.nodes.intern_with(
            item.key,
            item.path,
            item.ino,
            item.backing,
            item.given,
            |snap, replaced_id| read_writer.prepare_intern(snap, replaced_id),
        ) {
            Ok(res) => res,
            Err(err) => {
                if let Some(pin) = err.dropped_pin {
                    on_drop_pin(pin);
                }
                return Err(Errno::NOMEM);
            }
        };
        if let Some(pin) = interned.dropped_pin {
            on_drop_pin(pin);
        }
        if let Some(prepared) = prepared {
            self.read_writer.apply_prepared(prepared);
        }
        if interned.existed
            && let (Some(existing_pin), Some(hp)) = (interned.snapshot.pin, host_path)
        {
            self.budget.add_host_path(existing_pin, hp);
        }
        Ok(interned.snapshot)
    }

    fn intern_batch(&mut self, items: Vec<BatchInternItem>) -> Result<Vec<NodeSnapshot>, Errno> {
        let Ok(mut snaps) = try_vec_with_capacity(items.len()) else {
            self.budget
                .drop_pins(items.into_iter().filter_map(|i| i.backing.pin()).collect());
            return Err(Errno::NOMEM);
        };
        let mut to_drop = Vec::new();
        let mut iter = items.into_iter();
        for item in iter.by_ref() {
            match self.intern_item(item, |p| to_drop.push(p)) {
                Ok(snap) => snaps.push(snap),
                Err(err) => {
                    to_drop.extend(iter.filter_map(|rest| rest.backing.pin()));
                    let mut shrank = false;
                    for snap in snaps {
                        let (s, dropped) = self.nodes.forget(snap.id, 1);
                        shrank |= s;
                        to_drop.extend(dropped);
                        if self.nodes.get(snap.id).is_none()
                            && self.read_writer.remove_node(snap.id).is_err()
                        {
                            tracing::warn!(node_id = snap.id, "OOM rolling back session read view");
                        }
                    }
                    self.read_writer.publish();
                    self.budget.drop_pins(to_drop);
                    if shrank {
                        self.releases.notify();
                    }
                    self.notify_if_viewed_changed();
                    return Err(err);
                }
            }
        }
        self.read_writer.publish();
        self.budget.drop_pins(to_drop);
        self.notify_if_viewed_changed();
        Ok(snaps)
    }

    fn revisit_batch(&mut self, candidates: Vec<RevisitCandidate>) -> Vec<Option<NodeSnapshot>> {
        candidates
            .into_iter()
            .map(|cand| {
                let hit = self
                    .nodes
                    .revisit(&cand.key, Some(cand.expected), cand.given);
                if let Some(snap) = &hit
                    && let Some(pin) = snap.pin
                {
                    self.budget.add_host_path(pin, cand.host_path);
                }
                hit
            })
            .collect()
    }

    fn handle_detach(
        &mut self,
        connection_id: u64,
        reply: Reply<bool>,
        ctx: &mut ActorContext<SessionMsg>,
    ) {
        let mut runner_to_stop = None;
        if let Some(slot) = self.connections.get_mut(&connection_id) {
            if slot.open {
                slot.open = false;
                self.open_conns = self.open_conns.saturating_sub(1);
            }
            slot.ended_tx.send_modify(|ended| *ended = true);
            runner_to_stop = slot.queue_runner.take();
            if slot.last_read.is_none() {
                drop(self.connections.remove(&connection_id));
                shrink_map_if_sparse(&mut self.connections);
            }
        }
        self.clear_connection_cancels(connection_id);
        if self.subscriber_conn == Some(connection_id) || self.open_conns == 0 {
            self.stop_share_task(false);
        }
        if let Some(runner) = runner_to_stop {
            ctx.spawn(async move {
                runner
                    .stop()
                    .await
                    .or_trace("notification queue runner stopped with error");
            });
        }
        let session_ended = self.open_conns == 0;
        if session_ended {
            self.ended = true;
        }
        self.notify_if_viewed_changed();
        reply.send(session_ended);
    }

    fn handle_subscribe(
        &mut self,
        connection_id: u64,
        mut subscription: ShareSubscription,
        on_queued: oneshot::Receiver<()>,
        reply: Reply<Result<(), Errno>>,
        ctx: &mut ActorContext<SessionMsg>,
    ) {
        if self.current_ns.is_none() {
            return reply.send(Err(Errno::NOENT));
        }
        self.stop_share_task(false);
        let Some(queue) = self
            .connections
            .get(&connection_id)
            .filter(|s| s.open)
            .map(|s| s.queue.clone())
        else {
            return reply.send(Err(Errno::BADF));
        };
        self.subscriber_conn = Some(connection_id);
        self.subscribe_ready = false;
        self.notify_if_viewed_changed();
        let initial = convert_share_set(&subscription.current());
        let self_weak = ctx.weak_self();
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        self.share_stop = Some(stop_tx);
        ctx.spawn(async move {
            let queued = tokio::select! {
                biased;
                _ = &mut stop_rx => return,
                res = on_queued => res,
            };
            if queued.is_err() {
                return;
            }
            queue.open(Arc::new(initial));
            if let Some(actor) = self_weak.upgrade() {
                actor
                    .send(SessionMsg::SubscribeReady(connection_id))
                    .or_trace("session actor stopped before SubscribeReady");
            }
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    changed = subscription.changed() => match changed {
                        Some(next) => queue.publish(Arc::new(convert_share_set(&next))),
                        None => break,
                    },
                }
            }
        });
        reply.send(Ok(()));
    }

    fn handle_namespace_update(&mut self, next: &Arc<Namespace>) -> NamespaceReconcile {
        if self.current_ns.as_deref() == Some(next.as_ref()) {
            return NamespaceReconcile::default();
        }
        let old = self.current_ns.replace(Arc::clone(next));
        let mut reconciled = match &old {
            Some(previous) => {
                let res = self.nodes.reconcile_namespace(previous, next);
                self.read_writer.sync_from_node_table(&self.nodes);
                res
            }
            None => NamespaceReconcile::default(),
        };
        drop(self.ns_tx.send_replace(Arc::clone(next)));
        if self.mutability == Mutability::Immutable {
            let reason = match old.as_deref() {
                None => Some(ImmutableCloseReason::PreviouslyRemoved),
                Some(_) if !next.rules().is_immutable_at(&self.subpath) => {
                    Some(ImmutableCloseReason::NoLongerImmutable)
                }
                Some(previous) if !immutable_subtree_unchanged(previous, next, &self.subpath) => {
                    Some(ImmutableCloseReason::SubtreeOrPolicyChanged)
                }
                Some(_) => None,
            };
            if let Some(reason) = reason {
                self.close_all_immutable(reason);
                reconciled.recall_synthesized.clear();
            }
        }
        reconciled
    }

    fn handle_namespace_removed(&mut self) {
        self.current_ns = None;
        self.tombstoned_tx.send_modify(|v| *v = true);
        if self.mutability == Mutability::Immutable {
            self.close_all_immutable(ImmutableCloseReason::NamespaceRemoved);
        }
        if let Some(cid) = self.subscriber_conn.take() {
            self.subscribe_ready = false;
            drop(self.share_stop.take());
            if let Some(slot) = self.connections.get(&cid) {
                slot.queue.finish(namespace_removed_frame().ok());
            }
        }
        self.notify_if_viewed_changed();
    }

    fn close_all_immutable(&mut self, reason: ImmutableCloseReason) {
        tracing::warn!(
            session_id = self.summary.id,
            namespace = %self.summary.namespace,
            subpath = %self.summary.subpath,
            reason = reason.as_str(),
            "closing immutable session connections"
        );
        self.ended = true;
        for slot in self.connections.values() {
            if slot.open {
                slot.close_tx.send_modify(|c| *c = true);
            }
        }
    }

    fn handle_teardown(
        &mut self,
        coherence: Option<CoherenceHandle>,
        locks: Option<LockHandle>,
        reply: Reply<()>,
        ctx: &mut ActorContext<SessionMsg>,
    ) {
        self.ended = true;
        self.stop_share_task(true);
        self.read_writer.release_and_clear_all();
        let pins = self.nodes.drain_pins();
        self.budget.drop_pins(pins);
        let mut runners = Vec::new();
        for (_, mut slot) in self.connections.drain() {
            slot.ended_tx.send_modify(|ended| *ended = true);
            if let Some(r) = slot.queue_runner.take() {
                runners.push(r);
            }
        }
        self.connections.shrink_to_fit();
        self.in_flight_cancels.clear();
        self.in_flight_cancels.shrink_to_fit();
        self.pending_cancels.clear();
        self.pending_cancels.shrink_to_fit();
        let (sid, budget, releases) = (self.summary.id, self.budget.clone(), self.releases.clone());
        ctx.spawn(async move {
            if let Some(locks) = locks {
                locks
                    .disconnect_session(SessionId(sid))
                    .await
                    .or_trace("locks actor stopped before disconnect_session");
            }
            if let Some(coherence) = coherence {
                coherence
                    .session_disconnected(voidport_coherence::SessionId(sid))
                    .await
                    .or_trace("coherence actor stopped before session_disconnected");
            }
            budget.flush_drops().await;
            releases.notify();
            for r in runners {
                r.stop()
                    .await
                    .or_trace("notification runner stopped with error");
            }
            reply.send(());
        });
    }

    fn ensure_ack_forwarder(&mut self, ctx: &mut ActorContext<SessionMsg>) {
        let Some(mut rx) = self.ack_rx.take() else {
            return;
        };
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            while let Some(ack) = rx.recv().await {
                let Some(actor) = weak.upgrade() else {
                    break;
                };
                if actor.send(SessionMsg::NoticeAck(ack)).is_err() {
                    break;
                }
            }
        });
    }
    fn insert_handle(&mut self, handle: OpenHandle) -> Result<u64, Errno> {
        let id = self.handle_ids.take();
        self.read_writer.insert_handle(id, handle)?;
        self.notify_if_viewed_changed();
        Ok(id)
    }

    fn remove_handle(&mut self, id: u64) -> Option<OpenHandle> {
        let removed = self.read_writer.remove_handle(id);
        if let Some(h) = &removed {
            h.release_handle().release();
            self.notify_if_viewed_changed();
        }
        removed
    }

    fn on_forget(&mut self, id: u64, nlookup: u64, ticket: ForgetTicket, reply: Option<Reply<()>>) {
        let (shrank, dropped_pin) = self.nodes.forget(id, nlookup);
        if let Some(pin) = dropped_pin {
            self.budget.drop_pin(pin);
        }
        if shrank {
            self.releases.notify();
        }
        if self.nodes.get(id).is_none() {
            if self.read_writer.remove_node(id).is_err() {
                tracing::warn!(node_id = id, "OOM removing forgotten node from read view");
            }
            self.read_writer.publish();
            self.notices.forget_parent(id);
            self.notify_if_viewed_changed();
        }
        drop(ticket);
        if let Some(reply) = reply {
            reply.send(());
        }
    }

    fn on_subscribe_ready(&mut self, connection_id: u64) {
        if self.subscriber_conn == Some(connection_id) {
            self.subscribe_ready = true;
            let q = self.active_queue();
            self.notices.pump_recalls(q.as_ref());
            self.notices.pump_names(q.as_ref());
        }
    }

    fn summary(&mut self) -> SessionSummary {
        self.notify_if_viewed_changed();
        self.summary.clone()
    }

    fn on_rebind(&mut self, moves: &[crate::data::node::NodeMove], reply: oneshot::Sender<()>) {
        self.budget.update_paths(self.nodes.rebind(moves));
        if moves.iter().any(|mv| mv.entry.kind.is_directory()) {
            self.read_writer.sync_from_node_table(&self.nodes);
        } else {
            for mv in moves {
                let ids = self.nodes.ids_for_host(mv.entry);
                self.read_writer.sync_nodes_from_table(ids, &self.nodes);
            }
        }
        if reply.send(()).is_err() {
            tracing::trace!("rebind waiter dropped");
        }
    }

    fn set_dir_list_fd(
        &mut self,
        id: u64,
        list_fd: Arc<std::os::fd::OwnedFd>,
    ) -> Result<(), Errno> {
        self.read_writer.set_dir_list_fd(id, list_fd)
    }

    fn handle_session_msg(&mut self, msg: SessionMsg, ctx: &mut ActorContext<SessionMsg>) {
        match msg {
            SessionMsg::AttachConnection(r) => r.send(self.attach_slot()),
            SessionMsg::DetachConnection(cid, r) => self.handle_detach(cid, r, ctx),
            SessionMsg::Revisit(k, exp, g, r) => r.send(self.nodes.revisit(&k, exp, g)),
            SessionMsg::RevisitBatch(c, r) => r.send(self.revisit_batch(c)),
            SessionMsg::Intern(item, r) => {
                let budget = self.budget.clone();
                let res = self.intern_item(item, |p| budget.drop_pin(p));
                self.read_writer.publish();
                self.notify_if_viewed_changed();
                r.send(res);
            }
            SessionMsg::InternBatch(items, r) => r.send(self.intern_batch(items)),
            SessionMsg::Forget(id, n, ticket, r) => self.on_forget(id, n, ticket, r),
            SessionMsg::InsertHandle(h, r) => r.send(self.insert_handle(h)),
            SessionMsg::RemoveHandle(id, r) => r.send(self.remove_handle(id)),
            SessionMsg::SetDirListFd(id, fd, r) => r.send(self.set_dir_list_fd(id, fd)),
            SessionMsg::Subscribe(cid, sub, q, r) => self.handle_subscribe(cid, sub, q, r, ctx),
            SessionMsg::SubscribeReady(cid) => self.on_subscribe_ready(cid),
            SessionMsg::Unsubscribe(r) => {
                self.stop_share_task(true);
                r.send(());
            }
            SessionMsg::RegisterCancel(c, req, t) => self.on_register_cancel(c, req, t),
            SessionMsg::UnregisterCancel(c, req) => self.on_unregister_cancel(c, req),
            SessionMsg::CancelRequest(c, req) => self.on_cancel_request(c, req),
            SessionMsg::CancelConnection(c) => self.on_cancel_connection(c),
            SessionMsg::CancelAllWaits => self.on_cancel_all_waits(),
            SessionMsg::PushRecall(notice) => self.on_push_recall(notice),
            SessionMsg::PushRemovedName(p, nm, id, s) => self.on_push_removed_name(p, &nm, id, s),
            SessionMsg::PushUnnamed(id, ep, en) => self.on_push_unnamed(id, ep, en.as_ref()),
            SessionMsg::RenameGivenName(id, op, on, ng) => {
                self.on_rename_given_name(id, op, &on, &ng);
            }
            SessionMsg::NoticeAck(ack) => {
                let q = self.active_queue();
                self.notices.on_ack(ack, q.as_ref());
            }
            SessionMsg::Outcome(outcome) => self.handle_outcome(outcome, ctx),
            SessionMsg::Rebind(moves, r) => self.on_rebind(&moves, r),
            SessionMsg::NamespaceUpdated(ns, r) => drop(r.send(self.handle_namespace_update(&ns))),
            SessionMsg::NamespaceRemoved => self.handle_namespace_removed(),
            SessionMsg::Summary(r) => r.send(self.summary()),
            SessionMsg::Teardown(coh, locks, r) => self.handle_teardown(coh, locks, r, ctx),
        }
    }
}

impl Actor for SessionActor {
    type Message = SessionMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        self.ensure_ack_forwarder(ctx);
        self.handle_session_msg(msg, ctx);
        std::future::ready(Control::Continue)
    }

    fn on_reclaim(
        &mut self,
        _level: PressureLevel,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = bool> + Send {
        let before = self.in_flight_cancels.len();
        self.in_flight_cancels
            .retain(|_, target| !target.is_closed());
        let freed = self.in_flight_cancels.len() < before;
        shrink_map_if_sparse(&mut self.in_flight_cancels);
        shrink_set_if_sparse(&mut self.pending_cancels);
        shrink_map_if_sparse(&mut self.connections);
        std::future::ready(freed)
    }

    fn on_stop(
        &mut self,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = ()> + Send {
        self.read_writer.clear_all();
        let pins = self.nodes.drain_pins();
        if !pins.is_empty() {
            self.budget.drop_pins(pins);
            self.releases.notify();
        }
        std::future::ready(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::path::Path;

    use voidport_actor::{IoPool, ManualPressure, MemoryCoordinator};
    use voidport_host::HostAttr;
    use voidport_rules::{EffectiveMode, NamespacePath, Resolution};
    use voidport_state::{Environment, StateDocument, build_namespace};
    use voidport_transport::{Peer, Transport};

    use super::super::{DirHandleData, FileHandleData, SessionHandle};
    use super::*;
    use crate::data::descriptor_budget::{PinSpec, Placement};
    use crate::data::ino::InoHold;
    use crate::data::node::{GivenName, NodeBacking, NodeEntry, NodeKey, NodeMove, ROOT_NODE_ID};

    fn build_ns(dir: &Path, sub_mode: &str) -> Result<Arc<Namespace>, Box<dyn std::error::Error>> {
        let toml = format!(
            "[[namespaces]]\nname = \"plain\"\n\n[[namespaces.rules]]\npath = \"/tree\"\ntarget = {:?}\nmode = \"rw\"\n\n[[namespaces.rules]]\npath = \"/tree/sub\"\nmode = {:?}\n",
            dir.to_string_lossy(),
            sub_mode
        );
        let doc = StateDocument::from_toml(&toml)?;
        let spec = doc
            .namespaces
            .first()
            .ok_or("missing namespace in test document")?;
        Ok(Arc::new(build_namespace(
            spec,
            &Environment::for_state_file(&dir.join("state.toml")),
        )?))
    }

    fn synth_root(subpath: &NamespacePath) -> NodeEntry {
        NodeEntry {
            id: ROOT_NODE_ID,
            ino: 1,
            nlookup: 1,
            path: subpath.clone(),
            backing: NodeBacking::Synthesized {
                _ino_hold: InoHold::Host(1),
            },
            given_names: None,
            indexed: true,
            unnamed: false,
        }
    }

    struct TestSessionEnv {
        namespace: Arc<Namespace>,
        ids: IdSpace,
        budget: DescriptorBudget,
        releases: ReleaseSignal,
        memory: voidport_actor::MemoryHandle,
    }

    fn spawn_test_session(
        id: u64,
        mutability: Mutability,
        subpath: &NamespacePath,
        env: &TestSessionEnv,
    ) -> Result<
        (
            SessionHandle,
            voidport_actor::ActorRunner,
            AttachedConnection,
        ),
        Errno,
    > {
        SessionHandle::spawn_with_connection(
            SessionInit {
                id,
                token: format!("tok-{id}"),
                peer: Peer::new(Transport::Unix, format!("p{id}")),
                name: env.namespace.name().clone(),
                subpath: subpath.clone(),
                namespace: Arc::clone(&env.namespace),
                removed_names: RemovedNames::Ignored,
                mutability,
                root: synth_root(subpath),
                ids: env.ids,
                budget: env.budget.clone(),
                releases: env.releases.clone(),
                changes: ControlChanges::default(),
            },
            &env.memory,
        )
    }

    async fn intern_test_file(
        session: &SessionHandle,
        budget: &DescriptorBudget,
        ns: &Namespace,
        inner_path: NamespacePath,
        file_path: &Path,
    ) -> Result<(NodeSnapshot, voidport_host::NodeIdentity), Box<dyn std::error::Error>> {
        let Resolution::HostBacked { backing, mode } = ns.rules().resolve_path(&inner_path) else {
            return Err("expected host-backed resolution".into());
        };
        assert_eq!(mode, EffectiveMode::Immutable);
        let fd: OwnedFd = File::open(file_path)?.into();
        let identity = HostAttr::of(fd.as_fd())?.node_identity();
        let pin = budget
            .install(PinSpec {
                fd,
                placement: Placement {
                    path: inner_path.clone(),
                    backing: backing.clone(),
                },
                host_path: backing,
                identity,
                immutable_fingerprint: None,
            })
            .await?;
        let snap = session
            .intern(BatchInternItem {
                key: NodeKey::of(&inner_path, identity.host_identity(), mode),
                path: inner_path,
                ino: 42,
                backing: NodeBacking::Host {
                    pin,
                    identity,
                    mode,
                    _ino_hold: InoHold::Host(42),
                },
                host_path: None,
                given: None,
            })
            .await?;
        Ok((snap, identity))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn namespace_update_preserves_unchanged_immutable_session_and_closes_on_change()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("session-ns-update");
        let sub_dir = dir.path().join("sub");
        std::fs::create_dir(&sub_dir)?;
        let inner_file = sub_dir.join("inner.txt");
        drop(File::create(&inner_file)?);

        let initial_ns = build_ns(dir.path(), "immutable")?;
        let identical_ns = build_ns(dir.path(), "immutable")?;
        let changed_ns = build_ns(dir.path(), "ro")?;

        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let (budget, budget_runner) = DescriptorBudget::spawn(
            None,
            io_pool.clone(),
            &memory,
            releases.clone(),
            Arc::new(tokio::sync::Notify::new()),
        );
        let subpath = NamespacePath::parse("/tree/sub")?;

        let env = TestSessionEnv {
            namespace: Arc::clone(&initial_ns),
            ids: IdSpace::seeded()?,
            budget: budget.clone(),
            releases,
            memory,
        };
        let (immut_handle, immut_runner, immut_conn) =
            spawn_test_session(1, Mutability::Immutable, &subpath, &env)?;
        let (mut_handle, mut_runner, mut_conn) =
            spawn_test_session(2, Mutability::Mutable, &subpath, &env)?;

        let (interned, identity) = intern_test_file(
            &mut_handle,
            &budget,
            &initial_ns,
            NamespacePath::parse("/tree/sub/inner.txt")?,
            &inner_file,
        )
        .await?;
        assert_eq!(interned.mode, Some(EffectiveMode::Immutable));

        let noop_rec = immut_handle.enqueue_namespace_updated(identical_ns).await?;
        assert_eq!(noop_rec.retire_delegations, Vec::new());
        assert_eq!(noop_rec.retire_immutable, Vec::new());
        assert!(!*immut_conn.close.borrow());
        let extra = immut_handle.attach_connection().await?;
        assert!(!immut_handle.detach_connection(extra.connection_id).await);

        let immut_rec = immut_handle
            .enqueue_namespace_updated(Arc::clone(&changed_ns))
            .await?;
        assert_eq!(immut_rec.retire_delegations, Vec::new());
        assert!(*immut_conn.close.borrow());
        assert_eq!(
            immut_handle.attach_connection().await.err(),
            Some(Errno::NOENT)
        );

        let mut_rec = mut_handle.enqueue_namespace_updated(changed_ns).await?;
        assert!(!*mut_conn.close.borrow());
        assert_eq!(mut_rec.retire_immutable, vec![identity.host_identity()]);
        assert_eq!(mut_rec.retire_delegations, vec![identity.host_identity()]);
        let updated_node = mut_handle.node(interned.id).await?;
        assert_eq!(updated_node.mode, Some(EffectiveMode::Ro));

        immut_handle.teardown(None, None).await;
        mut_handle.teardown(None, None).await;
        immut_runner.stop().await?;
        mut_runner.stop().await?;
        budget_runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, rel_rx));
        Ok(())
    }

    fn build_ns_toml(dir: &Path, toml: &str) -> Result<Arc<Namespace>, Box<dyn std::error::Error>> {
        let doc = StateDocument::from_toml(toml)?;
        let spec = doc
            .namespaces
            .first()
            .ok_or("missing namespace in test document")?;
        Ok(Arc::new(build_namespace(
            spec,
            &Environment::for_state_file(&dir.join("state.toml")),
        )?))
    }

    struct ImmutableUpdateNamespaces {
        initial: Arc<Namespace>,
        unrelated: Arc<Namespace>,
        closing: Vec<Arc<Namespace>>,
    }

    fn build_immutable_update_namespaces(
        root: &Path,
        tree_dir: &Path,
        alt_tree_dir: &Path,
        other_dir: &Path,
    ) -> Result<ImmutableUpdateNamespaces, Box<dyn std::error::Error>> {
        let tree_str = tree_dir.to_string_lossy();
        let alt_tree_str = alt_tree_dir.to_string_lossy();
        let other_str = other_dir.to_string_lossy();
        let rules_toml = format!(
            "[[namespaces.rules]]\npath = \"/tree\"\ntarget = {tree_str:?}\nmode = \"rw\"\n\n\
             [[namespaces.rules]]\npath = \"/tree/sub\"\nmode = \"immutable\"\n"
        );
        let base_toml = format!("[[namespaces]]\nname = \"plain\"\n\n{rules_toml}");
        let unrelated_toml = format!(
            "{base_toml}\n\
             [[namespaces.rules]]\npath = \"/other\"\ntarget = {other_str:?}\nmode = \"rw\"\n\n\
             [[namespaces.rules]]\npath = \"/tree/sibling\"\nmode = \"rw\"\n"
        );
        let closing_tomls = [
            format!(
                "{unrelated_toml}\n\
                 [[namespaces.rules]]\npath = \"/tree/sub/secret\"\nmode = \"hidden\"\n"
            ),
            format!(
                "{unrelated_toml}\n\
                 [[namespaces.rules]]\npath = \"/tree/sub\"\nmatch = \"*.tmp\"\nmode = \"hidden\"\n"
            ),
            format!(
                "{unrelated_toml}\n\
                 [[namespaces.xattr]]\nmatch = \"user.secret\"\nread = \"deny\"\n"
            ),
            format!("[[namespaces]]\nname = \"plain\"\ndirect_io = \"always\"\n\n{rules_toml}"),
            format!("[[namespaces]]\nname = \"plain\"\nprivileged_bits = false\n\n{rules_toml}"),
            format!(
                "[[namespaces]]\nname = \"plain\"\n\n\
                 [namespaces.ownership]\nmode = \"static\"\nuid = 1000\ngid = 1000\n\n\
                 {rules_toml}"
            ),
            format!(
                "[[namespaces]]\nname = \"plain\"\n\n\
                 [namespaces.metadata]\nbackend = \"none\"\n\n\
                 {rules_toml}"
            ),
            format!(
                "[[namespaces]]\nname = \"plain\"\n\n\
                 [[namespaces.rules]]\npath = \"/tree\"\ntarget = {alt_tree_str:?}\nmode = \"rw\"\n\n\
                 [[namespaces.rules]]\npath = \"/tree/sub\"\nmode = \"immutable\"\n"
            ),
            format!("[[namespaces]]\nname = \"renamed\"\n\n{rules_toml}"),
        ];
        let closing = closing_tomls
            .iter()
            .map(|toml| build_ns_toml(root, toml))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ImmutableUpdateNamespaces {
            initial: build_ns_toml(root, &base_toml)?,
            unrelated: build_ns_toml(root, &unrelated_toml)?,
            closing,
        })
    }

    async fn assert_immutable_preserved_then_closed(
        session_id: u64,
        subpath: &NamespacePath,
        inner_file: &Path,
        env: &TestSessionEnv,
        unrelated: &Arc<Namespace>,
        closing: Arc<Namespace>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (handle, runner, conn) =
            spawn_test_session(session_id, Mutability::Immutable, subpath, env)?;
        let (interned, _) = intern_test_file(
            &handle,
            &env.budget,
            &env.namespace,
            NamespacePath::parse("/tree/sub/inner.txt")?,
            inner_file,
        )
        .await?;
        assert_eq!(interned.mode, Some(EffectiveMode::Immutable));

        let rec = handle
            .enqueue_namespace_updated(Arc::clone(unrelated))
            .await?;
        assert_eq!(rec.retire_immutable, Vec::new());
        assert_eq!(rec.retire_delegations, Vec::new());
        assert_eq!(rec.recall_synthesized, Vec::new());
        assert!(!*conn.close.borrow());
        let extra = handle.attach_connection().await?;
        assert!(!handle.detach_connection(extra.connection_id).await);

        let closed_rec = handle.enqueue_namespace_updated(closing).await?;
        assert_eq!(closed_rec.recall_synthesized, Vec::new());
        assert!(*conn.close.borrow());
        assert_eq!(handle.attach_connection().await.err(), Some(Errno::NOENT));

        handle.teardown(None, None).await;
        runner.stop().await?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unrelated_rule_update_preserves_immutable_session_while_subtree_or_policy_change_closes_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("session-immut-subtree");
        let tree_dir = dir.path().join("tree");
        let sub_dir = tree_dir.join("sub");
        let alt_tree_dir = dir.path().join("alt-tree");
        let alt_sub_dir = alt_tree_dir.join("sub");
        let other_dir = dir.path().join("other");
        std::fs::create_dir_all(&sub_dir)?;
        std::fs::create_dir_all(&alt_sub_dir)?;
        std::fs::create_dir_all(&other_dir)?;
        let inner_file = sub_dir.join("inner.txt");
        drop(File::create(&inner_file)?);
        let namespaces =
            build_immutable_update_namespaces(dir.path(), &tree_dir, &alt_tree_dir, &other_dir)?;

        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let (budget, budget_runner) = DescriptorBudget::spawn(
            None,
            io_pool.clone(),
            &memory,
            releases.clone(),
            Arc::new(tokio::sync::Notify::new()),
        );
        let subpath = NamespacePath::parse("/tree/sub")?;
        let env = TestSessionEnv {
            namespace: Arc::clone(&namespaces.initial),
            ids: IdSpace::seeded()?,
            budget,
            releases,
            memory,
        };

        for (index, closing_ns) in namespaces.closing.into_iter().enumerate() {
            assert_immutable_preserved_then_closed(
                10 + u64::try_from(index)?,
                &subpath,
                &inner_file,
                &env,
                &namespaces.unrelated,
                closing_ns,
            )
            .await?;
        }

        budget_runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, rel_rx));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inherited_ancestor_rule_change_closes_immutable_session()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("session-immut-ancestor");
        let tree_dir = dir.path().join("tree");
        let sub_dir = tree_dir.join("sub");
        let alt_tree_dir = dir.path().join("alt-tree");
        let alt_sub_dir = alt_tree_dir.join("sub");
        let other_dir = dir.path().join("other");
        std::fs::create_dir_all(&sub_dir)?;
        std::fs::create_dir_all(&alt_sub_dir)?;
        std::fs::create_dir_all(&other_dir)?;
        let inner_file = sub_dir.join("inner.txt");
        drop(File::create(&inner_file)?);

        let tree_str = tree_dir.to_string_lossy();
        let alt_tree_str = alt_tree_dir.to_string_lossy();
        let other_str = other_dir.to_string_lossy();
        let initial = build_ns_toml(
            dir.path(),
            &format!(
                "[[namespaces]]\nname = \"plain\"\n\n\
                 [[namespaces.rules]]\npath = \"/tree\"\ntarget = {tree_str:?}\nmode = \"immutable\"\n"
            ),
        )?;
        let unrelated = build_ns_toml(
            dir.path(),
            &format!(
                "[[namespaces]]\nname = \"plain\"\n\n\
                 [[namespaces.rules]]\npath = \"/tree\"\ntarget = {tree_str:?}\nmode = \"immutable\"\n\n\
                 [[namespaces.rules]]\npath = \"/other\"\ntarget = {other_str:?}\nmode = \"rw\"\n"
            ),
        )?;
        let mode_changed = build_ns_toml(
            dir.path(),
            &format!(
                "[[namespaces]]\nname = \"plain\"\n\n\
                 [[namespaces.rules]]\npath = \"/tree\"\ntarget = {tree_str:?}\nmode = \"ro\"\n"
            ),
        )?;
        let target_changed = build_ns_toml(
            dir.path(),
            &format!(
                "[[namespaces]]\nname = \"plain\"\n\n\
                 [[namespaces.rules]]\npath = \"/tree\"\ntarget = {alt_tree_str:?}\nmode = \"immutable\"\n"
            ),
        )?;

        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let (budget, budget_runner) = DescriptorBudget::spawn(
            None,
            io_pool.clone(),
            &memory,
            releases.clone(),
            Arc::new(tokio::sync::Notify::new()),
        );
        let subpath = NamespacePath::parse("/tree/sub")?;
        let env = TestSessionEnv {
            namespace: initial,
            ids: IdSpace::seeded()?,
            budget,
            releases,
            memory,
        };

        for (session_id, closing_ns) in [(30, mode_changed), (31, target_changed)] {
            assert_immutable_preserved_then_closed(
                session_id,
                &subpath,
                &inner_file,
                &env,
                &unrelated,
                closing_ns,
            )
            .await?;
        }

        budget_runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, rel_rx));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn late_cancels_for_completed_requests_do_not_leak_pending_cancels()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("session-pending-cancels");
        let ns = build_ns(dir.path(), "rw")?;
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let (budget, budget_runner) = DescriptorBudget::spawn(
            None,
            io_pool.clone(),
            &memory,
            releases.clone(),
            Arc::new(tokio::sync::Notify::new()),
        );
        let subpath = NamespacePath::parse("/tree")?;
        let (ns_tx, _ns_rx) = watch::channel(Arc::clone(&ns));
        let (tomb_tx, _tomb_rx) = watch::channel(false);
        let (notices, ack_rx) = NoticePump::new();
        let (mut actor, read_view) = SessionActor::new(
            SessionInit {
                id: 99,
                token: "tok-cancel".to_owned(),
                peer: Peer::new(Transport::Unix, "p99".to_owned()),
                name: ns.name().clone(),
                subpath: subpath.clone(),
                namespace: ns,
                removed_names: RemovedNames::Ignored,
                mutability: Mutability::Mutable,
                root: synth_root(&subpath),
                ids: IdSpace::seeded()?,
                budget,
                releases,
                changes: ControlChanges::default(),
            },
            ns_tx,
            tomb_tx,
            notices,
            ack_rx,
        )?;
        assert!(read_view.node(ROOT_NODE_ID).is_some());
        let attached = actor.attach_slot()?;
        let cid = attached.connection_id;
        let reply: Arc<[u8]> = Arc::from([]);

        for req_id in 1..=100 {
            actor.on_record_read(cid, req_id, true);
            let (target, _rx, _flag) = CancelTarget::new(None);
            actor.on_register_cancel(cid, req_id, target);
            actor.on_unregister_cancel(cid, req_id);
            actor.on_keep_reply(cid, req_id, Arc::clone(&reply), false);
            actor.on_cancel_request(cid, req_id);
        }
        assert!(actor.pending_cancels.is_empty());

        for req_id in 1..=100 {
            actor.on_cancel_request(cid, req_id);
        }
        assert!(actor.pending_cancels.is_empty());

        for req_id in 101..=150 {
            actor.on_record_read(cid, req_id, true);
            actor.on_cancel_request(cid, req_id);
            actor.on_keep_reply(cid, req_id, Arc::clone(&reply), false);
        }
        assert!(actor.pending_cancels.is_empty());

        for req_id in 151..=200 {
            actor.on_record_read(cid, req_id, false);
            let (target, _rx, _flag) = CancelTarget::new(None);
            actor.on_register_cancel(cid, req_id, target);
            actor.on_unregister_cancel(cid, req_id);
            actor.on_cancel_request(cid, req_id);
        }
        assert!(actor.pending_cancels.is_empty());

        actor.on_record_read(cid, 201, false);
        actor.on_cancel_request(cid, 201);
        actor.on_record_read(cid, 202, true);
        actor.on_keep_reply(cid, 202, Arc::clone(&reply), false);
        let (ra_target, ra_rx) = CancelTarget::for_readahead(7);
        actor.on_register_cancel(cid, 201, ra_target);
        assert!(*ra_rx.borrow());
        assert!(actor.pending_cancels.is_empty());

        actor.on_record_read(cid, 203, false);
        actor.on_cancel_request(cid, 203);
        actor.on_record_read(cid, 204, true);
        actor.on_keep_reply(cid, 204, Arc::clone(&reply), false);
        actor.on_record_read(cid, 205, true);
        actor.on_keep_reply(cid, 205, Arc::clone(&reply), false);
        assert!(actor.pending_cancels.is_empty());

        actor.on_cancel_connection(cid);
        actor.on_cancel_request(cid, 999);
        assert!(actor.pending_cancels.is_empty());

        for (_, mut slot) in actor.connections.drain() {
            if let Some(runner) = slot.queue_runner.take() {
                runner.stop().await?;
            }
        }
        budget_runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, rel_rx));
        Ok(())
    }

    async fn intern_rw_file(
        session: &SessionHandle,
        budget: &DescriptorBudget,
        ns: &Namespace,
        inner_path: &NamespacePath,
        file_path: &Path,
        ino: u64,
    ) -> Result<
        (
            NodeSnapshot,
            voidport_host::NodeIdentity,
            voidport_host::Transfer,
            voidport_rules::HostBacking,
        ),
        Box<dyn std::error::Error>,
    > {
        let Resolution::HostBacked { backing, mode } = ns.rules().resolve_path(inner_path) else {
            return Err("expected host-backed resolution".into());
        };
        let fd: OwnedFd = File::open(file_path)?.into();
        let identity = HostAttr::of(fd.as_fd())?.node_identity();
        let transfer = voidport_host::Transfer::of(fd.as_fd(), false)?;
        let pin = budget
            .install(PinSpec {
                fd,
                placement: Placement {
                    path: inner_path.clone(),
                    backing: backing.clone(),
                },
                host_path: backing.clone(),
                identity,
                immutable_fingerprint: None,
            })
            .await?;
        let snap = session
            .intern(BatchInternItem {
                key: NodeKey::of(inner_path, identity.host_identity(), mode),
                path: inner_path.clone(),
                ino,
                backing: NodeBacking::Host {
                    pin,
                    identity,
                    mode,
                    _ino_hold: InoHold::Host(ino),
                },
                host_path: None,
                given: None,
            })
            .await?;
        Ok((snap, identity, transfer, backing))
    }

    async fn open_test_handles(
        session: &SessionHandle,
        alpha_snap: &NodeSnapshot,
        alpha_identity: voidport_host::NodeIdentity,
        alpha_transfer: voidport_host::Transfer,
        sub_dir: &Path,
    ) -> Result<(u64, u64), Box<dyn std::error::Error>> {
        let dir_handle_id = session
            .insert_handle(OpenHandle::Directory(DirHandleData {
                node_id: ROOT_NODE_ID,
                pin: None,
                pin_fd: None,
                host_path: None,
                list_fd: None,
                identity: None,
                ino: 1,
                listed_host: false,
                release: Arc::new(voidport_locks::HandleRelease::new()),
            }))
            .await?;
        let alpha_pin = alpha_snap.pin.ok_or("missing alpha pin")?;
        let file_handle_id = session
            .insert_handle(OpenHandle::File(FileHandleData {
                node_id: alpha_snap.id,
                pin: alpha_pin,
                identity: alpha_identity,
                flags: rustix::fs::OFlags::RDONLY,
                access: voidport_locks::LockAccess::of(rustix::fs::OFlags::RDONLY),
                cached: false,
                epoch: 0,
                transfer: alpha_transfer,
                own_fd: None,
                pin_fd: None,
                release: Arc::new(voidport_locks::HandleRelease::new()),
                lock_token: 0,
            }))
            .await?;
        let (dir_node, dir_data) = session.dir_handle(ROOT_NODE_ID, dir_handle_id).await?;
        assert_eq!(dir_node.id, ROOT_NODE_ID);
        assert!(dir_data.list_fd.is_none());
        let list_fd: OwnedFd = File::open(sub_dir)?.into();
        session
            .set_dir_list_fd(dir_handle_id, Arc::new(list_fd))
            .await?;
        assert_eq!(
            session.file_handle(file_handle_id).await?.node_id,
            alpha_snap.id
        );
        assert_eq!(
            session
                .dir_handle(alpha_snap.id, file_handle_id)
                .await
                .err(),
            Some(Errno::NOTDIR)
        );
        Ok((dir_handle_id, file_handle_id))
    }

    async fn verify_rebind_and_lookup(
        session: &SessionHandle,
        ns: &Namespace,
        alpha_snap: &NodeSnapshot,
        alpha_identity: voidport_host::NodeIdentity,
        alpha_backing: voidport_rules::HostBacking,
        alpha_ns: &NamespacePath,
        beta_ns: &NamespacePath,
    ) -> Result<voidport_rules::Name, Box<dyn std::error::Error>> {
        let alpha_name = voidport_rules::Name::new("alpha.txt")?;
        let beta_name = voidport_rules::Name::new("beta.txt")?;
        let Resolution::HostBacked {
            backing: beta_backing,
            ..
        } = ns.rules().resolve_path(beta_ns)
        else {
            return Err("expected host-backed beta".into());
        };
        assert_eq!(session.node(alpha_snap.id).await?.path, *alpha_ns);
        let (parent, found) = session
            .lookup_nodes(ROOT_NODE_ID, alpha_name.clone())
            .await?;
        assert_eq!(
            (parent.id, found.map(|n| n.id)),
            (ROOT_NODE_ID, Some(alpha_snap.id))
        );
        session.rename_given_name(
            alpha_identity.host_identity(),
            alpha_identity.host_identity(),
            alpha_name.clone(),
            GivenName {
                parent_id: ROOT_NODE_ID,
                parent_host: alpha_identity.host_identity(),
                name: beta_name.clone(),
            },
        );
        session
            .enqueue_rebind(vec![NodeMove {
                entry: alpha_identity.host_identity(),
                old_host: Some(alpha_backing.clone()),
                new_host: beta_backing.clone(),
                old_place: Some(Placement {
                    path: alpha_ns.clone(),
                    backing: alpha_backing,
                }),
                new_place: Some(Placement {
                    path: beta_ns.clone(),
                    backing: beta_backing,
                }),
            }])
            .ok_or("expected rebind receiver")?
            .await?;
        assert_eq!(session.node(alpha_snap.id).await?.path, *beta_ns);
        assert!(
            session
                .lookup_nodes(ROOT_NODE_ID, alpha_name)
                .await?
                .1
                .is_none()
        );
        assert_eq!(
            session
                .lookup_nodes(ROOT_NODE_ID, beta_name.clone())
                .await?
                .1
                .map(|n| n.id),
            Some(alpha_snap.id)
        );
        Ok(beta_name)
    }

    fn spawn_concurrent_readers(
        session: &SessionHandle,
        alpha_id: u64,
        beta_name: &voidport_rules::Name,
        file_handle_id: u64,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        (0..4)
            .map(|_| {
                let (s, bn) = (session.clone(), beta_name.clone());
                tokio::spawn(async move {
                    for _ in 0..200 {
                        assert!(matches!(s.node(alpha_id).await, Ok(_) | Err(Errno::STALE)));
                        assert!(matches!(
                            s.lookup_nodes(ROOT_NODE_ID, bn.clone()).await,
                            Ok(_) | Err(Errno::STALE)
                        ));
                        assert!(matches!(
                            s.handle(file_handle_id).await,
                            Ok(_) | Err(Errno::BADF)
                        ));
                    }
                })
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn read_view_tracks_concurrent_mutations_and_teardown()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("session-read-view");
        let sub_dir = dir.path().join("sub");
        std::fs::create_dir(&sub_dir)?;
        let (alpha_path, beta_path) = (sub_dir.join("alpha.txt"), sub_dir.join("beta.txt"));
        drop(File::create(&alpha_path)?);
        drop(File::create(&beta_path)?);

        let ns = build_ns(dir.path(), "rw")?;
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let (budget, budget_runner) = DescriptorBudget::spawn(
            None,
            io_pool.clone(),
            &memory,
            releases.clone(),
            Arc::new(tokio::sync::Notify::new()),
        );
        let subpath = NamespacePath::parse("/tree/sub")?;
        let env = TestSessionEnv {
            namespace: Arc::clone(&ns),
            ids: IdSpace::seeded()?,
            budget: budget.clone(),
            releases,
            memory,
        };
        let (session, runner, conn) = spawn_test_session(7, Mutability::Mutable, &subpath, &env)?;
        assert_eq!(conn.connection_id, 1);
        assert_eq!(session.node(ROOT_NODE_ID).await?.path, subpath);

        let alpha_ns = NamespacePath::parse("/tree/sub/alpha.txt")?;
        let beta_ns = NamespacePath::parse("/tree/sub/beta.txt")?;
        let (alpha_snap, alpha_identity, alpha_transfer, alpha_backing) =
            intern_rw_file(&session, &budget, &ns, &alpha_ns, &alpha_path, 101).await?;
        let beta_name = verify_rebind_and_lookup(
            &session,
            &ns,
            &alpha_snap,
            alpha_identity,
            alpha_backing,
            &alpha_ns,
            &beta_ns,
        )
        .await?;

        let (dir_handle_id, file_handle_id) = open_test_handles(
            &session,
            &alpha_snap,
            alpha_identity,
            alpha_transfer,
            &sub_dir,
        )
        .await?;
        let readers = spawn_concurrent_readers(&session, alpha_snap.id, &beta_name, file_handle_id);

        let (second, _, _, _) =
            intern_rw_file(&session, &budget, &ns, &alpha_ns, &beta_path, 102).await?;
        assert_eq!(session.node(second.id).await?.id, second.id);
        assert!(session.remove_handle(file_handle_id).await.is_some());
        assert_eq!(
            session.handle(file_handle_id).await.err(),
            Some(Errno::BADF)
        );

        session.push_unnamed(alpha_identity.host_identity(), None, None);
        session.forget(alpha_snap.id, 1).await;
        assert_eq!(session.summary().await.ok_or("missing summary")?.handles, 1);
        assert_eq!(session.node(alpha_snap.id).await.err(), Some(Errno::STALE));
        assert!(
            session
                .lookup_nodes(ROOT_NODE_ID, beta_name)
                .await?
                .1
                .is_none()
        );
        for task in readers {
            task.await?;
        }
        assert!(
            session
                .dir_handle(ROOT_NODE_ID, dir_handle_id)
                .await?
                .1
                .list_fd
                .is_some()
        );

        session.teardown(None, None).await;
        assert_eq!(session.node(ROOT_NODE_ID).await.err(), Some(Errno::STALE));
        assert_eq!(session.node(second.id).await.err(), Some(Errno::STALE));
        assert_eq!(session.handle(dir_handle_id).await.err(), Some(Errno::BADF));

        runner.stop().await?;
        budget_runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, rel_rx));
        Ok(())
    }
}
