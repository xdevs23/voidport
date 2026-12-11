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
use voidport_control::{NamespaceName, SessionSummary};
use voidport_locks::{LockHandle, SessionId};
use voidport_proto::ops::handshake::{Mutability, RemovedNames};
use voidport_rules::NamespacePath;
use voidport_state::{Namespace, ShareSubscription};
use voidport_transport::Peer;
use voidport_transport::subscribe::{NotificationQueue, namespace_removed_frame};

use super::conn::{ConnectionSlot, NoticeAck, NoticePump, convert_share_set};
use super::msg::{AttachedConnection, BatchInternItem, RevisitCandidate, SessionInit, SessionMsg};
use super::{CancelTarget, OpenHandle};
use crate::data::descriptor_budget::{DescriptorBudget, PinId};
use crate::data::ids::{Generations, IdSpace};
use crate::data::node::{NamespaceReconcile, NodeEntry, NodeSnapshot, NodeTable};
use crate::data::{ResultTraceExt as _, put_map, shrink_map_if_sparse, shrink_set_if_sparse};
use crate::reclaim::ReleaseSignal;

pub(super) struct SessionActor {
    id: u64,
    peer: Peer,
    name: NamespaceName,
    subpath: NamespacePath,
    current_ns: Option<Arc<Namespace>>,
    ns_tx: watch::Sender<Arc<Namespace>>,
    tombstoned_tx: watch::Sender<bool>,
    pub(super) removed_names: RemovedNames,
    mutability: Mutability,
    pub(super) nodes: NodeTable,
    handle_ids: IdSpace,
    handles: HashMap<u64, OpenHandle>,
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
    ) -> Result<Self, Errno> {
        let generations = Generations::seeded();
        let mut nodes = NodeTable::new(generations.space());
        nodes.insert_root(init.root).map_err(|_| Errno::NOMEM)?;
        Ok(Self {
            id: init.id,
            peer: init.peer,
            name: init.name,
            subpath: init.subpath,
            current_ns: Some(init.namespace),
            ns_tx,
            tombstoned_tx,
            removed_names: init.removed_names,
            mutability: init.mutability,
            nodes,
            handle_ids: generations.space(),
            handles: HashMap::new(),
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
            notices,
            ack_rx: Some(ack_rx),
        })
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
    }

    fn intern_one(&mut self, item: BatchInternItem) -> Result<NodeSnapshot, Errno> {
        let host_path = item.host_path;
        let interned =
            match self
                .nodes
                .intern(item.key, item.path, item.ino, item.backing, item.given)
            {
                Ok(res) => res,
                Err(err) => {
                    if let Some(pin) = err.dropped_pin {
                        self.budget.drop_pin(pin);
                    }
                    return Err(Errno::NOMEM);
                }
            };
        if let Some(pin) = interned.dropped_pin {
            self.budget.drop_pin(pin);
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
            let pins: Vec<PinId> = items
                .into_iter()
                .filter_map(|item| item.backing.pin())
                .collect();
            self.budget.drop_pins(pins);
            return Err(Errno::NOMEM);
        };
        let mut to_drop = Vec::new();
        let mut iter = items.into_iter();
        for item in iter.by_ref() {
            let host_path = item.host_path;
            match self
                .nodes
                .intern(item.key, item.path, item.ino, item.backing, item.given)
            {
                Ok(interned) => {
                    if let Some(pin) = interned.dropped_pin {
                        to_drop.push(pin);
                    }
                    if interned.existed
                        && let (Some(existing_pin), Some(hp)) = (interned.snapshot.pin, host_path)
                    {
                        self.budget.add_host_path(existing_pin, hp);
                    }
                    snaps.push(interned.snapshot);
                }
                Err(err) => {
                    if let Some(pin) = err.dropped_pin {
                        to_drop.push(pin);
                    }
                    for rest in iter {
                        if let Some(pin) = rest.backing.pin() {
                            to_drop.push(pin);
                        }
                    }
                    let mut shrank = false;
                    for snap in snaps {
                        let (s, dropped) = self.nodes.forget(snap.id, 1);
                        shrank |= s;
                        if let Some(pin) = dropped {
                            to_drop.push(pin);
                        }
                    }
                    self.budget.drop_pins(to_drop);
                    if shrank {
                        self.releases.notify();
                    }
                    return Err(Errno::NOMEM);
                }
            }
        }
        self.budget.drop_pins(to_drop);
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
                    .send(SessionMsg::SubscribeReady { connection_id })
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
        drop(self.ns_tx.send_replace(Arc::clone(next)));
        if self.mutability == Mutability::Immutable {
            self.close_all_immutable();
        }
        match old {
            Some(previous) => self.nodes.reconcile_namespace(&previous, next),
            None => NamespaceReconcile::default(),
        }
    }

    fn handle_namespace_removed(&mut self) {
        self.current_ns = None;
        self.tombstoned_tx.send_modify(|v| *v = true);
        if self.mutability == Mutability::Immutable {
            self.close_all_immutable();
        }
        if let Some(cid) = self.subscriber_conn.take() {
            self.subscribe_ready = false;
            drop(self.share_stop.take());
            if let Some(slot) = self.connections.get(&cid) {
                slot.queue.finish(namespace_removed_frame().ok());
            }
        }
    }

    fn close_all_immutable(&mut self) {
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
        for (_, handle) in self.handles.drain() {
            handle.release_handle().release();
        }
        self.handles.shrink_to_fit();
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
        let (sid, budget, releases) = (self.id, self.budget.clone(), self.releases.clone());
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
        try_reserve_map(&mut self.handles, 1).map_err(|_| Errno::NOMEM)?;
        let id = self.handle_ids.take();
        put_map(&mut self.handles, id, handle);
        Ok(id)
    }

    fn remove_handle(&mut self, id: u64) -> Option<OpenHandle> {
        let removed = self.handles.remove(&id);
        if let Some(h) = &removed {
            h.release_handle().release();
        }
        shrink_map_if_sparse(&mut self.handles);
        removed
    }

    fn on_forget(&mut self, id: u64, nlookup: u64) {
        let (shrank, dropped_pin) = self.nodes.forget(id, nlookup);
        if let Some(pin) = dropped_pin {
            self.budget.drop_pin(pin);
        }
        if shrank {
            self.releases.notify();
        }
        if self.nodes.get(id).is_none() {
            self.notices.forget_parent(id);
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

    fn summary(&self) -> SessionSummary {
        SessionSummary {
            id: self.id,
            namespace: self.name.clone(),
            subpath: self.subpath.to_string(),
            transport: self.peer.transport().as_str().to_owned(),
            peer: self.peer.address().to_owned(),
            connections: self.open_conns,
            nodes: self.nodes.len(),
            handles: self.handles.len(),
            subscribed: self.subscriber_conn.is_some(),
        }
    }

    fn handle_session_msg(&mut self, msg: SessionMsg, ctx: &mut ActorContext<SessionMsg>) {
        match msg {
            SessionMsg::AttachConnection { reply } => reply.send(self.attach_slot()),
            SessionMsg::DetachConnection {
                connection_id,
                reply,
            } => self.handle_detach(connection_id, reply, ctx),
            SessionMsg::Node { id, reply } => {
                reply.send(self.nodes.get(id).map(NodeEntry::snapshot));
            }
            SessionMsg::Revisit {
                key,
                expected,
                given,
                reply,
            } => reply.send(self.nodes.revisit(&key, expected, given)),
            SessionMsg::RevisitBatch { candidates, reply } => {
                reply.send(self.revisit_batch(candidates));
            }
            SessionMsg::Intern { item, reply } => reply.send(self.intern_one(item)),
            SessionMsg::InternBatch { items, reply } => reply.send(self.intern_batch(items)),
            SessionMsg::Forget { id, nlookup } => self.on_forget(id, nlookup),
            SessionMsg::InsertHandle { handle, reply } => reply.send(self.insert_handle(handle)),
            SessionMsg::GetHandle { id, reply } => reply.send(self.handles.get(&id).cloned()),
            SessionMsg::RemoveHandle { id, reply } => reply.send(self.remove_handle(id)),
            SessionMsg::SetDirListFd { id, list_fd } => {
                if let Some(OpenHandle::Directory(dir)) = self.handles.get_mut(&id) {
                    dir.list_fd = Some(list_fd);
                }
            }
            SessionMsg::Subscribe {
                connection_id,
                subscription,
                on_queued,
                reply,
            } => self.handle_subscribe(connection_id, subscription, on_queued, reply, ctx),
            SessionMsg::SubscribeReady { connection_id } => self.on_subscribe_ready(connection_id),
            SessionMsg::Unsubscribe { reply } => {
                self.stop_share_task(true);
                reply.send(());
            }
            SessionMsg::RegisterCancel {
                connection_id,
                request_id,
                target,
            } => self.on_register_cancel(connection_id, request_id, target),
            SessionMsg::UnregisterCancel {
                connection_id,
                request_id,
            } => self.on_unregister_cancel(connection_id, request_id),
            SessionMsg::CancelRequest {
                connection_id,
                request_id,
            } => self.on_cancel_request(connection_id, request_id),
            SessionMsg::CancelConnection { connection_id } => {
                self.on_cancel_connection(connection_id);
            }
            SessionMsg::CancelAllWaits => self.on_cancel_all_waits(),
            SessionMsg::PushRecall { notice } => self.on_push_recall(notice),
            SessionMsg::PushRemovedName {
                parent_host,
                name,
                identity,
                silent,
            } => self.on_push_removed_name(parent_host, &name, identity, silent),
            SessionMsg::PushUnnamed {
                identity,
                exclude_parent,
                exclude_name,
            } => self.on_push_unnamed(identity, exclude_parent, exclude_name.as_ref()),
            SessionMsg::RenameGivenName {
                identity,
                old_parent,
                old_name,
                new_given,
            } => self.on_rename_given_name(identity, old_parent, &old_name, &new_given),
            SessionMsg::NoticeAck(ack) => {
                let q = self.active_queue();
                self.notices.on_ack(ack, q.as_ref());
            }
            SessionMsg::Outcome(outcome) => self.handle_outcome(outcome, ctx),
            SessionMsg::Rebind { moves, reply } => {
                self.budget.update_paths(self.nodes.rebind(&moves));
                if reply.send(()).is_err() {
                    tracing::trace!("rebind waiter dropped");
                }
            }
            SessionMsg::NamespaceUpdated { namespace, reply } => {
                drop(reply.send(self.handle_namespace_update(&namespace)));
            }
            SessionMsg::NamespaceRemoved => self.handle_namespace_removed(),
            SessionMsg::Summary { reply } => reply.send(self.summary()),
            SessionMsg::Teardown {
                coherence,
                locks,
                reply,
            } => self.handle_teardown(coherence, locks, reply, ctx),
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
    use voidport_rules::{EffectiveMode, Resolution};
    use voidport_state::{Environment, StateDocument, build_namespace};
    use voidport_transport::Transport;

    use super::super::SessionHandle;
    use super::*;
    use crate::data::descriptor_budget::{DescriptorLimit, PinSpec, Placement};
    use crate::data::ino::InoHold;
    use crate::data::node::{NodeBacking, NodeKey, ROOT_NODE_ID};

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
        privileged_rx: watch::Receiver<Arc<crate::data::metadata::PrivilegedMap>>,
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
                privileged_rx: env.privileged_rx.clone(),
                removed_names: RemovedNames::Ignored,
                mutability,
                root: synth_root(subpath),
                budget: env.budget.clone(),
                releases: env.releases.clone(),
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
            DescriptorLimit::reached(32),
            io_pool.clone(),
            &memory,
            releases.clone(),
        );
        let (priv_tx, priv_rx) = watch::channel(Arc::new(HashMap::new()));
        let subpath = NamespacePath::parse("/tree/sub")?;

        let env = TestSessionEnv {
            namespace: Arc::clone(&initial_ns),
            privileged_rx: priv_rx,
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
        drop((pressure, rel_rx, priv_tx));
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
            DescriptorLimit::reached(32),
            io_pool.clone(),
            &memory,
            releases.clone(),
        );
        let (priv_tx, priv_rx) = watch::channel(Arc::new(HashMap::new()));
        let subpath = NamespacePath::parse("/tree")?;
        let (ns_tx, _ns_rx) = watch::channel(Arc::clone(&ns));
        let (tomb_tx, _tomb_rx) = watch::channel(false);
        let (notices, ack_rx) = NoticePump::new();
        let mut actor = SessionActor::new(
            SessionInit {
                id: 99,
                token: "tok-cancel".to_owned(),
                peer: Peer::new(Transport::Unix, "p99".to_owned()),
                name: ns.name().clone(),
                subpath: subpath.clone(),
                namespace: ns,
                privileged_rx: priv_rx,
                removed_names: RemovedNames::Ignored,
                mutability: Mutability::Mutable,
                root: synth_root(&subpath),
                budget,
                releases,
            },
            ns_tx,
            tomb_tx,
            notices,
            ack_rx,
        )?;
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
        drop((pressure, rel_rx, priv_tx));
        Ok(())
    }
}
