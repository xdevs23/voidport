// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::{mpsc, watch};
use voidport_actor::{
    Actor, ActorContext, ActorRunner, Control, MemoryHandle, Reply, try_push_vec, try_reserve_map,
};
use voidport_coherence::{ChannelId, CoherenceHandle};
use voidport_control::SessionSummary;
use voidport_host::HostIdentity;
use voidport_locks::LockHandle;
use voidport_proto::ops::handshake::RemovedNames;
use voidport_rules::Name;
use voidport_state::{NamespaceChange, StateService};

use super::{AttachReply, ConnectionRoute, DisconnectDone, SessionsMsg};
use crate::data::metadata::MetadataHandle;
use crate::data::session::{AttachedConnection, SessionHandle, SessionInit};
use crate::data::{ResultTraceExt as _, put_map, shrink_map_if_sparse};

struct RegisteredSession {
    handle: SessionHandle,
    runner: Option<ActorRunner>,
}

pub(super) struct SessionsActor {
    next_session_id: u64,
    next_global_conn_id: u64,
    sessions: BTreeMap<u64, RegisteredSession>,
    sessions_tx: watch::Sender<Arc<Vec<SessionHandle>>>,
    routes_tx: watch::Sender<HashMap<u64, ConnectionRoute>>,
    memory: MemoryHandle,
    coherence: Option<CoherenceHandle>,
    locks: Option<LockHandle>,
    state: Option<StateService>,
    metadata: Option<MetadataHandle>,
    session_ended_tx: Option<mpsc::UnboundedSender<u64>>,
    in_flight_disconnects: usize,
    disconnect_waiters: Vec<Reply<Option<Vec<SessionSummary>>>>,
}

impl SessionsActor {
    pub(super) fn new(
        sessions_tx: watch::Sender<Arc<Vec<SessionHandle>>>,
        routes_tx: watch::Sender<HashMap<u64, ConnectionRoute>>,
        memory: MemoryHandle,
    ) -> Self {
        Self {
            next_session_id: 0,
            next_global_conn_id: 0,
            sessions: BTreeMap::new(),
            sessions_tx,
            routes_tx,
            memory,
            coherence: None,
            locks: None,
            state: None,
            metadata: None,
            session_ended_tx: None,
            in_flight_disconnects: 0,
            disconnect_waiters: Vec::new(),
        }
    }

    fn routes_is_empty(&self) -> bool {
        self.routes_tx.borrow().is_empty()
    }

    fn publish_sessions(&self) {
        let list: Vec<SessionHandle> = self.sessions.values().map(|s| s.handle.clone()).collect();
        drop(self.sessions_tx.send_replace(Arc::new(list)));
        if let Some(state) = &self.state {
            state.changes().changed();
        }
    }

    fn flush_disconnect_waiters(&mut self, ctx: &mut ActorContext<SessionsMsg>) {
        if !self.routes_is_empty()
            || self.in_flight_disconnects > 0
            || self.disconnect_waiters.is_empty()
        {
            return;
        }
        let waiters = std::mem::take(&mut self.disconnect_waiters);
        let handles: Vec<SessionHandle> =
            self.sessions.values().map(|s| s.handle.clone()).collect();
        ctx.spawn(async move {
            let summaries = collect_summaries(handles).await;
            for waiter in waiters {
                waiter.send(Some(summaries.clone()));
            }
        });
    }

    fn insert_route(
        &mut self,
        handle: &SessionHandle,
        session_conn_id: u64,
        dax_window: Option<ChannelId>,
    ) -> Result<u64, Errno> {
        let global_cid = self.next_global_conn_id.wrapping_add(1).max(1);
        let route = ConnectionRoute {
            session: handle.clone(),
            session_conn_id,
            dax_window,
        };
        if !self.routes_tx.send_if_modified(|routes| {
            if !routes.contains_key(&global_cid) && try_reserve_map(routes, 1).is_err() {
                return false;
            }
            put_map(routes, global_cid, route);
            true
        }) {
            return Err(Errno::NOMEM);
        }
        self.next_global_conn_id = global_cid;
        Ok(global_cid)
    }

    fn handle_register(
        &mut self,
        init: SessionInit,
        dax_window: Option<ChannelId>,
        reply: AttachReply,
        ctx: &mut ActorContext<SessionsMsg>,
    ) {
        let sid = init.id;
        let (handle, runner, attached) =
            match SessionHandle::spawn_with_connection(init, &self.memory) {
                Ok(created) => created,
                Err(err) => return reply.send(Err(err)),
            };
        let global_cid = match self.insert_route(&handle, attached.connection_id, dax_window) {
            Ok(cid) => cid,
            Err(err) => {
                let (coherence, locks) = (self.coherence.clone(), self.locks.clone());
                ctx.spawn(async move {
                    handle.teardown(coherence, locks).await;
                    runner
                        .stop()
                        .await
                        .or_trace("session runner stop after OOM");
                });
                return reply.send(Err(err));
            }
        };
        drop(self.sessions.insert(
            sid,
            RegisteredSession {
                handle: handle.clone(),
                runner: Some(runner),
            },
        ));
        self.publish_sessions();
        reply.send(Ok((handle, global_cid, attached)));
    }

    fn handle_complete_join(
        &mut self,
        session_id: u64,
        handle: SessionHandle,
        dax_window: Option<ChannelId>,
        attached: Result<AttachedConnection, Errno>,
        reply: AttachReply,
        ctx: &mut ActorContext<SessionsMsg>,
    ) {
        let attached = match attached {
            Ok(attached) => attached,
            Err(err) => return reply.send(Err(err)),
        };
        if !self.sessions.contains_key(&session_id) {
            let cid = attached.connection_id;
            ctx.spawn(async move {
                let ended = handle.detach_connection(cid).await;
                tracing::trace!(session = session_id, ended, "detached orphan join slot");
            });
            return reply.send(Err(Errno::NOENT));
        }
        let global_cid = match self.insert_route(&handle, attached.connection_id, dax_window) {
            Ok(cid) => cid,
            Err(err) => {
                let cid = attached.connection_id;
                self.in_flight_disconnects += 1;
                let self_handle = ctx.weak_self();
                ctx.spawn(async move {
                    let session_ended = handle.detach_connection(cid).await;
                    if let Some(self_handle) = self_handle.upgrade() {
                        self_handle
                            .send(SessionsMsg::CompleteDisconnect(DisconnectDone {
                                session_id,
                                session_ended,
                                session: handle,
                                reply: None,
                            }))
                            .or_trace("sessions actor stopped during join OOM rollback");
                    }
                });
                return reply.send(Err(err));
            }
        };
        self.publish_sessions();
        reply.send(Ok((handle, global_cid, attached)));
    }

    fn handle_namespaces_changed(
        &self,
        changes: Vec<NamespaceChange>,
        ctx: &mut ActorContext<SessionsMsg>,
    ) {
        let mut pending = Vec::new();
        for change in changes {
            match change {
                NamespaceChange::Published { name, namespace } => {
                    for entry in self.sessions.values() {
                        if entry.handle.name() == &name {
                            let rx = entry
                                .handle
                                .enqueue_namespace_updated(Arc::clone(&namespace));
                            pending.push((entry.handle.coherence_session(), rx));
                        }
                    }
                }
                NamespaceChange::Removed { name } => {
                    for entry in self.sessions.values() {
                        if entry.handle.name() == &name {
                            entry.handle.namespace_removed();
                        }
                    }
                }
            }
        }
        if let Some(coherence) = self.coherence.clone()
            && !pending.is_empty()
        {
            ctx.spawn(async move {
                for (sid, rx) in pending {
                    let Ok(reconciled) = rx.await else {
                        continue;
                    };
                    for id in reconciled.retire_delegations {
                        coherence
                            .retire_delegation(sid, id)
                            .await
                            .or_trace("coherence stopped during delegation retire");
                    }
                    for id in reconciled.retire_immutable {
                        coherence
                            .retire_immutable_lease(sid, id)
                            .await
                            .or_trace("coherence stopped during immutable lease retire");
                    }
                    for (node_id, covers) in reconciled.recall_synthesized {
                        coherence
                            .recall_node(sid, node_id, covers)
                            .await
                            .or_trace("coherence stopped during synthesized recall");
                    }
                }
            });
        }
    }

    fn handle_join(
        &self,
        session_id: u64,
        dax_window: Option<ChannelId>,
        reply: AttachReply,
        ctx: &mut ActorContext<SessionsMsg>,
    ) {
        let Some(entry) = self.sessions.get(&session_id) else {
            return reply.send(Err(Errno::NOENT));
        };
        let (handle, self_handle) = (entry.handle.clone(), ctx.weak_self());
        ctx.spawn(async move {
            let attached = handle.attach_connection().await;
            if let Some(self_handle) = self_handle.upgrade() {
                self_handle
                    .send(SessionsMsg::CompleteJoin(
                        session_id, handle, dax_window, attached, reply,
                    ))
                    .or_trace("sessions actor stopped during join");
            }
        });
    }

    fn handle_disconnect(
        &mut self,
        global_conn_id: u64,
        reply: Reply<()>,
        ctx: &mut ActorContext<SessionsMsg>,
    ) {
        let mut removed = None;
        if !self.routes_tx.send_if_modified(|routes| {
            removed = routes.remove(&global_conn_id);
            if removed.is_some() {
                shrink_map_if_sparse(routes);
                true
            } else {
                false
            }
        }) {
            return reply.send(());
        }
        let Some(route) = removed else {
            return reply.send(());
        };
        self.in_flight_disconnects += 1;
        let session_id = route.session.id();
        let (session, session_conn_id, self_handle) =
            (route.session, route.session_conn_id, ctx.weak_self());
        ctx.spawn(async move {
            let session_ended = session.detach_connection(session_conn_id).await;
            if let Some(self_handle) = self_handle.upgrade() {
                self_handle
                    .send(SessionsMsg::CompleteDisconnect(DisconnectDone {
                        session_id,
                        session_ended,
                        session,
                        reply: Some(reply),
                    }))
                    .or_trace("sessions actor stopped during disconnect");
            }
        });
    }

    fn handle_complete_disconnect(
        &mut self,
        done: DisconnectDone,
        ctx: &mut ActorContext<SessionsMsg>,
    ) {
        if !done.session_ended {
            self.in_flight_disconnects = self.in_flight_disconnects.saturating_sub(1);
            if let Some(reply) = done.reply {
                reply.send(());
            }
            return self.flush_disconnect_waiters(ctx);
        }
        let runner = self
            .sessions
            .remove(&done.session_id)
            .and_then(|mut entry| entry.runner.take());
        self.publish_sessions();
        if let Some(state) = &self.state {
            state
                .unsubscribe_shares(done.session_id)
                .or_trace("unsubscribe_shares");
        }
        if let Some(metadata) = &self.metadata {
            metadata.flush_namespace(done.session.name().clone());
        }
        let (coherence, locks, self_handle, ended_tx) = (
            self.coherence.clone(),
            self.locks.clone(),
            ctx.weak_self(),
            self.session_ended_tx.clone(),
        );
        ctx.spawn(async move {
            done.session.teardown(coherence, locks).await;
            if let Some(r) = runner {
                r.stop().await.or_trace("session runner stop");
            }
            if let Some(tx) = ended_tx {
                tx.send(done.session_id).or_trace("session_ended_tx closed");
            }
            if let Some(reply) = done.reply {
                reply.send(());
            }
            if let Some(self_handle) = self_handle.upgrade() {
                self_handle
                    .send(SessionsMsg::DisconnectDrained)
                    .or_trace("DisconnectDrained");
            }
        });
    }

    fn handle_stop_all(&mut self, reply: Reply<()>, ctx: &mut ActorContext<SessionsMsg>) {
        for waiter in self.disconnect_waiters.drain(..) {
            waiter.send(None);
        }
        let drained: Vec<_> = std::mem::take(&mut self.sessions).into_values().collect();
        self.publish_sessions();
        if self.routes_tx.send_if_modified(|routes| {
            let had_any = !routes.is_empty();
            routes.clear();
            routes.shrink_to_fit();
            had_any
        }) {
            tracing::trace!("cleared connection routes on stop");
        }
        let (coherence, locks) = (self.coherence.clone(), self.locks.clone());
        ctx.spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            for mut entry in drained {
                let (coherence, locks) = (coherence.clone(), locks.clone());
                drop(tasks.spawn(async move {
                    entry.handle.teardown(coherence, locks).await;
                    if let Some(runner) = entry.runner.take() {
                        runner.stop().await.or_trace("session runner stop");
                    }
                }));
            }
            while let Some(res) = tasks.join_next().await {
                if let Err(err) = res {
                    tracing::error!(%err, "session teardown task failed");
                }
            }
            reply.send(());
        });
    }

    fn handle_rebind_all(
        &self,
        moves: &[crate::data::node::NodeMove],
        reply: Reply<()>,
        ctx: &mut ActorContext<SessionsMsg>,
    ) {
        let pending: Vec<_> = self
            .sessions
            .values()
            .filter_map(|entry| entry.handle.enqueue_rebind(moves.to_vec()))
            .collect();
        if pending.is_empty() {
            reply.send(());
        } else {
            ctx.spawn(async move {
                for rx in pending {
                    rx.await.or_trace("session stopped during rebind");
                }
                reply.send(());
            });
        }
    }

    fn handle_notify_removed(
        &self,
        remover: u64,
        parent_host: HostIdentity,
        name: &Name,
        identity: Option<HostIdentity>,
    ) {
        for entry in self.sessions.values() {
            if entry.handle.removed_names() == RemovedNames::Asked {
                let silent = entry.handle.id() == remover;
                entry
                    .handle
                    .push_removed_name(parent_host, name.clone(), identity, silent);
            }
        }
    }

    fn handle_notify_unnamed(
        &self,
        remover: u64,
        identity: HostIdentity,
        exclude_parent: Option<HostIdentity>,
        exclude_name: Option<&Name>,
    ) {
        for entry in self.sessions.values() {
            let own = entry.handle.id() == remover;
            entry.handle.push_unnamed(
                identity,
                own.then_some(exclude_parent).flatten(),
                own.then(|| exclude_name.cloned()).flatten(),
            );
        }
    }
}

async fn collect_summaries(handles: Vec<SessionHandle>) -> Vec<SessionSummary> {
    let mut out = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Some(summary) = handle.summary().await {
            out.push(summary);
        }
    }
    out
}

impl Actor for SessionsActor {
    type Message = SessionsMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        match msg {
            SessionsMsg::AttachServices(coherence, locks, state, metadata) => {
                (self.coherence, self.locks, self.state, self.metadata) =
                    (Some(coherence), Some(locks), Some(state), Some(metadata));
            }
            SessionsMsg::AttachSessionEnded(tx) => self.session_ended_tx = Some(tx),
            SessionsMsg::AllocateId(reply) => match self.next_session_id.checked_add(1) {
                Some(id) => {
                    self.next_session_id = id;
                    reply.send(Ok(id));
                }
                None => reply.send(Err(Errno::OVERFLOW)),
            },
            SessionsMsg::RegisterAndAttach(init, dax, r) => {
                self.handle_register(*init, dax, r, ctx);
            }
            SessionsMsg::JoinAndAttach(sid, dax, r) => self.handle_join(sid, dax, r, ctx),
            SessionsMsg::CompleteJoin(sid, h, dax, att, r) => {
                self.handle_complete_join(sid, h, dax, att, r, ctx);
            }
            SessionsMsg::Disconnect(cid, r) => self.handle_disconnect(cid, r, ctx),
            SessionsMsg::CompleteDisconnect(done) => self.handle_complete_disconnect(done, ctx),
            SessionsMsg::DisconnectDrained => {
                self.in_flight_disconnects = self.in_flight_disconnects.saturating_sub(1);
                self.flush_disconnect_waiters(ctx);
            }
            SessionsMsg::List(reply) => {
                let handles = self.sessions.values().map(|s| s.handle.clone()).collect();
                ctx.spawn(async move { reply.send(collect_summaries(handles).await) });
            }
            SessionsMsg::ListOnceDisconnected(reply) => {
                if self.routes_is_empty() && self.in_flight_disconnects == 0 {
                    let handles = self.sessions.values().map(|s| s.handle.clone()).collect();
                    ctx.spawn(async move { reply.send(Some(collect_summaries(handles).await)) });
                } else if let Err(err) = try_push_vec(&mut self.disconnect_waiters, reply) {
                    tracing::warn!(%err, "OOM queuing disconnect waiter");
                }
            }
            SessionsMsg::NamespacesChanged(changes) => self.handle_namespaces_changed(changes, ctx),
            SessionsMsg::RebindAll(moves, r) => self.handle_rebind_all(&moves, r, ctx),
            SessionsMsg::NotifyRemovedName(rem, p, nm, id) => {
                self.handle_notify_removed(rem, p, &nm, id);
            }
            SessionsMsg::NotifyUnnamed(rem, id, ep, en) => {
                self.handle_notify_unnamed(rem, id, ep, en.as_ref());
            }
            SessionsMsg::PushRecall(sid, notice) => {
                if let Some(entry) = self.sessions.get(&sid) {
                    entry.handle.push_recall(notice);
                }
            }
            SessionsMsg::StopAll(reply) => self.handle_stop_all(reply, ctx),
        }
        std::future::ready(Control::Continue)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs::File;
    use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::{Barrier, Notify, watch};
    use voidport_actor::{IoPool, ManualPressure, MemoryCoordinator};
    use voidport_coherence::{
        CoherenceConfig, DaxMapRequest, DaxWindowBackend, spawn_coherence_actor_with_pool,
    };
    use voidport_control::NamespaceName;
    use voidport_host::{HostAttr, RecordHome};
    use voidport_locks::{LinuxHostLockBackend, spawn_lock_actor_with_op_pool};
    use voidport_proto::ops::dax::WindowAccess;
    use voidport_proto::ops::handshake::{Mutability, RemovedNames};
    use voidport_rules::NamespacePath;
    use voidport_state::{
        Environment, LoadedState, NoopBridge, StateConfig, StateDocument, StateService,
        build_namespace,
    };
    use voidport_transport::{Peer, Transport};

    use super::super::SessionsHandle;
    use super::*;
    use crate::data::descriptor_budget::DescriptorBudget;
    use crate::data::ids::IdSpace;
    use crate::data::ino::InoHold;
    use crate::data::metadata::MetadataHandle;
    use crate::data::node::{NodeBacking, NodeEntry, ROOT_NODE_ID};
    use crate::data::session::SessionInit;
    use crate::reclaim::ReleaseSignal;

    struct BarrierDaxBackend {
        unmap_barrier: Arc<Barrier>,
        unmaps: AtomicUsize,
    }

    impl DaxWindowBackend for BarrierDaxBackend {
        fn map_region<'a>(
            &'a self,
            _channel: ChannelId,
            _shm_offset: u64,
            _len: u64,
            _fd: BorrowedFd<'a>,
            _file_offset: u64,
            _writable: bool,
        ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + 'a>> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn unmap_region(
            &self,
            _channel: ChannelId,
            _shm_offset: u64,
            _len: u64,
        ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + '_>> {
            let barrier = Arc::clone(&self.unmap_barrier);
            Box::pin(async move {
                let prev = self.unmaps.fetch_add(1, Ordering::AcqRel);
                assert!(prev < usize::MAX);
                let waited = barrier.wait().await;
                tracing::trace!(leader = waited.is_leader(), "test unmap passed barrier");
                Ok(())
            })
        }
    }

    fn make_session_init(
        id: u64,
        name: &NamespaceName,
        namespace: Arc<voidport_state::Namespace>,
        privileged_rx: watch::Receiver<Arc<crate::data::metadata::PrivilegedMap>>,
        ids: IdSpace,
        budget: DescriptorBudget,
        releases: ReleaseSignal,
    ) -> SessionInit {
        SessionInit {
            id,
            token: format!("tok-{id}"),
            peer: Peer::new(Transport::Unix, "test-peer"),
            name: name.clone(),
            subpath: NamespacePath::root(),
            namespace,
            privileged_rx,
            removed_names: RemovedNames::Ignored,
            mutability: Mutability::Mutable,
            root: NodeEntry {
                id: ROOT_NODE_ID,
                ino: 1,
                nlookup: 1,
                path: NamespacePath::root(),
                backing: NodeBacking::Synthesized {
                    _ino_hold: InoHold::Host(1),
                },
                given_names: None,
                indexed: true,
                unnamed: false,
            },
            ids,
            budget,
            releases,
            changes: voidport_state::ControlChanges::default(),
        }
    }

    async fn map_test_window(
        coherence: &CoherenceHandle,
        session: u64,
        channel: u64,
        file_path: &std::path::Path,
        node_id: u64,
        pg: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        std::fs::write(file_path, vec![0u8; usize::try_from(pg)?])?;
        let fd: OwnedFd = File::open(file_path)?.into();
        let identity = HostAttr::of(fd.as_fd())?.host_identity();
        let sid = voidport_coherence::SessionId(session);
        coherence.subscribe(sid).await?;
        assert!(coherence.renew_window(sid).await?.is_some());
        coherence
            .map_window(DaxMapRequest {
                session: sid,
                channel: ChannelId(channel),
                identity,
                node_id,
                file_offset: 0,
                window_offset: 0,
                len: pg,
                access: WindowAccess::Read,
                handle_cached: false,
                handle_readable: true,
                handle_writable: false,
                fallback_fd: Some(Arc::new(fd)),
            })
            .await?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stop_all_tears_down_sessions_concurrently() -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("sessions-stop-all-concurrent");
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let (budget, budget_runner) = DescriptorBudget::spawn(
            None,
            io_pool.clone(),
            &memory,
            releases.clone(),
            Arc::new(Notify::new()),
        );
        let (sessions, sessions_runner) = SessionsHandle::spawn(&memory);
        let dax_backend = Arc::new(BarrierDaxBackend {
            unmap_barrier: Arc::new(Barrier::new(2)),
            unmaps: AtomicUsize::new(0),
        });
        let (coherence, coherence_runner) = spawn_coherence_actor_with_pool(
            io_pool.clone(),
            Arc::new(sessions.clone()),
            Arc::clone(&dax_backend),
            CoherenceConfig::default(),
            Some(&memory),
        )?;
        let (locks, locks_runner) =
            spawn_lock_actor_with_op_pool(Arc::new(LinuxHostLockBackend), io_pool.clone())?;
        let state_file = dir.path().join("state.toml");
        let home = RecordHome::for_state_file(&state_file)?;
        let (metadata, metadata_runner) = MetadataHandle::spawn(home, io_pool.clone(), &memory);
        let (state, state_runner) = StateService::spawn_with_memory(
            StateConfig::new(
                &state_file,
                dir.path().join("control.sock"),
                Environment::for_state_file(&state_file),
                None,
                "2.0.0-test",
            ),
            LoadedState::default(),
            io_pool.clone(),
            Arc::new(NoopBridge),
            &memory,
        )?;
        sessions.attach_services(coherence.clone(), locks, state, metadata);

        let ns_doc = StateDocument::from_toml("[[namespaces]]\nname = \"work\"\n")?;
        let spec = ns_doc
            .namespaces
            .first()
            .ok_or("missing namespace in test document")?;
        let ns = Arc::new(build_namespace(
            spec,
            &Environment::for_state_file(&state_file),
        )?);
        let (priv_tx, priv_rx) = watch::channel(Arc::new(HashMap::new()));

        let ids = IdSpace::seeded()?;
        let s1 = sessions.allocate_id().await?;
        let s2 = sessions.allocate_id().await?;
        for (sid, chan) in [(s1, 1u64), (s2, 2u64)] {
            drop(
                sessions
                    .register_and_attach(
                        make_session_init(
                            sid,
                            &spec.name,
                            Arc::clone(&ns),
                            priv_rx.clone(),
                            ids,
                            budget.clone(),
                            releases.clone(),
                        ),
                        Some(ChannelId(chan)),
                    )
                    .await?,
            );
        }

        let pg = u64::try_from(rustix::param::page_size())?;
        map_test_window(&coherence, s1, 1, &dir.path().join("f1.bin"), 10, pg).await?;
        map_test_window(&coherence, s2, 2, &dir.path().join("f2.bin"), 20, pg).await?;

        sessions.stop_all().await;
        assert_eq!(dax_backend.unmaps.load(Ordering::Acquire), 2);
        assert_eq!(sessions.active_sessions().len(), 0);

        sessions_runner.stop().await?;
        locks_runner.stop().await?;
        coherence_runner.stop().await?;
        state_runner.stop().await?;
        budget_runner.stop().await?;
        metadata_runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, rel_rx, priv_tx));
        Ok(())
    }
}
