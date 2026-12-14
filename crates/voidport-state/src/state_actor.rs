// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::Arc;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use voidport_actor::{
    Actor, ActorContext, Control, IoPool, PressureLevel, Reply as ActorReply, try_reserve_deque,
};
use voidport_control::{ControlError, ErrorCode, NamespaceName, NamespaceSummary, Reply, Response};
use voidport_rules::NamespacePath;

use crate::bridge::{NamespaceChange, RuntimeBridge, RuntimeEvent};
use crate::changes::ControlChanges;
use crate::document::{StateDocument, render_error};
use crate::load::LoadedState;
use crate::metadata::remove_owned_sqlite_if_replaced;
use crate::mutations::{
    BuiltChange, CommittedMutation, DocumentEdit, MutateOp, MutationOutcome, NamespaceIoContext,
    ReadOp, internal, is_duplicate_listener, not_found, run_listener_add, run_listener_remove,
    run_namespace_io,
};
use crate::namespace::Namespace;
use crate::registry::{Registry, summarize};
use crate::service::{
    ShareSubscription, Snapshot, StateConfig, into_response, path_resolution, query_server_info,
    query_sessions,
};
use crate::share::{ShareSet, share_set};

struct ShareSubscriber {
    namespace: NamespaceName,
    subpath: NamespacePath,
    tx: watch::Sender<ShareSet>,
}

struct PendingMutation {
    op: MutateOp,
    reply: ActorReply<Response>,
}

type InFlightHandle = JoinHandle<(MutationOutcome, ActorReply<Response>)>;

pub(crate) enum StateMsg {
    Read {
        op: ReadOp,
        reply: ActorReply<Response>,
    },
    Mutate {
        op: MutateOp,
        reply: ActorReply<Response>,
    },
    Snapshot {
        reply: ActorReply<Arc<Snapshot>>,
    },
    Namespace {
        name: NamespaceName,
        reply: ActorReply<Option<Arc<Namespace>>>,
    },
    SubscribeShares {
        session: u64,
        namespace: NamespaceName,
        subpath: NamespacePath,
        reply: ActorReply<ShareSubscription>,
    },
    UnsubscribeShares {
        session: u64,
    },
    AttachBridge {
        bridge: Arc<dyn RuntimeBridge>,
    },
    ApplyMirror {
        document: StateDocument,
        registry: Registry,
        reply: ActorReply<Vec<NamespaceChange>>,
    },
    RemoveMirrorNamespace {
        name: NamespaceName,
        reply: ActorReply<bool>,
    },
    MutationReady,
}

pub(crate) struct StateActor {
    config: StateConfig,
    snapshot: Arc<Snapshot>,
    snapshot_tx: watch::Sender<Arc<Snapshot>>,
    changes: ControlChanges,
    io: IoPool,
    bridge: Arc<dyn RuntimeBridge>,
    subscribers: BTreeMap<u64, ShareSubscriber>,
    in_flight: Option<InFlightHandle>,
    pending_mutations: VecDeque<PendingMutation>,
}

impl StateActor {
    pub(crate) fn new(
        config: StateConfig,
        loaded: LoadedState,
        io: IoPool,
        bridge: Arc<dyn RuntimeBridge>,
        changes: ControlChanges,
    ) -> (Self, watch::Receiver<Arc<Snapshot>>) {
        let snapshot = Arc::new(Snapshot {
            document: loaded.document,
            registry: loaded.registry,
        });
        let (snapshot_tx, snapshot_rx) = watch::channel(Arc::clone(&snapshot));
        (
            Self {
                config,
                snapshot,
                snapshot_tx,
                changes,
                io,
                bridge,
                subscribers: BTreeMap::new(),
                in_flight: None,
                pending_mutations: VecDeque::new(),
            },
            snapshot_rx,
        )
    }

    fn publish_snapshot(&mut self, snapshot: Snapshot) {
        self.snapshot = Arc::new(snapshot);
        drop(self.snapshot_tx.send_replace(Arc::clone(&self.snapshot)));
        self.changes.changed();
    }

    fn handle_read(
        &self,
        op: ReadOp,
        reply: ActorReply<Response>,
        ctx: &mut ActorContext<StateMsg>,
    ) {
        match op {
            ReadOp::ServerInfo => {
                let version = self.config.version.clone();
                let state_file = self.config.state_file.display().to_string();
                let control_socket = self.config.control_socket.display().to_string();
                let namespaces = self.snapshot.registry.len();
                let log_file = self
                    .config
                    .log_file
                    .as_ref()
                    .map(|p| p.display().to_string());
                let bridge = Arc::clone(&self.bridge);
                ctx.spawn(async move {
                    let resp = query_server_info(
                        bridge,
                        version,
                        state_file,
                        control_socket,
                        namespaces,
                        log_file,
                    )
                    .await;
                    reply.send(resp);
                });
            }
            ReadOp::NamespaceList => reply.send(Response::ok(self.namespace_list())),
            ReadOp::NamespaceShow { name } => {
                reply.send(into_response(self.namespace_show(&name)));
            }
            ReadOp::Resolve { namespace, path } => {
                reply.send(into_response(self.resolve(&namespace, &path)));
            }
            ReadOp::SessionList | ReadOp::SessionListOnceDisconnected => {
                let wait_disconnected = matches!(op, ReadOp::SessionListOnceDisconnected);
                let bridge = Arc::clone(&self.bridge);
                ctx.spawn(async move {
                    reply.send(query_sessions(bridge, wait_disconnected).await);
                });
            }
        }
    }

    fn namespace_list(&self) -> Reply {
        let mut namespaces: Vec<NamespaceSummary> = self
            .snapshot
            .document
            .namespaces
            .iter()
            .filter_map(|spec| {
                let ns = self.snapshot.registry.get(&spec.name)?;
                Some(summarize(&ns, spec.ownership.mode(), spec.rules.len()))
            })
            .collect();
        namespaces.sort_by(|left, right| left.name.cmp(&right.name));
        Reply::NamespaceList { namespaces }
    }

    fn namespace_show(&self, name: &NamespaceName) -> Result<Reply, ControlError> {
        self.snapshot
            .document
            .namespace(name)
            .map(|ns| Reply::Namespace {
                namespace: ns.clone(),
            })
            .ok_or_else(|| not_found(name))
    }

    fn resolve(&self, name: &NamespaceName, path: &str) -> Result<Reply, ControlError> {
        let namespace = self
            .snapshot
            .registry
            .get(name)
            .ok_or_else(|| not_found(name))?;
        let parsed = NamespacePath::parse(path).map_err(|source| {
            ControlError::new(ErrorCode::InvalidRequest, format!("{path:?}: {source}"))
        })?;
        Ok(Reply::Resolution {
            resolution: path_resolution(namespace.rules().resolve_path(&parsed)),
        })
    }

    fn enqueue_mutation(
        &mut self,
        op: MutateOp,
        reply: ActorReply<Response>,
        ctx: &ActorContext<StateMsg>,
    ) {
        if self.in_flight.is_none() {
            self.dispatch_mutation(op, reply, ctx);
        } else if try_reserve_deque(&mut self.pending_mutations, 1).is_err() {
            reply.send(Response::error(ControlError::new(
                ErrorCode::Internal,
                "out of memory queuing state mutation",
            )));
        } else {
            self.pending_mutations
                .push_back(PendingMutation { op, reply });
        }
    }

    fn start_next_mutation(&mut self, ctx: &ActorContext<StateMsg>) {
        while self.in_flight.is_none() {
            let Some(pending) = self.pending_mutations.pop_front() else {
                return;
            };
            self.dispatch_mutation(pending.op, pending.reply, ctx);
        }
    }

    fn dispatch_mutation(
        &mut self,
        op: MutateOp,
        reply: ActorReply<Response>,
        ctx: &ActorContext<StateMsg>,
    ) {
        let state_file = self.config.state_file.clone();
        let io = self.io.clone();
        match op {
            MutateOp::ListenerAdd(listener) => {
                let previous = self.snapshot.document.clone();
                if is_duplicate_listener(&previous.server.listeners, &listener) {
                    let detail = match &listener {
                        voidport_control::Listener::Tcp { addr } => format!("tcp {addr}"),
                        voidport_control::Listener::Unix { path } => {
                            format!("unix {}", path.display())
                        }
                        voidport_control::Listener::Vsock { cid, port } => {
                            format!("vsock {cid}:{port}")
                        }
                        voidport_control::Listener::VhostUser { path } => {
                            format!("vhost-user {}", path.display())
                        }
                    };
                    reply.send(Response::error(ControlError::new(
                        ErrorCode::AlreadyExists,
                        format!("listener {detail} is already configured"),
                    )));
                    return;
                }
                let mut document = previous.clone();
                document.server.listeners.push(listener.clone());
                if let Err(source) = document.server.validate() {
                    reply.send(Response::error(ControlError::new(
                        ErrorCode::InvalidConfiguration,
                        render_error(&source),
                    )));
                    return;
                }
                let bridge = Arc::clone(&self.bridge);
                self.spawn_mutation(
                    reply,
                    ctx,
                    run_listener_add(previous, document, listener, state_file, io, bridge),
                );
            }
            MutateOp::ListenerRemove(endpoint) => {
                let document = self.snapshot.document.clone();
                let bridge = Arc::clone(&self.bridge);
                self.spawn_mutation(
                    reply,
                    ctx,
                    run_listener_remove(document, endpoint, state_file, io, bridge),
                );
            }
            MutateOp::Namespace(edit) => {
                let mut document = self.snapshot.document.clone();
                let doc_edit = match edit(&mut document) {
                    Ok(edit) => edit,
                    Err(error) => {
                        reply.send(Response::error(error));
                        return;
                    }
                };
                let previous = match &doc_edit {
                    DocumentEdit::Upsert(name) => self.snapshot.registry.get(name),
                    DocumentEdit::Remove(_) => None,
                };
                let io_ctx = NamespaceIoContext {
                    previous,
                    rule_child_ids: self.snapshot.registry.rule_child_ids().clone(),
                    environment: self.config.environment.clone(),
                    state_file,
                };
                self.spawn_mutation(reply, ctx, async move {
                    match io
                        .spawn(move || run_namespace_io(document, doc_edit, io_ctx))
                        .await
                    {
                        Ok(outcome) => outcome,
                        Err(error) => Err(internal(&error.to_string())),
                    }
                });
            }
        }
    }

    fn spawn_mutation(
        &mut self,
        reply: ActorReply<Response>,
        ctx: &ActorContext<StateMsg>,
        fut: impl Future<Output = MutationOutcome> + Send + 'static,
    ) {
        let weak = ctx.weak_self();
        self.in_flight = Some(tokio::spawn(async move {
            let outcome = fut.await;
            if let Some(handle) = weak.upgrade()
                && handle.send(StateMsg::MutationReady).is_err()
            {
                tracing::debug!("state actor stopped while mutation finished");
            }
            (outcome, reply)
        }));
    }

    async fn finish_in_flight(&mut self, handle: InFlightHandle) {
        let (outcome, reply) = match handle.await {
            Ok(pair) => pair,
            Err(error) => {
                tracing::error!(%error, "in-flight state mutation task failed");
                return;
            }
        };
        match outcome {
            Ok(committed) => self.apply_commit(*committed, reply).await,
            Err(error) => reply.send(Response::error(error)),
        }
    }

    async fn apply_commit(&mut self, committed: CommittedMutation, reply: ActorReply<Response>) {
        if let Some((path, source)) = committed.warning {
            tracing::warn!(
                directory = %path.display(),
                %source,
                "state mutation committed, but directory durability could not be confirmed"
            );
        }
        let mut registry = self.snapshot.registry.clone();
        let mut deleted_name = None;
        let mut owned_db_cleanup = None;
        let event_change = match committed.change {
            Some(BuiltChange::Upsert {
                namespace,
                next_ids,
            }) => {
                let name = namespace.name().clone();
                let previous = registry.insert_numbered(*namespace, next_ids);
                if let Some(prev) = previous {
                    let surviving = registry
                        .get(&name)
                        .map(|next| next.metadata_backend().clone());
                    let removed = prev.metadata_backend().clone();
                    if removed.owned_database_path().is_some()
                        && surviving.as_ref() != Some(&removed)
                    {
                        owned_db_cleanup = Some((removed, surviving));
                    }
                    drop(prev);
                }
                registry
                    .get(&name)
                    .map(|published| NamespaceChange::Published {
                        name,
                        namespace: published,
                    })
            }
            Some(BuiltChange::Remove(name)) => {
                if let Some(removed) = registry.remove(&name) {
                    let removed_backend = removed.metadata_backend().clone();
                    if removed_backend.owned_database_path().is_some() {
                        owned_db_cleanup = Some((removed_backend, None));
                    }
                    drop(removed);
                }
                deleted_name = Some(name.clone());
                Some(NamespaceChange::Removed { name })
            }
            None => None,
        };
        self.publish_snapshot(Snapshot {
            document: committed.document,
            registry,
        });
        if let Some(ns_change) = event_change {
            self.notify_subscribers_for(&ns_change);
            self.bridge.notify(RuntimeEvent::NamespacesChanged {
                changes: vec![ns_change],
            });
        }
        if let Some(name) = deleted_name {
            self.bridge.notify(RuntimeEvent::NamespaceDeleted(name));
        }
        if let Some((removed, surviving)) = owned_db_cleanup
            && let Err(err) = self
                .io
                .spawn(move || remove_owned_sqlite_if_replaced(&removed, surviving.as_ref()))
                .await
        {
            tracing::warn!(%err, "failed to schedule owned metadata database removal");
        }
        reply.send(into_response(committed.reply));
    }

    fn notify_subscribers_for(&mut self, change: &NamespaceChange) {
        match change {
            NamespaceChange::Removed { name } => {
                self.subscribers.retain(|_, sub| &sub.namespace != name);
            }
            NamespaceChange::Published { name, namespace } => {
                self.subscribers.retain(|_, sub| !sub.tx.is_closed());
                let mut computed: BTreeMap<&NamespacePath, ShareSet> = BTreeMap::new();
                for subscriber in self.subscribers.values() {
                    if &subscriber.namespace != name {
                        continue;
                    }
                    let next = computed
                        .entry(&subscriber.subpath)
                        .or_insert_with(|| share_set(namespace, &subscriber.subpath))
                        .clone();
                    drop(subscriber.tx.send_replace(next));
                }
            }
        }
    }
    fn handle_apply_mirror(
        &mut self,
        document: StateDocument,
        registry: Registry,
        reply: ActorReply<Vec<NamespaceChange>>,
    ) {
        let mut changes = Vec::new();
        for previous in self.snapshot.registry.iter() {
            if registry.get(previous.name()).is_none() {
                changes.push(NamespaceChange::Removed {
                    name: previous.name().clone(),
                });
            }
        }
        for next in registry.iter() {
            let unchanged = self
                .snapshot
                .registry
                .get(next.name())
                .is_some_and(|prev| prev.as_ref() == next.as_ref());
            if !unchanged {
                changes.push(NamespaceChange::Published {
                    name: next.name().clone(),
                    namespace: Arc::clone(next),
                });
            }
        }
        self.publish_snapshot(Snapshot { document, registry });
        for change in &changes {
            self.notify_subscribers_for(change);
        }
        reply.send(changes);
    }

    fn handle_remove_mirror(&mut self, name: NamespaceName, reply: ActorReply<bool>) {
        let mut document = self.snapshot.document.clone();
        let mut registry = self.snapshot.registry.clone();
        document.namespaces.retain(|spec| spec.name != name);
        let removed = registry.remove(&name).is_some();
        self.publish_snapshot(Snapshot { document, registry });
        if removed {
            self.notify_subscribers_for(&NamespaceChange::Removed { name });
        }
        reply.send(removed);
    }
    fn reclaim(&mut self, level: PressureLevel) -> bool {
        let mut reclaimed = false;
        if level > PressureLevel::Normal {
            let before = self.subscribers.len();
            self.subscribers.retain(|_, sub| !sub.tx.is_closed());
            reclaimed |= self.subscribers.len() < before;
            if self.pending_mutations.is_empty() && self.pending_mutations.capacity() > 0 {
                self.pending_mutations.shrink_to_fit();
                reclaimed = true;
            }
        }
        reclaimed
    }
}

impl Actor for StateActor {
    type Message = StateMsg;

    async fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> Control<Self::Message> {
        match msg {
            StateMsg::Read { op, reply } => self.handle_read(op, reply, ctx),
            StateMsg::Mutate { op, reply } => self.enqueue_mutation(op, reply, ctx),
            StateMsg::Snapshot { reply } => reply.send(Arc::clone(&self.snapshot)),
            StateMsg::Namespace { name, reply } => reply.send(self.snapshot.registry.get(&name)),
            StateMsg::SubscribeShares {
                session,
                namespace,
                subpath,
                reply,
            } => {
                let initial = self
                    .snapshot
                    .registry
                    .get(&namespace)
                    .map_or_else(ShareSet::new, |ns| share_set(&ns, &subpath));
                let (tx, rx) = watch::channel(initial);
                drop(self.subscribers.insert(
                    session,
                    ShareSubscriber {
                        namespace,
                        subpath,
                        tx,
                    },
                ));
                reply.send(ShareSubscription::new(rx));
            }
            StateMsg::UnsubscribeShares { session } => drop(self.subscribers.remove(&session)),
            StateMsg::AttachBridge { bridge } => {
                self.bridge = bridge;
                let changes: Vec<NamespaceChange> = self
                    .snapshot
                    .registry
                    .iter()
                    .map(|ns| NamespaceChange::Published {
                        name: ns.name().clone(),
                        namespace: Arc::clone(ns),
                    })
                    .collect();
                if !changes.is_empty() {
                    self.bridge
                        .notify(RuntimeEvent::NamespacesChanged { changes });
                }
            }
            StateMsg::ApplyMirror {
                document,
                registry,
                reply,
            } => self.handle_apply_mirror(document, registry, reply),
            StateMsg::RemoveMirrorNamespace { name, reply } => {
                self.handle_remove_mirror(name, reply);
            }
            StateMsg::MutationReady => {
                if let Some(handle) = self.in_flight.take() {
                    self.finish_in_flight(handle).await;
                    self.start_next_mutation(ctx);
                }
            }
        }
        Control::Continue
    }

    fn on_reclaim(
        &mut self,
        level: PressureLevel,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = bool> + Send {
        std::future::ready(self.reclaim(level))
    }

    async fn on_stop(&mut self, _ctx: &mut ActorContext<Self::Message>) {
        while let Some(pending) = self.pending_mutations.pop_front() {
            pending.reply.send(Response::error(ControlError::new(
                ErrorCode::ShuttingDown,
                "the server is shutting down",
            )));
        }
        if let Some(handle) = self.in_flight.take() {
            self.finish_in_flight(handle).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::sync::Arc;

    use tempfile::TempDir;
    use tokio::sync::watch;
    use voidport_actor::{IoPool, PressureLevel};
    use voidport_control::NamespaceName;
    use voidport_rules::NamespacePath;

    use super::{ShareSubscriber, StateActor};
    use crate::ControlChanges;
    use crate::bridge::NoopBridge;
    use crate::document::Environment;
    use crate::load::LoadedState;
    use crate::service::StateConfig;
    use crate::share::ShareSet;

    #[tokio::test]
    async fn reclaim_prunes_only_closed_subscribers_above_normal_pressure()
    -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let config = StateConfig::new(
            dir.path().join("state.toml"),
            dir.path().join("control.sock"),
            Environment::new(1000, 100, dir.path()),
            None,
            "2.0.0-test",
        );
        let io = IoPool::new()?;
        let (mut actor, _snapshot_rx) = StateActor::new(
            config,
            LoadedState::default(),
            io.clone(),
            Arc::new(NoopBridge),
            ControlChanges::default(),
        );

        let ns = NamespaceName::new("proj")?;
        let (closed_tx, closed_rx) = watch::channel(ShareSet::new());
        drop(closed_rx);
        let (live_tx, live_rx) = watch::channel(ShareSet::new());
        drop(actor.subscribers.insert(
            1,
            ShareSubscriber {
                namespace: ns.clone(),
                subpath: NamespacePath::root(),
                tx: closed_tx,
            },
        ));
        drop(actor.subscribers.insert(
            2,
            ShareSubscriber {
                namespace: ns,
                subpath: NamespacePath::root(),
                tx: live_tx,
            },
        ));
        assert_eq!(actor.subscribers.len(), 2);

        assert!(!actor.reclaim(PressureLevel::Normal));
        assert_eq!(actor.subscribers.len(), 2);

        assert!(actor.reclaim(PressureLevel::Elevated));
        assert_eq!(actor.subscribers.len(), 1);
        assert!(actor.subscribers.contains_key(&2));
        assert!(!actor.subscribers.contains_key(&1));

        assert!(!actor.reclaim(PressureLevel::Critical));
        assert_eq!(actor.subscribers.len(), 1);

        drop(live_rx);
        io.close().await;
        Ok(())
    }

    fn sample_target() -> Result<voidport_meta::MetadataTarget<'static>, Box<dyn Error>> {
        use voidport_meta::{FileFingerprint, FileKind, MetadataTarget, ObjectId, Timestamp};

        Ok(MetadataTarget::new(
            ObjectId::new(1, 2),
            FileFingerprint::new(
                FileKind::Regular,
                10,
                Timestamp::new(1_700_000_000, 0).ok_or("valid timestamp")?,
                None,
            ),
        ))
    }

    fn spawn_test_actor(
        dir: &TempDir,
    ) -> Result<
        (
            voidport_actor::ActorHandle<super::StateMsg>,
            voidport_actor::ActorRunner,
            IoPool,
        ),
        Box<dyn Error>,
    > {
        let state_file = dir.path().join("state.toml");
        std::fs::write(&state_file, "")?;
        let env = Environment::new(1000, 100, dir.path());
        let config = StateConfig::new(
            &state_file,
            dir.path().join("control.sock"),
            env,
            None,
            "2.0.0-test",
        );
        let io = IoPool::new()?;
        let (actor, _snapshot_rx) = StateActor::new(
            config,
            LoadedState::default(),
            io.clone(),
            Arc::new(NoopBridge),
            crate::ControlChanges::default(),
        );
        let (handle, runner) = voidport_actor::spawn_actor(actor);
        Ok((handle, runner, io))
    }

    async fn set_namespace_metadata(
        handle: &voidport_actor::ActorHandle<super::StateMsg>,
        name: &NamespaceName,
        metadata: voidport_control::MetadataSpec,
    ) -> Result<(), Box<dyn Error>> {
        use voidport_control::{Reply, Response};

        use super::StateMsg;
        use crate::mutations::{DocumentEdit, MutateOp};

        let target_name = name.clone();
        let response = handle
            .ask(|reply| StateMsg::Mutate {
                op: MutateOp::Namespace(Box::new(move |doc| {
                    let spec = doc
                        .namespace_mut(&target_name)
                        .ok_or_else(|| crate::mutations::not_found(&target_name))?;
                    spec.metadata = metadata;
                    Ok(DocumentEdit::Upsert(target_name))
                })),
                reply,
            })
            .await?;
        assert_eq!(response, Response::ok(Reply::Done {}));
        Ok(())
    }

    async fn create_default_namespace(
        handle: &voidport_actor::ActorHandle<super::StateMsg>,
        name: &NamespaceName,
    ) -> Result<Arc<crate::namespace::Namespace>, Box<dyn Error>> {
        use voidport_control::{NamespaceSpec, Reply, Response};

        use super::StateMsg;
        use crate::mutations::{DocumentEdit, MutateOp};

        let create_name = name.clone();
        let created = handle
            .ask(|reply| StateMsg::Mutate {
                op: MutateOp::Namespace(Box::new(move |doc| {
                    doc.namespaces.push(NamespaceSpec::new(create_name.clone()));
                    Ok(DocumentEdit::Upsert(create_name))
                })),
                reply,
            })
            .await?;
        assert_eq!(created, Response::ok(Reply::Done {}));
        let namespace = handle
            .ask(|reply| StateMsg::Namespace {
                name: name.clone(),
                reply,
            })
            .await?
            .ok_or("created namespace present")?;
        Ok(namespace)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn switching_backend_away_from_owned_sqlite_unlinks_db_and_recreate_starts_empty()
    -> Result<(), Box<dyn Error>> {
        use voidport_control::MetadataSpec;
        use voidport_meta::{PrivilegedBits, StoredMetadata};

        use super::StateMsg;

        let dir = TempDir::new()?;
        let (handle, runner, io) = spawn_test_actor(&dir)?;
        let name = NamespaceName::new("proj")?;
        let original_ns = create_default_namespace(&handle, &name).await?;
        let owned_db = dir.path().join("meta").join("proj.db");
        assert!(owned_db.exists());
        let target = sample_target()?;
        original_ns.metadata().put(
            &target,
            &StoredMetadata {
                privileged_bits: PrivilegedBits::of(0o4000),
                ..StoredMetadata::default()
            },
        )?;

        set_namespace_metadata(&handle, &name, MetadataSpec::None {}).await?;
        assert!(
            !owned_db.exists(),
            "switching away from owned sqlite removes its database files"
        );

        original_ns.metadata().put(
            &target,
            &StoredMetadata {
                privileged_bits: PrivilegedBits::of(0o2000),
                ..StoredMetadata::default()
            },
        )?;
        assert!(
            !owned_db.exists(),
            "writing to an unlinked sqlite handle does not recreate the database file"
        );

        let after_switch = handle
            .ask(|reply| StateMsg::Namespace {
                name: name.clone(),
                reply,
            })
            .await?
            .ok_or("switched namespace present")?;
        assert!(after_switch.metadata().is_noop());

        set_namespace_metadata(&handle, &name, MetadataSpec::Sqlite { path: None }).await?;
        let fresh_ns = handle
            .ask(|reply| StateMsg::Namespace { name, reply })
            .await?
            .ok_or("recreated sqlite namespace present")?;
        assert_eq!(
            fresh_ns.metadata().get(&target)?,
            None,
            "fresh owned sqlite starts empty without leaking deleted records"
        );

        drop(original_ns);
        runner.stop().await?;
        io.close().await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn switching_owned_default_to_same_explicit_path_preserves_live_db()
    -> Result<(), Box<dyn Error>> {
        use voidport_control::MetadataSpec;
        use voidport_meta::{PrivilegedBits, StoredMetadata};

        use super::StateMsg;

        let dir = TempDir::new()?;
        let (handle, runner, io) = spawn_test_actor(&dir)?;
        let name = NamespaceName::new("proj")?;
        let original_ns = create_default_namespace(&handle, &name).await?;
        let owned_db = dir.path().join("meta").join("proj.db");
        let target = sample_target()?;
        let expected = StoredMetadata {
            privileged_bits: PrivilegedBits::of(0o4000),
            ..StoredMetadata::default()
        };
        original_ns.metadata().put(&target, &expected)?;
        assert!(owned_db.exists());

        set_namespace_metadata(
            &handle,
            &name,
            MetadataSpec::Sqlite {
                path: Some(owned_db.to_string_lossy().into_owned()),
            },
        )
        .await?;
        assert!(
            owned_db.exists(),
            "switching owned default sqlite to the same explicit path preserves the live DB"
        );

        let after_switch = handle
            .ask(|reply| StateMsg::Namespace { name, reply })
            .await?
            .ok_or("switched namespace present")?;
        assert_eq!(after_switch.metadata().get(&target)?, Some(expected));

        runner.stop().await?;
        io.close().await;
        Ok(())
    }
}
