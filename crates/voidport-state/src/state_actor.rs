// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::Arc;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use voidport_actor::{
    Actor, ActorContext, Control, IoPool, Reply as ActorReply, try_reserve_deque,
};
use voidport_control::{ControlError, ErrorCode, NamespaceName, NamespaceSummary, Reply, Response};
use voidport_host::RecordHome;
use voidport_rules::NamespacePath;

use crate::bridge::{NamespaceChange, RuntimeBridge, RuntimeEvent};
use crate::document::{StateDocument, render_error};
use crate::load::LoadedState;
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
    record_home: RecordHome,
    snapshot: Arc<Snapshot>,
    snapshot_tx: watch::Sender<Arc<Snapshot>>,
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
    ) -> Result<(Self, watch::Receiver<Arc<Snapshot>>), voidport_host::MetadataError> {
        let record_home = RecordHome::for_state_file(&config.state_file)?;
        let snapshot = Arc::new(Snapshot {
            document: loaded.document,
            registry: loaded.registry,
        });
        let (snapshot_tx, snapshot_rx) = watch::channel(Arc::clone(&snapshot));
        Ok((
            Self {
                config,
                record_home,
                snapshot,
                snapshot_tx,
                io,
                bridge,
                subscribers: BTreeMap::new(),
                in_flight: None,
                pending_mutations: VecDeque::new(),
            },
            snapshot_rx,
        ))
    }

    fn publish_snapshot(&mut self, snapshot: Snapshot) {
        self.snapshot = Arc::new(snapshot);
        drop(self.snapshot_tx.send_replace(Arc::clone(&self.snapshot)));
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
                let (previous, validate_sidecar) = match &doc_edit {
                    DocumentEdit::Upsert(name) => {
                        let prev = self.snapshot.registry.get(name);
                        let validate = prev.is_none().then(|| self.record_home.clone());
                        (prev, validate)
                    }
                    DocumentEdit::Remove(_) => (None, None),
                };
                let io_ctx = NamespaceIoContext {
                    previous,
                    rule_child_ids: self.snapshot.registry.rule_child_ids().clone(),
                    validate_sidecar,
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
            Ok(committed) => self.apply_commit(*committed, reply),
            Err(error) => reply.send(Response::error(error)),
        }
    }

    fn apply_commit(&mut self, committed: CommittedMutation, reply: ActorReply<Response>) {
        if let Some((path, source)) = committed.warning {
            tracing::warn!(
                directory = %path.display(),
                %source,
                "state mutation committed, but directory durability could not be confirmed"
            );
        }
        let mut registry = self.snapshot.registry.clone();
        let mut deleted = None;
        let event_change = match committed.change {
            Some(BuiltChange::Upsert {
                namespace,
                next_ids,
            }) => {
                let name = namespace.name().clone();
                drop(registry.insert_numbered(*namespace, next_ids));
                registry
                    .get(&name)
                    .map(|published| NamespaceChange::Published {
                        name,
                        namespace: published,
                    })
            }
            Some(BuiltChange::Remove(name)) => {
                drop(registry.remove(&name));
                deleted = Some(name.clone());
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
        if let Some(name) = deleted {
            self.bridge.notify(RuntimeEvent::NamespaceDeleted(name));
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
            if !registry.contains(previous.name()) {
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
            StateMsg::Mutate { op, reply } => {
                if try_reserve_deque(&mut self.pending_mutations, 1).is_err() {
                    return Control::Oom(StateMsg::Mutate { op, reply });
                }
                self.pending_mutations
                    .push_back(PendingMutation { op, reply });
                self.start_next_mutation(ctx);
            }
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

    async fn on_stop(&mut self, _ctx: &mut ActorContext<Self::Message>) {
        if let Some(handle) = self.in_flight.take() {
            self.finish_in_flight(handle).await;
        }
        while let Some(pending) = self.pending_mutations.pop_front() {
            pending.reply.send(Response::error(ControlError::new(
                ErrorCode::ShuttingDown,
                "the server is shutting down",
            )));
        }
    }
}
