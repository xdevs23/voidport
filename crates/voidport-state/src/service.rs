// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::watch;
use voidport_actor::{
    ActorError, ActorHandle, ActorRunner, IoPool, MemoryHandle, spawn_actor,
    spawn_actor_with_memory,
};
use voidport_control::{
    AdmittedMode, ControlError, ErrorCode, NamespaceName, PathResolution, Reply, Request, Response,
};
use voidport_rules::{EffectiveMode, HostBacking, NamespacePath, Resolution};

use crate::bridge::{BridgeError, NamespaceChange, RuntimeBridge};
use crate::changes::ControlChanges;
use crate::document::{Environment, StateDocument};
use crate::load::LoadedState;
use crate::mutations::{ClassifiedRequest, classify};
use crate::namespace::Namespace;
use crate::registry::Registry;
use crate::share::ShareSet;
use crate::state_actor::{StateActor, StateMsg};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateConfig {
    pub state_file: PathBuf,
    pub control_socket: PathBuf,
    pub environment: Environment,
    pub log_file: Option<PathBuf>,
    pub version: String,
}

impl StateConfig {
    #[must_use]
    pub fn new(
        state_file: impl Into<PathBuf>,
        control_socket: impl Into<PathBuf>,
        environment: Environment,
        log_file: Option<PathBuf>,
        server_version: impl Into<String>,
    ) -> Self {
        Self {
            state_file: state_file.into(),
            control_socket: control_socket.into(),
            environment,
            log_file,
            version: server_version.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub document: StateDocument,
    pub registry: Registry,
}

#[derive(Debug)]
pub struct ShareSubscription {
    rx: watch::Receiver<ShareSet>,
}

impl ShareSubscription {
    pub(crate) fn new(rx: watch::Receiver<ShareSet>) -> Self {
        Self { rx }
    }

    #[must_use]
    pub fn current(&self) -> ShareSet {
        self.rx.borrow().clone()
    }

    pub async fn changed(&mut self) -> Option<ShareSet> {
        self.rx.changed().await.ok()?;
        Some(self.rx.borrow_and_update().clone())
    }
}

#[derive(Clone, Debug)]
pub struct StateService {
    handle: ActorHandle<StateMsg>,
    snapshot_rx: watch::Receiver<Arc<Snapshot>>,
    changes: ControlChanges,
    memory: Option<MemoryHandle>,
}

impl StateService {
    #[must_use]
    pub fn spawn(
        config: StateConfig,
        loaded: LoadedState,
        io: IoPool,
        bridge: Arc<dyn RuntimeBridge>,
    ) -> (Self, ActorRunner) {
        let changes = ControlChanges::default();
        let (actor, snapshot_rx) = StateActor::new(config, loaded, io, bridge, changes.clone());
        let (handle, runner) = spawn_actor(actor);
        (
            Self {
                handle,
                snapshot_rx,
                changes,
                memory: None,
            },
            runner,
        )
    }

    #[must_use]
    pub fn spawn_with_memory(
        config: StateConfig,
        loaded: LoadedState,
        io: IoPool,
        bridge: Arc<dyn RuntimeBridge>,
        memory: &MemoryHandle,
    ) -> (Self, ActorRunner) {
        let changes = ControlChanges::default();
        let (actor, snapshot_rx) = StateActor::new(config, loaded, io, bridge, changes.clone());
        let (handle, runner) = spawn_actor_with_memory(actor, memory);
        (
            Self {
                handle,
                snapshot_rx,
                changes,
                memory: Some(memory.clone()),
            },
            runner,
        )
    }

    #[must_use]
    pub fn changes(&self) -> &ControlChanges {
        &self.changes
    }

    #[must_use]
    pub fn latest_snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.snapshot_rx.borrow())
    }

    pub(crate) fn memory(&self) -> Option<&MemoryHandle> {
        self.memory.as_ref()
    }

    pub async fn request(&self, request: Request) -> Response {
        let res = match classify(request) {
            ClassifiedRequest::Read(op) => {
                self.handle.ask(|reply| StateMsg::Read { op, reply }).await
            }
            ClassifiedRequest::Mutate(op) => {
                self.handle
                    .ask(|reply| StateMsg::Mutate { op, reply })
                    .await
            }
            ClassifiedRequest::Stream => {
                return Response::error(ControlError::new(
                    ErrorCode::InvalidRequest,
                    "subscribe requires a streaming control connection",
                ));
            }
        };
        match res {
            Ok(response) => response,
            Err(ActorError::Stopped) => Response::error(ControlError::new(
                ErrorCode::ShuttingDown,
                "the server is shutting down",
            )),
        }
    }

    pub async fn snapshot(&self) -> Result<Arc<Snapshot>, ActorError> {
        self.handle.ask(|reply| StateMsg::Snapshot { reply }).await
    }

    pub async fn namespace(
        &self,
        name: NamespaceName,
    ) -> Result<Option<Arc<Namespace>>, ActorError> {
        self.handle
            .ask(|reply| StateMsg::Namespace { name, reply })
            .await
    }

    pub async fn subscribe_shares(
        &self,
        session: u64,
        namespace: NamespaceName,
        subpath: NamespacePath,
    ) -> Result<ShareSubscription, ActorError> {
        self.handle
            .ask(|reply| StateMsg::SubscribeShares {
                session,
                namespace,
                subpath,
                reply,
            })
            .await
    }

    pub fn unsubscribe_shares(&self, session: u64) -> Result<(), ActorError> {
        self.handle.send(StateMsg::UnsubscribeShares { session })
    }

    pub fn attach_bridge(&self, bridge: Arc<dyn RuntimeBridge>) -> Result<(), ActorError> {
        self.handle.send(StateMsg::AttachBridge { bridge })
    }

    pub async fn apply_mirror(
        &self,
        document: StateDocument,
        registry: Registry,
    ) -> Result<Vec<NamespaceChange>, ActorError> {
        self.handle
            .ask(|reply| StateMsg::ApplyMirror {
                document,
                registry,
                reply,
            })
            .await
    }

    pub async fn remove_mirror_namespace(&self, name: NamespaceName) -> Result<bool, ActorError> {
        self.handle
            .ask(|reply| StateMsg::RemoveMirrorNamespace { name, reply })
            .await
    }
}

pub(crate) async fn query_server_info(
    bridge: Arc<dyn RuntimeBridge>,
    version: String,
    state_file: String,
    control_socket: String,
    namespaces: usize,
    log_file: Option<String>,
) -> Response {
    let (listeners_res, counts_res) = tokio::join!(bridge.listeners(), bridge.descriptor_counts());
    let listeners = match listeners_res {
        Ok(list) => list,
        Err(error) => return Response::error(error.into_control_error()),
    };
    let counts = match counts_res {
        Ok(counts) => counts,
        Err(error) => return Response::error(error.into_control_error()),
    };
    Response::ok(Reply::ServerInfo {
        version,
        state_file,
        control_socket,
        namespaces,
        listeners,
        node_descriptors: counts.resident,
        unnamed_node_descriptors: counts.unnamed,
        node_descriptor_budget: counts.budget,
        log_file,
    })
}

pub(crate) async fn query_sessions(
    bridge: Arc<dyn RuntimeBridge>,
    wait_disconnected: bool,
) -> Response {
    let res = if wait_disconnected {
        bridge.sessions_once_disconnected().await
    } else {
        bridge.sessions().await
    };
    match res {
        Ok(sessions) => Response::ok(Reply::SessionList { sessions }),
        Err(BridgeError::ShuttingDown) => Response::error(ControlError::new(
            ErrorCode::ShuttingDown,
            "the server shut down before every data connection ended",
        )),
        Err(error) => Response::error(error.into_control_error()),
    }
}

pub(crate) fn into_response(result: Result<Reply, ControlError>) -> Response {
    match result {
        Ok(reply) => Response::ok(reply),
        Err(error) => Response::error(error),
    }
}

fn host_path_of(backing: &HostBacking) -> PathBuf {
    let mut path = PathBuf::from(backing.graft().as_str());
    for component in backing.relative() {
        path.push(OsStr::from_bytes(component.as_bytes()));
    }
    path
}

pub(crate) fn path_resolution(resolution: Resolution) -> PathResolution {
    match resolution {
        Resolution::HostBacked { backing, mode } => PathResolution::Host {
            mode: match mode {
                EffectiveMode::Rw => AdmittedMode::Rw,
                EffectiveMode::Ro => AdmittedMode::Ro,
                EffectiveMode::Immutable => AdmittedMode::Immutable,
            },
            host_path: host_path_of(&backing)
                .components()
                .collect::<PathBuf>()
                .to_string_lossy()
                .into_owned(),
        },
        Resolution::SynthesizedDir => PathResolution::Synthesized {},
        Resolution::Nonexistent => PathResolution::Absent {},
    }
}
