// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::error::Error;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use tempfile::TempDir;
use tokio::sync::oneshot;
use voidport_actor::{
    Actor, ActorContext, ActorHandle, ActorRunner, Control, IoPool, Reply as ActorReply,
    spawn_actor,
};
use voidport_control::{Listener, ListenerInfo, SessionSummary};

use super::ns_name;
use crate::{
    AddListenerError, BridgeError, BridgeFuture, DescriptorCounts, Environment, LoadedState,
    PersistError, RuntimeBridge, RuntimeEvent, StateConfig, StateService,
};

pub(crate) type PersistBox = Box<dyn FnOnce() -> Result<(), PersistError> + Send>;

pub(crate) enum MockMsg {
    Listeners {
        reply: ActorReply<Result<Vec<ListenerInfo>, BridgeError>>,
    },
    DescriptorCounts {
        reply: ActorReply<Result<DescriptorCounts, BridgeError>>,
    },
    Sessions {
        reply: ActorReply<Result<Vec<SessionSummary>, BridgeError>>,
    },
    SessionsOnceDisconnected {
        reply: ActorReply<Result<Vec<SessionSummary>, BridgeError>>,
    },
    AddListener {
        listener: Listener,
        persist: PersistBox,
        reply: ActorReply<Result<ListenerInfo, AddListenerError>>,
    },
    FinishAddListener {
        listener: Listener,
        info: ListenerInfo,
        persisted: Result<(), PersistError>,
        reply: ActorReply<Result<ListenerInfo, AddListenerError>>,
    },
    LookupListenerConfig {
        endpoint: String,
        reply: ActorReply<Result<Option<Listener>, BridgeError>>,
    },
    CloseListener {
        endpoint: String,
        reply: ActorReply<Result<bool, BridgeError>>,
    },
    Event(RuntimeEvent),
    TakeEvents {
        reply: ActorReply<Vec<RuntimeEvent>>,
    },
    SetFailNextBind(bool),
    SetFailNextActivate(bool),
    SetFailNextClose(bool),
    SetFailCounts(bool),
    SetBindGate {
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    },
    SetDisconnectWaiter {
        entered: Option<oneshot::Sender<()>>,
        waiter: Option<oneshot::Receiver<()>>,
    },
    CountRolledBack {
        reply: ActorReply<usize>,
    },
}

#[derive(Default)]
struct ListenerFaults {
    bind: bool,
    activate: bool,
    close: bool,
}

struct MockBridgeActor {
    active: BTreeMap<String, (Listener, ListenerInfo)>,
    events: Vec<RuntimeEvent>,
    rolled_back: usize,
    faults: ListenerFaults,
    fail_counts: bool,
    bind_gate: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    disconnect_waiter: Option<(Option<oneshot::Sender<()>>, oneshot::Receiver<()>)>,
}

impl Actor for MockBridgeActor {
    type Message = MockMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl std::future::Future<Output = Control<Self::Message>> + Send {
        match msg {
            MockMsg::Listeners { reply } => {
                let list = self.active.values().map(|(_, info)| info.clone()).collect();
                reply.send(Ok(list));
            }
            MockMsg::DescriptorCounts { reply } => {
                if self.fail_counts {
                    reply.send(Err(BridgeError::NotAttached));
                } else {
                    reply.send(Ok(DescriptorCounts {
                        resident: 11,
                        unnamed: 2,
                        budget: Some(1024),
                    }));
                }
            }
            MockMsg::Sessions { reply } => {
                let Ok(proj) = ns_name("proj") else {
                    reply.send(Err(BridgeError::ChannelClosed));
                    return std::future::ready(Control::Continue);
                };
                reply.send(Ok(vec![SessionSummary {
                    id: 7,
                    namespace: proj,
                    subpath: "/".to_owned(),
                    transport: "tcp".to_owned(),
                    peer: "127.0.0.1:4444".to_owned(),
                    connections: 1,
                    nodes: 3,
                    handles: 1,
                    subscribed: true,
                }]));
            }
            MockMsg::SessionsOnceDisconnected { reply } => {
                if let Some((entered, waiter)) = self.disconnect_waiter.take() {
                    ctx.spawn(async move {
                        if let Some(tx) = entered
                            && tx.send(()).is_err()
                        {
                            tracing::debug!("test waiter dropped");
                        }
                        if waiter.await.is_ok() {
                            reply.send(Ok(Vec::new()));
                        } else {
                            reply.send(Err(BridgeError::ShuttingDown));
                        }
                    });
                } else {
                    reply.send(Ok(Vec::new()));
                }
            }
            MockMsg::AddListener {
                listener,
                persist,
                reply,
            } => self.start_add_listener(listener, persist, reply, ctx),
            MockMsg::FinishAddListener {
                listener,
                info,
                persisted,
                reply,
            } => self.finish_add_listener(listener, info, persisted, reply),
            MockMsg::LookupListenerConfig { endpoint, reply } => {
                let cfg = self.active.get(&endpoint).map(|(cfg, _)| cfg.clone());
                reply.send(Ok(cfg));
            }
            MockMsg::CloseListener { endpoint, reply } => {
                if self.faults.close {
                    self.faults.close = false;
                    reply.send(Err(BridgeError::Close {
                        source: io::Error::other("close refused by holder"),
                    }));
                } else {
                    let removed = self.active.remove(&endpoint).is_some();
                    reply.send(Ok(removed));
                }
            }
            MockMsg::Event(event) => self.events.push(event),
            MockMsg::TakeEvents { reply } => reply.send(std::mem::take(&mut self.events)),
            MockMsg::SetFailNextBind(fail) => self.faults.bind = fail,
            MockMsg::SetFailNextActivate(fail) => self.faults.activate = fail,
            MockMsg::SetFailNextClose(fail) => self.faults.close = fail,
            MockMsg::SetFailCounts(fail) => self.fail_counts = fail,
            MockMsg::SetBindGate { entered, release } => self.bind_gate = Some((entered, release)),
            MockMsg::SetDisconnectWaiter { entered, waiter } => {
                self.disconnect_waiter = waiter.map(|w| (entered, w));
            }
            MockMsg::CountRolledBack { reply } => reply.send(self.rolled_back),
        }
        std::future::ready(Control::Continue)
    }
}

impl MockBridgeActor {
    fn start_add_listener(
        &mut self,
        listener: Listener,
        persist: PersistBox,
        reply: ActorReply<Result<ListenerInfo, AddListenerError>>,
        ctx: &mut ActorContext<MockMsg>,
    ) {
        if self.faults.bind {
            self.faults.bind = false;
            reply.send(Err(AddListenerError::Bridge(BridgeError::Bind {
                source: io::Error::from(io::ErrorKind::AddrInUse),
            })));
            return;
        }
        let info = listener_info(&listener);
        if self.active.contains_key(&info.endpoint) {
            reply.send(Err(AddListenerError::Bridge(
                BridgeError::ListenerAlreadyExists {
                    endpoint: info.endpoint,
                },
            )));
            return;
        }
        let weak = ctx.weak_self();
        let gate = self.bind_gate.take();
        ctx.spawn(async move {
            if let Some((entered, release)) = gate {
                if entered.send(()).is_err() {
                    tracing::debug!("bind gate receiver dropped");
                }
                if release.await.is_err() {
                    reply.send(Err(AddListenerError::Bridge(BridgeError::ShuttingDown)));
                    return;
                }
            }
            let persisted = tokio::task::spawn_blocking(persist)
                .await
                .unwrap_or_else(|err| {
                    Err(PersistError::NotCommitted {
                        path: PathBuf::from("state.toml"),
                        source: io::Error::other(err),
                    })
                });
            if let Some(handle) = weak.upgrade()
                && handle
                    .send(MockMsg::FinishAddListener {
                        listener,
                        info,
                        persisted,
                        reply,
                    })
                    .is_err()
            {
                tracing::debug!("mock bridge stopped before finishing add");
            }
        });
    }

    fn finish_add_listener(
        &mut self,
        listener: Listener,
        info: ListenerInfo,
        persisted: Result<(), PersistError>,
        reply: ActorReply<Result<ListenerInfo, AddListenerError>>,
    ) {
        if let Err(err) = persisted {
            self.rolled_back += 1;
            reply.send(Err(AddListenerError::Persist(err)));
            return;
        }
        if self.faults.activate {
            self.faults.activate = false;
            self.rolled_back += 1;
            reply.send(Err(AddListenerError::Bridge(BridgeError::ShuttingDown)));
            return;
        }
        drop(
            self.active
                .insert(info.endpoint.clone(), (listener, info.clone())),
        );
        reply.send(Ok(info));
    }
}

fn listener_info(listener: &Listener) -> ListenerInfo {
    let endpoint = match listener {
        Listener::Tcp { addr } => addr.to_string(),
        Listener::Unix { path } | Listener::VhostUser { path } => path.display().to_string(),
        Listener::Vsock { cid, port } => format!("{cid}:{port}"),
    };
    ListenerInfo::new(listener.transport(), endpoint)
}

pub(crate) struct MockBridge {
    handle: ActorHandle<MockMsg>,
}

impl MockBridge {
    pub(crate) fn spawn() -> (Arc<Self>, ActorRunner) {
        let (handle, runner) = spawn_actor(MockBridgeActor {
            active: BTreeMap::new(),
            events: Vec::new(),
            rolled_back: 0,
            faults: ListenerFaults::default(),
            fail_counts: false,
            bind_gate: None,
            disconnect_waiter: None,
        });
        (Arc::new(Self { handle }), runner)
    }

    pub(crate) async fn take_events(&self) -> Result<Vec<RuntimeEvent>, Box<dyn Error>> {
        Ok(self
            .handle
            .ask(|reply| MockMsg::TakeEvents { reply })
            .await?)
    }

    pub(crate) fn set_fail_next_bind(&self, fail: bool) -> Result<(), Box<dyn Error>> {
        Ok(self.handle.send(MockMsg::SetFailNextBind(fail))?)
    }

    pub(crate) fn set_fail_next_activate(&self, fail: bool) -> Result<(), Box<dyn Error>> {
        Ok(self.handle.send(MockMsg::SetFailNextActivate(fail))?)
    }

    pub(crate) fn set_fail_next_close(&self, fail: bool) -> Result<(), Box<dyn Error>> {
        Ok(self.handle.send(MockMsg::SetFailNextClose(fail))?)
    }

    pub(crate) fn set_fail_counts(&self, fail: bool) -> Result<(), Box<dyn Error>> {
        Ok(self.handle.send(MockMsg::SetFailCounts(fail))?)
    }

    pub(crate) fn set_bind_gate(
        &self,
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    ) -> Result<(), Box<dyn Error>> {
        Ok(self
            .handle
            .send(MockMsg::SetBindGate { entered, release })?)
    }

    pub(crate) fn set_disconnect_waiter(
        &self,
        entered: Option<oneshot::Sender<()>>,
        waiter: oneshot::Receiver<()>,
    ) -> Result<(), Box<dyn Error>> {
        Ok(self.handle.send(MockMsg::SetDisconnectWaiter {
            entered,
            waiter: Some(waiter),
        })?)
    }

    pub(crate) async fn rolled_back_count(&self) -> Result<usize, Box<dyn Error>> {
        Ok(self
            .handle
            .ask(|reply| MockMsg::CountRolledBack { reply })
            .await?)
    }
}

impl RuntimeBridge for MockBridge {
    fn listeners(&self) -> BridgeFuture<'_, Result<Vec<ListenerInfo>, BridgeError>> {
        let handle = self.handle.clone();
        Box::pin(async move {
            handle
                .ask(|reply| MockMsg::Listeners { reply })
                .await
                .map_err(|_| BridgeError::ShuttingDown)?
        })
    }

    fn descriptor_counts(&self) -> BridgeFuture<'_, Result<DescriptorCounts, BridgeError>> {
        let handle = self.handle.clone();
        Box::pin(async move {
            handle
                .ask(|reply| MockMsg::DescriptorCounts { reply })
                .await
                .map_err(|_| BridgeError::ShuttingDown)?
        })
    }

    fn sessions(&self) -> BridgeFuture<'_, Result<Vec<SessionSummary>, BridgeError>> {
        let handle = self.handle.clone();
        Box::pin(async move {
            handle
                .ask(|reply| MockMsg::Sessions { reply })
                .await
                .map_err(|_| BridgeError::ShuttingDown)?
        })
    }

    fn sessions_once_disconnected(
        &self,
    ) -> BridgeFuture<'_, Result<Vec<SessionSummary>, BridgeError>> {
        let handle = self.handle.clone();
        Box::pin(async move {
            handle
                .ask(|reply| MockMsg::SessionsOnceDisconnected { reply })
                .await
                .map_err(|_| BridgeError::ShuttingDown)?
        })
    }

    fn add_listener(
        &self,
        listener: Listener,
        persist: PersistBox,
    ) -> BridgeFuture<'_, Result<ListenerInfo, AddListenerError>> {
        let handle = self.handle.clone();
        Box::pin(async move {
            handle
                .ask(|reply| MockMsg::AddListener {
                    listener,
                    persist,
                    reply,
                })
                .await
                .map_err(|_| AddListenerError::Bridge(BridgeError::ShuttingDown))?
        })
    }

    fn lookup_listener_config(
        &self,
        endpoint: String,
    ) -> BridgeFuture<'_, Result<Option<Listener>, BridgeError>> {
        let handle = self.handle.clone();
        Box::pin(async move {
            handle
                .ask(|reply| MockMsg::LookupListenerConfig { endpoint, reply })
                .await
                .map_err(|_| BridgeError::ShuttingDown)?
        })
    }

    fn close_listener(&self, endpoint: String) -> BridgeFuture<'_, Result<bool, BridgeError>> {
        let handle = self.handle.clone();
        Box::pin(async move {
            handle
                .ask(|reply| MockMsg::CloseListener { endpoint, reply })
                .await
                .map_err(|_| BridgeError::ShuttingDown)?
        })
    }

    fn notify(&self, event: RuntimeEvent) {
        if self.handle.send(MockMsg::Event(event)).is_err() {
            tracing::debug!("mock bridge stopped before event");
        }
    }
}

pub(crate) fn spawn_service(
    dir: &TempDir,
    bridge: Arc<dyn RuntimeBridge>,
) -> Result<(StateService, ActorRunner, IoPool, PathBuf), Box<dyn Error>> {
    spawn_service_with_version(dir, bridge, "2.0.0-test")
}

pub(crate) fn spawn_service_with_version(
    dir: &TempDir,
    bridge: Arc<dyn RuntimeBridge>,
    version: &str,
) -> Result<(StateService, ActorRunner, IoPool, PathBuf), Box<dyn Error>> {
    let state_file = dir.path().join("state.toml");
    let control_socket = dir.path().join("control.sock");
    let config = StateConfig::new(
        &state_file,
        &control_socket,
        Environment::new(1000, 100, dir.path()),
        Some(dir.path().join("voidportd.log")),
        version,
    );
    let io = IoPool::new()?;
    let (service, runner) =
        StateService::spawn(config, LoadedState::default(), io.clone(), bridge)?;
    Ok((service, runner, io, state_file))
}
