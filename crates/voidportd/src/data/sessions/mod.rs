// SPDX-License-Identifier: AGPL-3.0-only

mod actor;

use std::collections::HashMap;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::{mpsc, watch};
use voidport_actor::{ActorHandle, ActorRunner, MemoryHandle, Reply, spawn_actor_with_memory};
use voidport_coherence::{ChannelId, CoherenceHandle, NoticeSink, SessionId as CohSessionId};
use voidport_control::SessionSummary;
use voidport_host::HostIdentity;
use voidport_locks::LockHandle;
use voidport_proto::ops::recall::Grants;
use voidport_rules::Name;
use voidport_state::{NamespaceChange, StateService};
use voidport_transport::subscribe::{RecallCovers, RecallNotice};

use self::actor::SessionsActor;
use crate::data::ResultTraceExt as _;
use crate::data::metadata::MetadataHandle;
use crate::data::node::NodeMove;
use crate::data::session::{AttachedConnection, SessionHandle, SessionInit};

pub(super) type AttachReply = Reply<Result<(SessionHandle, u64, AttachedConnection), Errno>>;

pub(super) struct DisconnectDone {
    pub(super) session_id: u64,
    pub(super) session_ended: bool,
    pub(super) session: SessionHandle,
    pub(super) reply: Option<Reply<()>>,
}

pub(super) enum SessionsMsg {
    AttachServices {
        coherence: CoherenceHandle,
        locks: LockHandle,
        state: StateService,
        metadata: MetadataHandle,
    },
    AttachSessionEnded {
        tx: mpsc::UnboundedSender<u64>,
    },
    AllocateId {
        reply: Reply<Result<u64, Errno>>,
    },
    RegisterAndAttach {
        init: Box<SessionInit>,
        dax_window: Option<ChannelId>,
        reply: AttachReply,
    },
    JoinAndAttach {
        session_id: u64,
        dax_window: Option<ChannelId>,
        reply: AttachReply,
    },
    CompleteJoin {
        session_id: u64,
        handle: SessionHandle,
        dax_window: Option<ChannelId>,
        attached: Result<AttachedConnection, Errno>,
        reply: AttachReply,
    },
    Disconnect {
        global_conn_id: u64,
        reply: Reply<()>,
    },
    CompleteDisconnect(DisconnectDone),
    DisconnectDrained,
    List {
        reply: Reply<Vec<SessionSummary>>,
    },
    ListOnceDisconnected {
        reply: Reply<Option<Vec<SessionSummary>>>,
    },
    NamespacesChanged {
        changes: Vec<NamespaceChange>,
    },
    RebindAll {
        moves: Vec<NodeMove>,
        reply: Reply<()>,
    },
    NotifyRemovedName {
        remover: u64,
        parent_host: HostIdentity,
        name: Name,
        identity: Option<HostIdentity>,
    },
    NotifyUnnamed {
        remover: u64,
        identity: HostIdentity,
        exclude_parent: Option<HostIdentity>,
        exclude_name: Option<Name>,
    },
    PushRecall {
        session_id: u64,
        notice: RecallNotice,
    },
    StopAll {
        reply: Reply<()>,
    },
}

#[derive(Clone, Debug)]
pub struct ConnectionRoute {
    pub session: SessionHandle,
    pub session_conn_id: u64,
    pub dax_window: Option<ChannelId>,
}

#[derive(Clone, Debug)]
pub struct SessionsHandle {
    inner: ActorHandle<SessionsMsg>,
    routes: watch::Receiver<Arc<HashMap<u64, ConnectionRoute>>>,
    sessions: watch::Receiver<Arc<Vec<SessionHandle>>>,
}

macro_rules! sessions_fire {
    ($(pub fn $name:ident(&self $(, $arg:ident : $ty:ty)*) => $variant:ident;)*) => {
        $(
            pub fn $name(&self $(, $arg: $ty)*) {
                self.inner.send(SessionsMsg::$variant { $($arg),* }).or_trace(stringify!($name));
            }
        )*
    };
}

impl SessionsHandle {
    #[must_use]
    pub fn spawn(memory: &MemoryHandle) -> (Self, ActorRunner) {
        let (routes_tx, routes) = watch::channel(Arc::new(HashMap::new()));
        let (sessions_tx, sessions) = watch::channel(Arc::new(Vec::new()));
        let actor = SessionsActor::new(sessions_tx, routes_tx, memory.clone());
        let (inner, runner) = spawn_actor_with_memory(actor, memory);
        (
            Self {
                inner,
                routes,
                sessions,
            },
            runner,
        )
    }

    sessions_fire! {
        pub fn attach_services(&self, coherence: CoherenceHandle, locks: LockHandle, state: StateService, metadata: MetadataHandle) => AttachServices;
        pub fn attach_session_ended(&self, tx: mpsc::UnboundedSender<u64>) => AttachSessionEnded;
        pub fn notify_namespaces_changed(&self, changes: Vec<NamespaceChange>) => NamespacesChanged;
        pub fn notify_removed_name(&self, remover: u64, parent_host: HostIdentity, name: Name, identity: Option<HostIdentity>) => NotifyRemovedName;
        pub fn notify_unnamed(&self, remover: u64, identity: HostIdentity, exclude_parent: Option<HostIdentity>, exclude_name: Option<Name>) => NotifyUnnamed;
    }

    #[must_use]
    pub fn active_sessions(&self) -> Arc<Vec<SessionHandle>> {
        Arc::clone(&self.sessions.borrow())
    }

    #[must_use]
    pub fn route(&self, global_conn_id: u64) -> Option<ConnectionRoute> {
        self.routes.borrow().get(&global_conn_id).cloned()
    }

    #[must_use]
    pub fn active_connection_count(&self) -> usize {
        self.routes.borrow().len()
    }

    #[must_use]
    pub fn subscribe_routes(&self) -> watch::Receiver<Arc<HashMap<u64, ConnectionRoute>>> {
        self.routes.clone()
    }

    pub async fn allocate_id(&self) -> Result<u64, Errno> {
        self.inner
            .ask(|reply| SessionsMsg::AllocateId { reply })
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub async fn register_and_attach(
        &self,
        init: SessionInit,
        dax_window: Option<ChannelId>,
    ) -> Result<(SessionHandle, u64, AttachedConnection), Errno> {
        self.inner
            .ask(|reply| SessionsMsg::RegisterAndAttach {
                init: Box::new(init),
                dax_window,
                reply,
            })
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub async fn join_and_attach(
        &self,
        session_id: u64,
        dax_window: Option<ChannelId>,
    ) -> Result<(SessionHandle, u64, AttachedConnection), Errno> {
        self.inner
            .ask(|reply| SessionsMsg::JoinAndAttach {
                session_id,
                dax_window,
                reply,
            })
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub async fn disconnect(&self, global_conn_id: u64) {
        self.inner
            .ask(|reply| SessionsMsg::Disconnect {
                global_conn_id,
                reply,
            })
            .await
            .or_trace("disconnect");
    }

    pub async fn list(&self) -> Vec<SessionSummary> {
        self.inner
            .ask(|reply| SessionsMsg::List { reply })
            .await
            .unwrap_or_default()
    }

    pub async fn list_once_disconnected(&self) -> Option<Vec<SessionSummary>> {
        self.inner
            .ask(|reply| SessionsMsg::ListOnceDisconnected { reply })
            .await
            .ok()
            .flatten()
    }

    pub async fn rebind_all(&self, moves: Vec<NodeMove>) {
        if !moves.is_empty() {
            self.inner
                .ask(|reply| SessionsMsg::RebindAll { moves, reply })
                .await
                .or_trace("rebind_all");
        }
    }

    pub fn cancel_all_waits(&self) {
        for session in self.active_sessions().iter() {
            session.cancel_all_waits();
        }
    }

    pub async fn stop_all(&self) {
        self.inner
            .ask(|reply| SessionsMsg::StopAll { reply })
            .await
            .or_trace("stop_all");
    }
}

impl NoticeSink for SessionsHandle {
    fn send_recall(&self, session_id: CohSessionId, recall_id: u64, node_id: u64, covers: Grants) {
        self.inner
            .send(SessionsMsg::PushRecall {
                session_id: session_id.0,
                notice: RecallNotice {
                    node_id,
                    recall: recall_id,
                    covers: RecallCovers::Grants(covers),
                },
            })
            .or_trace("send_recall");
    }

    fn send_window_recall(
        &self,
        session_id: CohSessionId,
        recall_id: u64,
        node_id: u64,
        from_offset: u64,
    ) {
        self.inner
            .send(SessionsMsg::PushRecall {
                session_id: session_id.0,
                notice: RecallNotice {
                    node_id,
                    recall: recall_id,
                    covers: RecallCovers::WindowFrom(from_offset),
                },
            })
            .or_trace("send_window_recall");
    }
}
