// SPDX-License-Identifier: AGPL-3.0-only

mod accept;
mod actor;

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinSet;
use voidport_actor::{ActorHandle, ActorRunner, IoPool, MemoryHandle, spawn_actor};
use voidport_control::{Listener, ListenerInfo};
use voidport_vhost::window_files::{NoWindow, WindowFiles};

use crate::callback::RequestHandler;
use crate::endpoint::{HeldListener, ListenerSockets, SocketsError};
use crate::scale::AcceptGate;

use actor::{ListenersActor, ListenersMsg, Live};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("listeners actor has stopped")]
pub struct ListenersStopped;

#[derive(Debug, Error)]
pub enum CloseError {
    #[error(transparent)]
    Stopped(#[from] ListenersStopped),
    #[error(transparent)]
    Sockets(#[from] SocketsError),
}

#[derive(Debug)]
pub enum AddError<E> {
    Bind(SocketsError),
    Persist(E),
    Stopped,
}

pub struct ListenerServices<H> {
    pub handler: Arc<H>,
    pub sockets: Arc<dyn ListenerSockets>,
    pub io_pool: IoPool,
    pub memory: Option<MemoryHandle>,
    pub accept_gate: AcceptGate,
    pub window_files: Arc<dyn WindowFiles + Send + Sync>,
    pub dax_window_len: u64,
}

impl<H> ListenerServices<H> {
    #[must_use]
    pub fn new(
        handler: Arc<H>,
        sockets: Arc<dyn ListenerSockets>,
        io_pool: IoPool,
        accept_gate: AcceptGate,
    ) -> Self {
        Self {
            handler,
            sockets,
            io_pool,
            memory: None,
            accept_gate,
            window_files: Arc::new(NoWindow),
            dax_window_len: 0,
        }
    }
}

pub struct DataListeners<H> {
    handler: Arc<H>,
    controller: ListenersController,
    runner: Option<ActorRunner>,
}

#[derive(Clone)]
pub struct ListenersController {
    sockets: Arc<dyn ListenerSockets>,
    io_pool: IoPool,
    handle: ActorHandle<ListenersMsg>,
}

impl fmt::Debug for ListenersController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenersController")
            .finish_non_exhaustive()
    }
}

impl ListenersController {
    /// # Errors
    /// Returns [`ListenersStopped`] if the listeners actor has stopped.
    pub async fn info(&self) -> Result<Vec<ListenerInfo>, ListenersStopped> {
        self.handle
            .ask(|reply| ListenersMsg::Info { reply })
            .await
            .map_err(|_| ListenersStopped)
    }

    /// # Errors
    /// Returns [`ListenersStopped`] if the listeners actor has stopped.
    pub async fn is_empty(&self) -> Result<bool, ListenersStopped> {
        self.handle
            .ask(|reply| ListenersMsg::IsEmpty { reply })
            .await
            .map_err(|_| ListenersStopped)
    }

    /// # Errors
    /// Returns [`ListenersStopped`] if the listeners actor has stopped.
    pub async fn duplicate(
        &self,
        config: &Listener,
    ) -> Result<Option<ListenerInfo>, ListenersStopped> {
        self.handle
            .ask(|reply| ListenersMsg::Duplicate {
                config: config.clone(),
                reply,
            })
            .await
            .map_err(|_| ListenersStopped)
    }

    /// # Errors
    /// Returns [`ListenersStopped`] if the listeners actor has stopped.
    pub async fn configured(&self, endpoint: &str) -> Result<Option<Listener>, ListenersStopped> {
        self.handle
            .ask(|reply| ListenersMsg::Configured {
                endpoint: endpoint.to_owned(),
                reply,
            })
            .await
            .map_err(|_| ListenersStopped)
    }

    /// # Errors
    /// Returns [`AddError`] if binding, persistence, or actor installation fails.
    pub async fn add<E: Send + 'static>(
        &self,
        config: Listener,
        persist: impl FnOnce() -> Result<(), E> + Send + 'static,
    ) -> Result<ListenerInfo, AddError<E>> {
        let sockets = Arc::clone(&self.sockets);
        let cfg = config.clone();
        let bound = self
            .io_pool
            .spawn(move || sockets.bind(&cfg))
            .await
            .map_err(|_| AddError::Stopped)?
            .map_err(AddError::Bind)?;

        let id = bound.id;
        let persist_res = self
            .io_pool
            .spawn(persist)
            .await
            .map_err(|_| AddError::Stopped)?;
        if let Err(err) = persist_res {
            drop(bound);
            self.rollback_holder_socket(id).await;
            return Err(AddError::Persist(err));
        }

        if let Ok(info) = self
            .handle
            .ask(|reply| ListenersMsg::InstallListener {
                listener: bound,
                reply,
            })
            .await
        {
            Ok(info)
        } else {
            self.rollback_holder_socket(id).await;
            Err(AddError::Stopped)
        }
    }

    async fn rollback_holder_socket(&self, id: crate::endpoint::HeldId) {
        let sockets = Arc::clone(&self.sockets);
        match self.io_pool.spawn(move || sockets.close(id)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!(?id, %error, "failed to close listener in holder during rollback");
            }
            Err(error) => {
                tracing::warn!(?id, %error, "io pool closed while rolling back listener socket");
            }
        }
    }

    /// # Errors
    /// Returns [`CloseError`] if the actor has stopped or closing in the holder fails.
    pub async fn close(&self, endpoint: &str) -> Result<bool, CloseError> {
        let Some((id, accept_loop)) = self
            .handle
            .ask(|reply| ListenersMsg::RemoveListener {
                endpoint: endpoint.to_owned(),
                reply,
            })
            .await
            .map_err(|_| CloseError::Stopped(ListenersStopped))?
        else {
            return Ok(false);
        };
        if let Some(loop_handle) = accept_loop {
            loop_handle.stop_tx.send_modify(|flag| *flag = true);
            if let Err(err) = loop_handle.task.await {
                tracing::error!(error = %err, "listener accept loop panicked on close");
            }
        }
        let sockets = Arc::clone(&self.sockets);
        match self.io_pool.spawn(move || sockets.close(id)).await {
            Ok(res) => res.map(|()| true).map_err(CloseError::Sockets),
            Err(_) => Err(CloseError::Stopped(ListenersStopped)),
        }
    }
}

impl<H> fmt::Debug for DataListeners<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataListeners").finish_non_exhaustive()
    }
}

impl<H: RequestHandler> DataListeners<H> {
    #[must_use]
    pub fn new(listeners: Vec<HeldListener>, services: ListenerServices<H>) -> Self {
        let (drain_tx, draining) = watch::channel(false);
        let live = listeners.into_iter().map(Live::bound).collect();
        let actor = ListenersActor {
            handler: Arc::clone(&services.handler),
            io_pool: services.io_pool.clone(),
            memory: services.memory,
            accept_gate: services.accept_gate,
            window_files: services.window_files,
            dax_window_len: services.dax_window_len,
            drain_tx: Some(drain_tx),
            draining,
            serving: false,
            live,
            stream_tasks: Vec::new(),
            conversations: Vec::new(),
        };
        let (handle, runner) = spawn_actor(actor);
        Self {
            handler: services.handler,
            controller: ListenersController {
                sockets: services.sockets,
                io_pool: services.io_pool,
                handle,
            },
            runner: Some(runner),
        }
    }

    #[must_use]
    pub fn controller(&self) -> ListenersController {
        self.controller.clone()
    }

    /// # Errors
    /// Returns [`ListenersStopped`] if the listeners actor has stopped.
    pub async fn info(&self) -> Result<Vec<ListenerInfo>, ListenersStopped> {
        self.controller.info().await
    }

    /// # Errors
    /// Returns [`ListenersStopped`] if the listeners actor has stopped.
    pub async fn is_empty(&self) -> Result<bool, ListenersStopped> {
        self.controller.is_empty().await
    }

    /// # Errors
    /// Returns [`ListenersStopped`] if the listeners actor has stopped.
    pub async fn duplicate(
        &self,
        config: &Listener,
    ) -> Result<Option<ListenerInfo>, ListenersStopped> {
        self.controller.duplicate(config).await
    }

    /// # Errors
    /// Returns [`ListenersStopped`] if the listeners actor has stopped.
    pub async fn configured(&self, endpoint: &str) -> Result<Option<Listener>, ListenersStopped> {
        self.controller.configured(endpoint).await
    }

    /// # Errors
    /// Returns [`AddError`] if binding, persistence, or actor installation fails.
    pub async fn add<E: Send + 'static>(
        &self,
        config: Listener,
        persist: impl FnOnce() -> Result<(), E> + Send + 'static,
    ) -> Result<ListenerInfo, AddError<E>> {
        self.controller.add(config, persist).await
    }

    /// # Errors
    /// Returns [`CloseError`] if the actor has stopped or closing in the holder fails.
    pub async fn close(&self, endpoint: &str) -> Result<bool, CloseError> {
        self.controller.close(endpoint).await
    }

    pub async fn serve(mut self, shutdown: impl Future<Output = ()> + Send) {
        if self
            .controller
            .handle
            .ask(|reply| ListenersMsg::StartServing { reply })
            .await
            .is_err()
        {
            return;
        }
        shutdown.await;
        self.stop_all().await;
    }

    async fn stop_all(&mut self) {
        if let Ok(accept_loops) = self
            .controller
            .handle
            .ask(|reply| ListenersMsg::StopAcceptLoops { reply })
            .await
        {
            for accept_loop in &accept_loops {
                accept_loop.stop_tx.send_modify(|flag| *flag = true);
            }
            for accept_loop in accept_loops {
                if let Err(err) = accept_loop.task.await {
                    tracing::error!(error = %err, "listener accept loop failed during shutdown");
                }
            }
        }

        let Ok(bundle) = self
            .controller
            .handle
            .ask(|reply| ListenersMsg::TakeConnectionsForShutdown { reply })
            .await
        else {
            return;
        };

        self.handler.on_pre_drain().await;

        if let Some(drain_tx) = bundle.drain_tx {
            drain_tx.send_modify(|flag| *flag = true);
        }

        let conversations = bundle.conversations;
        if !conversations.is_empty()
            && let Err(err) = self
                .controller
                .io_pool
                .spawn(move || {
                    for conv in conversations {
                        conv.end();
                    }
                })
                .await
        {
            tracing::error!(error = %err, "failed to stop vhost-user conversations");
        }

        let mut join_set = JoinSet::new();
        for task in bundle.stream_tasks {
            drop(join_set.spawn(async move {
                if let Err(err) = task.await {
                    tracing::error!(error = %err, "stream connection task panicked");
                }
            }));
        }
        while join_set.join_next().await.is_some() {}

        if let Some(runner) = self.runner.take()
            && let Err(err) = runner.stop().await
        {
            tracing::error!(error = %err, "listeners actor failed on shutdown");
        }
    }
}
