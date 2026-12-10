// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, mpsc};

use tokio::sync::watch;
use voidport_actor::{ActorRunner, IoPool, ManualPressure, MemoryCoordinator, MemoryHandle};
use voidport_control::{ControlError, ErrorCode, ListenerInfo, Request, Response, SessionSummary};
use voidport_locks::LockHandle;
use voidport_state::{Environment, LoadedState, NoopBridge, Snapshot, StateConfig, StateService};

use crate::data::descriptor_budget::DescriptorLimit;
use crate::data::session::SessionHandle;
use crate::data::sessions::SessionsHandle;

pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug)]
pub enum Handled {
    Answered(Response),
}

#[derive(Clone, Debug)]
pub struct SessionLocksView {
    waiting: usize,
}

impl SessionLocksView {
    #[must_use]
    pub const fn waiting_requests(&self) -> usize {
        self.waiting
    }
}

#[derive(Clone, Debug)]
pub struct SessionView {
    session: SessionHandle,
    locks: SessionLocksView,
}

impl SessionView {
    #[must_use]
    pub fn token(&self) -> &str {
        self.session.token()
    }

    #[must_use]
    pub const fn locks(&self) -> &SessionLocksView {
        &self.locks
    }
}

#[derive(Clone, Debug)]
pub struct SessionsView {
    sessions: Option<SessionsHandle>,
    locks: Option<LockHandle>,
}

impl SessionsView {
    pub fn walk(&self, mut f: impl FnMut(&SessionView)) {
        let Some(sessions) = &self.sessions else {
            return;
        };
        let list = sessions.active_sessions();
        let mut remaining = self.locks.as_ref().map_or(0, LockHandle::waiting_count);
        for session in list.iter() {
            let waiting = session.waiting_locks().min(remaining);
            remaining = remaining.saturating_sub(waiting);
            f(&SessionView {
                session: session.clone(),
                locks: SessionLocksView { waiting },
            });
        }
    }

    pub async fn list(&self) -> Vec<SessionSummary> {
        match &self.sessions {
            Some(sessions) => sessions.list().await,
            None => Vec::new(),
        }
    }
}

struct OwnedActors {
    runtime: tokio::runtime::Runtime,
    state_runner: Option<ActorRunner>,
    io_pool: Option<IoPool>,
    coordinator: Option<MemoryCoordinator>,
}

impl Drop for OwnedActors {
    fn drop(&mut self) {
        let (state_runner, io_pool, coordinator) = (
            self.state_runner.take(),
            self.io_pool.take(),
            self.coordinator.take(),
        );
        self.runtime.block_on(async {
            if let Some(runner) = state_runner
                && let Err(err) = runner.stop().await
            {
                tracing::debug!(%err, "state runner stopped with error");
            }
            if let Some(pool) = io_pool {
                pool.close().await;
            }
            if let Some(coord) = coordinator {
                coord.stop().await;
            }
        });
    }
}

enum RuntimeMode {
    External(tokio::runtime::Handle),
    Owned(OwnedActors),
    Unavailable,
}

pub struct Service {
    state: Option<StateService>,
    fallback_snapshot: Arc<Snapshot>,
    sessions: SessionsView,
    memory: Option<MemoryHandle>,
    listeners: watch::Receiver<Vec<ListenerInfo>>,
    runtime: RuntimeMode,
}

impl fmt::Debug for Service {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Service").finish_non_exhaustive()
    }
}

impl Service {
    #[must_use]
    pub(crate) fn from_daemon(
        state: StateService,
        fallback_snapshot: Arc<Snapshot>,
        sessions: SessionsHandle,
        locks: LockHandle,
        memory: MemoryHandle,
        listeners: watch::Receiver<Vec<ListenerInfo>>,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            state: Some(state),
            fallback_snapshot,
            sessions: SessionsView {
                sessions: Some(sessions),
                locks: Some(locks),
            },
            memory: Some(memory),
            listeners,
            runtime: RuntimeMode::External(runtime),
        }
    }

    #[must_use]
    pub fn new(
        state_file: impl Into<PathBuf>,
        control_socket: impl Into<PathBuf>,
        environment: Environment,
        loaded: LoadedState,
        _descriptor_limit: DescriptorLimit,
        log_file: Option<PathBuf>,
    ) -> Self {
        let fallback_snapshot = Arc::new(Snapshot {
            document: loaded.document.clone(),
            registry: loaded.registry.clone(),
        });
        let (_, listeners) = watch::channel(Vec::new());
        let config = StateConfig::new(
            state_file,
            control_socket,
            environment,
            log_file,
            SERVER_VERSION,
        );
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(err) => {
                tracing::error!(%err, "failed to create control service runtime");
                return Self {
                    state: None,
                    fallback_snapshot,
                    sessions: SessionsView {
                        sessions: None,
                        locks: None,
                    },
                    memory: None,
                    listeners,
                    runtime: RuntimeMode::Unavailable,
                };
            }
        };
        let (state, memory, state_runner, io_pool, coordinator) = runtime.block_on(async {
            let (_pressure, source) = ManualPressure::new();
            let (memory, coordinator) = MemoryCoordinator::start(source);
            let io_pool = match IoPool::new() {
                Ok(pool) => pool,
                Err(err) => {
                    tracing::error!(%err, "failed to create control service I/O pool");
                    return (None, memory, None, None, coordinator);
                }
            };
            match StateService::spawn_with_memory(
                config,
                loaded,
                io_pool.clone(),
                Arc::new(NoopBridge),
                &memory,
            ) {
                Ok((state, runner)) => (
                    Some(state),
                    memory,
                    Some(runner),
                    Some(io_pool),
                    coordinator,
                ),
                Err(err) => {
                    tracing::error!(%err, "failed to start control state service");
                    (None, memory, None, Some(io_pool), coordinator)
                }
            }
        });
        Self {
            state,
            fallback_snapshot,
            sessions: SessionsView {
                sessions: None,
                locks: None,
            },
            memory: Some(memory),
            listeners,
            runtime: RuntimeMode::Owned(OwnedActors {
                runtime,
                state_runner,
                io_pool,
                coordinator: Some(coordinator),
            }),
        }
    }

    fn run_blocking<T: Send + 'static>(
        &self,
        fut: impl Future<Output = T> + Send + 'static,
    ) -> Option<T> {
        match &self.runtime {
            RuntimeMode::External(handle) => {
                let (tx, rx) = mpsc::sync_channel(1);
                drop(handle.spawn(async move { drop(tx.send(fut.await)) }));
                rx.recv().ok()
            }
            RuntimeMode::Owned(owned) => Some(owned.runtime.block_on(fut)),
            RuntimeMode::Unavailable => None,
        }
    }

    #[must_use]
    pub fn listeners(&self) -> Vec<ListenerInfo> {
        self.listeners.borrow().clone()
    }

    #[must_use]
    pub fn sessions(&self) -> SessionsView {
        self.sessions.clone()
    }

    #[must_use]
    pub fn memory(&self) -> Option<MemoryHandle> {
        self.memory.clone()
    }

    #[must_use]
    pub fn snapshot(&self) -> Arc<Snapshot> {
        let Some(state) = self.state.clone() else {
            return Arc::clone(&self.fallback_snapshot);
        };
        self.run_blocking(async move { state.snapshot().await.ok() })
            .flatten()
            .unwrap_or_else(|| Arc::clone(&self.fallback_snapshot))
    }

    #[must_use]
    pub fn handle(&self, request: Request) -> Handled {
        let shutdown = || {
            Response::error(ControlError::new(
                ErrorCode::ShuttingDown,
                "the server is shutting down",
            ))
        };
        let Some(state) = self.state.clone() else {
            return Handled::Answered(shutdown());
        };
        Handled::Answered(
            self.run_blocking(async move { state.request(request).await })
                .unwrap_or_else(shutdown),
        )
    }
}
