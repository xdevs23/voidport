// SPDX-License-Identifier: AGPL-3.0-only

use std::future::{Future, ready};
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use voidport_control::{
    ControlError, ErrorCode, Listener, ListenerInfo, NamespaceName, SessionSummary,
};

use crate::document::render_error;
use crate::namespace::Namespace;
use crate::persist::PersistError;

pub type BridgeFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DescriptorCounts {
    pub resident: usize,
    pub unnamed: usize,
    pub budget: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NamespaceChange {
    Published {
        name: NamespaceName,
        namespace: Arc<Namespace>,
    },
    Removed {
        name: NamespaceName,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeEvent {
    NamespacesChanged { changes: Vec<NamespaceChange> },
    NamespaceDeleted(NamespaceName),
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BridgeError {
    #[error("cannot bind listener")]
    Bind {
        #[source]
        source: io::Error,
    },
    #[error("cannot close listener")]
    Close {
        #[source]
        source: io::Error,
    },
    #[error("the server is shutting down")]
    ShuttingDown,
    #[error("data listener {endpoint:?} does not exist")]
    ListenerNotFound { endpoint: String },
    #[error("listener {endpoint} is already active")]
    ListenerAlreadyExists { endpoint: String },
    #[error("the data plane is not attached")]
    NotAttached,
    #[error("bridge channel closed")]
    ChannelClosed,
}

impl BridgeError {
    #[must_use]
    pub fn into_control_error(self) -> ControlError {
        let code = match &self {
            Self::Bind { .. } => ErrorCode::BindFailed,
            Self::ShuttingDown => ErrorCode::ShuttingDown,
            Self::ListenerNotFound { .. } => ErrorCode::NotFound,
            Self::ListenerAlreadyExists { .. } => ErrorCode::AlreadyExists,
            Self::Close { .. } | Self::NotAttached | Self::ChannelClosed => ErrorCode::Internal,
        };
        ControlError::new(code, render_error(&self))
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AddListenerError {
    #[error(transparent)]
    Bridge(#[from] BridgeError),
    #[error(transparent)]
    Persist(#[from] PersistError),
}

impl AddListenerError {
    #[must_use]
    pub fn into_control_error(self) -> ControlError {
        match self {
            Self::Bridge(err) => err.into_control_error(),
            Self::Persist(err) => ControlError::new(ErrorCode::PersistFailed, render_error(&err)),
        }
    }
}

pub trait RuntimeBridge: Send + Sync + 'static {
    fn listeners(&self) -> BridgeFuture<'_, Result<Vec<ListenerInfo>, BridgeError>>;
    fn descriptor_counts(&self) -> BridgeFuture<'_, Result<DescriptorCounts, BridgeError>>;
    fn sessions(&self) -> BridgeFuture<'_, Result<Vec<SessionSummary>, BridgeError>>;
    fn sessions_once_disconnected(
        &self,
    ) -> BridgeFuture<'_, Result<Vec<SessionSummary>, BridgeError>>;
    fn add_listener(
        &self,
        listener: Listener,
        persist: Box<dyn FnOnce() -> Result<(), PersistError> + Send>,
    ) -> BridgeFuture<'_, Result<ListenerInfo, AddListenerError>>;
    fn lookup_listener_config(
        &self,
        endpoint: String,
    ) -> BridgeFuture<'_, Result<Option<Listener>, BridgeError>>;
    fn close_listener(&self, endpoint: String) -> BridgeFuture<'_, Result<bool, BridgeError>>;
    fn notify(&self, event: RuntimeEvent);
    fn retire_namespace(&self, _name: NamespaceName) -> BridgeFuture<'_, ()> {
        Box::pin(ready(()))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopBridge;

impl RuntimeBridge for NoopBridge {
    fn listeners(&self) -> BridgeFuture<'_, Result<Vec<ListenerInfo>, BridgeError>> {
        Box::pin(ready(Ok(Vec::new())))
    }

    fn descriptor_counts(&self) -> BridgeFuture<'_, Result<DescriptorCounts, BridgeError>> {
        Box::pin(ready(Ok(DescriptorCounts::default())))
    }

    fn sessions(&self) -> BridgeFuture<'_, Result<Vec<SessionSummary>, BridgeError>> {
        Box::pin(ready(Ok(Vec::new())))
    }

    fn sessions_once_disconnected(
        &self,
    ) -> BridgeFuture<'_, Result<Vec<SessionSummary>, BridgeError>> {
        Box::pin(ready(Ok(Vec::new())))
    }

    fn add_listener(
        &self,
        _listener: Listener,
        _persist: Box<dyn FnOnce() -> Result<(), PersistError> + Send>,
    ) -> BridgeFuture<'_, Result<ListenerInfo, AddListenerError>> {
        Box::pin(ready(Err(AddListenerError::Bridge(
            BridgeError::NotAttached,
        ))))
    }

    fn lookup_listener_config(
        &self,
        _endpoint: String,
    ) -> BridgeFuture<'_, Result<Option<Listener>, BridgeError>> {
        Box::pin(ready(Err(BridgeError::NotAttached)))
    }

    fn close_listener(&self, _endpoint: String) -> BridgeFuture<'_, Result<bool, BridgeError>> {
        Box::pin(ready(Err(BridgeError::NotAttached)))
    }

    fn notify(&self, _event: RuntimeEvent) {}
}
