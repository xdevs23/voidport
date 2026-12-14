// SPDX-License-Identifier: AGPL-3.0-only

#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod callback;
pub mod endpoint;
pub mod holder;
pub mod listener;
pub mod scale;
pub mod stream;
pub mod subscribe;
pub mod virtio;
pub mod vsock;
pub mod wire;

pub use callback::{
    DeferredWrite, FrameOutcome, HelloAccepted, HelloLimits, HelloOutcome, Peer, ReadPlan,
    RequestHandler, SharedFd, StreamRoute, TransferFd, WriteCommit, WritePlan, WriteTarget,
};
pub use endpoint::{
    BoundListener, BoundSocket, Endpoint, HandedUnixSocket, HeldId, HeldListener, ListenerError,
    ListenerSockets, Socket, SocketTransport, SocketsError, Transport, reconcile,
};
pub use holder::{
    Answer, END_BEFORE_READY, Ended, HandOver, Handed, Held, Holder, HolderError, Launch,
    LockDescriptors, Outgoing, PairEnd, PairError, Ready, Serving, StopRequests, Stopped, ToHolder,
    UNEXPECTED_END, hold, hold_in_process, serve,
};
pub use listener::{
    AddError, CloseError, DataListeners, ListenerServices, ListenersController, ListenersStopped,
};
pub use scale::{AcceptGate, EvictionCallback, NoopEviction, is_transient_accept_error};
pub use stream::{
    DataStream, HandedReader, HandedStream, HandedWriter, StreamConfig, handed_stream_from_fd,
    serve_stream, serve_stream_after_hello, validate_hello_header,
};
pub use subscribe::{
    Delta, NoticeError, NoticeProvider, NoticeSink, NotificationQueue, RecallCovers, RecallNotice,
    RemovedName, ShareChange, ShareEntry, ShareKind, ShareMode, ShareSet, ShareUpdate, Snapshot,
    Wake, pump_notifications,
};
pub use virtio::{Conversation, DaxShmemBackend, VhostUserConfig, serve_vhost_user};

#[cfg(test)]
mod tests;
