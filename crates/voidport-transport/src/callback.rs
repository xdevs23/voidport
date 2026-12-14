// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::pin::Pin;
use std::sync::Arc;

use rustix::io::{Errno, ReadWriteFlags};
use tokio::sync::{oneshot, watch};
pub use voidport_host::{SharedFd, TransferFd};
use voidport_linux_limits::LIMITS;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::file::{ReadRequest, WriteRequest};
use voidport_proto::ops::handshake::TOKEN_LEN_MAX;

use crate::endpoint::Transport;
use crate::subscribe::{NoticeProvider, NotificationQueue};
use crate::virtio::dax::DaxShmemBackend;
use crate::wire::{FileOffset, Transfer};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    transport: Transport,
    address: String,
}

impl Peer {
    #[must_use]
    pub fn new(transport: Transport, address: impl Into<String>) -> Self {
        Self {
            transport,
            address: address.into(),
        }
    }

    #[must_use]
    pub const fn transport(&self) -> Transport {
        self.transport
    }

    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HelloLimits {
    pub max_namespace_len: usize,
    pub max_token_len: usize,
}

impl Default for HelloLimits {
    fn default() -> Self {
        Self {
            max_namespace_len: LIMITS.name_max as usize,
            max_token_len: TOKEN_LEN_MAX,
        }
    }
}

pub struct HelloAccepted {
    pub connection_id: u64,
    pub reply_bytes: Vec<u8>,
    pub notifications: Option<(NotificationQueue, Arc<dyn NoticeProvider>)>,
    pub close: Option<watch::Receiver<bool>>,
}

pub enum HelloOutcome {
    Accepted(Box<HelloAccepted>),
    Refused(Errno),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamRoute {
    Local,
    HandOff(u64),
    Refuse(Errno),
}

pub enum FrameOutcome {
    Reply(Vec<u8>),
    Fixed(FixedFrame),
    FixedThen(FixedFrame, oneshot::Sender<()>),
    Silent,
    Error(Errno),
}

pub enum ReadPlan {
    Ready {
        fd: SharedFd,
        transfer: Transfer,
        offset: FileOffset,
        size: u64,
        flags: u32,
        stop_ahead: Option<watch::Receiver<bool>>,
    },
    Error(Errno),
}

pub type WriteCommit = Box<dyn FnOnce(BorrowedFd<'_>) + Send>;

pub struct WriteTarget {
    pub fd: SharedFd,
    pub on_written: Option<WriteCommit>,
}

impl WriteTarget {
    #[must_use]
    pub fn new(fd: SharedFd) -> Self {
        Self {
            fd,
            on_written: None,
        }
    }

    #[must_use]
    pub fn with_commit(fd: SharedFd, on_written: WriteCommit) -> Self {
        Self {
            fd,
            on_written: Some(on_written),
        }
    }
}

pub type DeferredWrite = Pin<Box<dyn Future<Output = Result<WriteTarget, Errno>> + Send>>;

pub enum WritePlan {
    Streamed {
        target: WriteTarget,
        transfer: Transfer,
        flags: ReadWriteFlags,
        offset: FileOffset,
    },
    Collected {
        target: WriteTarget,
        transfer: Transfer,
        flags: ReadWriteFlags,
        offset: FileOffset,
    },
    Deferred {
        ready: DeferredWrite,
        transfer: Transfer,
        flags: ReadWriteFlags,
        offset: FileOffset,
    },
    Error(Errno),
}

pub trait RequestHandler: Send + Sync + 'static {
    fn hello_limits(&self) -> HelloLimits {
        HelloLimits::default()
    }

    fn on_hello(
        &self,
        peer: &Peer,
        request_id: u64,
        frame_bytes: Vec<u8>,
        dax: Option<DaxShmemBackend>,
    ) -> impl Future<Output = HelloOutcome> + Send;

    fn on_frame(
        &self,
        connection_id: u64,
        request_id: u64,
        opcode: Opcode,
        frame_bytes: Vec<u8>,
    ) -> impl Future<Output = FrameOutcome> + Send;

    fn on_prepare_read(
        &self,
        connection_id: u64,
        request_id: u64,
        request: ReadRequest,
    ) -> impl Future<Output = ReadPlan> + Send;

    fn on_prepare_write(
        &self,
        connection_id: u64,
        request_id: u64,
        node_id: u64,
        request: WriteRequest,
    ) -> impl Future<Output = WritePlan> + Send;

    fn on_store_write_reply(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _reply_bytes: Vec<u8>,
    ) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    fn on_cancel(
        &self,
        _connection_id: u64,
        _target_request_id: u64,
    ) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    fn on_connection_closing(&self, _connection_id: u64) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    fn on_unmap_dax(&self, _connection_id: u64) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    fn on_disconnect(&self, _connection_id: u64) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    fn on_pre_drain(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    fn route_hello(
        &self,
        _peer: &Peer,
        _request_id: u64,
        _frame_bytes: &[u8],
    ) -> impl Future<Output = StreamRoute> + Send {
        std::future::ready(StreamRoute::Local)
    }

    fn handoff_stream(
        &self,
        _target: u64,
        _peer: Peer,
        _request_id: u64,
        _frame_bytes: Vec<u8>,
        _fd: OwnedFd,
    ) -> impl Future<Output = Result<(), Errno>> + Send {
        std::future::ready(Err(Errno::OPNOTSUPP))
    }

    fn route_vhost_user(&self, _peer: &Peer) -> impl Future<Output = Option<u64>> + Send {
        std::future::ready(None)
    }

    fn handoff_vhost_user(
        &self,
        _target: u64,
        _peer: Peer,
        _fd: OwnedFd,
    ) -> impl Future<Output = Result<(), Errno>> + Send {
        std::future::ready(Err(Errno::OPNOTSUPP))
    }

    fn cancel_handoff(&self, _target: u64) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}
