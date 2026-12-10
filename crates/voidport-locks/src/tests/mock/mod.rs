// SPDX-License-Identifier: AGPL-3.0-only

mod kernel;

use std::fmt;
use std::os::fd::BorrowedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use rustix::io::Errno;

use crate::types::{
    FlockMode, HostLockBackend, HostLockFd, HostLockToken, LockConflict, LockDescriptor,
    LockInterrupt, LockKind, LockRange,
};

use self::kernel::MockKernel;

pub(super) fn must<T, E: fmt::Debug>(res: Result<T, E>) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("unexpected error: {err:?}"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct MockFileId(pub(super) u64);

struct MockDescriptor;

impl LockDescriptor for MockDescriptor {
    fn as_fd(&self) -> Option<BorrowedFd<'_>> {
        None
    }
}

enum MockCmd {
    OpenFd {
        token: HostLockToken,
        file: MockFileId,
        reply: mpsc::SyncSender<()>,
    },
    OfdSet {
        token: HostLockToken,
        writable: bool,
        kind: LockKind,
        range: LockRange,
        reply: mpsc::SyncSender<Result<(), Errno>>,
    },
    OfdGet {
        token: HostLockToken,
        kind: LockKind,
        range: LockRange,
        reply: mpsc::SyncSender<Result<Option<LockConflict>, Errno>>,
    },
    OfdSetWaiting {
        token: HostLockToken,
        writable: bool,
        kind: LockKind,
        range: LockRange,
        interrupt_id: u64,
        reply: mpsc::SyncSender<Result<(), Errno>>,
    },
    FlockSet {
        token: HostLockToken,
        mode: FlockMode,
        reply: mpsc::SyncSender<Result<(), Errno>>,
    },
    FlockUnlock {
        token: HostLockToken,
        reply: mpsc::SyncSender<Result<(), Errno>>,
    },
    FlockSetWaiting {
        token: HostLockToken,
        mode: FlockMode,
        interrupt_id: u64,
        reply: mpsc::SyncSender<Result<(), Errno>>,
    },
    Interrupt {
        interrupt_id: u64,
        cancelled: bool,
    },
    SetGrantOnCancel {
        enabled: bool,
        reply: mpsc::SyncSender<()>,
    },
    QueryRecords {
        token: HostLockToken,
        reply: mpsc::SyncSender<Vec<(LockKind, LockRange)>>,
    },
    QueryFlock {
        token: HostLockToken,
        reply: mpsc::SyncSender<Option<FlockMode>>,
    },
    QueryFlockOps {
        token: HostLockToken,
        reply: mpsc::SyncSender<Vec<FlockOp>>,
    },
    Shutdown,
}

#[derive(Debug)]
pub(super) struct MockInterrupt {
    id: u64,
    cancelled: AtomicBool,
    preempted: AtomicBool,
    cmd_tx: mpsc::Sender<MockCmd>,
}

impl MockInterrupt {
    fn is_ended(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst) || self.preempted.load(Ordering::SeqCst)
    }
}

impl LockInterrupt for MockInterrupt {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        send_cmd(
            &self.cmd_tx,
            MockCmd::Interrupt {
                interrupt_id: self.id,
                cancelled: true,
            },
        );
    }

    fn preempt(&self) {
        self.preempted.store(true, Ordering::SeqCst);
        send_cmd(
            &self.cmd_tx,
            MockCmd::Interrupt {
                interrupt_id: self.id,
                cancelled: false,
            },
        );
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum WaitEvent {
    RecordEntered {
        token: HostLockToken,
        kind: LockKind,
    },
    FlockEntered {
        token: HostLockToken,
        mode: FlockMode,
    },
    RecordPreempted {
        token: HostLockToken,
    },
    FlockPreempted {
        token: HostLockToken,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FlockOp {
    Set(FlockMode),
    Unlock,
}

fn send_cmd(tx: &mpsc::Sender<MockCmd>, cmd: MockCmd) {
    if tx.send(cmd).is_err() {
        tracing::trace!("mock kernel already stopped");
    }
}

pub(super) struct MockHostBackend {
    cmd_tx: mpsc::Sender<MockCmd>,
    next_token: AtomicU64,
    next_interrupt: AtomicU64,
    thread: Option<JoinHandle<()>>,
}

impl MockHostBackend {
    pub(super) fn new() -> (Arc<Self>, tokio::sync::mpsc::UnboundedReceiver<WaitEvent>) {
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (event_tx, event_rx) = tokio::sync::mpsc::unbounded_channel();
        let kernel = MockKernel::new(event_tx);
        let thread = must(
            thread::Builder::new()
                .name("mock-host-locks".into())
                .spawn(move || kernel.run(&cmd_rx)),
        );
        (
            Arc::new(Self {
                cmd_tx,
                next_token: AtomicU64::new(1),
                next_interrupt: AtomicU64::new(1),
                thread: Some(thread),
            }),
            event_rx,
        )
    }

    pub(super) fn open_fd(&self, file: MockFileId, writable: bool) -> HostLockFd {
        let token = HostLockToken(self.next_token.fetch_add(1, Ordering::Relaxed));
        must(self.call(|reply| MockCmd::OpenFd { token, file, reply }));
        HostLockFd::new(token, writable, Arc::new(MockDescriptor))
    }

    pub(super) fn set_grant_on_cancel(&self, enabled: bool) {
        must(self.call(|reply| MockCmd::SetGrantOnCancel { enabled, reply }));
    }

    pub(super) fn host_records(&self, fd: &HostLockFd) -> Vec<(LockKind, LockRange)> {
        must(self.call(|reply| MockCmd::QueryRecords {
            token: fd.token(),
            reply,
        }))
    }

    pub(super) fn host_flock(&self, fd: &HostLockFd) -> Option<FlockMode> {
        must(self.call(|reply| MockCmd::QueryFlock {
            token: fd.token(),
            reply,
        }))
    }

    pub(super) fn host_flock_ops(&self, fd: &HostLockFd) -> Vec<FlockOp> {
        must(self.call(|reply| MockCmd::QueryFlockOps {
            token: fd.token(),
            reply,
        }))
    }

    fn call<R>(&self, build: impl FnOnce(mpsc::SyncSender<R>) -> MockCmd) -> Result<R, Errno> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx.send(build(tx)).map_err(|_| Errno::IO)?;
        rx.recv().map_err(|_| Errno::IO)
    }
}

impl Drop for MockHostBackend {
    fn drop(&mut self) {
        send_cmd(&self.cmd_tx, MockCmd::Shutdown);
        if let Some(handle) = self.thread.take()
            && handle.join().is_err()
        {
            tracing::error!("mock host lock thread panicked");
        }
    }
}

impl HostLockBackend for MockHostBackend {
    type Interrupt = MockInterrupt;

    fn new_interrupt(&self) -> Arc<MockInterrupt> {
        let id = self.next_interrupt.fetch_add(1, Ordering::Relaxed);
        Arc::new(MockInterrupt {
            id,
            cancelled: AtomicBool::new(false),
            preempted: AtomicBool::new(false),
            cmd_tx: self.cmd_tx.clone(),
        })
    }

    fn ofd_set(&self, fd: &HostLockFd, kind: LockKind, range: LockRange) -> Result<(), Errno> {
        self.call(|reply| MockCmd::OfdSet {
            token: fd.token(),
            writable: fd.is_writable(),
            kind,
            range,
            reply,
        })?
    }

    fn ofd_get(
        &self,
        fd: &HostLockFd,
        kind: LockKind,
        range: LockRange,
    ) -> Result<Option<LockConflict>, Errno> {
        self.call(|reply| MockCmd::OfdGet {
            token: fd.token(),
            kind,
            range,
            reply,
        })?
    }

    fn ofd_set_waiting(
        &self,
        fd: &HostLockFd,
        kind: LockKind,
        range: LockRange,
        interrupt: &MockInterrupt,
    ) -> Result<(), Errno> {
        if interrupt.is_ended() {
            return Err(Errno::INTR);
        }
        self.call(|reply| MockCmd::OfdSetWaiting {
            token: fd.token(),
            writable: fd.is_writable(),
            kind,
            range,
            interrupt_id: interrupt.id,
            reply,
        })?
    }

    fn flock_set(&self, fd: &HostLockFd, mode: FlockMode) -> Result<(), Errno> {
        self.call(|reply| MockCmd::FlockSet {
            token: fd.token(),
            mode,
            reply,
        })?
    }

    fn flock_unlock(&self, fd: &HostLockFd) -> Result<(), Errno> {
        self.call(|reply| MockCmd::FlockUnlock {
            token: fd.token(),
            reply,
        })?
    }

    fn flock_set_waiting(
        &self,
        fd: &HostLockFd,
        mode: FlockMode,
        interrupt: &MockInterrupt,
    ) -> Result<(), Errno> {
        if interrupt.is_ended() {
            return Err(Errno::INTR);
        }
        self.call(|reply| MockCmd::FlockSetWaiting {
            token: fd.token(),
            mode,
            interrupt_id: interrupt.id,
            reply,
        })?
    }
}
