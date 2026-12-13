// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::Path;
use std::process::Child;

use rustix::process::{Pid, PidfdFlags, pidfd_open};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use voidport_actor::WeakActorHandle;
use voidport_spawn::{Program, Stream, channel};
use voidport_transport::{Outgoing, PairEnd, PairError};

use super::coordinator::CoordMsg;
use super::protocol::{FromWorker, MESH_MAX_FDS, WorkerId};
use crate::data::ResultTraceExt as _;
use crate::worker_command::WORKER_COMMAND;

const NOTIFY_SOCKET: &str = "NOTIFY_SOCKET";

pub(super) enum WorkerOut {
    Msg(Outgoing),
    Stop(Outgoing),
    Kill,
}

impl WorkerOut {
    const fn is_stop(&self) -> bool {
        matches!(self, Self::Stop(_))
    }

    fn as_outgoing(&self) -> Option<&Outgoing> {
        match self {
            Self::Msg(out) | Self::Stop(out) => Some(out),
            Self::Kill => None,
        }
    }
}

pub(super) struct SpawnedWorkerRaw {
    pub(super) child: Child,
    pub(super) socket: OwnedFd,
    pub(super) pidfd: OwnedFd,
}

pub(super) fn spawn_worker_raw(program: &Path, state_file: &Path) -> io::Result<SpawnedWorkerRaw> {
    let (ours, theirs) = channel::pair().map_err(io::Error::from)?;
    let spawned = Program::new(program)
        .arg(WORKER_COMMAND)
        .arg("--")
        .arg(state_file)
        .stdin(Stream::Descriptor(theirs.as_fd()))
        .stdout(Stream::Null)
        .stderr(Stream::Inherit)
        .env_remove(NOTIFY_SOCKET)
        .spawn()
        .map_err(io::Error::other);
    drop(theirs);
    let mut child = spawned?;
    match pidfd_open(Pid::from_child(&child), PidfdFlags::empty()).map_err(io::Error::from) {
        Ok(pidfd) => Ok(SpawnedWorkerRaw {
            child,
            socket: ours,
            pidfd,
        }),
        Err(error) => {
            kill_child(&mut child);
            reap_blocking(&mut child, None);
            Err(error)
        }
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn kill(&mut self) {
        if let Some(child) = self.0.as_mut() {
            kill_child(child);
        }
    }

    async fn reap(mut self, worker_id: WorkerId) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        if tokio::task::spawn_blocking(move || reap_blocking(&mut child, Some(worker_id)))
            .await
            .is_err()
        {
            tracing::debug!(worker = worker_id.0, "worker reap task failed");
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            kill_child(&mut child);
            reap_blocking(&mut child, None);
        }
    }
}

enum LinkEnd {
    Exited,
    AwaitExit,
    Killed,
}

pub(super) async fn run_worker_link(
    worker_id: WorkerId,
    raw: SpawnedWorkerRaw,
    initial: Outgoing,
    out_rx: mpsc::UnboundedReceiver<WorkerOut>,
    coord_weak: WeakActorHandle<CoordMsg>,
) {
    let mut child = ChildGuard(Some(raw.child));
    let pair = match PairEnd::new(raw.socket) {
        Ok(pair) => pair,
        Err(error) => {
            tracing::error!(worker = worker_id.0, %error, "failed to prepare worker IPC socket");
            drop(raw.pidfd);
            child.kill();
            child.reap(worker_id).await;
            notify_exited(&coord_weak, worker_id);
            return;
        }
    };
    let exited = match AsyncFd::with_interest(raw.pidfd, Interest::READABLE) {
        Ok(fd) => fd,
        Err(error) => {
            tracing::error!(worker = worker_id.0, %error, "failed to watch worker pidfd");
            drop(pair);
            child.kill();
            child.reap(worker_id).await;
            notify_exited(&coord_weak, worker_id);
            return;
        }
    };

    let end = pump_worker_link(
        worker_id,
        &pair,
        &exited,
        &mut child,
        initial,
        out_rx,
        &coord_weak,
    )
    .await;

    while let Ok(Some((msg, fds))) = pair.receive_queued::<FromWorker>(MESH_MAX_FDS) {
        if let Some(coord) = coord_weak.upgrade() {
            coord
                .send(CoordMsg::FromWorker {
                    worker_id,
                    msg,
                    fds,
                })
                .or_trace("mesh coordinator stopped while draining worker messages");
        }
    }
    drop(pair);

    if matches!(end, LinkEnd::AwaitExit)
        && let Err(error) = exited.readable().await
    {
        tracing::warn!(worker = worker_id.0, %error, "worker pidfd watch failed after Stop");
        child.kill();
    }
    drop(exited);
    child.reap(worker_id).await;
    notify_exited(&coord_weak, worker_id);
}

async fn pump_worker_link(
    worker_id: WorkerId,
    pair: &PairEnd,
    exited: &AsyncFd<OwnedFd>,
    child: &mut ChildGuard,
    initial: Outgoing,
    mut out_rx: mpsc::UnboundedReceiver<WorkerOut>,
    coord_weak: &WeakActorHandle<CoordMsg>,
) -> LinkEnd {
    let mut pending_out = Some(WorkerOut::Msg(initial));
    let mut stop_sent = false;
    loop {
        if pending_out.is_none()
            && let Ok(next) = out_rx.try_recv()
        {
            if matches!(next, WorkerOut::Kill) {
                child.kill();
                return LinkEnd::Killed;
            }
            pending_out = Some(next);
        }
        tokio::select! {
            biased;
            res = exited.readable() => {
                if let Err(error) = res {
                    tracing::warn!(worker = worker_id.0, %error, "worker pidfd watch failed");
                    child.kill();
                    return LinkEnd::Killed;
                }
                return LinkEnd::Exited;
            }
            sent = send_if_some(pair, pending_out.as_ref().and_then(WorkerOut::as_outgoing)), if pending_out.is_some() => {
                match sent {
                    Ok(()) => {
                        if pending_out.take().is_some_and(|out| out.is_stop()) {
                            stop_sent = true;
                        }
                    }
                    Err(error) => {
                        tracing::warn!(worker = worker_id.0, %error, "worker IPC send failed");
                        child.kill();
                        return LinkEnd::Killed;
                    }
                }
            }
            next = out_rx.recv(), if pending_out.is_none() => {
                match next {
                    Some(WorkerOut::Kill) | None => {
                        child.kill();
                        return LinkEnd::Killed;
                    }
                    Some(msg) => pending_out = Some(msg),
                }
            }
            received = pair.receive::<FromWorker>(MESH_MAX_FDS) => {
                match received {
                    Ok(Some((msg, fds))) => {
                        if let Some(coord) = coord_weak.upgrade() {
                            coord
                                .send(CoordMsg::FromWorker { worker_id, msg, fds })
                                .or_trace("mesh coordinator stopped before worker message");
                        } else {
                            child.kill();
                            return LinkEnd::Killed;
                        }
                    }
                    Ok(None) => {
                        if stop_sent {
                            return LinkEnd::AwaitExit;
                        }
                        child.kill();
                        return LinkEnd::Killed;
                    }
                    Err(error) => {
                        tracing::warn!(worker = worker_id.0, %error, "worker IPC receive failed");
                        child.kill();
                        return LinkEnd::Killed;
                    }
                }
            }
        }
    }
}

async fn send_if_some(pair: &PairEnd, msg: Option<&Outgoing>) -> Result<(), PairError> {
    match msg {
        Some(msg) => pair.send(msg).await,
        None => std::future::pending().await,
    }
}

fn notify_exited(coord_weak: &WeakActorHandle<CoordMsg>, worker_id: WorkerId) {
    if let Some(coord) = coord_weak.upgrade() {
        coord
            .send(CoordMsg::WorkerExited { worker_id })
            .or_trace("mesh coordinator stopped before WorkerExited");
    }
}

fn kill_child(child: &mut Child) {
    if let Err(error) = child.kill()
        && error.kind() != io::ErrorKind::InvalidInput
    {
        tracing::debug!(%error, "failed to kill spillover worker child");
    }
}

fn reap_blocking(child: &mut Child, worker_id: Option<WorkerId>) {
    match child.wait() {
        Ok(status) => {
            if let Some(wid) = worker_id
                && !status.success()
            {
                tracing::warn!(worker = wid.0, %status, "spillover worker exited non-zero");
            }
        }
        Err(error) => tracing::debug!(%error, "failed to reap spillover worker child"),
    }
}
