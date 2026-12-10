// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd, RawFd};
use std::thread::{self, JoinHandle};

use rustix::io::Errno;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::oneshot;
use voidport_actor::WeakActorHandle;
use voidport_host::closes::read_inotify_fd;
use voidport_host::{Breaks, Closes};

use crate::msg::{BridgeReadyInfo, CoherenceMsg, send_to};

#[derive(Debug)]
pub(crate) struct BreakBridge {
    stop_tx: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl BreakBridge {
    /// # Errors
    /// Returns an I/O error if the signal runtime or bridge OS thread cannot be created.
    pub(crate) fn start(
        actor_rx: oneshot::Receiver<WeakActorHandle<CoherenceMsg>>,
    ) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (stop_tx, stop_rx) = oneshot::channel();
        let thread = thread::Builder::new()
            .name("voidport-coherence-breaks".into())
            .spawn(move || runtime.block_on(run_bridge(actor_rx, stop_rx)))?;
        Ok(Self {
            stop_tx: Some(stop_tx),
            thread: Some(thread),
        })
    }

    pub(crate) fn stop_blocking(&mut self) {
        drop(self.stop_tx.take());
        if let Some(handle) = self.thread.take()
            && handle.join().is_err()
        {
            tracing::error!("coherence break bridge thread panicked");
        }
    }
}

impl Drop for BreakBridge {
    fn drop(&mut self) {
        self.stop_blocking();
    }
}

struct BridgeParts {
    breaks: Breaks,
    closes: Closes,
    inotify_fd: OwnedFd,
    mounts: Option<AsyncFd<File>>,
    host_supports_deleg: bool,
}

fn init_bridge() -> io::Result<BridgeParts> {
    let breaks = Breaks::install()?;
    let closes = Closes::new()?;
    let inotify_fd = closes.clone_fd()?;
    // Linux mounts_poll (fs/proc_namespace.c) signals mount table changes with POLLPRI.
    let mounts = File::open("/proc/self/mountinfo")
        .and_then(|file| AsyncFd::with_interest(file, Interest::PRIORITY))
        .inspect_err(|err| tracing::error!(error = %err, "cannot watch /proc/self/mountinfo"))
        .ok();
    let host_supports_deleg =
        File::open("/").is_ok_and(|root| voidport_host::lease::delegates(root.as_fd()));
    Ok(BridgeParts {
        breaks,
        closes,
        inotify_fd,
        mounts,
        host_supports_deleg,
    })
}

async fn run_bridge(
    actor_rx: oneshot::Receiver<WeakActorHandle<CoherenceMsg>>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let actor = tokio::select! {
        _ = &mut stop_rx => return,
        res = actor_rx => match res {
            Ok(actor) => actor,
            Err(_) => return,
        },
    };
    let parts = match init_bridge() {
        Ok(parts) => parts,
        Err(err) => {
            tracing::error!(error = %err, "coherence break bridge failed startup");
            return send_to(&actor, CoherenceMsg::BreaksLost);
        }
    };
    send_to(
        &actor,
        CoherenceMsg::BridgeReady(BridgeReadyInfo {
            signal_tid: rustix::thread::gettid(),
            closes: parts.closes,
            mounts_watched: parts.mounts.is_some(),
            host_supports_deleg: parts.host_supports_deleg,
        }),
    );
    tokio::select! {
        _ = stop_rx => {}
        () = async {
            let ((), (), ()) = tokio::join!(
                dispatch_breaks(&parts.breaks, &actor),
                dispatch_closes(parts.inotify_fd, &actor),
                dispatch_mounts(parts.mounts, &actor),
            );
        } => {}
    }
}

async fn dispatch_breaks(breaks: &Breaks, actor: &WeakActorHandle<CoherenceMsg>) {
    let setup = breaks
        .descriptors()
        .try_clone()
        .and_then(|sock| {
            sock.set_nonblocking(true)?;
            tokio::net::UnixDatagram::from_std(sock)
        })
        .and_then(|sock| Ok((sock, AsyncFd::new(breaks.unknown().try_clone_to_owned()?)?)));
    let (descriptors, unknown) = match setup {
        Ok(pair) => pair,
        Err(err) => {
            tracing::error!(error = %err, "cannot read lease break notifications");
            return send_to(actor, CoherenceMsg::BreaksLost);
        }
    };
    let mut buf = [0u8; size_of::<RawFd>()];
    loop {
        if breaks.take_eventfd_error() {
            send_to(actor, CoherenceMsg::HostBreakUnknown);
        }
        let step = tokio::select! {
            res = descriptors.recv(&mut buf) => res.map(|len| {
                let msg = if len == buf.len() {
                    CoherenceMsg::HostBreak(RawFd::from_ne_bytes(buf))
                } else {
                    CoherenceMsg::HostBreakUnknown
                };
                send_to(actor, msg);
            }),
            res = unknown.readable() => res.map(|mut guard| {
                let mut counter = [0u8; 8];
                match rustix::io::read(guard.get_inner(), &mut counter) {
                    Ok(_) | Err(Errno::AGAIN) => {}
                    Err(err) => tracing::error!(error = %err, "failed to clear unknown break eventfd"),
                }
                guard.clear_ready();
                send_to(actor, CoherenceMsg::HostBreakUnknown);
            }),
        };
        if breaks.take_eventfd_error() {
            send_to(actor, CoherenceMsg::HostBreakUnknown);
        }
        if let Err(err) = step {
            tracing::error!(error = %err, "lease break loop stopped");
            return send_to(actor, CoherenceMsg::BreaksLost);
        }
    }
}

async fn dispatch_closes(inotify: OwnedFd, actor: &WeakActorHandle<CoherenceMsg>) {
    if let Err(err) =
        read_inotify_fd(inotify, |c| send_to(actor, CoherenceMsg::InotifyEvents(c))).await
    {
        tracing::error!(error = %err, "inotify close watcher stopped");
    }
    send_to(actor, CoherenceMsg::InotifyLost);
}

async fn dispatch_mounts(mounts: Option<AsyncFd<File>>, actor: &WeakActorHandle<CoherenceMsg>) {
    let Some(table) = mounts else { return };
    loop {
        match table.ready(Interest::PRIORITY).await {
            Ok(mut guard) => {
                guard.clear_ready();
                send_to(actor, CoherenceMsg::MountsChanged);
            }
            Err(err) => {
                tracing::error!(error = %err, "mountinfo watcher stopped");
                return send_to(actor, CoherenceMsg::MountsWatchLost);
            }
        }
    }
}
