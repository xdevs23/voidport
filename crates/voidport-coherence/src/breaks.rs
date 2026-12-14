// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd, RawFd};
use std::thread::{self, JoinHandle};

use rustix::io::Errno;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, oneshot};
use voidport_actor::{WeakActorHandle, try_push_vec, try_reserve_map, try_vec_with_capacity};
use voidport_host::closes::read_inotify_fd;
use voidport_host::{Breaks, Closed, Closes, WatchId};

use crate::msg::{BridgeReadyInfo, CoherenceMsg, send_to};
use crate::shard::{FdReg, WatchCmd};
use crate::store::{del_map, put_map};

type ShardPeers = Box<[WeakActorHandle<CoherenceMsg>]>;

#[derive(Debug)]
pub(crate) struct BreakBridge {
    stop_tx: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl BreakBridge {
    pub(crate) fn start(
        shards_rx: oneshot::Receiver<ShardPeers>,
        fd_reg_rx: mpsc::UnboundedReceiver<FdReg>,
    ) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (stop_tx, stop_rx) = oneshot::channel();
        let thread = thread::Builder::new()
            .name("voidport-coherence-breaks".into())
            .spawn(move || runtime.block_on(run_bridge(shards_rx, fd_reg_rx, stop_rx)))?;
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

fn broadcast(shards: &[WeakActorHandle<CoherenceMsg>], mut build: impl FnMut() -> CoherenceMsg) {
    for shard in shards {
        send_to(shard, build());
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
    shards_rx: oneshot::Receiver<ShardPeers>,
    fd_reg_rx: mpsc::UnboundedReceiver<FdReg>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let shards = tokio::select! {
        _ = &mut stop_rx => return,
        res = shards_rx => match res {
            Ok(shards) => shards,
            Err(_) => return,
        },
    };
    let parts = match init_bridge() {
        Ok(parts) => parts,
        Err(err) => {
            tracing::error!(error = %err, "coherence break bridge failed startup");
            return broadcast(&shards, || CoherenceMsg::BreaksLost);
        }
    };
    let (watch_tx, watch_rx) = mpsc::unbounded_channel();
    let ready_info = BridgeReadyInfo {
        signal_tid: rustix::thread::gettid(),
        watch_tx,
        mounts_watched: parts.mounts.is_some(),
        host_supports_deleg: parts.host_supports_deleg,
    };
    broadcast(&shards, || CoherenceMsg::BridgeReady(ready_info.clone()));
    tokio::select! {
        _ = stop_rx => {}
        () = async {
            let ((), (), ()) = tokio::join!(
                dispatch_breaks(&parts.breaks, &shards, fd_reg_rx),
                dispatch_closes(parts.closes, parts.inotify_fd, watch_rx, &shards),
                dispatch_mounts(parts.mounts, &shards),
            );
        } => {}
    }
}

fn apply_fd_reg(reg: FdReg, map: &mut HashMap<RawFd, usize>) {
    match reg {
        FdReg::Register(fd, shard) => {
            if map.contains_key(&fd) || try_reserve_map(map, 1).is_ok() {
                put_map(map, fd, shard);
            } else {
                tracing::error!(fd, "OOM registering coherence fd shard mapping");
            }
        }
        FdReg::Unregister(fd, shard) => {
            if map.get(&fd).copied() == Some(shard) {
                del_map(map, &fd);
            }
        }
    }
}

fn drain_fd_regs(rx: &mut mpsc::UnboundedReceiver<FdReg>, map: &mut HashMap<RawFd, usize>) {
    while let Ok(reg) = rx.try_recv() {
        apply_fd_reg(reg, map);
    }
}

async fn dispatch_breaks(
    breaks: &Breaks,
    shards: &[WeakActorHandle<CoherenceMsg>],
    mut fd_reg_rx: mpsc::UnboundedReceiver<FdReg>,
) {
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
            return broadcast(shards, || CoherenceMsg::BreaksLost);
        }
    };
    let mut fd_shards: HashMap<RawFd, usize> = HashMap::new();
    let mut buf = [0u8; size_of::<RawFd>()];
    loop {
        drain_fd_regs(&mut fd_reg_rx, &mut fd_shards);
        if breaks.take_eventfd_error() {
            broadcast(shards, || CoherenceMsg::HostBreakUnknown);
        }
        let step = tokio::select! {
            res = descriptors.recv(&mut buf) => res.map(|len| {
                drain_fd_regs(&mut fd_reg_rx, &mut fd_shards);
                if len == buf.len() {
                    let fd = RawFd::from_ne_bytes(buf);
                    if let Some(&shard_idx) = fd_shards.get(&fd)
                        && let Some(target) = shards.get(shard_idx)
                    {
                        send_to(target, CoherenceMsg::HostBreak(fd));
                    } else {
                        broadcast(shards, || CoherenceMsg::HostBreak(fd));
                    }
                } else {
                    broadcast(shards, || CoherenceMsg::HostBreakUnknown);
                }
            }),
            res = unknown.readable() => res.map(|mut guard| {
                let mut counter = [0u8; 8];
                match rustix::io::read(guard.get_inner(), &mut counter) {
                    Ok(_) | Err(Errno::AGAIN) => {}
                    Err(err) => tracing::error!(error = %err, "failed to clear unknown break eventfd"),
                }
                guard.clear_ready();
                broadcast(shards, || CoherenceMsg::HostBreakUnknown);
            }),
            reg = fd_reg_rx.recv() => {
                if let Some(reg) = reg {
                    apply_fd_reg(reg, &mut fd_shards);
                }
                Ok(())
            }
        };
        if breaks.take_eventfd_error() {
            broadcast(shards, || CoherenceMsg::HostBreakUnknown);
        }
        if let Err(err) = step {
            tracing::error!(error = %err, "lease break loop stopped");
            return broadcast(shards, || CoherenceMsg::BreaksLost);
        }
    }
}

fn apply_watch_cmd(cmd: WatchCmd, closes: &mut Closes, watch_shards: &mut HashMap<WatchId, usize>) {
    match cmd {
        WatchCmd::Add {
            shard_id,
            pin,
            kind,
            reply,
        } => {
            let outcome = try_reserve_map(watch_shards, 1)
                .map_err(|_| Errno::NOMEM)
                .and_then(|()| {
                    closes
                        .watch(pin.as_fd(), kind)
                        .map_err(|err| Errno::from_io_error(&err).unwrap_or(Errno::IO))
                });
            if let Ok(wd) = outcome {
                put_map(watch_shards, wd, shard_id);
            }
            if reply.send(outcome).is_err()
                && let Ok(wd) = outcome
            {
                closes.unwatch(wd, kind, None);
                if closes.holder_count(wd) == 0 {
                    del_map(watch_shards, &wd);
                }
            }
        }
        WatchCmd::Remove { watch, kind } => {
            closes.unwatch(watch, kind, None);
            if closes.holder_count(watch) == 0 {
                del_map(watch_shards, &watch);
            }
        }
    }
}

fn push_or_overflow(list: &mut Vec<WatchId>, watch: WatchId, overflowed: &mut bool) {
    if try_push_vec(list, watch).is_err() {
        *overflowed = true;
    }
}

fn send_watch_lost(
    watch: WatchId,
    watch_shards: &HashMap<WatchId, usize>,
    shards: &[WeakActorHandle<CoherenceMsg>],
) {
    if let Some(&shard) = watch_shards.get(&watch)
        && let Some(target) = shards.get(shard)
    {
        send_to(target, CoherenceMsg::WatchLost(watch));
    }
}

fn drop_lost_watches(
    lost: &[WatchId],
    closes: &mut Closes,
    watch_shards: &mut HashMap<WatchId, usize>,
) {
    if !lost.is_empty() {
        closes.drop_lost(lost);
        for watch in lost {
            del_map(watch_shards, watch);
        }
    }
}

fn route_closed_events(
    events: &Closed,
    closes: &mut Closes,
    watch_shards: &mut HashMap<WatchId, usize>,
    shards: &[WeakActorHandle<CoherenceMsg>],
) {
    let Ok(mut per_shard) = try_vec_with_capacity::<Closed>(shards.len()) else {
        for &watch in &events.lost {
            send_watch_lost(watch, watch_shards, shards);
        }
        drop_lost_watches(&events.lost, closes, watch_shards);
        return broadcast(shards, || {
            CoherenceMsg::InotifyEvents(Closed {
                changed: Vec::new(),
                closed: Vec::new(),
                lost: Vec::new(),
                overflowed: true,
            })
        });
    };
    for _ in 0..shards.len() {
        per_shard.push(Closed {
            changed: Vec::new(),
            closed: Vec::new(),
            lost: Vec::new(),
            overflowed: events.overflowed,
        });
    }
    for &watch in &events.lost {
        if let Some(&shard) = watch_shards.get(&watch)
            && let Some(bucket) = per_shard.get_mut(shard)
            && try_push_vec(&mut bucket.lost, watch).is_err()
            && let Some(target) = shards.get(shard)
        {
            send_to(target, CoherenceMsg::WatchLost(watch));
        }
    }
    drop_lost_watches(&events.lost, closes, watch_shards);
    for watch in &events.changed {
        if let Some(&shard) = watch_shards.get(watch)
            && let Some(bucket) = per_shard.get_mut(shard)
        {
            push_or_overflow(&mut bucket.changed, *watch, &mut bucket.overflowed);
        }
    }
    for watch in &events.closed {
        if let Some(&shard) = watch_shards.get(watch)
            && let Some(bucket) = per_shard.get_mut(shard)
        {
            push_or_overflow(&mut bucket.closed, *watch, &mut bucket.overflowed);
        }
    }
    for (idx, bucket) in per_shard.into_iter().enumerate() {
        if (!bucket.changed.is_empty()
            || !bucket.closed.is_empty()
            || !bucket.lost.is_empty()
            || bucket.overflowed)
            && let Some(target) = shards.get(idx)
        {
            send_to(target, CoherenceMsg::InotifyEvents(bucket));
        }
    }
}

async fn dispatch_closes(
    mut closes: Closes,
    inotify: OwnedFd,
    mut watch_rx: mpsc::UnboundedReceiver<WatchCmd>,
    shards: &[WeakActorHandle<CoherenceMsg>],
) {
    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel();
    let mut watch_shards: HashMap<WatchId, usize> = HashMap::new();
    let reader = async move {
        if let Err(err) = read_inotify_fd(inotify, |events| {
            if closed_tx.send(events).is_err() {
                tracing::trace!("inotify router channel closed");
            }
        })
        .await
        {
            tracing::error!(error = %err, "inotify close watcher stopped");
        }
        drop(closed_tx);
        std::future::pending::<()>().await;
    };
    let router = async {
        loop {
            tokio::select! {
                cmd = watch_rx.recv() => if let Some(cmd) = cmd {
                    apply_watch_cmd(cmd, &mut closes, &mut watch_shards);
                } else {
                    break;
                },
                events = closed_rx.recv() => if let Some(events) = events {
                    while let Ok(cmd) = watch_rx.try_recv() {
                        apply_watch_cmd(cmd, &mut closes, &mut watch_shards);
                    }
                    route_closed_events(&events, &mut closes, &mut watch_shards, shards);
                } else {
                    broadcast(shards, || CoherenceMsg::InotifyLost);
                    break;
                },
            }
        }
    };
    tokio::select! {
        () = reader => {}
        () = router => {}
    }
}

async fn dispatch_mounts(mounts: Option<AsyncFd<File>>, shards: &[WeakActorHandle<CoherenceMsg>]) {
    let Some(table) = mounts else { return };
    loop {
        match table.ready(Interest::PRIORITY).await {
            Ok(mut guard) => {
                guard.clear_ready();
                broadcast(shards, || CoherenceMsg::MountsChanged);
            }
            Err(err) => {
                tracing::error!(error = %err, "mountinfo watcher stopped");
                return broadcast(shards, || CoherenceMsg::MountsWatchLost);
            }
        }
    }
}
