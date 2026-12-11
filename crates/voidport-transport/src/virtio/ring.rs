// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use thiserror::Error;
use tokio::io::unix::AsyncFd;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use virtio_queue::{DescriptorChain, QueueT as _};
use vm_memory::GuestMemoryMmap;
use voidport_actor::{MemoryHandle, OomError, try_vec_with_capacity};
use voidport_vhost::eventfd;
use voidport_vhost::inflight::Slot;
use voidport_vhost::queue::{self, Features, Layout};

use super::channels::{ChannelsHandle, ReadyChain};
use super::guest::{AccessGate, Chain, ChainFinish, ChainShared, Mapped};
pub(crate) use super::tracked::Tracked;

#[derive(Debug, Error)]
pub enum StartError {
    #[error("virtqueue started before size and layout were configured")]
    Unset,
    #[error("virtqueue size or layout is invalid")]
    Invalid(#[source] voidport_vhost::Error),
    #[error("virtqueue kick eventfd could not be registered")]
    Kick(#[source] io::Error),
    #[error("virtqueue allocation failed")]
    Oom(#[from] OomError),
}

#[derive(Debug, Error)]
pub enum StopError {
    #[error("virtqueue could not return in-flight chains")]
    PutBack(#[source] virtio_queue::Error),
    #[error("virtqueue actor stopped unexpectedly")]
    ActorGone,
}

enum RingCmd {
    SetCall(Option<File>),
    SetErr(Option<File>),
    Enable(bool),
    ReplaceKick(AsyncFd<OwnedFd>),
    Stop {
        memory: Arc<GuestMemoryMmap>,
        reply: oneshot::Sender<Result<u16, StopError>>,
    },
}

#[derive(Debug)]
struct RunningRing {
    cmd_tx: mpsc::UnboundedSender<RingCmd>,
    task: JoinHandle<()>,
}

#[derive(Debug, Default)]
pub struct Ring {
    size: Option<u16>,
    base: u16,
    layout: Option<Layout>,
    call: Option<File>,
    err: Option<File>,
    enabled: bool,
    running: Option<RunningRing>,
}

impl Ring {
    pub fn set_size(&mut self, size: u16) {
        self.size = Some(size);
    }

    pub fn set_base(&mut self, base: u16) {
        self.base = base;
    }

    pub fn set_layout(&mut self, layout: Layout) {
        self.layout = Some(layout);
    }

    #[must_use]
    pub const fn size(&self) -> Option<u16> {
        self.size
    }

    pub fn set_call(&mut self, call: Option<File>) {
        if let Some(running) = &self.running {
            if running.cmd_tx.send(RingCmd::SetCall(call)).is_err() {
                tracing::debug!("virtqueue actor stopped before SetCall");
            }
        } else {
            self.call = call;
        }
    }

    pub fn set_err(&mut self, err: Option<File>) {
        if let Some(running) = &self.running {
            if running.cmd_tx.send(RingCmd::SetErr(err)).is_err() {
                tracing::debug!("virtqueue actor stopped before SetErr");
            }
        } else {
            self.err = err;
        }
    }

    pub fn enable(&mut self, enabled: bool) {
        self.enabled = enabled;
        if let Some(running) = &self.running
            && running.cmd_tx.send(RingCmd::Enable(enabled)).is_err()
        {
            tracing::debug!("virtqueue actor stopped before Enable");
        }
    }

    pub fn start(
        &mut self,
        kick: File,
        mapped: &Mapped,
        features: Features,
        serving: &Serving,
        in_flight: Option<Slot>,
    ) -> Result<(), StartError> {
        let kick_fd = OwnedFd::from(kick);
        eventfd::read_without_blocking(&kick_fd).map_err(StartError::Kick)?;
        let _guard = serving.runtime.enter();
        let kick_async = AsyncFd::new(kick_fd).map_err(StartError::Kick)?;

        if !features.enables {
            self.enabled = true;
        }

        if let Some(running) = &self.running {
            if running
                .cmd_tx
                .send(RingCmd::ReplaceKick(kick_async))
                .is_err()
            {
                tracing::debug!("virtqueue actor stopped before ReplaceKick");
            }
            if !features.enables && running.cmd_tx.send(RingCmd::Enable(true)).is_err() {
                tracing::debug!("virtqueue actor stopped before Enable");
            }
            return Ok(());
        }

        let (Some(size), Some(layout)) = (self.size, self.layout) else {
            return Err(StartError::Unset);
        };
        let queue = queue::split(&mapped.get(), size, layout, features, self.base)
            .map_err(StartError::Invalid)?;

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (finish_tx, finish_rx) = mpsc::unbounded_channel();
        let ring_size = queue.size();
        let tracked = Tracked::new(queue, in_flight)?;
        let gate = AccessGate::new();
        let shared = Arc::new(ChainShared {
            gate: Arc::clone(&gate),
            finish_tx,
            mapped: mapped.clone(),
            ring_size,
        });
        let actor = RingActor {
            tracked,
            gate,
            shared,
            mapped: mapped.clone(),
            channels: serving.channels.clone(),
            memory: serving.memory.clone(),
            call: self.call.take(),
            err: self.err.take(),
            enabled: self.enabled,
            kick: kick_async,
            chains: Vec::new(),
            pulled_heads: Vec::new(),
            oom_waiting: false,
            broken: false,
        };
        let task = serving.runtime.spawn(actor.run(cmd_rx, finish_rx));
        self.running = Some(RunningRing { cmd_tx, task });
        Ok(())
    }

    pub async fn stop(&mut self, memory: Arc<GuestMemoryMmap>) -> Result<u16, StopError> {
        self.enabled = false;
        self.call = None;
        let Some(running) = self.running.take() else {
            return Ok(self.base);
        };
        let (tx, rx) = oneshot::channel();
        let res = if running
            .cmd_tx
            .send(RingCmd::Stop { memory, reply: tx })
            .is_ok()
        {
            rx.await.unwrap_or(Err(StopError::ActorGone))
        } else {
            Err(StopError::ActorGone)
        };
        drop(running.task.await);
        if let Ok(base) = res {
            self.base = base;
        }
        res
    }
}

#[derive(Clone, Debug)]
pub struct Serving {
    pub channels: ChannelsHandle,
    pub memory: Option<MemoryHandle>,
    pub runtime: Handle,
}

struct RingActor {
    tracked: Tracked,
    gate: Arc<AccessGate>,
    shared: Arc<ChainShared>,
    mapped: Mapped,
    channels: ChannelsHandle,
    memory: Option<MemoryHandle>,
    call: Option<File>,
    err: Option<File>,
    enabled: bool,
    kick: AsyncFd<OwnedFd>,
    chains: Vec<DescriptorChain<Arc<GuestMemoryMmap>>>,
    pulled_heads: Vec<u16>,
    oom_waiting: bool,
    broken: bool,
}

impl RingActor {
    async fn run(
        mut self,
        mut cmd_rx: mpsc::UnboundedReceiver<RingCmd>,
        mut finish_rx: mpsc::UnboundedReceiver<ChainFinish>,
    ) {
        let mut reclaim = self.memory.as_ref().map(MemoryHandle::subscribe_reclaim);
        let mut kick_pending = true;

        loop {
            if kick_pending && self.enabled && !self.broken && !self.oom_waiting {
                kick_pending = false;
                if !self.try_process_available() {
                    kick_pending = true;
                }
            }

            let wait_reclaim = async {
                if !self.oom_waiting {
                    std::future::pending::<()>().await;
                }
                match reclaim.as_mut() {
                    Some(sub) => {
                        let _level = sub.next_reclaim().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };

            let wait_kick = async {
                if !self.enabled || self.broken || self.oom_waiting {
                    return std::future::pending::<io::Result<()>>().await;
                }
                let mut ready = self.kick.readable().await?;
                ready.clear_ready();
                eventfd::drain(ready.get_inner())
            };

            tokio::select! {
                biased;
                maybe_cmd = cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(RingCmd::SetCall(call)) => self.call = call,
                        Some(RingCmd::SetErr(err)) => self.err = err,
                        Some(RingCmd::Enable(enabled)) => {
                            self.enabled = enabled;
                            if enabled {
                                kick_pending = true;
                            }
                        }
                        Some(RingCmd::ReplaceKick(kick)) => {
                            self.kick = kick;
                            kick_pending = true;
                        }
                        Some(RingCmd::Stop { memory, reply }) => {
                            self.handle_stop(memory, &mut finish_rx, reply).await;
                            return;
                        }
                        None => return,
                    }
                }
                maybe_finish = finish_rx.recv() => {
                    if let Some(first) = maybe_finish {
                        let memory = self.mapped.get();
                        self.finish_batch(&memory, first, &mut finish_rx);
                        if self.oom_waiting {
                            self.oom_waiting = false;
                            kick_pending = true;
                        }
                    }
                }
                () = wait_reclaim => {
                    self.oom_waiting = false;
                    kick_pending = true;
                }
                kick_res = wait_kick => {
                    match kick_res {
                        Ok(()) => kick_pending = true,
                        Err(error) => {
                            tracing::warn!(%error, "virtqueue kick eventfd read failed");
                            self.broken = true;
                            signal_fd(self.err.as_ref());
                        }
                    }
                }
            }
        }
    }

    fn ensure_buffers(&mut self) -> Result<(), OomError> {
        let cap = usize::from(self.tracked.queue.size());
        if self.chains.capacity() < cap {
            self.chains = try_vec_with_capacity(cap)?;
        }
        if self.pulled_heads.capacity() < cap {
            self.pulled_heads = try_vec_with_capacity(cap)?;
        }
        Ok(())
    }

    fn try_process_available(&mut self) -> bool {
        if self.ensure_buffers().is_err() {
            self.oom_waiting = true;
            if let Some(mem) = &self.memory {
                mem.report_oom();
            }
            return false;
        }
        loop {
            let memory = self.mapped.get();
            self.chains.clear();
            let pulled =
                self.tracked
                    .pull_available(&memory, &mut self.chains, &mut self.pulled_heads);
            match pulled {
                Ok(more) => {
                    self.dispatch_pulled();
                    if !more {
                        return true;
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "virtqueue driver error; returning unhanded chains");
                    self.chains.clear();
                    match self.tracked.put_back_heads(&memory, &mut self.pulled_heads) {
                        Ok(true) => signal_fd(self.call.as_ref()),
                        Ok(false) => {}
                        Err(put_err) => {
                            tracing::warn!(error = %put_err, "failed to return unhanded chains");
                        }
                    }
                    self.broken = true;
                    signal_fd(self.err.as_ref());
                    return true;
                }
            }
        }
    }

    fn dispatch_pulled(&mut self) {
        if self.chains.len() > 1
            && let Ok(mut batch) = try_vec_with_capacity(self.chains.len())
        {
            batch.extend(self.chains.drain(..).filter_map(|d| {
                Chain::new(Arc::clone(&self.shared), d).and_then(ReadyChain::read)
            }));
            self.channels.serve_batch(batch);
            return;
        }
        for descriptor in self.chains.drain(..) {
            if let Some(chain) = Chain::new(Arc::clone(&self.shared), descriptor) {
                self.channels.serve(chain);
            }
        }
    }

    fn finish_batch(
        &mut self,
        memory: &GuestMemoryMmap,
        first: ChainFinish,
        finish_rx: &mut mpsc::UnboundedReceiver<ChainFinish>,
    ) {
        let mut any = false;
        let mut next = Some(first);
        while let Some(finish) = next {
            match self.tracked.put_back(memory, finish.head, finish.written) {
                Ok(()) => any = true,
                Err(error) => tracing::warn!(%error, "failed to put back finished chain"),
            }
            next = finish_rx.try_recv().ok();
        }
        if any {
            match self.tracked.queue.needs_notification(memory) {
                Ok(true) => signal_fd(self.call.as_ref()),
                Ok(false) => {}
                Err(error) => tracing::warn!(%error, "failed to check virtqueue notification"),
            }
        }
    }

    async fn handle_stop(
        &mut self,
        memory: Arc<GuestMemoryMmap>,
        finish_rx: &mut mpsc::UnboundedReceiver<ChainFinish>,
        reply: oneshot::Sender<Result<u16, StopError>>,
    ) {
        self.gate.close_and_wait().await;
        if let Ok(first) = finish_rx.try_recv() {
            self.finish_batch(&memory, first, finish_rx);
        }
        let outcome = self
            .tracked
            .put_back_in_flight(&memory)
            .and_then(|any| Ok(any && self.tracked.queue.needs_notification(&*memory)?))
            .map_err(StopError::PutBack);
        let result = match outcome {
            Ok(should_signal) => {
                if should_signal {
                    signal_fd(self.call.as_ref());
                }
                if let Some(slot) = &self.tracked.in_flight {
                    slot.release();
                }
                Ok(self.tracked.queue.next_avail())
            }
            Err(err) => {
                if let Some(slot) = &self.tracked.in_flight {
                    slot.release();
                }
                Err(err)
            }
        };
        if reply.send(result).is_err() {
            tracing::debug!("virtqueue stop caller dropped before receiving base");
        }
    }
}

fn signal_fd(file: Option<&File>) {
    if let Some(fd) = file
        && let Err(error) = eventfd::signal(fd)
    {
        tracing::warn!(%error, "virtqueue eventfd signal failed");
    }
}
