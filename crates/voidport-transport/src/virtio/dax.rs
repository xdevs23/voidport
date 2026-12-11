// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt;
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{MemfdFlags, SealFlags};
use rustix::io::Errno;
use tokio::sync::watch;
use vhost::vhost_user::message::{VhostUserMMap, VhostUserMMapFlags};
use vhost::vhost_user::{Backend, VhostUserFrontendReqHandler as _, VhostUserProtocolFeatures};
use voidport_actor::{
    Actor, ActorContext, ActorHandle, ActorRunner, Control, IoPool, Reply, spawn_actor,
};
use voidport_vhost::device::FS_CACHE_SHMID;

struct MapArgs {
    shm_offset: u64,
    len: u64,
    fd: Arc<OwnedFd>,
    file_offset: u64,
    writable: bool,
    fd_read_only: bool,
    reply: Reply<io::Result<()>>,
}

enum DaxMsg {
    Attach {
        backend: Backend,
        acked: VhostUserProtocolFeatures,
    },
    Detach {
        reply: Reply<()>,
    },
    BeginReset {
        reply: Reply<()>,
    },
    EndReset {
        reply: Reply<()>,
    },
    IsAttached {
        reply: Reply<bool>,
    },
    MapRegion(MapArgs),
    UnmapRegion {
        shm_offset: u64,
        len: u64,
        reply: Reply<io::Result<()>>,
    },
    MarkReadOnlyUnsupported {
        generation: u64,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ResetEpoch {
    generation: u64,
    by_reset: bool,
}

#[derive(Clone)]
struct ResetWatch {
    rx: watch::Receiver<ResetEpoch>,
    generation: u64,
}

impl ResetWatch {
    fn is_current(&self) -> bool {
        self.rx.borrow().generation == self.generation
    }

    async fn wait_for_interrupt(&mut self) {
        if self
            .rx
            .wait_for(|epoch| epoch.generation != self.generation)
            .await
            .is_err()
        {
            tracing::trace!("dax backend actor stopped while shmem RPC was in flight");
        }
    }

    async fn wait_for_reset(&mut self) -> bool {
        self.wait_for_interrupt().await;
        let current = *self.rx.borrow();
        current.generation != self.generation && current.by_reset
    }
}

struct DaxBackendActor {
    io_pool: IoPool,
    backend: Option<Backend>,
    read_only_unsupported: bool,
    resetting: bool,
    generation: u64,
    reset_tx: watch::Sender<ResetEpoch>,
}

impl Actor for DaxBackendActor {
    type Message = DaxMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        match msg {
            DaxMsg::Attach { backend, acked } => {
                backend.set_reply_ack_flag(acked.contains(VhostUserProtocolFeatures::REPLY_ACK));
                backend.set_shmem_flag(acked.contains(VhostUserProtocolFeatures::SHMEM));
                if self.backend.replace(backend).is_some() && !self.resetting {
                    self.interrupt_in_flight(false);
                }
                self.read_only_unsupported = false;
                self.generation = self.generation.wrapping_add(1);
            }
            DaxMsg::Detach { reply } => {
                self.backend = None;
                self.read_only_unsupported = false;
                self.generation = self.generation.wrapping_add(1);
                if !self.resetting {
                    self.interrupt_in_flight(false);
                }
                reply.send(());
            }
            DaxMsg::BeginReset { reply } => {
                self.resetting = true;
                self.interrupt_in_flight(true);
                reply.send(());
            }
            DaxMsg::EndReset { reply } => {
                self.resetting = false;
                reply.send(());
            }
            DaxMsg::IsAttached { reply } => {
                reply.send(self.backend.is_some());
            }
            DaxMsg::MarkReadOnlyUnsupported { generation } => {
                if self.generation == generation {
                    self.read_only_unsupported = true;
                }
            }
            DaxMsg::MapRegion(args) => self.handle_map(args, ctx),
            DaxMsg::UnmapRegion {
                shm_offset,
                len,
                reply,
            } => {
                // Per QEMU `vhost_user_reset_device`, resetting the device empties its shared
                // memory window, so teardown unmaps complete without issuing an RPC back to QEMU
                // while QEMU is blocked waiting for the reset reply.
                if self.resetting {
                    reply.send(Ok(()));
                    return std::future::ready(Control::Continue);
                }
                let Some(backend) = self.backend.clone() else {
                    reply.send(Err(io::Error::from(Errno::NODEV)));
                    return std::future::ready(Control::Continue);
                };
                let mut reset = self.watch_reset();
                let io_reset = reset.clone();
                let io_pool = self.io_pool.clone();
                ctx.spawn(async move {
                    let request = unmap_request(shm_offset, len);
                    let mut rpc = std::pin::pin!(io_pool.spawn(move || {
                        if !io_reset.is_current() {
                            return Ok(());
                        }
                        backend.shmem_unmap(&request).map(|_acked| ())
                    }));
                    let res = tokio::select! {
                        biased;
                        by_reset = reset.wait_for_reset() => {
                            if by_reset {
                                Ok(())
                            } else {
                                Err(io::Error::from(Errno::NODEV))
                            }
                        }
                        res = &mut rpc => res.unwrap_or_else(|_| Err(io::Error::from(Errno::IO))),
                    };
                    reply.send(res);
                });
            }
        }
        std::future::ready(Control::Continue)
    }
}

impl DaxBackendActor {
    fn interrupt_in_flight(&self, by_reset: bool) {
        self.reset_tx.send_modify(|epoch| {
            epoch.generation = epoch.generation.wrapping_add(1);
            epoch.by_reset = by_reset;
        });
    }

    fn watch_reset(&self) -> ResetWatch {
        let mut rx = self.reset_tx.subscribe();
        let generation = rx.borrow_and_update().generation;
        ResetWatch { rx, generation }
    }

    fn handle_map(&self, args: MapArgs, ctx: &mut ActorContext<DaxMsg>) {
        if self.resetting {
            return args.reply.send(Err(io::Error::from(Errno::NODEV)));
        }
        let Some(backend) = self.backend.clone() else {
            return args.reply.send(Err(io::Error::from(Errno::NODEV)));
        };
        if args.fd_read_only && self.read_only_unsupported {
            return args.reply.send(Err(io::Error::from(Errno::OPNOTSUPP)));
        }
        let flags = if args.writable {
            VhostUserMMapFlags::WRITABLE
        } else {
            VhostUserMMapFlags::empty()
        };
        let request = VhostUserMMap {
            shmid: FS_CACHE_SHMID,
            padding: [0; 7],
            fd_offset: args.file_offset,
            shm_offset: args.shm_offset,
            len: args.len,
            flags: flags.bits(),
        };
        let generation = self.generation;
        let mut reset = self.watch_reset();
        let io_reset = reset.clone();
        let io_pool = self.io_pool.clone();
        let weak_self = ctx.weak_self();
        let fd = args.fd;
        let fd_read_only = args.fd_read_only;
        let reply = args.reply;
        ctx.spawn(async move {
            let mut rpc = std::pin::pin!(io_pool.spawn(move || {
                if !io_reset.is_current() {
                    return (Err(io::Error::from(Errno::NODEV)), false);
                }
                match backend.shmem_map(&request, &fd) {
                    Ok(_acked) => (Ok(()), false),
                    Err(_)
                        if io_reset.is_current()
                            && fd_read_only
                            && probe_writable_page(&backend, request.shm_offset) =>
                    {
                        (Err(io::Error::from(Errno::OPNOTSUPP)), true)
                    }
                    Err(error) => (Err(error), false),
                }
            }));
            let outcome = tokio::select! {
                biased;
                () = reset.wait_for_interrupt() => (Err(io::Error::from(Errno::NODEV)), false),
                res = &mut rpc => res.unwrap_or_else(|_| (Err(io::Error::from(Errno::IO)), false)),
            };
            if outcome.1
                && let Some(handle) = weak_self.upgrade()
                && handle
                    .send(DaxMsg::MarkReadOnlyUnsupported { generation })
                    .is_err()
            {
                tracing::trace!("dax backend actor stopped before marking read-only unsupported");
            }
            reply.send(outcome.0);
        });
    }
}

static NEXT_WINDOW_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct DaxShmemBackend {
    window_id: u64,
    handle: ActorHandle<DaxMsg>,
}

impl fmt::Debug for DaxShmemBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaxShmemBackend")
            .field("window_id", &self.window_id)
            .finish_non_exhaustive()
    }
}

impl DaxShmemBackend {
    #[must_use]
    pub fn spawn(io_pool: IoPool) -> (Self, ActorRunner) {
        let window_id = NEXT_WINDOW_ID.fetch_add(1, Ordering::Relaxed);
        let (reset_tx, _) = watch::channel(ResetEpoch::default());
        let (handle, runner) = spawn_actor(DaxBackendActor {
            io_pool,
            backend: None,
            read_only_unsupported: false,
            resetting: false,
            generation: 0,
            reset_tx,
        });
        (Self { window_id, handle }, runner)
    }

    #[must_use]
    pub const fn window_id(&self) -> u64 {
        self.window_id
    }

    pub fn attach(&self, backend: Backend, acked: VhostUserProtocolFeatures) {
        if self.handle.send(DaxMsg::Attach { backend, acked }).is_err() {
            tracing::trace!("dax backend actor stopped before attach");
        }
    }

    pub async fn detach(&self) {
        if self
            .handle
            .ask(|reply| DaxMsg::Detach { reply })
            .await
            .is_err()
        {
            tracing::trace!("dax backend actor stopped before detach");
        }
    }

    pub(super) async fn begin_reset(&self) {
        if self
            .handle
            .ask(|reply| DaxMsg::BeginReset { reply })
            .await
            .is_err()
        {
            tracing::trace!("dax backend actor stopped before begin_reset");
        }
    }

    pub(super) async fn end_reset(&self) {
        if self
            .handle
            .ask(|reply| DaxMsg::EndReset { reply })
            .await
            .is_err()
        {
            tracing::trace!("dax backend actor stopped before end_reset");
        }
    }

    pub async fn is_attached(&self) -> bool {
        self.handle
            .ask(|reply| DaxMsg::IsAttached { reply })
            .await
            .unwrap_or(false)
    }

    /// # Errors
    /// Returns an `io::Error` if unattached, unsupported, or rejected by the frontend.
    pub async fn map_region(
        &self,
        shm_offset: u64,
        len: u64,
        fd: Arc<OwnedFd>,
        file_offset: u64,
        writable: bool,
        fd_read_only: bool,
    ) -> io::Result<()> {
        self.handle
            .ask(|reply| {
                DaxMsg::MapRegion(MapArgs {
                    shm_offset,
                    len,
                    fd,
                    file_offset,
                    writable,
                    fd_read_only,
                    reply,
                })
            })
            .await
            .unwrap_or_else(|_| Err(io::Error::from(Errno::NODEV)))
    }

    /// # Errors
    /// Returns an `io::Error` if unattached or rejected by the frontend.
    pub async fn unmap_region(&self, shm_offset: u64, len: u64) -> io::Result<()> {
        self.handle
            .ask(|reply| DaxMsg::UnmapRegion {
                shm_offset,
                len,
                reply,
            })
            .await
            .unwrap_or_else(|_| Err(io::Error::from(Errno::NODEV)))
    }
}

fn probe_writable_page(backend: &Backend, offset: u64) -> bool {
    let page = rustix::param::page_size() as u64;
    let Ok(probe) = rustix::fs::memfd_create(
        c"voidport-dax-probe",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    ) else {
        return false;
    };
    if rustix::fs::ftruncate(&probe, page).is_err()
        || rustix::fs::fcntl_add_seals(&probe, SealFlags::SHRINK).is_err()
    {
        return false;
    }
    let request = VhostUserMMap {
        shmid: FS_CACHE_SHMID,
        padding: [0; 7],
        fd_offset: 0,
        shm_offset: offset,
        len: page,
        flags: VhostUserMMapFlags::WRITABLE.bits(),
    };
    if backend.shmem_map(&request, &probe).is_err() {
        return false;
    }
    if let Err(error) = backend.shmem_unmap(&unmap_request(offset, page)) {
        tracing::warn!(%error, offset, "failed to unmap DAX read-only probe page");
    }
    true
}

fn unmap_request(shm_offset: u64, len: u64) -> VhostUserMMap {
    VhostUserMMap {
        shmid: FS_CACHE_SHMID,
        padding: [0; 7],
        fd_offset: 0,
        shm_offset,
        len,
        flags: VhostUserMMapFlags::empty().bits(),
    }
}
