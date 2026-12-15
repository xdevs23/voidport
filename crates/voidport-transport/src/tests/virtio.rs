// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::io::{IoSliceMut, Write as _};
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use rustix::io::Errno;
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use vhost::vhost_user::VhostUserProtocolFeatures;
use vhost::vhost_user::message::{BackendReq, VhostUserHeaderFlag, VhostUserMMap};
use virtio_queue::desc::RawDescriptor;
use virtio_queue::desc::split::Descriptor as SplitDescriptor;
use virtio_queue::{Queue, QueueT as _};
use vm_memory::{Bytes as _, GuestAddress, GuestMemoryMmap};
use voidport_actor::IoPool;
use voidport_proto::chain::{ChainHead, ChainKind, ChannelNumber};
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::file::{ReadRequest, WriteRequest};
use voidport_vhost::backend::Backend as _;
use voidport_vhost::window_files::NoWindow;
use zerocopy::IntoBytes as _;
use zerocopy::byteorder::little_endian::{U32, U64};

use super::{
    TestResult, encode_hello_reply, encode_hello_request, encode_ping_request,
    encode_recalled_request,
};
use crate::callback::{
    FrameOutcome, HelloAccepted, HelloOutcome, Peer, ReadPlan, RequestHandler, WritePlan,
};
use crate::endpoint::Transport;
use crate::virtio::channels::{ChannelsHandle, InFlightTasks, ReadyChain};
use crate::virtio::dax::DaxShmemBackend;
use crate::virtio::device::Device;
use crate::virtio::guest::{AccessGate, Chain, ChainFinish, ChainShared, MappedWriter};
use crate::virtio::ring::Serving;
use crate::virtio::tracked::Tracked;

const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;

#[derive(Debug, PartialEq, Eq)]
enum LifecycleEvent {
    UnmapDax { conn: u64, dax_attached: bool },
    Disconnect { conn: u64 },
}

struct VirtioTestHandler {
    next_conn: AtomicU64,
    connected_tx: mpsc::UnboundedSender<u64>,
    events_tx: mpsc::UnboundedSender<LifecycleEvent>,
    dax: DaxShmemBackend,
    hold_hello_tx: Option<mpsc::UnboundedSender<oneshot::Sender<()>>>,
}

impl RequestHandler for VirtioTestHandler {
    async fn on_hello(
        &self,
        _peer: &Peer,
        request_id: u64,
        _frame_bytes: Vec<u8>,
        _dax: Option<DaxShmemBackend>,
    ) -> HelloOutcome {
        if let Some(gate_tx) = &self.hold_hello_tx {
            let (tx, rx) = oneshot::channel();
            assert!(gate_tx.send(tx).is_ok());
            drop(rx.await);
        }
        let conn = self.next_conn.fetch_add(1, Ordering::Relaxed);
        match encode_hello_reply(request_id, conn) {
            Ok(reply_bytes) => {
                assert!(self.connected_tx.send(conn).is_ok());
                HelloOutcome::Accepted(Box::new(HelloAccepted {
                    connection_id: conn,
                    session_id: conn,
                    reply_bytes,
                    notifications: None,
                    close: None,
                }))
            }
            Err(_) => HelloOutcome::Refused(Errno::IO),
        }
    }

    fn on_frame(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _opcode: Opcode,
        _frame_bytes: Vec<u8>,
    ) -> impl Future<Output = FrameOutcome> + Send {
        std::future::ready(FrameOutcome::Error(Errno::NOSYS))
    }

    fn on_prepare_read(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _request: ReadRequest,
    ) -> impl Future<Output = ReadPlan> + Send {
        std::future::ready(ReadPlan::Error(Errno::NOSYS))
    }

    fn on_prepare_write(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _node_id: u64,
        _request: WriteRequest,
    ) -> impl Future<Output = WritePlan> + Send {
        std::future::ready(WritePlan::Error(Errno::NOSYS))
    }

    async fn on_unmap_dax(&self, connection_id: u64) {
        let dax_attached = self.dax.is_attached().await;
        assert!(
            self.events_tx
                .send(LifecycleEvent::UnmapDax {
                    conn: connection_id,
                    dax_attached,
                })
                .is_ok()
        );
    }

    fn on_disconnect(&self, connection_id: u64) -> impl Future<Output = ()> + Send {
        assert!(
            self.events_tx
                .send(LifecycleEvent::Disconnect {
                    conn: connection_id,
                })
                .is_ok()
        );
        std::future::ready(())
    }
}

fn build_frame_chain(
    channel: ChannelNumber,
    frame: &[u8],
) -> Result<
    (Chain, mpsc::UnboundedReceiver<ChainFinish>, MappedWriter),
    Box<dyn std::error::Error + Send + Sync>,
> {
    build_frame_chain_with_ring_size(channel, frame, 16)
}

fn build_frame_chain_with_ring_size(
    channel: ChannelNumber,
    frame: &[u8],
    ring_size: u16,
) -> Result<
    (Chain, mpsc::UnboundedReceiver<ChainFinish>, MappedWriter),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let mem = GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 0x10000)])?;

    let desc_table = 0x1000u64;
    let avail_ring = 0x2000u64;
    let used_ring = 0x3000u64;
    let req_buf = 0x4000u64;
    let resp_buf = 0x6000u64;
    let resp_len = 512u32;

    let head = ChainHead {
        channel: U64::new(channel.0),
        kind: U32::new(ChainKind::Frame as u32),
        reply_len: U32::new(resp_len),
    };
    let mut readable = Vec::with_capacity(size_of::<ChainHead>() + frame.len());
    readable.extend_from_slice(head.as_bytes());
    readable.extend_from_slice(frame);
    mem.write_slice(&readable, GuestAddress(req_buf))?;

    let d0 = RawDescriptor::from(SplitDescriptor::new(
        req_buf,
        u32::try_from(readable.len())?,
        VRING_DESC_F_NEXT,
        1,
    ));
    let d1 = RawDescriptor::from(SplitDescriptor::new(
        resp_buf,
        resp_len,
        VRING_DESC_F_WRITE,
        0,
    ));
    mem.write_obj(d0, GuestAddress(desc_table))?;
    mem.write_obj(d1, GuestAddress(desc_table + 16))?;

    mem.write_obj(0u16, GuestAddress(avail_ring))?;
    mem.write_obj(1u16, GuestAddress(avail_ring + 2))?;
    mem.write_obj(0u16, GuestAddress(avail_ring + 4))?;

    let mut mapped_writer = MappedWriter::new();
    mapped_writer.replace(mem);
    let mem_arc = mapped_writer.get();

    let mut queue = Queue::new(ring_size)?;
    queue.set_size(ring_size);
    queue.set_desc_table_address(Some(u32::try_from(desc_table)?), Some(0));
    queue.set_avail_ring_address(Some(u32::try_from(avail_ring)?), Some(0));
    queue.set_used_ring_address(Some(u32::try_from(used_ring)?), Some(0));
    queue.set_ready(true);

    let desc_chain = queue
        .pop_descriptor_chain(mem_arc)
        .ok_or("expected descriptor chain from virtqueue")?;

    let gate = AccessGate::new();
    let (finish_tx, finish_rx) = mpsc::unbounded_channel();
    let shared = Arc::new(ChainShared {
        gate,
        finish_tx,
        mapped: mapped_writer.reader(),
        ring_size: queue.size(),
    });
    let chain = Chain::new(shared, desc_chain).ok_or("failed to build test chain")?;
    Ok((chain, finish_rx, mapped_writer))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ring_tracked_rejects_duplicate_and_oob_descriptor_heads() -> TestResult {
    let mem = GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 0x8000)])?;
    let mut queue = Queue::new(8)?;
    queue.set_size(8);
    queue.set_desc_table_address(Some(0x1000), Some(0));
    queue.set_avail_ring_address(Some(0x2000), Some(0));
    queue.set_used_ring_address(Some(0x3000), Some(0));
    queue.set_ready(true);

    let mut tracked = Tracked::new(queue, None)?;

    tracked.mark_pulled(0)?;
    tracked.mark_pulled(7)?;
    assert!(tracked.mark_pulled(0).is_err());
    assert!(tracked.mark_pulled(7).is_err());
    assert!(tracked.mark_pulled(8).is_err());
    assert!(tracked.mark_pulled(u16::MAX).is_err());

    tracked.put_back(&mem, 0, 0)?;
    tracked.mark_pulled(0)?;
    assert!(tracked.mark_pulled(7).is_err());

    assert!(tracked.put_back_in_flight(&mem)?);
    tracked.mark_pulled(0)?;
    tracked.mark_pulled(7)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_arriving_during_opening_are_buffered_and_replayed() -> TestResult {
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (connected_tx, mut connected_rx) = mpsc::unbounded_channel();
    let (events_tx, mut events_rx) = mpsc::unbounded_channel();
    let (hold_hello_tx, mut hold_hello_rx) = mpsc::unbounded_channel();

    let (dax, dax_runner) = DaxShmemBackend::spawn(io_pool.clone());
    let handler = Arc::new(VirtioTestHandler {
        next_conn: AtomicU64::new(1),
        connected_tx,
        events_tx,
        dax: dax.clone(),
        hold_hello_tx: Some(hold_hello_tx),
    });
    let (channels, channels_runner) = ChannelsHandle::spawn(
        handler,
        Peer::new(Transport::VhostUser, "vhost-user"),
        io_pool.clone(),
        dax,
        draining,
    );

    let (hello_chain, mut hello_finish, _mw1) =
        build_frame_chain(ChannelNumber(5), &encode_hello_request(1, b"ns")?)?;
    channels.serve(hello_chain);

    let release_hello = hold_hello_rx.recv().await.ok_or("hello not paused")?;

    let (ping_chain, mut ping_finish, _mw2) =
        build_frame_chain_with_ring_size(ChannelNumber(5), &encode_ping_request(2)?, 2)?;
    let (ping_chain2, mut ping_finish2, _mw3) =
        build_frame_chain_with_ring_size(ChannelNumber(5), &encode_ping_request(3)?, 2)?;
    let (excess_chain, mut excess_finish, _mw4) =
        build_frame_chain_with_ring_size(ChannelNumber(5), &encode_ping_request(4)?, 2)?;
    let batch = [ping_chain, ping_chain2, excess_chain]
        .into_iter()
        .map(|chain| ReadyChain::read(chain).ok_or("expected readable ping head"))
        .collect::<Result<Vec<_>, _>>()?;
    channels.serve_batch(batch);

    assert!(release_hello.send(()).is_ok());
    let conn = connected_rx.recv().await.ok_or("channel never opened")?;
    assert!(hello_finish.recv().await.ok_or("hello missing")?.written > 0);
    assert!(ping_finish.recv().await.ok_or("ping 1 missing")?.written > 0);
    assert!(ping_finish2.recv().await.ok_or("ping 2 missing")?.written > 0);
    assert_eq!(
        excess_finish.recv().await.ok_or("excess missing")?.written,
        0
    );

    channels.reset().await;
    assert_eq!(
        events_rx.recv().await,
        Some(LifecycleEvent::UnmapDax {
            conn,
            dax_attached: false,
        })
    );
    assert_eq!(
        events_rx.recv().await,
        Some(LifecycleEvent::Disconnect { conn })
    );

    channels_runner.stop().await?;
    dax_runner.stop().await?;
    io_pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_reset_device_keeps_dax_and_reset_owner_detaches_dax() -> TestResult {
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (connected_tx, mut connected_rx) = mpsc::unbounded_channel();
    let (events_tx, mut events_rx) = mpsc::unbounded_channel();

    let (dax, dax_runner) = DaxShmemBackend::spawn(io_pool.clone());
    let handler = Arc::new(VirtioTestHandler {
        next_conn: AtomicU64::new(1),
        connected_tx,
        events_tx,
        dax: dax.clone(),
        hold_hello_tx: None,
    });
    let (channels, channels_runner) = ChannelsHandle::spawn(
        handler,
        Peer::new(Transport::VhostUser, "vhost-user"),
        io_pool.clone(),
        dax.clone(),
        draining,
    );
    let serving = Serving {
        channels: channels.clone(),
        memory: None,
        runtime: Handle::current(),
    };

    let mut no_dax = Device::new(serving.clone(), dax.clone(), Arc::new(NoWindow), 0);
    assert!(
        !no_dax
            .protocol_features()
            .contains(VhostUserProtocolFeatures::SHMEM)
    );
    assert_eq!(no_dax.get_shmem_config()?.nregions, 0);

    let window_len = 1024 * 1024;
    let mut device = Device::new(serving, dax.clone(), Arc::new(NoWindow), window_len);
    assert!(
        device
            .protocol_features()
            .contains(VhostUserProtocolFeatures::SHMEM)
    );
    assert!(
        device
            .protocol_features()
            .contains(VhostUserProtocolFeatures::RESET_DEVICE)
    );
    let cfg = device.get_shmem_config()?;
    assert_eq!(cfg.nregions, 1);
    assert_eq!(cfg.memory_sizes[0], window_len);

    let (be_sock, _fe_sock) = StdUnixStream::pair()?;
    device.set_backend_req_fd(vhost::vhost_user::Backend::from_stream(be_sock));
    assert!(dax.is_attached().await);

    let (chain1, mut finish1, _mw1) =
        build_frame_chain(ChannelNumber(1), &encode_hello_request(10, b"ns")?)?;
    channels.serve(chain1);
    let conn1 = connected_rx.recv().await.ok_or("channel 1 not connected")?;
    let reply1 = finish1.recv().await.ok_or("channel 1 reply missing")?;
    assert!(reply1.written > 0);

    device.reset_device()?;
    assert_eq!(
        events_rx.recv().await,
        Some(LifecycleEvent::UnmapDax {
            conn: conn1,
            dax_attached: true,
        })
    );
    assert_eq!(
        events_rx.recv().await,
        Some(LifecycleEvent::Disconnect { conn: conn1 })
    );
    assert!(
        dax.is_attached().await,
        "reset_device must keep DAX backend attached"
    );

    let (chain2, mut finish2, _mw2) =
        build_frame_chain(ChannelNumber(2), &encode_hello_request(20, b"ns")?)?;
    channels.serve(chain2);
    let conn2 = connected_rx.recv().await.ok_or("channel 2 not connected")?;
    let reply2 = finish2.recv().await.ok_or("channel 2 reply missing")?;
    assert!(reply2.written > 0);

    device.reset_owner()?;
    assert_eq!(
        events_rx.recv().await,
        Some(LifecycleEvent::UnmapDax {
            conn: conn2,
            dax_attached: false,
        })
    );
    assert_eq!(
        events_rx.recv().await,
        Some(LifecycleEvent::Disconnect { conn: conn2 })
    );
    assert!(
        !dax.is_attached().await,
        "reset_owner must detach DAX backend"
    );

    channels_runner.stop().await?;
    dax_runner.stop().await?;
    io_pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_gate_waits_for_active_guard_before_closing() -> TestResult {
    let gate = AccessGate::new();
    let guard = gate
        .try_enter()
        .ok_or("gate should allow entry while open")?;

    let closed_flag = Arc::new(AtomicBool::new(false));
    let gate_clone = Arc::clone(&gate);
    let flag_clone = Arc::clone(&closed_flag);
    let closing_started = Arc::new(Notify::new());
    let notify_clone = Arc::clone(&closing_started);

    let closer = tokio::spawn(async move {
        let close_fut = gate_clone.close_and_wait();
        notify_clone.notify_one();
        close_fut.await;
        flag_clone.store(true, Ordering::SeqCst);
    });

    closing_started.notified().await;
    assert!(!closed_flag.load(Ordering::SeqCst));

    drop(guard);
    closer.await?;
    assert!(closed_flag.load(Ordering::SeqCst));
    assert!(gate.try_enter().is_none());
    Ok(())
}

fn answer_one_shmem_map(
    mut fe_sock: StdUnixStream,
) -> Result<(u64, u64, bool, StdUnixStream), Box<dyn std::error::Error + Send + Sync>> {
    let mut buf = [0u8; 12 + size_of::<VhostUserMMap>()];
    let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut cmsg_space);
    let mut filled = 0usize;
    let mut fds = Vec::new();
    while filled < buf.len() {
        let mut slice = [IoSliceMut::new(&mut buf[filled..])];
        let recvd = recvmsg(&fe_sock, &mut slice, &mut control, RecvFlags::CMSG_CLOEXEC)?;
        assert!(recvd.bytes > 0, "unexpected EOF on backend request channel");
        filled += recvd.bytes;
        for msg in control.drain() {
            if let RecvAncillaryMessage::ScmRights(received) = msg {
                fds.extend(received);
            }
        }
    }
    let req = u32::from_ne_bytes(buf[0..4].try_into()?);
    let flags = u32::from_ne_bytes(buf[4..8].try_into()?);
    let size = u32::from_ne_bytes(buf[8..12].try_into()?);
    assert_eq!(req, u32::from(BackendReq::SHMEM_MAP));
    assert_eq!(size, u32::try_from(size_of::<VhostUserMMap>())?);
    let shm_offset = u64::from_ne_bytes(buf[28..36].try_into()?);
    let len = u64::from_ne_bytes(buf[36..44].try_into()?);
    if (flags & VhostUserHeaderFlag::NEED_REPLY.bits()) != 0 {
        let mut reply = [0u8; 20];
        reply[0..4].copy_from_slice(&req.to_ne_bytes());
        reply[4..8].copy_from_slice(&(0x1 | VhostUserHeaderFlag::REPLY.bits()).to_ne_bytes());
        reply[8..12].copy_from_slice(&8u32.to_ne_bytes());
        reply[12..20].copy_from_slice(&0u64.to_ne_bytes());
        fe_sock.write_all(&reply)?;
    }
    Ok((shm_offset, len, fds.len() == 1, fe_sock))
}

struct UnmapOnTeardownHandler {
    next_conn: AtomicU64,
    connected_tx: mpsc::UnboundedSender<u64>,
    unmap_results_tx: mpsc::UnboundedSender<Result<(), std::io::ErrorKind>>,
    dax: DaxShmemBackend,
    region_len: u64,
}

impl RequestHandler for UnmapOnTeardownHandler {
    fn on_hello(
        &self,
        _peer: &Peer,
        request_id: u64,
        _frame_bytes: Vec<u8>,
        _dax: Option<DaxShmemBackend>,
    ) -> impl Future<Output = HelloOutcome> + Send {
        let conn = self.next_conn.fetch_add(1, Ordering::Relaxed);
        std::future::ready(match encode_hello_reply(request_id, conn) {
            Ok(reply_bytes) => {
                assert!(self.connected_tx.send(conn).is_ok());
                HelloOutcome::Accepted(Box::new(HelloAccepted {
                    connection_id: conn,
                    session_id: conn,
                    reply_bytes,
                    notifications: None,
                    close: None,
                }))
            }
            Err(_) => HelloOutcome::Refused(Errno::IO),
        })
    }

    fn on_frame(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _opcode: Opcode,
        _frame_bytes: Vec<u8>,
    ) -> impl Future<Output = FrameOutcome> + Send {
        std::future::ready(FrameOutcome::Error(Errno::NOSYS))
    }

    fn on_prepare_read(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _request: ReadRequest,
    ) -> impl Future<Output = ReadPlan> + Send {
        std::future::ready(ReadPlan::Error(Errno::NOSYS))
    }

    fn on_prepare_write(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _node_id: u64,
        _request: WriteRequest,
    ) -> impl Future<Output = WritePlan> + Send {
        std::future::ready(WritePlan::Error(Errno::NOSYS))
    }

    async fn on_unmap_dax(&self, _connection_id: u64) {
        let res = self
            .dax
            .unmap_region(0, self.region_len)
            .await
            .map_err(|err| err.kind());
        assert!(self.unmap_results_tx.send(res).is_ok());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reset_owner_preserves_protocol_features_for_dax_shmem_map() -> TestResult {
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (connected_tx, _connected_rx) = mpsc::unbounded_channel();
    let (events_tx, _events_rx) = mpsc::unbounded_channel();

    let (dax, dax_runner) = DaxShmemBackend::spawn(io_pool.clone());
    let handler = Arc::new(VirtioTestHandler {
        next_conn: AtomicU64::new(1),
        connected_tx,
        events_tx,
        dax: dax.clone(),
        hold_hello_tx: None,
    });
    let (channels, channels_runner) = ChannelsHandle::spawn(
        handler,
        Peer::new(Transport::VhostUser, "vhost-user"),
        io_pool.clone(),
        dax.clone(),
        draining,
    );
    let serving = Serving {
        channels,
        memory: None,
        runtime: Handle::current(),
    };

    let page = u64::try_from(rustix::param::page_size())?;
    let mut device = Device::new(serving, dax.clone(), Arc::new(NoWindow), page * 16);
    let negotiated = VhostUserProtocolFeatures::BACKEND_REQ
        | VhostUserProtocolFeatures::BACKEND_SEND_FD
        | VhostUserProtocolFeatures::SHMEM
        | VhostUserProtocolFeatures::REPLY_ACK;
    device.set_protocol_features(negotiated.bits())?;
    device.reset_owner()?;

    let (be_sock, fe_sock) = StdUnixStream::pair()?;
    device.set_backend_req_fd(vhost::vhost_user::Backend::from_stream(be_sock));
    assert!(dax.is_attached().await);

    let frontend = tokio::task::spawn_blocking(move || answer_one_shmem_map(fe_sock));

    let backing = tempfile::tempfile()?;
    backing.set_len(page)?;
    let fd = Arc::new(OwnedFd::from(backing));
    dax.map_region(0, page, fd, 0, true, false).await?;

    let (shm_offset, len, has_fd, fe_sock) = frontend.await??;
    drop(fe_sock);
    assert_eq!(shm_offset, 0);
    assert_eq!(len, page);
    assert!(has_fd);

    channels_runner.stop().await?;
    dax_runner.stop().await?;
    io_pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reset_device_and_reset_owner_do_not_deadlock_on_dax_unmap() -> TestResult {
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (connected_tx, mut connected_rx) = mpsc::unbounded_channel();
    let (unmap_results_tx, mut unmap_results_rx) = mpsc::unbounded_channel();
    let page = u64::try_from(rustix::param::page_size())?;

    let (dax, dax_runner) = DaxShmemBackend::spawn(io_pool.clone());
    let handler = Arc::new(UnmapOnTeardownHandler {
        next_conn: AtomicU64::new(1),
        connected_tx,
        unmap_results_tx,
        dax: dax.clone(),
        region_len: page,
    });
    let (channels, channels_runner) = ChannelsHandle::spawn(
        handler,
        Peer::new(Transport::VhostUser, "vhost-user"),
        io_pool.clone(),
        dax.clone(),
        draining,
    );
    let serving = Serving {
        channels: channels.clone(),
        memory: None,
        runtime: Handle::current(),
    };

    let mut device = Device::new(serving, dax.clone(), Arc::new(NoWindow), page * 16);
    let negotiated = VhostUserProtocolFeatures::BACKEND_REQ
        | VhostUserProtocolFeatures::BACKEND_SEND_FD
        | VhostUserProtocolFeatures::SHMEM
        | VhostUserProtocolFeatures::REPLY_ACK
        | VhostUserProtocolFeatures::RESET_DEVICE;
    device.set_protocol_features(negotiated.bits())?;

    let (be_sock, fe_sock) = StdUnixStream::pair()?;
    device.set_backend_req_fd(vhost::vhost_user::Backend::from_stream(be_sock));
    assert!(dax.is_attached().await);

    let (chain1, mut finish1, mw1) =
        build_frame_chain(ChannelNumber(1), &encode_hello_request(1, b"ns")?)?;
    channels.serve(chain1);
    assert_eq!(connected_rx.recv().await, Some(1));
    let reply1 = finish1.recv().await.ok_or("channel 1 reply missing")?;
    assert!(reply1.written > 0);
    drop(mw1);

    device.reset_device()?;
    assert_eq!(unmap_results_rx.recv().await, Some(Ok(())));
    assert!(
        dax.is_attached().await,
        "reset_device must keep DAX backend attached"
    );

    let frontend = tokio::task::spawn_blocking(move || answer_one_shmem_map(fe_sock));
    let backing = tempfile::tempfile()?;
    backing.set_len(page)?;
    dax.map_region(0, page, Arc::new(OwnedFd::from(backing)), 0, true, false)
        .await?;
    let (shm_offset, len, has_fd, fe_sock) = frontend.await??;
    assert_eq!(shm_offset, 0);
    assert_eq!(len, page);
    assert!(has_fd);

    let (chain2, mut finish2, mw2) =
        build_frame_chain(ChannelNumber(2), &encode_hello_request(2, b"ns")?)?;
    channels.serve(chain2);
    assert_eq!(connected_rx.recv().await, Some(2));
    let reply2 = finish2.recv().await.ok_or("channel 2 reply missing")?;
    assert!(reply2.written > 0);
    drop(mw2);

    device.reset_owner()?;
    drop(fe_sock);
    assert_eq!(unmap_results_rx.recv().await, Some(Ok(())));
    assert!(
        !dax.is_attached().await,
        "reset_owner must detach DAX backend"
    );

    channels_runner.stop().await?;
    dax_runner.stop().await?;
    io_pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_tasks_waits_for_active_guards_and_drains_thousands() -> TestResult {
    let tracker = InFlightTasks::new();
    tracker.wait_zero().await;

    let guard_a = tracker.try_track().ok_or("tracker unexpectedly closed")?;
    let guard_b = tracker.try_track().ok_or("tracker unexpectedly closed")?;
    let done = Arc::new(AtomicBool::new(false));
    let done_clone = Arc::clone(&done);
    let waiter_started = Arc::new(Notify::new());
    let started_clone = Arc::clone(&waiter_started);
    let tracker_clone = tracker.clone();

    let waiter = tokio::spawn(async move {
        let wait_fut = tracker_clone.wait_zero();
        started_clone.notify_one();
        wait_fut.await;
        done_clone.store(true, Ordering::SeqCst);
    });

    waiter_started.notified().await;
    assert!(!done.load(Ordering::SeqCst));
    drop(guard_a);
    tokio::task::yield_now().await;
    assert!(!done.load(Ordering::SeqCst));
    drop(guard_b);
    waiter.await?;
    assert!(done.load(Ordering::SeqCst));

    let completed = Arc::new(AtomicUsize::new(0));
    let total = 4_000usize;
    for _ in 0..total {
        let guard = tracker.try_track().ok_or("tracker unexpectedly closed")?;
        let count = Arc::clone(&completed);
        drop(tokio::spawn(async move {
            let prev = count.fetch_add(1, Ordering::AcqRel);
            assert!(prev < total);
            drop(guard);
        }));
    }
    tracker.close_and_wait().await;
    assert_eq!(completed.load(Ordering::Acquire), total);
    assert!(tracker.try_track().is_none());
    Ok(())
}

fn recv_shmem_map_without_reply(
    fe_sock: &StdUnixStream,
) -> Result<(u32, u32), Box<dyn std::error::Error + Send + Sync>> {
    let mut buf = [0u8; 12 + size_of::<VhostUserMMap>()];
    let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut cmsg_space);
    let mut filled = 0usize;
    let mut fd_count = 0usize;
    while filled < buf.len() {
        let mut slice = [IoSliceMut::new(&mut buf[filled..])];
        let recvd = recvmsg(fe_sock, &mut slice, &mut control, RecvFlags::CMSG_CLOEXEC)?;
        assert!(recvd.bytes > 0, "unexpected EOF on backend request channel");
        filled += recvd.bytes;
        for msg in control.drain() {
            if let RecvAncillaryMessage::ScmRights(received) = msg {
                fd_count += received.count();
            }
        }
    }
    let req = u32::from_ne_bytes(buf[0..4].try_into()?);
    let flags = u32::from_ne_bytes(buf[4..8].try_into()?);
    let size = u32::from_ne_bytes(buf[8..12].try_into()?);
    assert_eq!(req, u32::from(BackendReq::SHMEM_MAP));
    assert_eq!(size, u32::try_from(size_of::<VhostUserMMap>())?);
    assert_eq!(fd_count, 1);
    Ok((req, flags))
}

fn send_shmem_reply(fe_sock: &mut StdUnixStream, req: u32, payload: u64) -> std::io::Result<()> {
    let mut reply = [0u8; 20];
    reply[0..4].copy_from_slice(&req.to_ne_bytes());
    reply[4..8].copy_from_slice(&(0x1 | VhostUserHeaderFlag::REPLY.bits()).to_ne_bytes());
    reply[8..12].copy_from_slice(&8u32.to_ne_bytes());
    reply[12..20].copy_from_slice(&payload.to_ne_bytes());
    fe_sock.write_all(&reply)
}

struct MapOnFrameHandler {
    next_conn: AtomicU64,
    connected_tx: mpsc::UnboundedSender<u64>,
    map_results_tx: mpsc::UnboundedSender<Option<Errno>>,
    dax: DaxShmemBackend,
    page: u64,
}

impl RequestHandler for MapOnFrameHandler {
    fn on_hello(
        &self,
        _peer: &Peer,
        request_id: u64,
        _frame_bytes: Vec<u8>,
        _dax: Option<DaxShmemBackend>,
    ) -> impl Future<Output = HelloOutcome> + Send {
        let conn = self.next_conn.fetch_add(1, Ordering::Relaxed);
        std::future::ready(match encode_hello_reply(request_id, conn) {
            Ok(reply_bytes) => {
                assert!(self.connected_tx.send(conn).is_ok());
                HelloOutcome::Accepted(Box::new(HelloAccepted {
                    connection_id: conn,
                    session_id: conn,
                    reply_bytes,
                    notifications: None,
                    close: None,
                }))
            }
            Err(_) => HelloOutcome::Refused(Errno::IO),
        })
    }

    async fn on_frame(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _opcode: Opcode,
        _frame_bytes: Vec<u8>,
    ) -> FrameOutcome {
        let Ok(backing) = tempfile::tempfile() else {
            return FrameOutcome::Error(Errno::IO);
        };
        if backing.set_len(self.page).is_err() {
            return FrameOutcome::Error(Errno::IO);
        }
        let res = self
            .dax
            .map_region(
                0,
                self.page,
                Arc::new(OwnedFd::from(backing)),
                0,
                true,
                false,
            )
            .await;
        let errno = res.err().and_then(|err| Errno::from_io_error(&err));
        assert!(self.map_results_tx.send(errno).is_ok());
        FrameOutcome::Error(errno.unwrap_or(Errno::IO))
    }

    fn on_prepare_read(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _request: ReadRequest,
    ) -> impl Future<Output = ReadPlan> + Send {
        std::future::ready(ReadPlan::Error(Errno::NOSYS))
    }

    fn on_prepare_write(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _node_id: u64,
        _request: WriteRequest,
    ) -> impl Future<Output = WritePlan> + Send {
        std::future::ready(WritePlan::Error(Errno::NOSYS))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reset_device_and_reset_owner_do_not_deadlock_on_in_flight_shmem_map() -> TestResult {
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (connected_tx, mut connected_rx) = mpsc::unbounded_channel();
    let (map_results_tx, mut map_results_rx) = mpsc::unbounded_channel();
    let page = u64::try_from(rustix::param::page_size())?;

    let (dax, dax_runner) = DaxShmemBackend::spawn(io_pool.clone());
    let handler = Arc::new(MapOnFrameHandler {
        next_conn: AtomicU64::new(1),
        connected_tx,
        map_results_tx,
        dax: dax.clone(),
        page,
    });
    let (channels, channels_runner) = ChannelsHandle::spawn(
        handler,
        Peer::new(Transport::VhostUser, "vhost-user"),
        io_pool.clone(),
        dax.clone(),
        draining,
    );
    let serving = Serving {
        channels: channels.clone(),
        memory: None,
        runtime: Handle::current(),
    };

    let mut device = Device::new(serving, dax.clone(), Arc::new(NoWindow), page * 16);
    let negotiated = VhostUserProtocolFeatures::BACKEND_REQ
        | VhostUserProtocolFeatures::BACKEND_SEND_FD
        | VhostUserProtocolFeatures::SHMEM
        | VhostUserProtocolFeatures::REPLY_ACK
        | VhostUserProtocolFeatures::RESET_DEVICE;
    device.set_protocol_features(negotiated.bits())?;

    let (be_sock, fe_sock) = StdUnixStream::pair()?;
    device.set_backend_req_fd(vhost::vhost_user::Backend::from_stream(be_sock));
    assert!(dax.is_attached().await);

    let (hello1, mut hello1_fin, mw_h1) =
        build_frame_chain(ChannelNumber(1), &encode_hello_request(1, b"ns")?)?;
    channels.serve(hello1);
    assert_eq!(connected_rx.recv().await, Some(1));
    assert!(hello1_fin.recv().await.ok_or("hello 1 missing")?.written > 0);
    drop(mw_h1);

    let (map_frame1, _map1_fin, _mw_m1) =
        build_frame_chain(ChannelNumber(1), &encode_recalled_request(2, 1)?)?;
    let fe_wait1 = tokio::task::spawn_blocking(move || {
        let (req, flags) = recv_shmem_map_without_reply(&fe_sock)?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((fe_sock, req, flags))
    });
    channels.serve(map_frame1);
    let (mut fe_sock, req1, flags1) = fe_wait1.await??;
    assert_ne!(flags1 & VhostUserHeaderFlag::NEED_REPLY.bits(), 0);

    device.reset_device()?;
    assert_eq!(map_results_rx.recv().await, Some(Some(Errno::NODEV)));
    assert!(dax.is_attached().await);

    send_shmem_reply(&mut fe_sock, req1, 1)?;

    let fe_after_reset = tokio::task::spawn_blocking(move || answer_one_shmem_map(fe_sock));
    let backing = tempfile::tempfile()?;
    backing.set_len(page)?;
    dax.map_region(0, page, Arc::new(OwnedFd::from(backing)), 0, true, false)
        .await?;
    let (shm_offset, len, has_fd, fe_sock) = fe_after_reset.await??;
    assert_eq!(shm_offset, 0);
    assert_eq!(len, page);
    assert!(has_fd);

    let (hello2, mut hello2_fin, mw_h2) =
        build_frame_chain(ChannelNumber(2), &encode_hello_request(3, b"ns")?)?;
    channels.serve(hello2);
    assert_eq!(connected_rx.recv().await, Some(2));
    assert!(hello2_fin.recv().await.ok_or("hello 2 missing")?.written > 0);
    drop(mw_h2);

    let (map_frame2, _map2_fin, _mw_m2) =
        build_frame_chain(ChannelNumber(2), &encode_recalled_request(4, 2)?)?;
    let fe_wait2 = tokio::task::spawn_blocking(move || {
        let (req, flags) = recv_shmem_map_without_reply(&fe_sock)?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((fe_sock, req, flags))
    });
    channels.serve(map_frame2);
    let (fe_sock, _req2, flags2) = fe_wait2.await??;
    assert_ne!(flags2 & VhostUserHeaderFlag::NEED_REPLY.bits(), 0);

    device.reset_owner()?;
    assert_eq!(map_results_rx.recv().await, Some(Some(Errno::NODEV)));
    assert!(!dax.is_attached().await);

    drop(fe_sock);

    channels_runner.stop().await?;
    dax_runner.stop().await?;
    io_pool.close().await;
    Ok(())
}

struct ControlChain {
    chain: Chain,
    gate: Arc<AccessGate>,
    _finish: mpsc::UnboundedReceiver<ChainFinish>,
    _mapped: MappedWriter,
}

fn build_control_chain(
    channel: ChannelNumber,
    kind: ChainKind,
) -> Result<ControlChain, Box<dyn std::error::Error + Send + Sync>> {
    let mem = GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 0x10000)])?;
    let desc_table = 0x1000u64;
    let avail_ring = 0x2000u64;
    let used_ring = 0x3000u64;
    let req_buf = 0x4000u64;

    let head = ChainHead {
        channel: U64::new(channel.0),
        kind: U32::new(kind as u32),
        reply_len: U32::new(0),
    };
    mem.write_slice(head.as_bytes(), GuestAddress(req_buf))?;

    let d0 = RawDescriptor::from(SplitDescriptor::new(
        req_buf,
        u32::try_from(size_of::<ChainHead>())?,
        0,
        0,
    ));
    mem.write_obj(d0, GuestAddress(desc_table))?;
    mem.write_obj(0u16, GuestAddress(avail_ring))?;
    mem.write_obj(1u16, GuestAddress(avail_ring + 2))?;
    mem.write_obj(0u16, GuestAddress(avail_ring + 4))?;

    let mut mapped_writer = MappedWriter::new();
    mapped_writer.replace(mem);
    let mem_arc = mapped_writer.get();

    let mut queue = Queue::new(16)?;
    queue.set_size(16);
    queue.set_desc_table_address(Some(u32::try_from(desc_table)?), Some(0));
    queue.set_avail_ring_address(Some(u32::try_from(avail_ring)?), Some(0));
    queue.set_used_ring_address(Some(u32::try_from(used_ring)?), Some(0));
    queue.set_ready(true);

    let desc_chain = queue
        .pop_descriptor_chain(mem_arc)
        .ok_or("expected control descriptor chain from virtqueue")?;

    let gate = AccessGate::new();
    let (finish_tx, finish_rx) = mpsc::unbounded_channel();
    let shared = Arc::new(ChainShared {
        gate: Arc::clone(&gate),
        finish_tx,
        mapped: mapped_writer.reader(),
        ring_size: queue.size(),
    });
    let chain = Chain::new(shared, desc_chain).ok_or("failed to build test chain")?;
    Ok(ControlChain {
        chain,
        gate,
        _finish: finish_rx,
        _mapped: mapped_writer,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_chain_delivered_after_ring_gate_stops_still_closes_channel() -> TestResult {
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (connected_tx, mut connected_rx) = mpsc::unbounded_channel();
    let (events_tx, mut events_rx) = mpsc::unbounded_channel();

    let (dax, dax_runner) = DaxShmemBackend::spawn(io_pool.clone());
    let handler = Arc::new(VirtioTestHandler {
        next_conn: AtomicU64::new(1),
        connected_tx,
        events_tx,
        dax: dax.clone(),
        hold_hello_tx: None,
    });
    let (channels, channels_runner) = ChannelsHandle::spawn(
        handler,
        Peer::new(Transport::VhostUser, "vhost-user"),
        io_pool.clone(),
        dax,
        draining,
    );

    let (hello1, mut hello1_fin, _mw1) =
        build_frame_chain(ChannelNumber(5), &encode_hello_request(1, b"ns")?)?;
    channels.serve(hello1);
    let conn1 = connected_rx.recv().await.ok_or("channel 5 never opened")?;
    assert!(hello1_fin.recv().await.ok_or("hello 1 missing")?.written > 0);

    let control = build_control_chain(ChannelNumber(5), ChainKind::Close)?;
    let ready_close = ReadyChain::read(control.chain).ok_or("close head unreadable")?;
    control.gate.close_and_wait().await;
    assert!(control.gate.try_enter().is_none());

    channels.serve_batch(vec![ready_close]);

    assert_eq!(
        events_rx.recv().await,
        Some(LifecycleEvent::UnmapDax {
            conn: conn1,
            dax_attached: false,
        })
    );
    assert_eq!(
        events_rx.recv().await,
        Some(LifecycleEvent::Disconnect { conn: conn1 })
    );

    let (hello2, mut hello2_fin, _mw2) =
        build_frame_chain(ChannelNumber(5), &encode_hello_request(2, b"ns")?)?;
    channels.serve(hello2);
    let conn2 = connected_rx
        .recv()
        .await
        .ok_or("channel 5 did not reopen")?;
    assert_ne!(conn2, conn1);
    assert!(hello2_fin.recv().await.ok_or("hello 2 missing")?.written > 0);

    channels.reset().await;
    assert_eq!(
        events_rx.recv().await,
        Some(LifecycleEvent::UnmapDax {
            conn: conn2,
            dax_attached: false,
        })
    );
    assert_eq!(
        events_rx.recv().await,
        Some(LifecycleEvent::Disconnect { conn: conn2 })
    );

    channels_runner.stop().await?;
    dax_runner.stop().await?;
    io_pool.close().await;
    Ok(())
}

struct DirectDispatchHandler {
    next_conn: AtomicU64,
    connected_tx: mpsc::UnboundedSender<u64>,
    frames_tx: mpsc::UnboundedSender<(u64, u64)>,
    disconnected_tx: mpsc::UnboundedSender<u64>,
}

impl RequestHandler for DirectDispatchHandler {
    fn on_hello(
        &self,
        _peer: &Peer,
        request_id: u64,
        _frame_bytes: Vec<u8>,
        _dax: Option<DaxShmemBackend>,
    ) -> impl Future<Output = HelloOutcome> + Send {
        let conn = self.next_conn.fetch_add(1, Ordering::Relaxed);
        std::future::ready(match encode_hello_reply(request_id, conn) {
            Ok(reply_bytes) => {
                assert!(self.connected_tx.send(conn).is_ok());
                HelloOutcome::Accepted(Box::new(HelloAccepted {
                    connection_id: conn,
                    session_id: conn,
                    reply_bytes,
                    notifications: None,
                    close: None,
                }))
            }
            Err(_) => HelloOutcome::Refused(Errno::IO),
        })
    }

    fn on_frame(
        &self,
        connection_id: u64,
        request_id: u64,
        _opcode: Opcode,
        _frame_bytes: Vec<u8>,
    ) -> impl Future<Output = FrameOutcome> + Send {
        assert!(self.frames_tx.send((connection_id, request_id)).is_ok());
        std::future::ready(FrameOutcome::Error(Errno::NOSYS))
    }

    fn on_prepare_read(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _request: ReadRequest,
    ) -> impl Future<Output = ReadPlan> + Send {
        std::future::ready(ReadPlan::Error(Errno::NOSYS))
    }

    fn on_prepare_write(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _node_id: u64,
        _request: WriteRequest,
    ) -> impl Future<Output = WritePlan> + Send {
        std::future::ready(WritePlan::Error(Errno::NOSYS))
    }

    fn on_disconnect(&self, connection_id: u64) -> impl Future<Output = ()> + Send {
        if self.disconnected_tx.send(connection_id).is_err() {
            tracing::trace!(connection_id, "disconnect receiver dropped");
        }
        std::future::ready(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_virtio_frames_dispatch_directly_without_channels_actor() -> TestResult {
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (connected_tx, mut connected_rx) = mpsc::unbounded_channel();
    let (frames_tx, mut frames_rx) = mpsc::unbounded_channel();
    let (disconnected_tx, _disconnected_rx) = mpsc::unbounded_channel();
    let (dax, dax_runner) = DaxShmemBackend::spawn(io_pool.clone());
    let handler = Arc::new(DirectDispatchHandler {
        next_conn: AtomicU64::new(1),
        connected_tx,
        frames_tx,
        disconnected_tx,
    });
    let (channels, channels_runner) = ChannelsHandle::spawn(
        handler,
        Peer::new(Transport::VhostUser, "vhost-user"),
        io_pool.clone(),
        dax,
        draining,
    );

    let (hello, mut hello_fin, _mw_hello) =
        build_frame_chain(ChannelNumber(5), &encode_hello_request(1, b"ns")?)?;
    channels.serve(hello);
    let conn = connected_rx.recv().await.ok_or("channel 5 never opened")?;
    assert!(hello_fin.recv().await.ok_or("hello missing")?.written > 0);
    assert!(
        channels
            .open_slots_snapshot()
            .contains_key(&ChannelNumber(5))
    );

    channels_runner.stop().await?;

    let (ping_single, mut ping_single_fin, _mw_ps) =
        build_frame_chain(ChannelNumber(5), &encode_ping_request(2)?)?;
    channels.serve(ping_single);
    assert!(
        ping_single_fin
            .recv()
            .await
            .ok_or("direct single ping missing")?
            .written
            > 0
    );

    let (ping_batch, mut ping_batch_fin, _mw_pb) =
        build_frame_chain(ChannelNumber(5), &encode_ping_request(3)?)?;
    let (frame_batch, mut frame_batch_fin, _mw_fb) =
        build_frame_chain(ChannelNumber(5), &encode_recalled_request(4, 99)?)?;
    let batch = [ping_batch, frame_batch]
        .into_iter()
        .map(|chain| ReadyChain::read(chain).ok_or("expected readable chain head"))
        .collect::<Result<Vec<_>, _>>()?;
    channels.serve_batch(batch);
    assert!(
        ping_batch_fin
            .recv()
            .await
            .ok_or("direct batch ping missing")?
            .written
            > 0
    );
    assert!(
        frame_batch_fin
            .recv()
            .await
            .ok_or("direct batch frame missing")?
            .written
            > 0
    );
    assert_eq!(frames_rx.recv().await, Some((conn, 4)));

    dax_runner.stop().await?;
    io_pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_virtio_open_slots_snapshot_falls_back_to_channels_actor_after_close() -> TestResult {
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (connected_tx, mut connected_rx) = mpsc::unbounded_channel();
    let (frames_tx, mut frames_rx) = mpsc::unbounded_channel();
    let (disconnected_tx, mut disconnected_rx) = mpsc::unbounded_channel();
    let (dax, dax_runner) = DaxShmemBackend::spawn(io_pool.clone());
    let handler = Arc::new(DirectDispatchHandler {
        next_conn: AtomicU64::new(1),
        connected_tx,
        frames_tx,
        disconnected_tx,
    });
    let (channels, channels_runner) = ChannelsHandle::spawn(
        handler,
        Peer::new(Transport::VhostUser, "vhost-user"),
        io_pool.clone(),
        dax,
        draining,
    );
    let (hello, mut hello_fin, _mw_hello) =
        build_frame_chain(ChannelNumber(6), &encode_hello_request(10, b"ns")?)?;
    channels.serve(hello);
    let conn = connected_rx.recv().await.ok_or("channel 6 never opened")?;
    assert!(hello_fin.recv().await.ok_or("hello missing")?.written > 0);

    let stale_snapshot = channels.open_slots_snapshot();
    assert!(stale_snapshot.contains_key(&ChannelNumber(6)));

    let close_control = build_control_chain(ChannelNumber(6), ChainKind::Close)?;
    channels.serve(close_control.chain);
    assert_eq!(disconnected_rx.recv().await, Some(conn));
    assert!(
        !channels
            .open_slots_snapshot()
            .contains_key(&ChannelNumber(6))
    );

    let (stale_frame, mut stale_fin, _mw_stale) =
        build_frame_chain(ChannelNumber(6), &encode_recalled_request(11, 100)?)?;
    let ready_stale = ReadyChain::read(stale_frame).ok_or("stale frame head unreadable")?;
    let fallback = channels
        .try_dispatch_open_frame(&stale_snapshot, ready_stale)
        .ok_or("closing slot must fall back to ChannelsActor")?;
    channels.serve_batch(vec![fallback]);
    assert_eq!(
        stale_fin
            .recv()
            .await
            .ok_or("stale chain not finished")?
            .written,
        0
    );
    assert!(frames_rx.try_recv().is_err());

    channels_runner.stop().await?;
    dax_runner.stop().await?;
    io_pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn virtio_frame_after_close_in_batch_preserves_order_via_slow_pending() -> TestResult {
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (connected_tx, mut connected_rx) = mpsc::unbounded_channel();
    let (frames_tx, mut frames_rx) = mpsc::unbounded_channel();
    let (disconnected_tx, mut disconnected_rx) = mpsc::unbounded_channel();
    let (dax, dax_runner) = DaxShmemBackend::spawn(io_pool.clone());
    let handler = Arc::new(DirectDispatchHandler {
        next_conn: AtomicU64::new(1),
        connected_tx,
        frames_tx,
        disconnected_tx,
    });
    let (channels, channels_runner) = ChannelsHandle::spawn(
        handler,
        Peer::new(Transport::VhostUser, "vhost-user"),
        io_pool.clone(),
        dax,
        draining,
    );
    let (hello, mut hello_fin, _mw_hello) =
        build_frame_chain(ChannelNumber(7), &encode_hello_request(20, b"ns")?)?;
    channels.serve(hello);
    let conn = connected_rx.recv().await.ok_or("channel 7 never opened")?;
    assert!(hello_fin.recv().await.ok_or("hello missing")?.written > 0);
    assert!(
        channels
            .open_slots_snapshot()
            .contains_key(&ChannelNumber(7))
    );

    let close_control = build_control_chain(ChannelNumber(7), ChainKind::Close)?;
    let (after_close, mut after_close_fin, _mw_after) =
        build_frame_chain(ChannelNumber(7), &encode_recalled_request(21, 200)?)?;
    let ready_close = ReadyChain::read(close_control.chain).ok_or("close head unreadable")?;
    let ready_after = ReadyChain::read(after_close).ok_or("after-close head unreadable")?;
    channels.serve_batch(vec![ready_close, ready_after]);

    assert_eq!(disconnected_rx.recv().await, Some(conn));
    assert_eq!(
        after_close_fin
            .recv()
            .await
            .ok_or("after-close chain not finished")?
            .written,
        0
    );
    assert!(frames_rx.try_recv().is_err());

    channels_runner.stop().await?;
    dax_runner.stop().await?;
    io_pool.close().await;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum FairKeyEvent {
    Hello(u64, voidport_actor::FairKey),
    Frame(u64, voidport_actor::FairKey),
    Read(u64, voidport_actor::FairKey),
    Write(u64, voidport_actor::FairKey),
    StoreWriteReply(u64, voidport_actor::FairKey),
    UnmapDax(u64, voidport_actor::FairKey),
    Disconnect(u64, voidport_actor::FairKey),
}

struct FairKeyVirtioHandler {
    base_conn: u64,
    next_index: AtomicUsize,
    sessions: Vec<u64>,
    file_fd: crate::callback::SharedFd,
    transfer: crate::wire::Transfer,
    events_tx: mpsc::UnboundedSender<FairKeyEvent>,
}

impl RequestHandler for FairKeyVirtioHandler {
    fn on_hello(
        &self,
        _peer: &Peer,
        request_id: u64,
        _frame_bytes: Vec<u8>,
        _dax: Option<DaxShmemBackend>,
    ) -> impl Future<Output = HelloOutcome> + Send {
        let idx = self.next_index.fetch_add(1, Ordering::Relaxed);
        let conn = self.base_conn + idx as u64;
        let session_id = self.sessions.get(idx).copied().unwrap_or(conn);
        assert!(
            self.events_tx
                .send(FairKeyEvent::Hello(
                    conn,
                    voidport_actor::current_fair_key(),
                ))
                .is_ok()
        );
        std::future::ready(match encode_hello_reply(request_id, conn) {
            Ok(reply_bytes) => HelloOutcome::Accepted(Box::new(HelloAccepted {
                connection_id: conn,
                session_id,
                reply_bytes,
                notifications: None,
                close: None,
            })),
            Err(_) => HelloOutcome::Refused(Errno::IO),
        })
    }

    fn on_frame(
        &self,
        connection_id: u64,
        _request_id: u64,
        _opcode: Opcode,
        _frame_bytes: Vec<u8>,
    ) -> impl Future<Output = FrameOutcome> + Send {
        assert!(
            self.events_tx
                .send(FairKeyEvent::Frame(
                    connection_id,
                    voidport_actor::current_fair_key(),
                ))
                .is_ok()
        );
        std::future::ready(FrameOutcome::Error(Errno::NOSYS))
    }

    fn on_prepare_read(
        &self,
        connection_id: u64,
        _request_id: u64,
        request: ReadRequest,
    ) -> impl Future<Output = ReadPlan> + Send {
        assert!(
            self.events_tx
                .send(FairKeyEvent::Read(
                    connection_id,
                    voidport_actor::current_fair_key(),
                ))
                .is_ok()
        );
        std::future::ready(
            match crate::wire::FileOffset::try_from(request.offset.get()) {
                Ok(offset) => ReadPlan::Ready {
                    fd: Arc::clone(&self.file_fd),
                    transfer: self.transfer,
                    offset,
                    size: u64::from(request.size.get()),
                    flags: request.flags.get(),
                    stop_ahead: None,
                },
                Err(errno) => ReadPlan::Error(errno),
            },
        )
    }

    fn on_prepare_write(
        &self,
        connection_id: u64,
        _request_id: u64,
        _node_id: u64,
        request: WriteRequest,
    ) -> impl Future<Output = WritePlan> + Send {
        assert!(
            self.events_tx
                .send(FairKeyEvent::Write(
                    connection_id,
                    voidport_actor::current_fair_key(),
                ))
                .is_ok()
        );
        std::future::ready(
            match crate::wire::FileOffset::try_from(request.offset.get()) {
                Ok(offset) => WritePlan::Streamed {
                    target: crate::callback::WriteTarget::new(Arc::clone(&self.file_fd)),
                    transfer: self.transfer,
                    flags: rustix::io::ReadWriteFlags::empty(),
                    offset,
                },
                Err(errno) => WritePlan::Error(errno),
            },
        )
    }

    fn on_store_write_reply(
        &self,
        connection_id: u64,
        _request_id: u64,
        _reply_bytes: Vec<u8>,
    ) -> impl Future<Output = ()> + Send {
        assert!(
            self.events_tx
                .send(FairKeyEvent::StoreWriteReply(
                    connection_id,
                    voidport_actor::current_fair_key(),
                ))
                .is_ok()
        );
        std::future::ready(())
    }

    fn on_unmap_dax(&self, connection_id: u64) -> impl Future<Output = ()> + Send {
        assert!(
            self.events_tx
                .send(FairKeyEvent::UnmapDax(
                    connection_id,
                    voidport_actor::current_fair_key(),
                ))
                .is_ok()
        );
        std::future::ready(())
    }

    fn on_disconnect(&self, connection_id: u64) -> impl Future<Output = ()> + Send {
        assert!(
            self.events_tx
                .send(FairKeyEvent::Disconnect(
                    connection_id,
                    voidport_actor::current_fair_key(),
                ))
                .is_ok()
        );
        std::future::ready(())
    }
}

async fn serve_frame_and_wait_reply(
    channels: &ChannelsHandle,
    channel: ChannelNumber,
    frame: &[u8],
) -> TestResult {
    let (chain, mut fin, _mw) = build_frame_chain(channel, frame)?;
    channels.serve(chain);
    assert!(fin.recv().await.ok_or("virtio reply missing")?.written > 0);
    Ok(())
}

async fn open_fair_key_channel(
    channels: &ChannelsHandle,
    events_rx: &mut mpsc::UnboundedReceiver<FairKeyEvent>,
    channel: ChannelNumber,
    namespace: &[u8],
    expected_conn: u64,
) -> TestResult {
    serve_frame_and_wait_reply(channels, channel, &encode_hello_request(1, namespace)?).await?;
    assert_eq!(
        events_rx.recv().await,
        Some(FairKeyEvent::Hello(
            expected_conn,
            voidport_actor::FairKey::Channel(channel.0),
        ))
    );
    Ok(())
}

async fn close_fair_key_channel(
    channels: &ChannelsHandle,
    events_rx: &mut mpsc::UnboundedReceiver<FairKeyEvent>,
    channel: ChannelNumber,
    expected_conn: u64,
    expected_key: voidport_actor::FairKey,
) -> TestResult {
    let close = build_control_chain(channel, ChainKind::Close)?;
    channels.serve(close.chain);
    assert_eq!(
        events_rx.recv().await,
        Some(FairKeyEvent::UnmapDax(expected_conn, expected_key))
    );
    assert_eq!(
        events_rx.recv().await,
        Some(FairKeyEvent::Disconnect(expected_conn, expected_key))
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn virtio_channel_ops_carry_channel_and_session_fair_keys() -> TestResult {
    use std::os::fd::AsFd as _;
    use voidport_actor::FairKey;

    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (events_tx, mut events_rx) = mpsc::unbounded_channel();
    let mut file = tempfile::tempfile()?;
    file.write_all(b"hello world")?;
    let transfer = crate::wire::Transfer::of(file.as_fd(), false)?;
    let (dax, dax_runner) = DaxShmemBackend::spawn(io_pool.clone());
    let handler = Arc::new(FairKeyVirtioHandler {
        base_conn: 10,
        next_index: AtomicUsize::new(0),
        sessions: vec![1, 1, 2],
        file_fd: Arc::new(OwnedFd::from(file)),
        transfer,
        events_tx,
    });
    let (channels, channels_runner) = ChannelsHandle::spawn(
        handler,
        Peer::new(Transport::VhostUser, "vhost-user"),
        io_pool.clone(),
        dax,
        draining,
    );

    open_fair_key_channel(&channels, &mut events_rx, ChannelNumber(1), b"ns1", 10).await?;
    open_fair_key_channel(&channels, &mut events_rx, ChannelNumber(2), b"ns1", 11).await?;
    open_fair_key_channel(&channels, &mut events_rx, ChannelNumber(3), b"ns2", 12).await?;

    let session_1 = FairKey::Session(1);
    let session_2 = FairKey::Session(2);
    assert_ne!(session_1, FairKey::Global);
    assert_ne!(session_2, FairKey::Global);
    assert_ne!(session_1, session_2);
    assert_ne!(FairKey::Channel(1), session_1);

    for (channel, conn) in [(ChannelNumber(1), 10), (ChannelNumber(2), 11)] {
        serve_frame_and_wait_reply(&channels, channel, &encode_recalled_request(2, 1)?).await?;
        assert_eq!(
            events_rx.recv().await,
            Some(FairKeyEvent::Frame(conn, session_1))
        );
    }

    for (channel, req_id, conn, key) in [
        (ChannelNumber(2), 3, 11, session_1),
        (ChannelNumber(3), 2, 12, session_2),
    ] {
        serve_frame_and_wait_reply(
            &channels,
            channel,
            &super::encode_read_request(req_id, 0, 5, 0)?,
        )
        .await?;
        assert_eq!(events_rx.recv().await, Some(FairKeyEvent::Read(conn, key)));
    }

    let mut write_bytes = super::encode_write_request(3, 1, 0, 4)?;
    write_bytes.extend_from_slice(b"test");
    serve_frame_and_wait_reply(&channels, ChannelNumber(1), &write_bytes).await?;
    assert_eq!(
        events_rx.recv().await,
        Some(FairKeyEvent::Write(10, session_1))
    );
    assert_eq!(
        events_rx.recv().await,
        Some(FairKeyEvent::StoreWriteReply(10, session_1))
    );

    close_fair_key_channel(&channels, &mut events_rx, ChannelNumber(1), 10, session_1).await?;
    close_fair_key_channel(&channels, &mut events_rx, ChannelNumber(3), 12, session_2).await?;

    channels.reset().await;
    assert_eq!(
        events_rx.recv().await,
        Some(FairKeyEvent::UnmapDax(11, session_1))
    );
    assert_eq!(
        events_rx.recv().await,
        Some(FairKeyEvent::Disconnect(11, session_1))
    );

    channels_runner.stop().await?;
    dax_runner.stop().await?;
    io_pool.close().await;
    Ok(())
}

fn encode_large_lookup_request(
    request_id: u64,
    name_len: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    use voidport_linux_limits::LIMITS;
    use voidport_proto::fixed::FixedFrame;
    use voidport_proto::frame::FrameWriter;
    use voidport_proto::message::RequestHead;
    use voidport_proto::ops::node::LookupRequest;

    let long_name = vec![b'a'; name_len];
    let mut lookup_buf = vec![0u8; 256 + long_name.len()];
    let mut writer = FrameWriter::request(
        &mut lookup_buf,
        &LIMITS,
        request_id,
        &RequestHead::new(1, 0, 0, 0),
        &LookupRequest {
            name_len: U32::new(u32::try_from(long_name.len())?),
        },
    )?;
    writer
        .payload_buf(long_name.len())?
        .copy_from_slice(&long_name);
    let lookup_len = writer.finish()?.len();
    assert!(
        lookup_len > size_of::<FixedFrame>(),
        "lookup frame must exceed FixedFrame to exercise Parsed::Need path"
    );
    lookup_buf.truncate(lookup_len);
    Ok(lookup_buf)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn virtio_dispatch_serves_large_frame_and_stops_on_invalid_frame() -> TestResult {
    let io_pool = IoPool::new()?;
    let (drain_tx, draining) = watch::channel(false);
    let (connected_tx, mut connected_rx) = mpsc::unbounded_channel();
    let (events_tx, mut events_rx) = mpsc::unbounded_channel();

    let (dax, dax_runner) = DaxShmemBackend::spawn(io_pool.clone());
    let handler = Arc::new(VirtioTestHandler {
        next_conn: AtomicU64::new(1),
        connected_tx,
        events_tx,
        dax: dax.clone(),
        hold_hello_tx: None,
    });
    let (channels, channels_runner) = ChannelsHandle::spawn(
        handler,
        Peer::new(Transport::VhostUser, "vhost-user"),
        io_pool.clone(),
        dax,
        draining,
    );

    let channel = ChannelNumber(9);
    let (hello_chain, mut hello_finish, mw1) =
        build_frame_chain(channel, &encode_hello_request(1, b"ns")?)?;
    channels.serve(hello_chain);
    let conn = connected_rx.recv().await.ok_or("channel never opened")?;
    assert!(
        hello_finish
            .recv()
            .await
            .ok_or("hello reply missing")?
            .written
            > 0
    );

    let lookup_buf = encode_large_lookup_request(2, 200)?;
    let (lookup_chain, mut lookup_finish, mw2) = build_frame_chain(channel, &lookup_buf)?;
    channels.serve(lookup_chain);
    assert!(
        lookup_finish
            .recv()
            .await
            .ok_or("lookup reply missing")?
            .written
            > 0,
        "large frame should be answered without closing the channel"
    );

    let (ping_chain, mut ping_finish, mw3) = build_frame_chain(channel, &encode_ping_request(3)?)?;
    channels.serve(ping_chain);
    assert!(
        ping_finish
            .recv()
            .await
            .ok_or("ping reply missing")?
            .written
            > 0
    );

    let (bad_hello, mut bad_finish, mw4) =
        build_frame_chain(channel, &encode_hello_request(4, b"ns")?)?;
    channels.serve(bad_hello);
    assert_eq!(
        bad_finish
            .recv()
            .await
            .ok_or("bad hello completion missing")?
            .written,
        0
    );
    assert_eq!(
        events_rx.recv().await,
        Some(LifecycleEvent::UnmapDax {
            conn,
            dax_attached: false,
        })
    );
    assert_eq!(
        events_rx.recv().await,
        Some(LifecycleEvent::Disconnect { conn })
    );

    channels_runner.stop().await?;
    dax_runner.stop().await?;
    io_pool.close().await;
    drop((drain_tx, mw1, mw2, mw3, mw4));
    Ok(())
}
