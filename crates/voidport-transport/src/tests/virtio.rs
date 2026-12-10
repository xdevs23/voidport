// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rustix::io::Errno;
use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use vhost::vhost_user::VhostUserProtocolFeatures;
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

use super::{TestResult, encode_hello_reply, encode_hello_request, encode_ping_request};
use crate::callback::{
    FrameOutcome, HelloAccepted, HelloOutcome, Peer, ReadPlan, RequestHandler, WritePlan,
};
use crate::endpoint::Transport;
use crate::virtio::channels::ChannelsHandle;
use crate::virtio::dax::DaxShmemBackend;
use crate::virtio::device::Device;
use crate::virtio::guest::{AccessGate, Chain, ChainFinish, MappedWriter};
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

    let mut queue = Queue::new(16)?;
    queue.set_size(16);
    queue.set_desc_table_address(Some(u32::try_from(desc_table)?), Some(0));
    queue.set_avail_ring_address(Some(u32::try_from(avail_ring)?), Some(0));
    queue.set_used_ring_address(Some(u32::try_from(used_ring)?), Some(0));
    queue.set_ready(true);

    let desc_chain = queue
        .pop_descriptor_chain(mem_arc)
        .ok_or("expected descriptor chain from virtqueue")?;

    let gate = AccessGate::new();
    let (finish_tx, finish_rx) = mpsc::unbounded_channel();
    let chain = Chain::new(gate, finish_tx, mapped_writer.reader(), desc_chain);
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
        build_frame_chain(ChannelNumber(5), &encode_ping_request(2)?)?;
    channels.serve(ping_chain);

    assert!(release_hello.send(()).is_ok());
    let conn = connected_rx.recv().await.ok_or("channel never opened")?;
    let h_fin = hello_finish.recv().await.ok_or("hello never replied")?;
    assert!(h_fin.written > 0);
    let p_fin = ping_finish
        .recv()
        .await
        .ok_or("buffered ping during Opening was dropped instead of replayed")?;
    assert!(p_fin.written > 0);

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
            dax_attached: true,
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
