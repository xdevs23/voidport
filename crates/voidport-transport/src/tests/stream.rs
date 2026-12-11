// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::OpenOptions;
use std::future::Future;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rustix::io::{Errno, ReadWriteFlags};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use voidport_actor::IoPool;
use voidport_linux_limits::LIMITS;
use voidport_proto::PROTOCOL_VERSION;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::{FRAME_HEADER_LEN, Frame, FrameHeader};
use voidport_proto::message::{REQUEST_HEAD_LEN, RequestHead, ResponseOutcome};
use voidport_proto::opcode::{Opcode, values};
use voidport_proto::ops::connection::PingResponse;
use voidport_proto::ops::file::{ReadRequest, ReadResponse, WriteRequest, WriteResponse};
use voidport_proto::ops::handshake::{HelloReply, HelloRequest};
use voidport_proto::ops::node::LookupRequest;
use voidport_proto::ops::recall::RecalledResponse;
use voidport_proto::ops::xattr::SetxattrRequest;
use voidport_spawn::channel;
use zerocopy::IntoBytes as _;
use zerocopy::byteorder::little_endian::U32;

use super::{
    TestResult, encode_hello_reply, encode_hello_request, encode_ping_request, encode_read_request,
    encode_recalled_request, encode_write_request, read_next_frame,
};
use crate::callback::{
    FrameOutcome, HelloAccepted, HelloLimits, HelloOutcome, Peer, ReadPlan, RequestHandler,
    SharedFd, StreamRoute, WritePlan,
};
use crate::endpoint::Transport;
use crate::holder::{Outgoing, PairEnd};
use crate::stream::read::ReadAhead;
use crate::stream::{
    DataStream, StreamConfig, WriterHandle, handed_stream_from_fd, serve_stream,
    serve_stream_after_hello, validate_hello_header,
};
use crate::virtio::dax::DaxShmemBackend;
use crate::wire::{Ending, FileOffset, FileSource, Out, ReplySink, Transfer};

const TEST_PIECE: usize = 64 * 1024;

struct StreamTestHandler {
    file_fd: SharedFd,
    transfer: Transfer,
    write_flags: ReadWriteFlags,
    stored_tx: mpsc::UnboundedSender<(u64, Vec<u8>)>,
    recalled_tx: mpsc::UnboundedSender<u64>,
    disconnected_tx: mpsc::UnboundedSender<u64>,
    hello_limits: HelloLimits,
    next_conn: AtomicU64,
}

impl RequestHandler for StreamTestHandler {
    fn hello_limits(&self) -> HelloLimits {
        self.hello_limits
    }

    fn on_hello(
        &self,
        _peer: &Peer,
        request_id: u64,
        _frame_bytes: Vec<u8>,
        _dax: Option<DaxShmemBackend>,
    ) -> impl Future<Output = HelloOutcome> + Send {
        let conn_id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        let outcome = match encode_hello_reply(request_id, conn_id) {
            Ok(reply_bytes) => HelloOutcome::Accepted(Box::new(HelloAccepted {
                connection_id: conn_id,
                reply_bytes,
                notifications: None,
                close: None,
            })),
            Err(_) => HelloOutcome::Refused(Errno::IO),
        };
        std::future::ready(outcome)
    }

    fn on_frame(
        &self,
        _connection_id: u64,
        request_id: u64,
        opcode: Opcode,
        _frame_bytes: Vec<u8>,
    ) -> impl Future<Output = FrameOutcome> + Send {
        let outcome = if opcode == Opcode::Recalled {
            assert!(self.recalled_tx.send(request_id).is_ok());
            match FixedFrame::response(
                request_id,
                &RecalledResponse {
                    reserved: U32::ZERO,
                },
            ) {
                Ok(frame) => FrameOutcome::Fixed(frame),
                Err(_) => FrameOutcome::Error(Errno::IO),
            }
        } else {
            FrameOutcome::Error(Errno::NOSYS)
        };
        std::future::ready(outcome)
    }

    fn on_prepare_read(
        &self,
        _connection_id: u64,
        _request_id: u64,
        request: ReadRequest,
    ) -> impl Future<Output = ReadPlan> + Send {
        let plan = match FileOffset::try_from(request.offset.get()) {
            Ok(offset) => ReadPlan::Ready {
                fd: Arc::clone(&self.file_fd),
                transfer: self.transfer,
                offset,
                size: u64::from(request.size.get()),
                flags: request.flags.get(),
                stop_ahead: None,
            },
            Err(errno) => ReadPlan::Error(errno),
        };
        std::future::ready(plan)
    }

    fn on_prepare_write(
        &self,
        _connection_id: u64,
        _request_id: u64,
        _node_id: u64,
        request: WriteRequest,
    ) -> impl Future<Output = WritePlan> + Send {
        let plan = match FileOffset::try_from(request.offset.get()) {
            Ok(offset) => WritePlan::Streamed {
                fd: Arc::clone(&self.file_fd),
                transfer: self.transfer,
                flags: self.write_flags,
                offset,
            },
            Err(errno) => WritePlan::Error(errno),
        };
        std::future::ready(plan)
    }

    fn on_store_write_reply(
        &self,
        _connection_id: u64,
        request_id: u64,
        reply_bytes: Vec<u8>,
    ) -> impl Future<Output = ()> + Send {
        assert!(self.stored_tx.send((request_id, reply_bytes)).is_ok());
        std::future::ready(())
    }

    fn on_disconnect(&self, connection_id: u64) -> impl Future<Output = ()> + Send {
        if self.disconnected_tx.send(connection_id).is_err() {
            tracing::trace!(connection_id, "disconnect receiver dropped");
        }
        std::future::ready(())
    }
}

fn raw_request_prefix<B: zerocopy::IntoBytes + zerocopy::Immutable>(
    opcode: u16,
    request_id: u64,
    node_id: u64,
    body: &B,
) -> Vec<u8> {
    let header = FrameHeader::new(opcode, 0, request_id);
    let head = RequestHead::new(node_id, 0, 0, 0);
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + REQUEST_HEAD_LEN + size_of::<B>());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body.as_bytes());
    out
}

fn raw_hello_header(request_id: u64, body: &HelloRequest) -> Vec<u8> {
    raw_request_prefix(values::HELLO, request_id, 0, body)
}

type HandlerSetup = (
    Arc<StreamTestHandler>,
    mpsc::UnboundedReceiver<(u64, Vec<u8>)>,
    mpsc::UnboundedReceiver<u64>,
);

fn make_stream_handler_with_disconnect(
    file: std::fs::File,
    write_flags: ReadWriteFlags,
    hello_limits: HelloLimits,
) -> Result<(HandlerSetup, mpsc::UnboundedReceiver<u64>), voidport_host::TransferError> {
    let (stored_tx, stored_rx) = mpsc::unbounded_channel();
    let (recalled_tx, recalled_rx) = mpsc::unbounded_channel();
    let (disconnected_tx, disconnected_rx) = mpsc::unbounded_channel();
    let transfer = Transfer::of(file.as_fd(), false)?;
    let handler = Arc::new(StreamTestHandler {
        file_fd: Arc::new(OwnedFd::from(file)),
        transfer,
        write_flags,
        stored_tx,
        recalled_tx,
        disconnected_tx,
        hello_limits,
        next_conn: AtomicU64::new(1),
    });
    Ok(((handler, stored_rx, recalled_rx), disconnected_rx))
}

fn make_stream_handler(
    file: std::fs::File,
    write_flags: ReadWriteFlags,
    hello_limits: HelloLimits,
) -> Result<HandlerSetup, voidport_host::TransferError> {
    let (setup, _disconnected_rx) =
        make_stream_handler_with_disconnect(file, write_flags, hello_limits)?;
    Ok(setup)
}

fn filled_temp_file(blocks: usize, byte: u8) -> std::io::Result<std::fs::File> {
    let mut file = tempfile::tempfile()?;
    let chunk = vec![byte; TEST_PIECE];
    for _ in 0..blocks {
        file.write_all(&chunk)?;
    }
    Ok(file)
}

fn spawn_test_stream(
    handler: Arc<StreamTestHandler>,
    io_pool: &IoPool,
    draining: watch::Receiver<bool>,
) -> std::io::Result<(tokio::task::JoinHandle<std::io::Result<()>>, UnixStream)> {
    let (server_sock, client_sock) = UnixStream::pair()?;
    let server = tokio::spawn(serve_stream(
        server_sock,
        Peer::new(Transport::Unix, "unix"),
        handler,
        StreamConfig {
            io_pool: io_pool.clone(),
            memory: None,
            draining,
        },
    ));
    Ok((server, client_sock))
}

fn raw_hello(protocol_version: u32, namespace_len: u32) -> HelloRequest {
    HelloRequest {
        protocol_version: U32::new(protocol_version),
        flags: U32::ZERO,
        namespace_len: U32::new(namespace_len),
        subpath_len: U32::ZERO,
        auth_len: U32::ZERO,
        token_len: U32::ZERO,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_hello_rejects_oversized_and_bad_version_before_alloc() -> TestResult {
    let limits = HelloLimits {
        max_namespace_len: 32,
        max_token_len: 64,
    };
    let bad_ver = raw_hello(PROTOCOL_VERSION + 99, 4);
    assert_eq!(validate_hello_header(&bad_ver, limits), Err(Errno::PROTO));

    let giant_ns = raw_hello(PROTOCOL_VERSION, u32::MAX);
    assert_eq!(validate_hello_header(&giant_ns, limits), Err(Errno::NOENT));

    let (handler, _stored_rx, _recalled_rx) =
        make_stream_handler(tempfile::tempfile()?, ReadWriteFlags::empty(), limits)?;
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (server, mut client_sock) = spawn_test_stream(handler, &io_pool, draining)?;

    client_sock
        .write_all(&raw_hello_header(77, &giant_ns))
        .await?;
    let reply_bytes = read_next_frame(&mut client_sock).await?;
    let frame = Frame::parse(&reply_bytes, &LIMITS)?;
    assert_eq!(frame.request_id(), 77);
    assert_eq!(
        frame.response::<HelloReply>()?.error(),
        Some(-Errno::NOENT.raw_os_error())
    );
    drop(client_sock);
    server.await??;
    io_pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlapped_multi_piece_write_and_append_write() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("written.bin");
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&path)?;

    let (handler, mut stored_rx, _recalled_rx) =
        make_stream_handler(file, ReadWriteFlags::empty(), HelloLimits::default())?;
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (server, mut client_sock) = spawn_test_stream(handler, &io_pool, draining.clone())?;

    client_sock
        .write_all(&encode_hello_request(1, b"ns")?)
        .await?;
    let _hr = read_next_frame(&mut client_sock).await?;

    let payload_len = TEST_PIECE * 3 + 123;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    client_sock
        .write_all(&encode_write_request(
            2,
            10,
            0,
            u32::try_from(payload_len)?,
        )?)
        .await?;
    client_sock.write_all(&payload).await?;

    let resp_bytes = read_next_frame(&mut client_sock).await?;
    let ResponseOutcome::Success(write_resp) =
        Frame::parse(&resp_bytes, &LIMITS)?.response::<WriteResponse>()?
    else {
        return Err("expected WriteResponse success".into());
    };
    assert_eq!(write_resp.body().written.get(), u32::try_from(payload_len)?);
    let (stored_id, stored_reply) = stored_rx.recv().await.ok_or("write reply not stored")?;
    assert_eq!(stored_id, 2);
    assert_eq!(stored_reply, resp_bytes);

    drop(client_sock);
    server.await??;
    assert_eq!(std::fs::read(&path)?, payload);

    let append_file = OpenOptions::new().read(true).write(true).open(&path)?;
    let (append_handler, _stored_rx2, _recalled_rx2) =
        make_stream_handler(append_file, ReadWriteFlags::APPEND, HelloLimits::default())?;
    let (srv2, mut c2) = spawn_test_stream(append_handler, &io_pool, draining)?;
    c2.write_all(&encode_hello_request(1, b"ns")?).await?;
    let _hr2 = read_next_frame(&mut c2).await?;
    let tail = b"appended-tail";
    c2.write_all(&encode_write_request(3, 10, 0, u32::try_from(tail.len())?)?)
        .await?;
    c2.write_all(tail).await?;
    let r2 = read_next_frame(&mut c2).await?;
    let ResponseOutcome::Success(w2) = Frame::parse(&r2, &LIMITS)?.response::<WriteResponse>()?
    else {
        return Err("expected append WriteResponse success".into());
    };
    assert_eq!(w2.body().written.get(), u32::try_from(tail.len())?);
    drop(c2);
    srv2.await??;

    let final_bytes = std::fs::read(&path)?;
    assert_eq!(final_bytes.len(), payload.len() + tail.len());
    assert_eq!(&final_bytes[payload.len()..], tail);
    io_pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_write_stores_reply_before_draining_remaining_payload() -> TestResult {
    let dev_full = OpenOptions::new().write(true).open("/dev/full")?;
    let (handler, mut stored_rx, _recalled_rx) =
        make_stream_handler(dev_full, ReadWriteFlags::empty(), HelloLimits::default())?;
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (server, mut client_sock) = spawn_test_stream(handler, &io_pool, draining)?;

    client_sock
        .write_all(&encode_hello_request(1, b"ns")?)
        .await?;
    let _hr = read_next_frame(&mut client_sock).await?;

    let total = TEST_PIECE * 3;
    let first_two = vec![0xABu8; TEST_PIECE * 2];
    let third_piece = vec![0xCDu8; TEST_PIECE];
    client_sock
        .write_all(&encode_write_request(9, 10, 0, u32::try_from(total)?)?)
        .await?;
    client_sock.write_all(&first_two).await?;

    let (stored_id, stored_reply) = stored_rx
        .recv()
        .await
        .ok_or("short-write reply must be stored before remaining payload drains")?;
    assert_eq!(stored_id, 9);
    assert_eq!(
        Frame::parse(&stored_reply, &LIMITS)?
            .response::<WriteResponse>()?
            .error(),
        Some(-Errno::NOSPC.raw_os_error())
    );

    client_sock.write_all(&third_piece).await?;
    let wire_reply = read_next_frame(&mut client_sock).await?;
    assert_eq!(wire_reply, stored_reply);

    drop(client_sock);
    server.await??;
    io_pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recalled_bypasses_blocked_writer_and_cancelled_acquire_preserves_writer() -> TestResult {
    let (_s1, s2) = UnixStream::pair()?;
    let (_r, w) = s2.into_split();
    let (writer_handle, _gate, writer_task) = WriterHandle::spawn(w);
    let (_stop_tx, stopped) = watch::channel(false);

    let lease1 = writer_handle
        .acquire(stopped.clone())
        .await
        .map_err(|_| "lease1 failed")?;
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let cancelled_handle = writer_handle.clone();
    let cancelled = tokio::spawn(async move { cancelled_handle.acquire(cancel_rx).await });
    cancel_tx.send_modify(|flag| *flag = true);
    assert!(cancelled.await?.is_err());

    drop(lease1);
    let lease2 = writer_handle
        .acquire(stopped)
        .await
        .map_err(|_| "writer lost after cancelled acquire")?;
    drop(lease2);
    drop(writer_handle);
    writer_task.await?;

    let (handler, _stored_rx, mut recalled_rx) = make_stream_handler(
        filled_temp_file(32, 0x5A)?,
        ReadWriteFlags::empty(),
        HelloLimits::default(),
    )?;
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (server, mut client_sock) = spawn_test_stream(handler, &io_pool, draining)?;

    client_sock
        .write_all(&encode_hello_request(1, b"ns")?)
        .await?;
    let _hr = read_next_frame(&mut client_sock).await?;

    client_sock
        .write_all(&encode_read_request(
            2,
            0,
            u32::try_from(TEST_PIECE * 32)?,
            0,
        )?)
        .await?;
    client_sock.readable().await?;
    client_sock
        .write_all(&encode_read_request(3, 0, 1, 0)?)
        .await?;
    client_sock
        .write_all(&encode_recalled_request(99, 777)?)
        .await?;
    assert_eq!(recalled_rx.recv().await, Some(99));

    drop(client_sock);
    drop(server.await?);
    io_pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readahead_yields_immediately_to_queued_waiter() -> TestResult {
    let fd = Arc::new(OwnedFd::from(filled_temp_file(64, 0x33)?));
    let io_pool = IoPool::new()?;

    let (mut client_read, server_sock) = UnixStream::pair()?;
    let (_server_r, server_w) = server_sock.into_split();
    let (writer_handle, waiting_gate, writer_task) = WriterHandle::spawn(server_w);
    let (_stop_tx, stopped) = watch::channel(false);
    let (_drain_tx, draining) = watch::channel(false);

    let drainer = tokio::spawn(async move {
        let mut buf = vec![0u8; TEST_PIECE];
        while client_read.read(&mut buf).await.unwrap_or(0) > 0 {}
    });

    let mut lease = writer_handle
        .acquire(stopped.clone())
        .await
        .map_err(|_| "initial lease failed")?;

    let queued_writer = writer_handle.clone();
    let waiter_stopped = stopped.clone();
    let (waiter_ready_tx, waiter_ready_rx) = oneshot::channel();
    let waiter = tokio::spawn(async move {
        let fut = queued_writer.acquire(waiter_stopped);
        assert!(waiter_ready_tx.send(()).is_ok());
        fut.await
    });
    waiter_ready_rx.await?;
    waiting_gate.wait_for_waiter().await;

    let transfer = Transfer::of(fd.as_fd(), false)?;
    let mut reply = ReplySink::new::<ReadResponse>(&mut lease, 1)?;
    let mut source = FileSource::new(io_pool.clone(), fd, transfer, FileOffset::ZERO);
    let ending = ReadAhead {
        transfer,
        stopped,
        draining,
        stop_ahead: None,
        memory: None,
        waiting_gate: Some(Arc::clone(&waiting_gate)),
    }
    .read(&mut source, &mut reply)
    .await;
    assert!(matches!(ending, Ending::Stopped));

    drop(lease);
    let granted = waiter.await?.map_err(|_| "queued waiter should acquire")?;
    drop(granted);
    drop(writer_handle);
    writer_task.await?;
    drainer.await?;
    io_pool.close().await;
    Ok(())
}

struct HelloGateHandler {
    hello_entered: Arc<Notify>,
    allow_reply: Arc<Notify>,
    disconnected_tx: mpsc::UnboundedSender<u64>,
}

impl RequestHandler for HelloGateHandler {
    async fn on_hello(
        &self,
        _peer: &Peer,
        request_id: u64,
        _frame_bytes: Vec<u8>,
        _dax: Option<DaxShmemBackend>,
    ) -> HelloOutcome {
        self.hello_entered.notify_one();
        self.allow_reply.notified().await;
        match encode_hello_reply(request_id, 42) {
            Ok(reply_bytes) => HelloOutcome::Accepted(Box::new(HelloAccepted {
                connection_id: 42,
                reply_bytes,
                notifications: None,
                close: None,
            })),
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

    fn on_disconnect(&self, connection_id: u64) -> impl Future<Output = ()> + Send {
        if self.disconnected_tx.send(connection_id).is_err() {
            tracing::trace!(connection_id, "disconnect receiver dropped");
        }
        std::future::ready(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_reply_write_failure_invokes_on_disconnect() -> TestResult {
    let hello_entered = Arc::new(Notify::new());
    let allow_reply = Arc::new(Notify::new());
    let (disconnected_tx, mut disconnected_rx) = mpsc::unbounded_channel();
    let handler = Arc::new(HelloGateHandler {
        hello_entered: Arc::clone(&hello_entered),
        allow_reply: Arc::clone(&allow_reply),
        disconnected_tx,
    });
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);
    let (server_sock, mut client_sock) = UnixStream::pair()?;
    let server = tokio::spawn(serve_stream(
        server_sock,
        Peer::new(Transport::Unix, "unix"),
        handler,
        StreamConfig {
            io_pool: io_pool.clone(),
            memory: None,
            draining,
        },
    ));

    client_sock
        .write_all(&encode_hello_request(1, b"ns")?)
        .await?;
    hello_entered.notified().await;
    drop(client_sock);
    allow_reply.notify_one();

    let server_res = server.await?;
    assert!(
        server_res.is_err(),
        "writing HELLO reply to closed peer must fail"
    );
    assert_eq!(disconnected_rx.recv().await, Some(42));
    io_pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_request_payload_rejected_before_allocating() -> TestResult {
    let io_pool = IoPool::new()?;
    let (_drain_tx, draining) = watch::channel(false);

    let cases = [
        raw_request_prefix(
            values::LOOKUP,
            2,
            1,
            &LookupRequest {
                name_len: U32::new(u32::MAX),
            },
        ),
        raw_request_prefix(
            values::SETXATTR,
            3,
            1,
            &SetxattrRequest {
                flags: U32::ZERO,
                name_len: U32::new(u32::MAX),
                value_len: U32::new(u32::MAX),
                reserved: U32::ZERO,
            },
        ),
    ];

    for bad_prefix in cases {
        let ((handler, _stored_rx, _recalled_rx), mut disconnected_rx) =
            make_stream_handler_with_disconnect(
                tempfile::tempfile()?,
                ReadWriteFlags::empty(),
                HelloLimits::default(),
            )?;
        let (server, mut client_sock) = spawn_test_stream(handler, &io_pool, draining.clone())?;
        client_sock
            .write_all(&encode_hello_request(1, b"ns")?)
            .await?;
        let _hr = read_next_frame(&mut client_sock).await?;

        client_sock.write_all(&bad_prefix).await?;
        let Err(err) = server.await? else {
            return Err("oversized request must be rejected".into());
        };
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(disconnected_rx.recv().await, Some(1));
        drop(client_sock);
    }

    io_pool.close().await;
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct HandoffEnvelope {
    target: u64,
    peer_address: String,
    request_id: u64,
    hello_bytes: Vec<u8>,
}

struct HandoffRouter {
    route: StreamRoute,
    pair: Arc<PairEnd>,
    local_hello_called: AtomicBool,
}

impl RequestHandler for HandoffRouter {
    fn on_hello(
        &self,
        _peer: &Peer,
        _request_id: u64,
        _frame_bytes: Vec<u8>,
        _dax: Option<DaxShmemBackend>,
    ) -> impl Future<Output = HelloOutcome> + Send {
        self.local_hello_called.store(true, Ordering::SeqCst);
        std::future::ready(HelloOutcome::Refused(Errno::INVAL))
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

    fn route_hello(
        &self,
        _peer: &Peer,
        _request_id: u64,
        _frame_bytes: &[u8],
    ) -> impl Future<Output = StreamRoute> + Send {
        std::future::ready(self.route)
    }

    async fn handoff_stream(
        &self,
        target: u64,
        peer: Peer,
        request_id: u64,
        frame_bytes: Vec<u8>,
        fd: OwnedFd,
    ) -> Result<(), Errno> {
        let envelope = HandoffEnvelope {
            target,
            peer_address: peer.address().to_owned(),
            request_id,
            hello_bytes: frame_bytes,
        };
        let outgoing = Outgoing::from_owned(&envelope, vec![fd]).map_err(|_| Errno::IO)?;
        self.pair.send(&outgoing).await.map_err(|_| Errno::IO)
    }
}

async fn exchange_handoff_frames<C: AsyncRead + AsyncWrite + Unpin>(
    client_stream: &mut C,
    payload: &[u8],
) -> TestResult {
    client_stream
        .write_all(&encode_hello_request(11, b"ns-handoff")?)
        .await?;
    client_stream.write_all(&encode_ping_request(12)?).await?;
    client_stream
        .write_all(&encode_write_request(
            13,
            10,
            0,
            u32::try_from(payload.len())?,
        )?)
        .await?;
    client_stream.write_all(payload).await?;
    client_stream.flush().await?;

    let hello_reply = read_next_frame(client_stream).await?;
    let hello_frame = Frame::parse(&hello_reply, &LIMITS)?;
    assert_eq!(hello_frame.request_id(), 11);
    let ResponseOutcome::Success(hello_body) = hello_frame.response::<HelloReply>()? else {
        return Err("expected HelloReply success after handoff".into());
    };
    assert_eq!(hello_body.body().connection_id.get(), 1);

    let mut seen_ping = false;
    let mut seen_write = false;
    for _ in 0..2 {
        let resp = read_next_frame(client_stream).await?;
        let frame = Frame::parse(&resp, &LIMITS)?;
        match frame.request_id() {
            12 => {
                let _pong = frame.response::<PingResponse>()?;
                seen_ping = true;
            }
            13 => {
                let ResponseOutcome::Success(write_resp) = frame.response::<WriteResponse>()?
                else {
                    return Err("expected WriteResponse success after handoff".into());
                };
                assert_eq!(
                    write_resp.body().written.get(),
                    u32::try_from(payload.len())?
                );
                seen_write = true;
            }
            other => return Err(format!("unexpected response id {other}").into()),
        }
    }
    assert!(seen_ping && seen_write);
    Ok(())
}

async fn verify_stream_handoff<S, C>(
    transport: Transport,
    peer_address: &str,
    server_stream: S,
    mut client_stream: C,
    io_pool: &IoPool,
) -> TestResult
where
    S: DataStream,
    C: AsyncRead + AsyncWrite + Unpin,
{
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("handed.bin");
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&path)?;

    let (router_fd, worker_fd) = channel::pair()?;
    let router_pair = Arc::new(PairEnd::new(router_fd)?);
    let worker_pair = PairEnd::new(worker_fd)?;

    let router = Arc::new(HandoffRouter {
        route: StreamRoute::HandOff(7),
        pair: Arc::clone(&router_pair),
        local_hello_called: AtomicBool::new(false),
    });
    let ((worker_handler, _stored_rx, _recalled_rx), mut disconnected_rx) =
        make_stream_handler_with_disconnect(file, ReadWriteFlags::empty(), HelloLimits::default())?;

    let (_router_drain_tx, router_draining) = watch::channel(false);
    let (worker_drain_tx, worker_draining) = watch::channel(false);

    let router_task = tokio::spawn(serve_stream(
        server_stream,
        Peer::new(transport, peer_address),
        Arc::clone(&router),
        StreamConfig {
            io_pool: io_pool.clone(),
            memory: None,
            draining: router_draining,
        },
    ));

    let worker_io_pool = io_pool.clone();
    let worker_task = tokio::spawn(async move {
        let (msg, mut fds) = worker_pair
            .receive::<HandoffEnvelope>(2)
            .await?
            .ok_or_else(|| std::io::Error::other("missing handoff message"))?;
        if msg.target != 7 || fds.len() != 1 {
            return Err(std::io::Error::other("unexpected handoff envelope or fd count").into());
        }
        let handed = handed_stream_from_fd(transport, fds.remove(0))?;
        serve_stream_after_hello(
            handed,
            Peer::new(transport, msg.peer_address),
            msg.request_id,
            msg.hello_bytes,
            worker_handler,
            StreamConfig {
                io_pool: worker_io_pool,
                memory: None,
                draining: worker_draining,
            },
        )
        .await?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    });

    let payload: Vec<u8> = (0..4096usize)
        .map(|i| u8::try_from((i * 19 + 3) % 251).unwrap_or(0))
        .collect();
    exchange_handoff_frames(&mut client_stream, &payload).await?;
    assert_eq!(std::fs::read(&path)?, payload);

    router_task.await??;
    assert!(!router.local_hello_called.load(Ordering::SeqCst));

    worker_drain_tx.send_modify(|flag| *flag = true);
    worker_task.await??;
    assert_eq!(disconnected_rx.recv().await, Some(1));

    let mut eof = [0u8; 1];
    assert_eq!(
        client_stream.read(&mut eof).await?,
        0,
        "router must close its local FD after handoff so worker close reaches client EOF"
    );
    drop(router);
    drop(router_pair);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_hello_handoff_serves_unix_and_tcp_without_losing_bytes_or_leaking_fds() -> TestResult
{
    let io_pool = IoPool::new()?;

    let (unix_server, unix_client) = UnixStream::pair()?;
    verify_stream_handoff(
        Transport::Unix,
        "unix-handoff",
        unix_server,
        unix_client,
        &io_pool,
    )
    .await?;

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let addr = listener.local_addr()?;
    let (tcp_client, tcp_server_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let tcp_client = tcp_client?;
    let (tcp_server, peer_addr) = tcp_server_res?;
    verify_stream_handoff(
        Transport::Tcp,
        &peer_addr.to_string(),
        tcp_server,
        tcp_client,
        &io_pool,
    )
    .await?;

    io_pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_hello_refuse_sends_error_without_invoking_on_hello() -> TestResult {
    let io_pool = IoPool::new()?;
    let (router_fd, _worker_fd) = channel::pair()?;
    let router = Arc::new(HandoffRouter {
        route: StreamRoute::Refuse(Errno::BUSY),
        pair: Arc::new(PairEnd::new(router_fd)?),
        local_hello_called: AtomicBool::new(false),
    });
    let (_drain_tx, draining) = watch::channel(false);
    let (server_sock, mut client_sock) = UnixStream::pair()?;
    let server = tokio::spawn(serve_stream(
        server_sock,
        Peer::new(Transport::Unix, "unix-refuse"),
        Arc::clone(&router),
        StreamConfig {
            io_pool: io_pool.clone(),
            memory: None,
            draining,
        },
    ));

    client_sock
        .write_all(&encode_hello_request(55, b"ns")?)
        .await?;
    let reply_bytes = read_next_frame(&mut client_sock).await?;
    let frame = Frame::parse(&reply_bytes, &LIMITS)?;
    assert_eq!(frame.request_id(), 55);
    assert_eq!(
        frame.response::<HelloReply>()?.error(),
        Some(-Errno::BUSY.raw_os_error())
    );
    drop(client_sock);
    server.await??;
    assert!(!router.local_hello_called.load(Ordering::SeqCst));
    io_pool.close().await;
    Ok(())
}

#[derive(Default)]
struct VecOut(Vec<u8>);

impl Out for VecOut {
    fn put_vectored(
        &mut self,
        parts: &mut [std::io::IoSlice<'_>],
    ) -> impl Future<Output = std::io::Result<()>> + Send {
        for part in parts {
            self.0.extend_from_slice(part);
        }
        std::future::ready(Ok(()))
    }

    fn flush(&mut self) -> impl Future<Output = std::io::Result<()>> + Send {
        std::future::ready(Ok(()))
    }
}

#[tokio::test]
async fn reply_sink_finish_placed_after_start_writes_single_header() -> TestResult {
    let mut out = VecOut::default();
    let mut sink = ReplySink::new::<ReadResponse>(&mut out, 77)?;
    sink.start().await?;
    sink.finish_placed(128, Ending::Exhausted).await?;

    let expected_head = FixedFrame::response(77, &ReadResponse)?;
    let expected_len = voidport_proto::piece::length(128)?;
    let expected_closing = voidport_proto::piece::Closing::done(true).encode();
    let mut expected = Vec::new();
    expected.extend_from_slice(&expected_head);
    expected.extend_from_slice(&expected_len);
    expected.extend_from_slice(&expected_closing);
    assert_eq!(out.0, expected);
    Ok(())
}
