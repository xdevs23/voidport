// SPDX-License-Identifier: AGPL-3.0-only

mod framing;
mod handed;
pub(crate) mod read;
mod transfer;
mod writer;

use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpStream, UnixStream, tcp, unix};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use voidport_actor::{FairKey, MemoryHandle, try_vec_with_capacity, with_fair_key};
use voidport_host::HostIo;
use voidport_linux_limits::LIMITS;
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::{Frame, FrameWriter};
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::connection::{CancelRequest, PingRequest, PingResponse};

use crate::callback::{FrameOutcome, HelloOutcome, Peer, RequestHandler, StreamRoute};
use crate::subscribe::{NoticeError, pump_notifications};

use framing::send_error_frame;
pub(crate) use framing::{
    ReadHello, framing_io, oom_io, read_hello_frame, read_request_body, read_request_header,
};
pub use framing::{releases_leases, validate_hello_header};
pub use handed::{HandedReader, HandedStream, HandedWriter, handed_stream_from_fd};
pub(crate) use writer::{ActiveHandlers, StreamNoticeSink, WaitingGate, WriterHandle};

fn query_send_buffer(fd: impl AsFd) -> Option<usize> {
    rustix::net::sockopt::socket_send_buffer_size(fd)
        .ok()
        .filter(|&bytes| bytes > 0)
}

pub trait Socket: AsyncWrite + Unpin + Send + 'static {
    fn poll_writable(&mut self) -> impl Future<Output = io::Result<()>> + Send;

    fn send_buffer_budget(&self) -> Option<usize> {
        None
    }
}

impl Socket for tcp::OwnedWriteHalf {
    async fn poll_writable(&mut self) -> io::Result<()> {
        self.as_ref().writable().await
    }

    fn send_buffer_budget(&self) -> Option<usize> {
        query_send_buffer(self.as_ref())
    }
}

impl Socket for unix::OwnedWriteHalf {
    async fn poll_writable(&mut self) -> io::Result<()> {
        self.as_ref().writable().await
    }

    fn send_buffer_budget(&self) -> Option<usize> {
        query_send_buffer(self.as_ref())
    }
}

impl Socket for voidport_vsock::WriteHalf {
    fn poll_writable(&mut self) -> impl Future<Output = io::Result<()>> + Send {
        let now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut pfd = [PollFd::new(&*self, PollFlags::OUT)];
        let ready = rustix::event::poll(&mut pfd, Some(&now))
            .map_err(io::Error::from)
            .and_then(|_| {
                if pfd[0].revents().contains(PollFlags::OUT) {
                    Ok(())
                } else {
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                }
            });
        std::future::ready(ready)
    }

    fn send_buffer_budget(&self) -> Option<usize> {
        query_send_buffer(self)
    }
}

pub trait DataStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    type Reader: AsyncRead + Unpin + Send + 'static;
    type Writer: Socket;

    fn split(self) -> (Self::Reader, Self::Writer);

    fn into_owned_fd(self) -> io::Result<OwnedFd>;
}

impl DataStream for TcpStream {
    type Reader = tcp::OwnedReadHalf;
    type Writer = tcp::OwnedWriteHalf;

    fn split(self) -> (Self::Reader, Self::Writer) {
        self.into_split()
    }

    fn into_owned_fd(self) -> io::Result<OwnedFd> {
        self.into_std().map(OwnedFd::from)
    }
}

impl DataStream for UnixStream {
    type Reader = unix::OwnedReadHalf;
    type Writer = unix::OwnedWriteHalf;

    fn split(self) -> (Self::Reader, Self::Writer) {
        self.into_split()
    }

    fn into_owned_fd(self) -> io::Result<OwnedFd> {
        self.into_std().map(OwnedFd::from)
    }
}

#[derive(Clone, Debug)]
pub struct StreamConfig {
    pub host_io: HostIo,
    pub memory: Option<MemoryHandle>,
    pub draining: watch::Receiver<bool>,
}

pub(crate) struct StreamCtx<W, H> {
    pub(crate) connection_id: u64,
    pub(crate) session_id: u64,
    pub(crate) handler: Arc<H>,
    pub(crate) writer: WriterHandle<W>,
    pub(crate) waiting_gate: Arc<WaitingGate>,
    pub(crate) handlers: Arc<ActiveHandlers>,
    pub(crate) retire_tx: mpsc::UnboundedSender<u64>,
    pub(crate) host_io: HostIo,
    pub(crate) memory: Option<MemoryHandle>,
    pub(crate) stop_tx: Arc<watch::Sender<bool>>,
    pub(crate) stopped: watch::Receiver<bool>,
    pub(crate) draining: watch::Receiver<bool>,
}

impl<W, H> Clone for StreamCtx<W, H> {
    fn clone(&self) -> Self {
        Self {
            connection_id: self.connection_id,
            session_id: self.session_id,
            handler: Arc::clone(&self.handler),
            writer: self.writer.clone(),
            waiting_gate: Arc::clone(&self.waiting_gate),
            handlers: Arc::clone(&self.handlers),
            retire_tx: self.retire_tx.clone(),
            host_io: self.host_io.clone(),
            memory: self.memory.clone(),
            stop_tx: Arc::clone(&self.stop_tx),
            stopped: self.stopped.clone(),
            draining: self.draining.clone(),
        }
    }
}

impl<W: Socket, H: RequestHandler> StreamCtx<W, H> {
    pub(crate) const fn fair_key(&self) -> FairKey {
        FairKey::Session(self.session_id)
    }

    pub(crate) fn spawn_handler_task(
        &self,
        tasks: &mut JoinSet<()>,
        fut: impl Future<Output = ()> + Send + 'static,
    ) {
        let fair_key = self.fair_key();
        let guard = self.handlers.enter();
        drop(tasks.spawn(with_fair_key(fair_key, async move {
            fut.await;
            drop(guard);
        })));
    }

    pub(crate) fn stop(&self) {
        self.stop_tx.send_modify(|flag| *flag = true);
    }

    pub(crate) fn retire(&self, request_id: u64) {
        if self.retire_tx.send(request_id).is_err() {
            tracing::trace!(request_id, "stream reader closed before request retired");
        }
    }

    pub(crate) async fn answer_bytes(&self, request_id: u64, bytes: &[u8]) {
        let Ok(mut frame) = try_vec_with_capacity::<u8>(bytes.len()) else {
            self.retire(request_id);
            self.stop();
            return;
        };
        frame.extend_from_slice(bytes);
        self.answer_owned(request_id, frame).await;
    }

    pub(crate) async fn answer_owned(&self, request_id: u64, bytes: Vec<u8>) {
        self.retire(request_id);
        if self
            .writer
            .send_frame(bytes, self.stopped.clone())
            .await
            .is_err()
        {
            self.stop();
        }
    }

    pub(crate) async fn refuse(&self, request_id: u64, opcode: Opcode, errno: Errno) {
        let mut buf = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
        if let Ok(reply) =
            FrameWriter::error_response(&mut buf, request_id, opcode, -errno.raw_os_error())
        {
            self.answer_bytes(request_id, reply).await;
        } else {
            self.retire(request_id);
            self.stop();
        }
    }
}

pub async fn serve_stream<S: DataStream, H: RequestHandler>(
    mut stream: S,
    peer: Peer,
    handler: Arc<H>,
    config: StreamConfig,
) -> io::Result<()> {
    let mut draining = config.draining.clone();
    let limits = handler.hello_limits();

    let hello = tokio::select! {
        biased;
        _ = draining.wait_for(|flag| *flag) => return Ok(()),
        res = read_hello_frame(&mut stream, limits, false) => res?,
    };
    let (request_id, hello_bytes) = match hello {
        ReadHello::Ready { request_id, bytes } => (request_id, bytes),
        ReadHello::Refused { request_id, errno } => {
            send_error_frame(&mut stream, request_id, Opcode::Hello, errno).await?;
            return Ok(());
        }
        ReadHello::Closed => return Ok(()),
    };

    match handler.route_hello(&peer, request_id, &hello_bytes).await {
        StreamRoute::Local => {
            serve_stream_after_hello(stream, peer, request_id, hello_bytes, handler, config).await
        }
        StreamRoute::Refuse(errno) => {
            send_error_frame(&mut stream, request_id, Opcode::Hello, errno).await?;
            Ok(())
        }
        StreamRoute::HandOff(target) => {
            let fd = match stream.into_owned_fd() {
                Ok(fd) => fd,
                Err(err) => {
                    handler.cancel_handoff(target).await;
                    return Err(err);
                }
            };
            if let Err(errno) = handler
                .handoff_stream(target, peer, request_id, hello_bytes, fd)
                .await
            {
                tracing::warn!(target, request_id, %errno, "stream handoff failed");
            }
            Ok(())
        }
    }
}

pub async fn serve_stream_after_hello<S: DataStream, H: RequestHandler>(
    stream: S,
    peer: Peer,
    request_id: u64,
    hello_bytes: Vec<u8>,
    handler: Arc<H>,
    config: StreamConfig,
) -> io::Result<()> {
    let (mut reader, mut writer) = stream.split();
    let accepted = match handler.on_hello(&peer, request_id, hello_bytes, None).await {
        HelloOutcome::Accepted(accepted) => accepted,
        HelloOutcome::Refused(errno) => {
            send_error_frame(&mut writer, request_id, Opcode::Hello, errno).await?;
            return Ok(());
        }
    };

    let connection_id = accepted.connection_id;
    let session_id = accepted.session_id;
    with_fair_key(FairKey::Session(session_id), async move {
        let write_res = match writer.write_all(&accepted.reply_bytes).await {
            Ok(()) => writer.flush().await,
            Err(err) => Err(err),
        };
        if let Err(err) = write_res {
            handler.on_connection_closing(connection_id).await;
            handler.on_disconnect(connection_id).await;
            return Err(err);
        }

        let (stop_tx, stopped) = watch::channel(false);
        let stop_tx = Arc::new(stop_tx);
        let (writer_handle, waiting_gate, writer_task) =
            WriterHandle::spawn(writer, stopped.clone());
        let (retire_tx, retire_rx) = mpsc::unbounded_channel();
        let handlers = Arc::new(ActiveHandlers::default());

        let ctx = StreamCtx {
            connection_id,
            session_id,
            handler: Arc::clone(&handler),
            writer: writer_handle.clone(),
            waiting_gate: Arc::clone(&waiting_gate),
            handlers: Arc::clone(&handlers),
            retire_tx,
            host_io: config.host_io,
            memory: config.memory,
            stop_tx,
            stopped: stopped.clone(),
            draining: config.draining.clone(),
        };

        let mut tasks = JoinSet::new();
        spawn_stream_monitors(&ctx, accepted.close, accepted.notifications, &mut tasks);

        let read_result = read_loop(&ctx, &waiting_gate, &mut reader, retire_rx, &mut tasks).await;

        if *config.draining.borrow() {
            handlers.wait_idle().await;
        }
        ctx.stop();
        handler.on_connection_closing(connection_id).await;
        while let Some(res) = tasks.join_next().await {
            if let Err(err) = res {
                tracing::error!(error = %err, "stream task failed during shutdown");
            }
        }
        drop(ctx);
        drop(writer_handle);
        if let Err(err) = writer_task.await {
            tracing::error!(error = %err, "stream writer task panicked on shutdown");
        }

        handler.on_disconnect(connection_id).await;
        read_result
    })
    .await
}

fn spawn_stream_monitors<W: Socket, H: RequestHandler>(
    ctx: &StreamCtx<W, H>,
    close: Option<watch::Receiver<bool>>,
    notifications: Option<(
        crate::subscribe::NotificationQueue,
        Arc<dyn crate::subscribe::NoticeProvider>,
    )>,
    tasks: &mut JoinSet<()>,
) {
    if let Some(mut close_rx) = close {
        let close_ctx = ctx.clone();
        let mut stop_rx = ctx.stopped.clone();
        drop(tasks.spawn(async move {
            tokio::select! {
                biased;
                _ = stop_rx.wait_for(|flag| *flag) => {}
                res = close_rx.wait_for(|flag| *flag) => {
                    if res.is_ok() {
                        close_ctx.stop();
                    }
                }
            }
        }));
    }
    if let Some((queue, provider)) = notifications {
        let notify_ctx = ctx.clone();
        let fair_key = notify_ctx.fair_key();
        drop(tasks.spawn(with_fair_key(fair_key, async move {
            let sink = StreamNoticeSink {
                writer: notify_ctx.writer.clone(),
                stopped: notify_ctx.stopped.clone(),
            };
            let res = pump_notifications(
                &queue,
                &sink,
                provider.as_ref(),
                notify_ctx.stopped.clone(),
                notify_ctx.draining.clone(),
            )
            .await;
            if let Err(err) = res
                && !matches!(err, NoticeError::Stopping)
            {
                tracing::debug!(error = %err, "closing stream after notification error");
                notify_ctx.stop();
            }
        })));
    }
}

fn drain_retired(retire_rx: &mut mpsc::UnboundedReceiver<u64>, in_flight: &mut HashSet<u64>) {
    while let Ok(retired_id) = retire_rx.try_recv() {
        if !in_flight.remove(&retired_id) {
            tracing::trace!(request_id = retired_id, "retired request not in flight");
        }
    }
}

async fn read_loop<R, W, H>(
    ctx: &StreamCtx<W, H>,
    waiting_gate: &WaitingGate,
    reader: &mut R,
    mut retire_rx: mpsc::UnboundedReceiver<u64>,
    tasks: &mut JoinSet<()>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: Socket,
    H: RequestHandler,
{
    let mut in_flight: HashSet<u64> = HashSet::new();
    let mut stopped = ctx.stopped.clone();
    let mut draining = ctx.draining.clone();
    loop {
        while let Some(res) = tasks.try_join_next() {
            if let Err(err) = res {
                tracing::error!(error = %err, "stream request task failed");
            }
        }
        drain_retired(&mut retire_rx, &mut in_flight);
        let header = tokio::select! {
            biased;
            _ = stopped.wait_for(|flag| *flag) => return Ok(()),
            _ = draining.wait_for(|flag| *flag) => return Ok(()),
            header = read_request_header(reader) => header?,
        };
        let Some(header) = header else {
            return Ok(());
        };
        if !header.opcode.is_some_and(releases_leases) {
            waiting_gate.wait_clear(stopped.clone()).await;
            if *stopped.borrow() {
                return Ok(());
            }
        }
        let bytes = tokio::select! {
            biased;
            _ = stopped.wait_for(|flag| *flag) => return Ok(()),
            bytes = read_request_body(reader, &header) => bytes?,
        };
        drain_retired(&mut retire_rx, &mut in_flight);
        if !dispatch_frame(ctx, reader, bytes, &mut in_flight, tasks).await? {
            return Ok(());
        }
    }
}

async fn dispatch_frame<R, W, H>(
    ctx: &StreamCtx<W, H>,
    reader: &mut R,
    bytes: Vec<u8>,
    in_flight: &mut HashSet<u64>,
    tasks: &mut JoinSet<()>,
) -> io::Result<bool>
where
    R: AsyncRead + Unpin + Send,
    W: Socket,
    H: RequestHandler,
{
    let frame = Frame::parse(&bytes, &LIMITS).map_err(framing_io)?;
    let request_id = frame.request_id();
    let opcode = frame
        .opcode()
        .map_err(|unknown| framing_io(FramingError::UnknownOpcode { opcode: unknown.0 }))?;

    if opcode.has_response() {
        in_flight
            .try_reserve(1)
            .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "request table OOM"))?;
        if !in_flight.insert(request_id) {
            return Err(framing_io(FramingError::DuplicateRequestId { request_id }));
        }
    }

    match opcode {
        Opcode::Write => return transfer::handle_write(ctx, reader, &bytes, tasks).await,
        Opcode::Read => {
            let req = *frame
                .request::<voidport_proto::ops::file::ReadRequest>()
                .map_err(framing_io)?
                .body();
            let task_ctx = ctx.clone();
            ctx.spawn_handler_task(tasks, async move {
                read::handle_read(task_ctx, request_id, req).await;
            });
        }
        Opcode::Cancel => {
            let target = frame
                .request::<CancelRequest>()
                .map_err(framing_io)?
                .body()
                .request_id
                .get();
            let task_ctx = ctx.clone();
            ctx.spawn_handler_task(tasks, async move {
                task_ctx
                    .handler
                    .on_cancel(task_ctx.connection_id, target)
                    .await;
            });
        }
        Opcode::Ping => {
            let _validated = frame.request::<PingRequest>().map_err(framing_io)?;
            let reply =
                FixedFrame::response(request_id, &PingResponse::new()).map_err(framing_io)?;
            let task_ctx = ctx.clone();
            ctx.spawn_handler_task(tasks, async move {
                task_ctx.answer_bytes(request_id, &reply).await;
            });
        }
        _ => {
            let task_ctx = ctx.clone();
            ctx.spawn_handler_task(tasks, async move {
                let outcome = task_ctx
                    .handler
                    .on_frame(task_ctx.connection_id, request_id, opcode, bytes)
                    .await;
                match outcome {
                    FrameOutcome::Reply(reply) => task_ctx.answer_owned(request_id, reply).await,
                    FrameOutcome::Fixed(frame) => task_ctx.answer_bytes(request_id, &frame).await,
                    FrameOutcome::FixedThen(frame, on_queued) => {
                        task_ctx.answer_bytes(request_id, &frame).await;
                        if on_queued.send(()).is_err() {
                            tracing::trace!(request_id, "post-write waiter already dropped");
                        }
                    }
                    FrameOutcome::Silent => task_ctx.retire(request_id),
                    FrameOutcome::Error(errno) => task_ctx.refuse(request_id, opcode, errno).await,
                }
            });
        }
    }
    Ok(true)
}
