// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rustix::io::Errno;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use voidport_actor::{
    ActorRunner, FairKey, IoPool, WeakActorHandle, try_vec_with_capacity, with_fair_key,
};
use voidport_linux_limits::LIMITS;
use voidport_proto::chain::{CHAIN_HEAD_LEN, ChannelNumber};
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::{Frame, FrameHeader, FrameKind, FrameWriter, Parsed};
use voidport_proto::length::wire_len;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::connection::{CancelRequest, PingResponse};
use voidport_proto::ops::file::{ReadRequest, ReadResponse, WriteRequest, WriteResponse};
use zerocopy::byteorder::little_endian::U32;

use super::chain_io::{
    ChainAnswer, ChainReader, Framed, ListensHandle, answer_framed, read_file_into_chain,
    write_file_from_chain,
};
use super::channels::{
    ChannelStopReason, ChannelsMsg, InFlightGuard, InFlightTasks, OpenChannel, OpenSlot,
};
use super::guest::{Chain, Unreached};
use crate::callback::{
    FrameOutcome, HelloAccepted, HelloLimits, ReadPlan, RequestHandler, WritePlan,
};
use crate::stream::{ReadHello, read_hello_frame};
use crate::subscribe::{NoticeError, NoticeProvider, NotificationQueue, pump_notifications};
use crate::wire::{Carried, End, Ending, Out as _, ReplySink, exceeds_write_call};

pub(super) async fn run_open_channel<H: RequestHandler>(
    weak_actor: WeakActorHandle<ChannelsMsg>,
    channel: ChannelNumber,
    hello_id: u64,
    framed: Framed,
    handler: Arc<H>,
    accepted: HelloAccepted,
    draining: watch::Receiver<bool>,
) {
    let fair_key = FairKey::Session(accepted.session_id);
    with_fair_key(fair_key, async move {
        let (stop_tx, stopped) = watch::channel(false);
        let stop_tx = Arc::new(stop_tx);
        let (listens, listens_runner) = ListensHandle::spawn();
        let (gone_tx, gone_rx) = watch::channel(false);
        let in_flight = InFlightTasks::new();
        let open_channel = Arc::new(OpenChannel {
            id: hello_id,
            connection_id: accepted.connection_id,
            session_id: accepted.session_id,
            listens: listens.clone(),
            stop_tx,
            stopped: stopped.clone(),
            gone: gone_rx,
            oom_warned: AtomicBool::new(false),
        });
        let open = OpenSlot {
            channel: Arc::clone(&open_channel),
            in_flight: in_flight.clone(),
            slow_pending: Arc::new(AtomicUsize::new(0)),
        };

        let installed = match weak_actor.upgrade() {
            Some(actor) => actor
                .ask(|r| ChannelsMsg::CompleteOpen(channel, hello_id, open, r))
                .await
                .unwrap_or(false),
            None => false,
        };
        if !installed {
            teardown_channel(
                &handler,
                accepted.connection_id,
                &listens,
                listens_runner,
                None,
                &in_flight,
            )
            .await;
            gone_tx.send_modify(|done| *done = true);
            return;
        }

        let notify_task = accepted.notifications.map(|(queue, provider)| {
            spawn_notify_task(
                fair_key,
                queue,
                provider,
                Arc::clone(&open_channel),
                draining,
            )
        });

        if let Err(err) = answer_framed(&framed, &accepted.reply_bytes) {
            open_channel.trigger_stop_with_error(ChannelStopReason::HelloReplyFailed, &err);
        }
        drop(framed);

        let mut watch_stopped = stopped;
        if let Some(mut close_rx) = accepted.close {
            tokio::select! {
                biased;
                res = watch_stopped.wait_for(|flag| *flag) => {
                    if res.is_err() {
                        tracing::trace!("channel stop watch dropped");
                    }
                }
                res = close_rx.wait_for(|flag| *flag) => {
                    if res.is_ok() {
                        open_channel.trigger_stop(ChannelStopReason::SessionClose);
                    }
                }
            }
        } else if watch_stopped.wait_for(|flag| *flag).await.is_err() {
            tracing::trace!("channel stop watch dropped");
        }
        if let Some(actor) = weak_actor.upgrade()
            && actor
                .ask(|r| ChannelsMsg::RemoveOpen(channel, hello_id, r))
                .await
                .is_err()
        {
            tracing::trace!("channels actor already stopped before RemoveOpen");
        }
        teardown_channel(
            &handler,
            accepted.connection_id,
            &listens,
            listens_runner,
            notify_task,
            &in_flight,
        )
        .await;
        gone_tx.send_modify(|done| *done = true);
    })
    .await;
}

fn spawn_notify_task(
    fair_key: FairKey,
    queue: NotificationQueue,
    provider: Arc<dyn NoticeProvider>,
    open: Arc<OpenChannel>,
    draining: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(with_fair_key(fair_key, async move {
        let res = pump_notifications(
            &queue,
            &open.listens,
            provider.as_ref(),
            open.stopped.clone(),
            draining,
        )
        .await;
        if let Err(err) = res
            && !matches!(err, NoticeError::Stopping)
        {
            open.trigger_stop_with_error(ChannelStopReason::NotificationError, &err);
        }
    }))
}

async fn teardown_channel<H: RequestHandler>(
    handler: &Arc<H>,
    connection_id: u64,
    listens: &ListensHandle,
    listens_runner: ActorRunner,
    notify_task: Option<JoinHandle<()>>,
    in_flight: &InFlightTasks,
) {
    listens.end_listening().await;
    if let Some(task) = notify_task
        && let Err(err) = task.await
    {
        tracing::error!(error = %err, "virtio channel notification task panicked");
    }
    if let Err(err) = listens_runner.stop().await {
        tracing::error!(error = %err, "listens actor failed during channel teardown");
    }
    handler.on_connection_closing(connection_id).await;
    in_flight.close_and_wait().await;
    handler.on_unmap_dax(connection_id).await;
    handler.on_disconnect(connection_id).await;
}

pub(super) async fn read_chain_hello(chain: &Chain, limits: HelloLimits) -> ReadHello {
    let mut reader = ChainReader::new(chain);
    read_hello_frame(&mut reader, limits, true)
        .await
        .unwrap_or(ReadHello::Closed)
}

pub(super) fn refuse_chain(framed: &Framed, request_id: u64, opcode: Opcode, errno: Errno) -> bool {
    let mut buf = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
    let Ok(reply) =
        FrameWriter::error_response(&mut buf, request_id, opcode, -errno.raw_os_error())
    else {
        return false;
    };
    answer_framed(framed, reply).is_ok()
}

fn refuse_or_stop(
    open: &OpenChannel,
    framed: &Framed,
    request_id: u64,
    opcode: Opcode,
    errno: Errno,
) {
    if !refuse_chain(framed, request_id, opcode, errno) {
        open.trigger_stop(ChannelStopReason::RefusalReplyFailed);
    }
}

enum DispatchStop {
    AlreadyStopped,
    Stop(ChannelStopReason),
}

impl From<Unreached> for DispatchStop {
    fn from(unreached: Unreached) -> Self {
        match unreached {
            Unreached::Stopped => Self::AlreadyStopped,
            Unreached::Outside => Self::Stop(ChannelStopReason::GuestMemoryOutside),
        }
    }
}

struct FrameDispatch<'a, H> {
    handler: &'a Arc<H>,
    io_pool: &'a IoPool,
    slot: &'a OpenSlot,
}

impl<H: RequestHandler> FrameDispatch<'_, H> {
    fn spawn(
        &self,
        guard: InFlightGuard,
        fut: impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        let fair_key = self.slot.channel.fair_key();
        drop(tokio::spawn(with_fair_key(fair_key, async move {
            fut.await;
            drop(guard);
        })));
    }

    fn spawn_other(
        &self,
        guard: InFlightGuard,
        framed: Framed,
        id: u64,
        opcode: Opcode,
        bytes: Vec<u8>,
    ) {
        let (open, handler) = (Arc::clone(&self.slot.channel), Arc::clone(self.handler));
        self.spawn(guard, async move {
            match handler
                .on_frame(open.connection_id, id, opcode, bytes)
                .await
            {
                FrameOutcome::Reply(reply) => {
                    if let Err(err) = answer_framed(&framed, &reply) {
                        open.trigger_stop_with_error(ChannelStopReason::FrameReplyFailed, &err);
                    }
                }
                FrameOutcome::Fixed(frame) => {
                    if let Err(err) = answer_framed(&framed, &frame) {
                        open.trigger_stop_with_error(ChannelStopReason::FrameReplyFailed, &err);
                    }
                }
                FrameOutcome::FixedThen(frame, on_queued) => match answer_framed(&framed, &frame) {
                    Ok(()) => {
                        if on_queued.send(()).is_err() {
                            tracing::trace!(request_id = id, "post-write waiter already dropped");
                        }
                    }
                    Err(err) => {
                        open.trigger_stop_with_error(ChannelStopReason::FrameReplyFailed, &err);
                    }
                },
                FrameOutcome::Silent => {}
                FrameOutcome::Error(errno) => refuse_or_stop(&open, &framed, id, opcode, errno),
            }
        });
    }

    fn refuse_oom(
        &self,
        guard: InFlightGuard,
        framed: &Framed,
        request_id: u64,
        opcode: Opcode,
        needed: usize,
    ) {
        if self.slot.channel.oom_warned.swap(true, Ordering::Relaxed) {
            tracing::debug!(
                connection_id = self.slot.channel.connection_id,
                session_id = self.slot.channel.session_id,
                request_id,
                ?opcode,
                needed,
                "refusing virtio request with ENOMEM after frame allocation failure"
            );
        } else {
            tracing::warn!(
                connection_id = self.slot.channel.connection_id,
                session_id = self.slot.channel.session_id,
                request_id,
                ?opcode,
                needed,
                "refusing virtio request with ENOMEM after frame allocation failure"
            );
        }
        refuse_or_stop(&self.slot.channel, framed, request_id, opcode, Errno::NOMEM);
        drop(guard);
    }

    fn run(&self, guard: InFlightGuard, framed: Framed) -> Result<(), DispatchStop> {
        let readable = framed.chain.readable();
        let Some(available) = readable.len().checked_sub(CHAIN_HEAD_LEN) else {
            return Err(DispatchStop::Stop(ChannelStopReason::InvalidFrame));
        };
        let mut fixed = [0u8; size_of::<FixedFrame>()];
        let initial = available.min(fixed.len());
        framed
            .chain
            .copy_out_at(readable, CHAIN_HEAD_LEN, &mut fixed[..initial])?;
        let Ok(header) = FrameHeader::parse(&fixed[..initial]) else {
            return Err(DispatchStop::Stop(ChannelStopReason::InvalidFrame));
        };
        if header.kind() != FrameKind::Request {
            return Err(DispatchStop::Stop(ChannelStopReason::InvalidFrame));
        }
        let Ok(opcode) = header.opcode() else {
            return Err(DispatchStop::Stop(ChannelStopReason::InvalidFrame));
        };
        if opcode == Opcode::Hello {
            return Err(DispatchStop::Stop(ChannelStopReason::InvalidFrame));
        }
        let request_id = header.request_id.get();
        match Frame::parse_prefix(&fixed[..initial], &LIMITS) {
            Ok(Parsed::Frame(frame)) => {
                let len = frame.len();
                self.inline(guard, framed, frame, opcode, &fixed[..len], available - len)
            }
            Ok(Parsed::Need(needed)) if needed == available => {
                if opcode == Opcode::Write {
                    return Err(DispatchStop::Stop(ChannelStopReason::InvalidFrame));
                }
                let Ok(mut bytes) = try_vec_with_capacity::<u8>(needed) else {
                    self.refuse_oom(guard, &framed, request_id, opcode, needed);
                    return Ok(());
                };
                self.slot.channel.oom_warned.store(false, Ordering::Relaxed);
                bytes.extend_from_slice(&fixed[..initial]);
                bytes.resize(needed, 0);
                framed.chain.copy_out_at(
                    readable,
                    CHAIN_HEAD_LEN + initial,
                    &mut bytes[initial..],
                )?;
                let Ok(frame) = Frame::parse(&bytes, &LIMITS) else {
                    return Err(DispatchStop::Stop(ChannelStopReason::InvalidFrame));
                };
                self.spawn_other(guard, framed, frame.request_id(), opcode, bytes);
                Ok(())
            }
            Ok(Parsed::Need(_)) | Err(_) => {
                Err(DispatchStop::Stop(ChannelStopReason::InvalidFrame))
            }
        }
    }

    fn inline(
        &self,
        guard: InFlightGuard,
        framed: Framed,
        frame: Frame<'_>,
        opcode: Opcode,
        slice: &[u8],
        payload: usize,
    ) -> Result<(), DispatchStop> {
        let id = frame.request_id();
        if opcode != Opcode::Write && payload != 0 {
            return Err(DispatchStop::Stop(ChannelStopReason::InvalidFrame));
        }
        let ctx = || {
            (
                Arc::clone(&self.slot.channel),
                Arc::clone(self.handler),
                self.io_pool.clone(),
            )
        };
        match opcode {
            Opcode::Write => {
                let Ok(parsed) = frame.request::<WriteRequest>() else {
                    return Err(DispatchStop::Stop(ChannelStopReason::InvalidFrame));
                };
                let req = *parsed.body();
                if wire_len(payload) != Ok(req.data_len.get()) {
                    return Err(DispatchStop::Stop(ChannelStopReason::InvalidFrame));
                }
                let write = ChainWrite {
                    framed,
                    request_id: id,
                    node_id: parsed.head().node_id.get(),
                    req,
                    payload_start: CHAIN_HEAD_LEN + slice.len(),
                };
                let (open, handler, io_pool) = ctx();
                self.spawn(guard, async move {
                    serve_chain_write(&open, &handler, &io_pool, write).await;
                });
            }
            Opcode::Read => {
                let Ok(parsed) = frame.request::<ReadRequest>() else {
                    return Err(DispatchStop::Stop(ChannelStopReason::InvalidFrame));
                };
                let req = *parsed.body();
                let (open, handler, io_pool) = ctx();
                self.spawn(guard, async move {
                    serve_chain_read(&open, &handler, &io_pool, framed, id, req).await;
                });
            }
            Opcode::Ping => {
                let mut buf = [0u8; FrameWriter::response_len::<PingResponse>(0)];
                if let Ok(reply) =
                    FrameWriter::response(&mut buf, &LIMITS, id, &PingResponse::new())
                        .and_then(FrameWriter::finish)
                    && let Err(err) = answer_framed(&framed, reply)
                {
                    self.slot
                        .channel
                        .trigger_stop_with_error(ChannelStopReason::PingReplyFailed, &err);
                }
                drop(guard);
            }
            Opcode::Cancel => {
                let Ok(parsed) = frame.request::<CancelRequest>() else {
                    return Err(DispatchStop::Stop(ChannelStopReason::InvalidFrame));
                };
                let target = parsed.body().request_id.get();
                let (conn, handler) = (self.slot.channel.connection_id, Arc::clone(self.handler));
                self.spawn(guard, async move {
                    handler.on_cancel(conn, target).await;
                    drop(framed);
                });
            }
            _ => {
                let Ok(mut bytes) = try_vec_with_capacity::<u8>(slice.len()) else {
                    self.refuse_oom(guard, &framed, id, opcode, slice.len());
                    return Ok(());
                };
                self.slot.channel.oom_warned.store(false, Ordering::Relaxed);
                bytes.extend_from_slice(slice);
                self.spawn_other(guard, framed, id, opcode, bytes);
            }
        }
        Ok(())
    }
}

pub(super) fn dispatch_open_frame_tracked<H: RequestHandler>(
    handler: &Arc<H>,
    io_pool: &IoPool,
    slot: &OpenSlot,
    guard: InFlightGuard,
    framed: Framed,
) {
    let dispatch = FrameDispatch {
        handler,
        io_pool,
        slot,
    };
    match dispatch.run(guard, framed) {
        Ok(()) | Err(DispatchStop::AlreadyStopped) => {}
        Err(DispatchStop::Stop(reason)) => slot.channel.trigger_stop(reason),
    }
}

pub(super) fn dispatch_open_frame<H: RequestHandler>(
    handler: &Arc<H>,
    io_pool: &IoPool,
    slot: &OpenSlot,
    framed: Framed,
) {
    let Some(guard) = slot.in_flight.try_track() else {
        return;
    };
    if *slot.channel.stopped.borrow() {
        drop(guard);
        return;
    }
    dispatch_open_frame_tracked(handler, io_pool, slot, guard, framed);
}

async fn serve_chain_read<H: RequestHandler>(
    open: &OpenChannel,
    handler: &Arc<H>,
    io_pool: &IoPool,
    framed: Framed,
    request_id: u64,
    req: ReadRequest,
) {
    let plan = handler
        .on_prepare_read(open.connection_id, request_id, req)
        .await;
    let (fd, transfer, offset, size) = match plan {
        ReadPlan::Ready {
            fd,
            transfer,
            offset,
            size,
            ..
        } => (fd, transfer, offset, size),
        ReadPlan::Error(errno) => {
            return refuse_or_stop(open, &framed, request_id, Opcode::Read, errno);
        }
    };
    let framed = Arc::new(framed);
    let reading = Arc::clone(&framed);
    let read_size = usize::try_from(size)
        .unwrap_or(usize::MAX)
        .min(reading.data_len());
    let result = io_pool
        .spawn(move || {
            let Some(raw) = fd.borrow_fd() else {
                return Ok(Carried {
                    moved: 0,
                    ending: Ending::Failed(End::File(Errno::BADF)),
                    buffer: None,
                });
            };
            read_file_into_chain(
                &reading.chain,
                raw,
                transfer,
                offset,
                reading.reply_len,
                read_size,
            )
        })
        .await;
    let carried = match result {
        Ok(Ok(carried)) => carried,
        Ok(Err(Unreached::Stopped)) => return,
        Ok(Err(Unreached::Outside)) => {
            return open.trigger_stop(ChannelStopReason::GuestMemoryOutside);
        }
        Err(_) => return refuse_or_stop(open, &framed, request_id, Opcode::Read, Errno::IO),
    };
    let mut answer = ChainAnswer::new(&framed);
    let mut sink = match ReplySink::new::<ReadResponse>(&mut answer, request_id) {
        Ok(sink) => sink,
        Err(err) => {
            return open.trigger_stop_with_error(ChannelStopReason::ReadReplyInitFailed, &err);
        }
    };
    let Ok(moved) = usize::try_from(carried.moved) else {
        return open.trigger_stop(ChannelStopReason::ReadCountOverflow);
    };
    if let Err(err) = sink.finish_placed(moved, carried.ending).await {
        return open.trigger_stop_with_error(ChannelStopReason::ReadReplyWriteFailed, &err);
    }
    if let Err(err) = answer.flush().await {
        open.trigger_stop_with_error(ChannelStopReason::ReadReplyWriteFailed, &err);
    }
}

struct ChainWrite {
    framed: Framed,
    request_id: u64,
    node_id: u64,
    req: WriteRequest,
    payload_start: usize,
}

async fn serve_chain_write<H: RequestHandler>(
    open: &OpenChannel,
    handler: &Arc<H>,
    io_pool: &IoPool,
    write: ChainWrite,
) {
    let ChainWrite {
        framed,
        request_id,
        node_id,
        req,
        payload_start,
    } = write;
    let plan = match handler
        .on_prepare_write(open.connection_id, request_id, node_id, req)
        .await
    {
        WritePlan::Streamed {
            target,
            transfer,
            flags,
            offset,
        }
        | WritePlan::Collected {
            target,
            transfer,
            flags,
            offset,
        } => Ok((target, transfer, flags, offset)),
        WritePlan::Deferred {
            ready,
            transfer,
            flags,
            offset,
        } => ready.await.map(|target| (target, transfer, flags, offset)),
        WritePlan::Error(errno) => Err(errno),
    };
    let (target, transfer, flags, offset) = match plan {
        Ok(ready) => ready,
        Err(errno) => return refuse_or_stop(open, &framed, request_id, Opcode::Write, errno),
    };
    let payload_len = framed.chain.readable().len() - payload_start;
    if flags.contains(rustix::io::ReadWriteFlags::APPEND)
        && (exceeds_write_call(req.data_len.get())
            || !framed
                .chain
                .fits_one_call(framed.chain.readable(), payload_start, payload_len))
    {
        return refuse_or_stop(open, &framed, request_id, Opcode::Write, Errno::INVAL);
    }
    let framed = Arc::new(framed);
    let writing = Arc::clone(&framed);
    let res = io_pool
        .spawn(move || {
            let Some(raw) = target.fd.borrow_fd() else {
                return Ok(Err(Errno::BADF));
            };
            let outcome = write_file_from_chain(
                &writing.chain,
                raw,
                transfer,
                flags,
                offset,
                payload_start,
                payload_len,
            );
            if matches!(outcome, Ok(Ok(written)) if written > 0)
                && let Some(commit) = target.on_written
            {
                commit();
            }
            outcome
        })
        .await;
    let outcome = match res {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(Unreached::Stopped)) => return,
        Ok(Err(Unreached::Outside)) => {
            return open.trigger_stop(ChannelStopReason::GuestMemoryOutside);
        }
        Err(_) => Err(Errno::IO),
    };
    let Some(reply) = encode_write_reply(request_id, outcome) else {
        return open.trigger_stop(ChannelStopReason::WriteReplyEncodeFailed);
    };
    handler
        .on_store_write_reply(open.connection_id, request_id, reply.to_vec())
        .await;
    if let Err(err) = answer_framed(&framed, &reply) {
        open.trigger_stop_with_error(ChannelStopReason::WriteReplyWriteFailed, &err);
    }
}

fn encode_write_reply(request_id: u64, outcome: Result<u64, Errno>) -> Option<FixedFrame> {
    match outcome {
        Ok(written) => FixedFrame::response(
            request_id,
            &WriteResponse {
                written: U32::new(u32::try_from(written).ok()?),
            },
        )
        .ok(),
        Err(errno) => {
            FixedFrame::error_response(request_id, Opcode::Write, -errno.raw_os_error()).ok()
        }
    }
}
