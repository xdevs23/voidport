// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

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
use voidport_proto::opcode::{Opcode, values};
use voidport_proto::ops::connection::{CancelRequest, PingResponse};
use voidport_proto::ops::file::{ReadRequest, ReadResponse, WriteRequest, WriteResponse};
use zerocopy::byteorder::little_endian::U32;

use super::chain_io::{
    ChainAnswer, ChainReader, Framed, ListensHandle, answer_framed, read_file_into_chain,
    write_file_from_chain,
};
use super::channels::{ChannelsMsg, InFlightGuard, InFlightTasks, OpenChannel, OpenSlot};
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
        let open = OpenSlot {
            channel: Arc::new(OpenChannel {
                id: hello_id,
                connection_id: accepted.connection_id,
                session_id: accepted.session_id,
                listens: listens.clone(),
                stop_tx: Arc::clone(&stop_tx),
                stopped: stopped.clone(),
                gone: gone_rx,
            }),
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
                listens.clone(),
                Arc::clone(&stop_tx),
                stopped.clone(),
                draining,
            )
        });

        if answer_framed(&framed, &accepted.reply_bytes).is_err() {
            stop_tx.send_modify(|flag| *flag = true);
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
                        stop_tx.send_modify(|flag| *flag = true);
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
    listens: ListensHandle,
    stop_tx: Arc<watch::Sender<bool>>,
    stopped: watch::Receiver<bool>,
    draining: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(with_fair_key(fair_key, async move {
        let res = pump_notifications(&queue, &listens, provider.as_ref(), stopped, draining).await;
        if let Err(err) = res
            && !matches!(err, NoticeError::Stopping)
        {
            tracing::debug!(error = %err, "poisoning virtio channel after notification error");
            stop_tx.send_modify(|flag| *flag = true);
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
        open.trigger_stop();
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
            let ok = match handler
                .on_frame(open.connection_id, id, opcode, bytes)
                .await
            {
                FrameOutcome::Reply(reply) => answer_framed(&framed, &reply).is_ok(),
                FrameOutcome::Fixed(frame) => answer_framed(&framed, &frame).is_ok(),
                FrameOutcome::FixedThen(frame, on_queued) => {
                    let sent = answer_framed(&framed, &frame).is_ok();
                    if sent && on_queued.send(()).is_err() {
                        tracing::trace!(request_id = id, "post-write waiter already dropped");
                    }
                    sent
                }
                FrameOutcome::Silent => true,
                FrameOutcome::Error(errno) => refuse_chain(&framed, id, opcode, errno),
            };
            if !ok {
                open.trigger_stop();
            }
        });
    }

    fn run(&self, guard: InFlightGuard, framed: Framed) -> Result<Option<()>, Unreached> {
        let readable = framed.chain.readable();
        let Some(available) = readable.len().checked_sub(CHAIN_HEAD_LEN) else {
            return Ok(None);
        };
        let mut fixed = [0u8; size_of::<FixedFrame>()];
        let initial = available.min(fixed.len());
        framed
            .chain
            .copy_out_at(readable, CHAIN_HEAD_LEN, &mut fixed[..initial])?;
        if !FrameHeader::parse(&fixed[..initial])
            .is_ok_and(|h| h.kind() == FrameKind::Request && h.opcode.get() != values::HELLO)
        {
            return Ok(None);
        }
        match Frame::parse_prefix(&fixed[..initial], &LIMITS) {
            Ok(Parsed::Frame(frame)) => {
                let len = frame.len();
                Ok(self.inline(guard, framed, frame, &fixed[..len], available - len))
            }
            Ok(Parsed::Need(needed)) if needed == available => {
                let Ok(mut bytes) = try_vec_with_capacity::<u8>(needed) else {
                    return Ok(None);
                };
                bytes.extend_from_slice(&fixed[..initial]);
                bytes.resize(needed, 0);
                framed.chain.copy_out_at(
                    readable,
                    CHAIN_HEAD_LEN + initial,
                    &mut bytes[initial..],
                )?;
                let Ok(frame) = Frame::parse(&bytes, &LIMITS) else {
                    return Ok(None);
                };
                let Some(opcode) = frame.opcode().ok().filter(|&op| op != Opcode::Write) else {
                    return Ok(None);
                };
                self.spawn_other(guard, framed, frame.request_id(), opcode, bytes);
                Ok(Some(()))
            }
            Ok(Parsed::Need(_)) | Err(_) => Ok(None),
        }
    }

    fn inline(
        &self,
        guard: InFlightGuard,
        framed: Framed,
        frame: Frame<'_>,
        slice: &[u8],
        payload: usize,
    ) -> Option<()> {
        let (id, opcode) = (frame.request_id(), frame.opcode().ok()?);
        if opcode != Opcode::Write && payload != 0 {
            return None;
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
                let parsed = frame.request::<WriteRequest>().ok()?;
                let req = *parsed.body();
                (wire_len(payload) == Ok(req.data_len.get())).then_some(())?;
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
                let req = *frame.request::<ReadRequest>().ok()?.body();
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
                {
                    answer_framed(&framed, reply).ok()?;
                }
                drop(guard);
            }
            Opcode::Cancel => {
                let target = frame
                    .request::<CancelRequest>()
                    .ok()?
                    .body()
                    .request_id
                    .get();
                let (conn, handler) = (self.slot.channel.connection_id, Arc::clone(self.handler));
                self.spawn(guard, async move {
                    handler.on_cancel(conn, target).await;
                    drop(framed);
                });
            }
            _ => {
                let mut bytes = try_vec_with_capacity::<u8>(slice.len()).ok()?;
                bytes.extend_from_slice(slice);
                self.spawn_other(guard, framed, id, opcode, bytes);
            }
        }
        Some(())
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
        Ok(Some(())) | Err(Unreached::Stopped) => {}
        Ok(None) | Err(Unreached::Outside) => slot.channel.trigger_stop(),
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
        Ok(Err(Unreached::Outside)) => return open.trigger_stop(),
        Err(_) => return refuse_or_stop(open, &framed, request_id, Opcode::Read, Errno::IO),
    };
    let mut answer = ChainAnswer::new(&framed);
    let Ok(mut sink) = ReplySink::new::<ReadResponse>(&mut answer, request_id) else {
        return open.trigger_stop();
    };
    let Ok(moved) = usize::try_from(carried.moved) else {
        return open.trigger_stop();
    };
    if sink.finish_placed(moved, carried.ending).await.is_err() || answer.flush().await.is_err() {
        open.trigger_stop();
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
        Ok(Err(Unreached::Outside)) => return open.trigger_stop(),
        Err(_) => Err(Errno::IO),
    };
    let Some(reply) = encode_write_reply(request_id, outcome) else {
        return open.trigger_stop();
    };
    handler
        .on_store_write_reply(open.connection_id, request_id, reply.to_vec())
        .await;
    if answer_framed(&framed, &reply).is_err() {
        open.trigger_stop();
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
