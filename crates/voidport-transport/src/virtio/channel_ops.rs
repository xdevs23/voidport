// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use voidport_actor::{ActorRunner, IoPool, WeakActorHandle};
use voidport_linux_limits::LIMITS;
use voidport_proto::chain::ChannelNumber;
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::Frame;
use voidport_proto::length::wire_len;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::connection::{CancelRequest, PingResponse};
use voidport_proto::ops::file::{ReadRequest, ReadResponse, WriteRequest, WriteResponse};
use zerocopy::byteorder::little_endian::U32;

use super::chain_io::{
    ChainAnswer, ChainReader, Framed, ListensHandle, answer_framed, read_file_into_chain,
    write_file_from_chain,
};
use super::channels::{ChannelsMsg, OpenChannel, OpenSlot};
use super::guest::{Areas, Chain, Unreached};
use crate::callback::{
    FrameOutcome, HelloAccepted, HelloLimits, ReadPlan, RequestHandler, WritePlan,
};
use crate::stream::{ReadHello, read_hello_frame, read_request_body, read_request_header};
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
    let (stop_tx, stopped) = watch::channel(false);
    let stop_tx = Arc::new(stop_tx);
    let (listens, listens_runner) = ListensHandle::spawn();
    let (gone_tx, gone_rx) = watch::channel(false);
    let (request_tx, mut request_rx) = mpsc::unbounded_channel();
    let open = OpenSlot {
        channel: OpenChannel {
            id: hello_id,
            connection_id: accepted.connection_id,
            listens: listens.clone(),
            stop_tx: Arc::clone(&stop_tx),
            stopped: stopped.clone(),
            gone: gone_rx,
        },
        request_tx,
    };

    let installed = match weak_actor.upgrade() {
        Some(actor) => actor
            .ask(|reply| ChannelsMsg::CompleteOpen {
                channel,
                hello_id,
                open,
                reply,
            })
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
            &mut request_rx,
        )
        .await;
        gone_tx.send_modify(|done| *done = true);
        return;
    }

    let notify_task = accepted.notifications.map(|(queue, provider)| {
        spawn_notify_task(
            queue,
            provider,
            listens.clone(),
            Arc::clone(&stop_tx),
            stopped.clone(),
            draining,
        )
    });

    if answer_framed(&framed, &accepted.reply_bytes).await.is_err() {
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
            .ask(|reply| ChannelsMsg::RemoveOpen {
                channel,
                hello_id,
                reply,
            })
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
        &mut request_rx,
    )
    .await;
    gone_tx.send_modify(|done| *done = true);
}

fn spawn_notify_task(
    queue: NotificationQueue,
    provider: Arc<dyn NoticeProvider>,
    listens: ListensHandle,
    stop_tx: Arc<watch::Sender<bool>>,
    stopped: watch::Receiver<bool>,
    draining: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let res = pump_notifications(&queue, &listens, provider.as_ref(), stopped, draining).await;
        if let Err(err) = res
            && !matches!(err, NoticeError::Stopping)
        {
            tracing::debug!(error = %err, "poisoning virtio channel after notification error");
            stop_tx.send_modify(|flag| *flag = true);
        }
    })
}

async fn teardown_channel<H: RequestHandler>(
    handler: &Arc<H>,
    connection_id: u64,
    listens: &ListensHandle,
    listens_runner: ActorRunner,
    notify_task: Option<JoinHandle<()>>,
    request_rx: &mut mpsc::UnboundedReceiver<JoinHandle<()>>,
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
    while let Some(task) = request_rx.recv().await {
        if let Err(err) = task.await {
            tracing::error!(error = %err, "virtio channel request task panicked");
        }
    }
    handler.on_unmap_dax(connection_id).await;
    handler.on_disconnect(connection_id).await;
}

pub(super) async fn read_chain_hello(chain: &Chain, limits: HelloLimits) -> ReadHello {
    let mut reader = ChainReader::new(chain);
    read_hello_frame(&mut reader, limits, true)
        .await
        .unwrap_or(ReadHello::Closed)
}

pub(super) async fn refuse_chain(
    framed: &Framed,
    request_id: u64,
    opcode: Opcode,
    errno: Errno,
) -> bool {
    let Ok(reply) = FixedFrame::error_response(request_id, opcode, -errno.raw_os_error()) else {
        return false;
    };
    answer_framed(framed, &reply).await.is_ok()
}

pub(super) async fn serve_channel_request<H: RequestHandler>(
    open: OpenChannel,
    handler: Arc<H>,
    io_pool: IoPool,
    framed: Framed,
) {
    let (bytes, payload) = {
        let mut reader = ChainReader::new(&framed.chain);
        let mut stopped = open.stopped.clone();
        let header = tokio::select! {
            biased;
            _ = stopped.wait_for(|flag| *flag) => return,
            res = read_request_header(&mut reader) => res,
        };
        let Ok(Some(header)) = header else {
            return open.trigger_stop();
        };
        let body = tokio::select! {
            biased;
            _ = stopped.wait_for(|flag| *flag) => return,
            res = read_request_body(&mut reader, &header) => res,
        };
        let Ok(bytes) = body else {
            return open.trigger_stop();
        };
        (bytes, framed.chain.readable().starting_at(reader.at))
    };

    let Ok((request_id, opcode)) = check_chain_payload(&bytes, &payload) else {
        return open.trigger_stop();
    };

    match opcode {
        Opcode::Ping => {
            if let Ok(reply) = FixedFrame::response(request_id, &PingResponse::new())
                && answer_framed(&framed, &reply).await.is_err()
            {
                open.trigger_stop();
            }
        }
        Opcode::Cancel => {
            if let Ok(frame) = Frame::parse(&bytes, &LIMITS)
                && let Ok(req) = frame.request::<CancelRequest>()
            {
                handler
                    .on_cancel(open.connection_id, req.body().request_id.get())
                    .await;
            }
        }
        Opcode::Read => {
            let Ok(req) = Frame::parse(&bytes, &LIMITS)
                .and_then(|frame| Ok(*frame.request::<ReadRequest>()?.body()))
            else {
                return open.trigger_stop();
            };
            serve_chain_read(&open, &handler, &io_pool, framed, request_id, req).await;
        }
        Opcode::Write => {
            let Ok((node_id, req)) = Frame::parse(&bytes, &LIMITS).and_then(|frame| {
                let parsed = frame.request::<WriteRequest>()?;
                Ok((parsed.head().node_id.get(), *parsed.body()))
            }) else {
                return open.trigger_stop();
            };
            serve_chain_write(
                &open,
                &handler,
                &io_pool,
                ChainWrite {
                    framed,
                    request_id,
                    node_id,
                    req,
                    payload,
                },
            )
            .await;
        }
        _ => {
            let outcome = handler
                .on_frame(open.connection_id, request_id, opcode, bytes)
                .await;
            let ok = match outcome {
                FrameOutcome::Reply(reply) => answer_framed(&framed, &reply).await.is_ok(),
                FrameOutcome::Fixed(frame) => answer_framed(&framed, &frame).await.is_ok(),
                FrameOutcome::FixedThen(frame, on_queued) => {
                    let sent = answer_framed(&framed, &frame).await.is_ok();
                    if sent && on_queued.send(()).is_err() {
                        tracing::trace!(request_id, "post-write waiter already dropped");
                    }
                    sent
                }
                FrameOutcome::Silent => true,
                FrameOutcome::Error(errno) => {
                    refuse_chain(&framed, request_id, opcode, errno).await
                }
            };
            if !ok {
                open.trigger_stop();
            }
        }
    }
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
            if !refuse_chain(&framed, request_id, Opcode::Read, errno).await {
                open.trigger_stop();
            }
            return;
        }
    };
    let framed = Arc::new(framed);
    let reading = Arc::clone(&framed);
    let read_size = usize::try_from(size).unwrap_or(usize::MAX);
    let result = io_pool
        .spawn(move || {
            let Some(raw) = fd.borrow_fd() else {
                return Ok(Carried {
                    moved: 0,
                    ending: Ending::Failed(End::File(Errno::BADF)),
                    buffer: None,
                });
            };
            let data = reading.data.slice(0, read_size);
            read_file_into_chain(&reading.chain, raw, transfer, offset, &data)
        })
        .await;
    let carried = match result {
        Ok(Ok(carried)) => carried,
        Ok(Err(Unreached::Stopped)) => return,
        Ok(Err(Unreached::Outside)) => return open.trigger_stop(),
        Err(_) => {
            if !refuse_chain(&framed, request_id, Opcode::Read, Errno::IO).await {
                open.trigger_stop();
            }
            return;
        }
    };
    let mut answer = ChainAnswer::new(&framed);
    let Ok(mut sink) = ReplySink::new::<ReadResponse>(&mut answer, request_id) else {
        return open.trigger_stop();
    };
    let placed = match usize::try_from(carried.moved) {
        Ok(0) => Ok(()),
        Ok(moved) => sink.placed(moved).await,
        Err(_) => Err(std::io::Error::other("read length overflow")),
    };
    if placed.is_err()
        || sink.finish(carried.ending).await.is_err()
        || answer.flush().await.is_err()
    {
        open.trigger_stop();
    }
}

struct ChainWrite {
    framed: Framed,
    request_id: u64,
    node_id: u64,
    req: WriteRequest,
    payload: Areas,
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
        payload,
    } = write;
    let plan = handler
        .on_prepare_write(open.connection_id, request_id, node_id, req)
        .await;
    let (fd, transfer, flags, offset) = match plan {
        WritePlan::Streamed {
            fd,
            transfer,
            flags,
            offset,
        }
        | WritePlan::Collected {
            fd,
            transfer,
            flags,
            offset,
        } => (fd, transfer, flags, offset),
        WritePlan::Deferred {
            ready,
            transfer,
            flags,
            offset,
        } => match ready.await {
            Ok(fd) => (fd, transfer, flags, offset),
            Err(errno) => {
                if !refuse_chain(&framed, request_id, Opcode::Write, errno).await {
                    open.trigger_stop();
                }
                return;
            }
        },
        WritePlan::Error(errno) => {
            if !refuse_chain(&framed, request_id, Opcode::Write, errno).await {
                open.trigger_stop();
            }
            return;
        }
    };
    if flags.contains(rustix::io::ReadWriteFlags::APPEND)
        && (exceeds_write_call(req.data_len.get()) || !framed.chain.fits_one_call(&payload))
    {
        if !refuse_chain(&framed, request_id, Opcode::Write, Errno::INVAL).await {
            open.trigger_stop();
        }
        return;
    }
    let framed = Arc::new(framed);
    let writing = Arc::clone(&framed);
    let res = io_pool
        .spawn(move || {
            let Some(raw) = fd.borrow_fd() else {
                return Ok(Err(Errno::BADF));
            };
            write_file_from_chain(&writing.chain, raw, transfer, flags, offset, &payload)
        })
        .await;
    let outcome = match res {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(Unreached::Stopped)) => return,
        Ok(Err(Unreached::Outside)) => return open.trigger_stop(),
        Err(_) => Err(Errno::IO),
    };
    let reply = match outcome {
        Ok(written) => match u32::try_from(written) {
            Ok(count) => FixedFrame::response(
                request_id,
                &WriteResponse {
                    written: U32::new(count),
                },
            ),
            Err(_) => return open.trigger_stop(),
        },
        Err(errno) => FixedFrame::error_response(request_id, Opcode::Write, -errno.raw_os_error()),
    };
    let Ok(reply) = reply else {
        return open.trigger_stop();
    };
    handler
        .on_store_write_reply(open.connection_id, request_id, reply.to_vec())
        .await;
    if answer_framed(&framed, &reply).await.is_err() {
        open.trigger_stop();
    }
}

fn check_chain_payload(bytes: &[u8], payload: &Areas) -> Result<(u64, Opcode), FramingError> {
    let frame = Frame::parse(bytes, &LIMITS)?;
    let opcode = frame
        .opcode()
        .map_err(|unknown| FramingError::UnknownOpcode { opcode: unknown.0 })?;
    let declared = match opcode {
        Opcode::Write => frame.request::<WriteRequest>()?.body().data_len.get(),
        _ => 0,
    };
    if wire_len(payload.len()) != Ok(declared) {
        return Err(FramingError::PayloadLengthMismatch {
            declared,
            found: payload.len(),
        });
    }
    Ok((frame.request_id(), opcode))
}
