// SPDX-License-Identifier: AGPL-3.0-only

use std::io;

use rustix::io::{Errno, ReadWriteFlags};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::sync::watch;
use tokio::task::JoinSet;
use voidport_actor::try_vec_with_capacity;
use voidport_linux_limits::LIMITS;
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::Frame;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::file::{WriteRequest, WriteResponse};
use zerocopy::byteorder::little_endian::U32;

use super::read::memory_critical;
use super::{Socket, StreamCtx, framing_io, oom_io};
use crate::callback::{DeferredWrite, RequestHandler, WritePlan, WriteTarget};
use crate::wire::{
    self, End, Ending, FileOffset, FileSink, PieceBuffer, SocketSource, Transfer,
    WRITE_CALL_PIECES, exceeds_write_call,
};

pub(crate) async fn handle_write<R, W, H>(
    ctx: &StreamCtx<W, H>,
    reader: &mut R,
    frame_bytes: &[u8],
    tasks: &mut JoinSet<()>,
) -> io::Result<bool>
where
    R: AsyncRead + Unpin + Send,
    W: Socket,
    H: RequestHandler,
{
    let frame = Frame::parse(frame_bytes, &LIMITS).map_err(framing_io)?;
    let request_id = frame.request_id();
    let parsed = frame.request::<WriteRequest>().map_err(framing_io)?;
    let node_id = parsed.head().node_id.get();
    let body = *parsed.body();
    let data_len = body.data_len.get();

    let mut stopped = ctx.stopped.clone();
    let plan = {
        let _guard = ctx.handlers.enter();
        tokio::select! {
            biased;
            _ = stopped.wait_for(|flag| *flag) => return Ok(false),
            plan = ctx.handler.on_prepare_write(ctx.connection_id, request_id, node_id, body) => plan,
        }
    };
    match plan {
        WritePlan::Error(errno) => {
            drain_and_refuse(ctx, reader, tasks, request_id, data_len, errno).await
        }
        WritePlan::Collected {
            target,
            transfer,
            flags,
            offset,
        } => {
            write_collected(
                ctx,
                reader,
                tasks,
                CollectedWrite {
                    request_id,
                    data_len,
                    target: CollectedTarget::Ready(target),
                    transfer,
                    flags,
                    offset,
                },
            )
            .await
        }
        WritePlan::Deferred {
            ready,
            transfer,
            flags,
            offset,
        } => {
            write_collected(
                ctx,
                reader,
                tasks,
                CollectedWrite {
                    request_id,
                    data_len,
                    target: CollectedTarget::Deferred(ready),
                    transfer,
                    flags,
                    offset,
                },
            )
            .await
        }
        WritePlan::Streamed {
            target,
            transfer,
            flags,
            offset,
        } => {
            if flags.contains(ReadWriteFlags::APPEND) && exceeds_write_call(data_len) {
                return Ok(false);
            }
            write_streamed(
                ctx,
                reader,
                tasks,
                StreamedWrite {
                    request_id,
                    offset,
                    data_len,
                    target,
                    transfer,
                    flags,
                },
            )
            .await
        }
    }
}

enum CollectedTarget {
    Ready(WriteTarget),
    Deferred(DeferredWrite),
}

struct CollectedWrite {
    request_id: u64,
    data_len: u32,
    target: CollectedTarget,
    transfer: Transfer,
    flags: ReadWriteFlags,
    offset: FileOffset,
}

async fn write_collected<R, W, H>(
    ctx: &StreamCtx<W, H>,
    reader: &mut R,
    tasks: &mut JoinSet<()>,
    write: CollectedWrite,
) -> io::Result<bool>
where
    R: AsyncRead + Unpin + Send,
    W: Socket,
    H: RequestHandler,
{
    let CollectedWrite {
        request_id,
        data_len,
        target,
        transfer,
        flags,
        offset,
    } = write;
    if flags.contains(ReadWriteFlags::APPEND) && exceeds_write_call(data_len) {
        return Ok(false);
    }
    if memory_critical(ctx.memory.as_ref()) {
        return drain_and_refuse(ctx, reader, tasks, request_id, data_len, Errno::NOMEM).await;
    }
    let pieces = match collect_pieces(reader, ctx.stopped.clone(), data_len, transfer).await {
        Ok(Some(pieces)) => pieces,
        Ok(None) => return Ok(false),
        Err(CollectError::Io(err)) => return Err(err),
        Err(CollectError::Oom { remaining }) => {
            return drain_and_refuse(ctx, reader, tasks, request_id, remaining, Errno::NOMEM).await;
        }
    };
    spawn_collected_write(
        ctx,
        tasks,
        SpawnedCollectedWrite {
            request_id,
            target,
            pieces,
            direct: transfer.is_direct(),
            flags,
            offset,
        },
    );
    Ok(true)
}

struct SpawnedCollectedWrite {
    request_id: u64,
    target: CollectedTarget,
    pieces: Vec<PieceBuffer>,
    direct: bool,
    flags: ReadWriteFlags,
    offset: FileOffset,
}

fn spawn_collected_write<W: Socket, H: RequestHandler>(
    ctx: &StreamCtx<W, H>,
    tasks: &mut JoinSet<()>,
    write: SpawnedCollectedWrite,
) {
    let SpawnedCollectedWrite {
        request_id,
        target,
        pieces,
        direct,
        flags,
        offset,
    } = write;
    let task_ctx = ctx.clone();
    let guard = ctx.handlers.enter();
    let payload_bytes: usize = pieces.iter().map(PieceBuffer::len).sum();
    let payload_guard = ctx.waiting_gate.enter_payload(payload_bytes);
    drop(tasks.spawn(async move {
        let prepared = match target {
            CollectedTarget::Ready(target) => {
                if *task_ctx.stopped.borrow() {
                    task_ctx.retire(request_id);
                    drop(payload_guard);
                    drop(guard);
                    return;
                }
                Ok(target)
            }
            CollectedTarget::Deferred(ready) => {
                let mut stopped = task_ctx.stopped.clone();
                tokio::select! {
                    biased;
                    _ = stopped.wait_for(|flag| *flag) => {
                        task_ctx.retire(request_id);
                        drop(payload_guard);
                        drop(guard);
                        return;
                    }
                    res = ready => res,
                }
            }
        };
        let outcome = match prepared {
            Ok(WriteTarget { fd, on_written }) if !direct && flags.is_empty() => {
                let res = wire::write_collected_io(&task_ctx.host_io, &fd, pieces, offset)
                    .await
                    .map(|count| count as u64);
                if matches!(res, Ok(written) if written > 0)
                    && let Some(commit) = on_written
                    && let Err(err) = task_ctx
                        .host_io
                        .pool()
                        .spawn(move || {
                            if let Some(raw) = fd.borrow_fd() {
                                commit(raw);
                            }
                        })
                        .await
                {
                    tracing::debug!(%err, "I/O pool stopped before write commit");
                }
                res
            }
            Ok(WriteTarget { fd, on_written }) => task_ctx
                .host_io
                .pool()
                .spawn(move || {
                    let raw = fd.borrow_fd().ok_or(Errno::BADF)?;
                    let written = wire::write_collected(raw, direct, &pieces, offset, flags)?;
                    if written > 0
                        && let Some(commit) = on_written
                    {
                        commit(raw);
                    }
                    Ok(written as u64)
                })
                .await
                .unwrap_or(Err(Errno::IO)),
            Err(errno) => Err(errno),
        };
        drop(payload_guard);
        let Ok(frame) = encode_write_reply(request_id, outcome) else {
            task_ctx.retire(request_id);
            task_ctx.stop();
            drop(guard);
            return;
        };
        task_ctx
            .handler
            .on_store_write_reply(task_ctx.connection_id, request_id, frame.to_vec())
            .await;
        task_ctx.answer_bytes(request_id, &frame).await;
        drop(guard);
    }));
}

async fn drain_and_refuse<R, W, H>(
    ctx: &StreamCtx<W, H>,
    reader: &mut R,
    tasks: &mut JoinSet<()>,
    request_id: u64,
    remaining: u32,
    errno: Errno,
) -> io::Result<bool>
where
    R: AsyncRead + Unpin + Send,
    W: Socket,
    H: RequestHandler,
{
    if remaining > 0 {
        let buffer = PieceBuffer::try_aligned(rustix::param::page_size(), 1).map_err(oom_io)?;
        if !drain_data(reader, ctx.stopped.clone(), buffer, u64::from(remaining)).await? {
            return Ok(false);
        }
    }
    spawn_write_answer(ctx, tasks, request_id, Err(errno), None);
    Ok(true)
}

struct StreamedWrite {
    request_id: u64,
    offset: FileOffset,
    data_len: u32,
    target: WriteTarget,
    transfer: Transfer,
    flags: ReadWriteFlags,
}

async fn write_streamed<R, W, H>(
    ctx: &StreamCtx<W, H>,
    reader: &mut R,
    tasks: &mut JoinSet<()>,
    write: StreamedWrite,
) -> io::Result<bool>
where
    R: AsyncRead + Unpin + Send,
    W: Socket,
    H: RequestHandler,
{
    let StreamedWrite {
        request_id,
        offset,
        data_len,
        target: WriteTarget { fd, on_written },
        transfer,
        flags,
    } = write;
    let piece_len = transfer.piece_len();
    let alignment = transfer.memory_alignment();
    let buffer = PieceBuffer::try_aligned(piece_len, alignment).map_err(oom_io)?;
    let spare = if u64::from(data_len) > piece_len as u64 {
        PieceBuffer::try_aligned(piece_len, alignment).ok()
    } else {
        None
    };

    let handler_guard = ctx.handlers.enter();
    let mut source = SocketSource::new(&mut *reader, ctx.stopped.clone());
    let mut sink = FileSink::new(
        ctx.host_io.clone(),
        std::sync::Arc::clone(&fd),
        transfer,
        flags,
        offset,
    );
    let mut counter = ByteCounter::default();
    let carried = wire::carry(
        &mut source,
        &mut [&mut counter],
        &mut sink,
        (buffer, spare),
        u64::from(data_len),
        |_, rest| wire::cut(piece_len, rest, transfer.offset_alignment()),
    )
    .await;
    drop(sink);
    if carried.moved > 0
        && let Some(commit) = on_written
    {
        if let Err(err) = ctx
            .host_io
            .pool()
            .spawn(move || {
                if let Some(raw) = fd.borrow_fd() {
                    commit(raw);
                }
            })
            .await
        {
            tracing::debug!(%err, "I/O pool stopped before streamed write commit");
        }
    } else {
        drop(fd);
    }

    if let Ending::Failed(End::Socket(error)) = carried.ending {
        if carried.moved > 0
            && let Ok(reply) = encode_write_reply(request_id, Ok(carried.moved))
        {
            ctx.handler
                .on_store_write_reply(ctx.connection_id, request_id, reply.to_vec())
                .await;
        }
        return Err(error);
    }

    let outcome = wire::written_or_errno(&carried);
    let rest = u64::from(data_len).saturating_sub(counter.bytes);
    let kept = if rest > 0 {
        let reply = encode_write_reply(request_id, outcome).map_err(framing_io)?;
        ctx.handler
            .on_store_write_reply(ctx.connection_id, request_id, reply.to_vec())
            .await;
        Some(reply)
    } else {
        None
    };

    if rest > 0 {
        let drain_buf = match carried.buffer {
            Some(buf) => buf,
            None => PieceBuffer::try_aligned(piece_len, alignment).map_err(oom_io)?,
        };
        if !drain_data(reader, ctx.stopped.clone(), drain_buf, rest).await? {
            return Ok(false);
        }
    } else {
        drop(carried.buffer);
    }

    spawn_write_answer(ctx, tasks, request_id, outcome, kept);
    drop(handler_guard);
    Ok(true)
}

#[derive(Default)]
struct ByteCounter {
    bytes: u64,
}

impl wire::Stage for ByteCounter {
    fn pass(&mut self, piece: &[u8]) {
        self.bytes = self.bytes.saturating_add(piece.len() as u64);
    }
}

enum CollectError {
    Io(io::Error),
    Oom { remaining: u32 },
}

async fn collect_pieces<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut stopped: watch::Receiver<bool>,
    data_len: u32,
    transfer: Transfer,
) -> Result<Option<Vec<PieceBuffer>>, CollectError> {
    let total = data_len as usize;
    if total == 0 {
        return Ok(Some(Vec::new()));
    }
    let piece_len = transfer.piece_len().max(1);
    let count = total.div_ceil(piece_len).min(WRITE_CALL_PIECES);
    let mut pieces =
        try_vec_with_capacity::<PieceBuffer>(count).map_err(|_| CollectError::Oom {
            remaining: data_len,
        })?;
    let mut remaining = total;
    while remaining > 0 {
        let want = remaining.min(piece_len);
        let Ok(mut buffer) = PieceBuffer::try_aligned(want, transfer.memory_alignment()) else {
            return Err(CollectError::Oom {
                remaining: u32::try_from(remaining).unwrap_or(u32::MAX),
            });
        };
        let mut filled = 0usize;
        while filled < want {
            let read = tokio::select! {
                biased;
                _ = stopped.wait_for(|flag| *flag) => return Ok(None),
                res = reader.read(&mut buffer[filled..want]) => res.map_err(CollectError::Io)?,
            };
            if read == 0 {
                return Err(CollectError::Io(io::Error::from(
                    io::ErrorKind::UnexpectedEof,
                )));
            }
            filled += read;
        }
        pieces.push(buffer);
        remaining -= want;
    }
    Ok(Some(pieces))
}

async fn drain_data<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut stopped: watch::Receiver<bool>,
    mut buffer: PieceBuffer,
    mut remaining: u64,
) -> io::Result<bool> {
    while remaining > 0 {
        let want = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        let read = tokio::select! {
            biased;
            _ = stopped.wait_for(|flag| *flag) => return Ok(false),
            res = reader.read(&mut buffer[..want]) => res?,
        };
        if read == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        remaining -= read as u64;
    }
    Ok(true)
}

fn spawn_write_answer<W: Socket, H: RequestHandler>(
    ctx: &StreamCtx<W, H>,
    tasks: &mut JoinSet<()>,
    request_id: u64,
    outcome: Result<u64, Errno>,
    already_stored: Option<FixedFrame>,
) {
    let task_ctx = ctx.clone();
    let guard = ctx.handlers.enter();
    drop(tasks.spawn(async move {
        let reply = if let Some(frame) = already_stored {
            frame
        } else {
            let Ok(frame) = encode_write_reply(request_id, outcome) else {
                task_ctx.retire(request_id);
                task_ctx.stop();
                return;
            };
            task_ctx
                .handler
                .on_store_write_reply(task_ctx.connection_id, request_id, frame.to_vec())
                .await;
            frame
        };
        task_ctx.answer_bytes(request_id, &reply).await;
        drop(guard);
    }));
}

fn encode_write_reply(
    request_id: u64,
    outcome: Result<u64, Errno>,
) -> Result<FixedFrame, FramingError> {
    match outcome {
        Ok(written) => {
            let count = u32::try_from(written).map_err(|_| FramingError::LengthOverflow)?;
            FixedFrame::response(
                request_id,
                &WriteResponse {
                    written: U32::new(count),
                },
            )
        }
        Err(errno) => FixedFrame::error_response(request_id, Opcode::Write, -errno.raw_os_error()),
    }
}
