// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::watch;
use voidport_actor::{MemoryHandle, PressureLevel};
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::file::{ReadRequest, ReadResponse, read_flags};

use super::writer::{WaitingGate, WriterLease};
use super::{Socket, StreamCtx};
use crate::callback::{ReadPlan, RequestHandler};
use crate::wire::{
    self, End, Ending, FileSource, Out as _, PieceBuffer, ReplySink, Source, Transfer,
};

#[must_use]
pub fn readahead_asked(flags: u32, offset: u64, size: u64, transfer: Transfer) -> bool {
    flags & read_flags::AHEAD != 0
        && offset
            .checked_add(size)
            .is_some_and(|end| transfer.continues_at(end))
}

pub(crate) struct ReadAhead {
    pub(crate) transfer: Transfer,
    pub(crate) stopped: watch::Receiver<bool>,
    pub(crate) draining: watch::Receiver<bool>,
    pub(crate) stop_ahead: Option<watch::Receiver<bool>>,
    pub(crate) memory: Option<MemoryHandle>,
    pub(crate) waiting_gate: Option<Arc<WaitingGate>>,
}

impl ReadAhead {
    pub(crate) async fn read<S, W>(
        mut self,
        source: &mut S,
        sink: &mut ReplySink<'_, WriterLease<W>>,
    ) -> Ending
    where
        S: Source,
        W: Socket,
    {
        let piece = self.transfer.piece_len();
        let Ok(want) = u64::try_from(piece) else {
            return Ending::Stopped;
        };
        let mut reclaim = self.memory.as_ref().map(MemoryHandle::subscribe_reclaim);

        loop {
            if *self.stopped.borrow() {
                return Ending::Failed(End::stopping());
            }
            if *self.draining.borrow()
                || self.is_recalled()
                || self.under_pressure()
                || self.has_waiters()
            {
                return Ending::Stopped;
            }
            let wait_recall = async {
                match self.stop_ahead.as_mut() {
                    Some(rx) => drop(rx.wait_for(|flag| *flag).await),
                    None => std::future::pending::<()>().await,
                }
            };
            let wait_pressure = async {
                match reclaim.as_mut() {
                    Some(sub) => {
                        while let Some(level) = sub.next_reclaim().await {
                            if level > PressureLevel::Normal {
                                return;
                            }
                        }
                        std::future::pending::<()>().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            let wait_gate = async {
                match self.waiting_gate.as_ref() {
                    Some(gate) => gate.wait_for_waiter().await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                biased;
                _ = self.stopped.wait_for(|flag| *flag) => return Ending::Failed(End::stopping()),
                _ = self.draining.wait_for(|flag| *flag) => return Ending::Stopped,
                () = wait_recall => return Ending::Stopped,
                () = wait_pressure => return Ending::Stopped,
                () = wait_gate => return Ending::Stopped,
                ready = sink.out_mut().room_ready() => {
                    if ready.is_err() {
                        return Ending::Stopped;
                    }
                }
            }
            if self.is_recalled() || self.under_pressure() || self.has_waiters() {
                return Ending::Stopped;
            }
            let Ok(buffer) = PieceBuffer::try_aligned(piece, self.transfer.memory_alignment())
            else {
                return Ending::Stopped;
            };
            let carried = wire::carry(source, &mut [], sink, (buffer, None), want, |_, rest| {
                wire::cut(piece, rest, self.transfer.offset_alignment())
            })
            .await;
            match carried.ending {
                Ending::Delivered => {}
                ending => return ending,
            }
        }
    }

    fn is_recalled(&self) -> bool {
        self.stop_ahead.as_ref().is_some_and(|rx| *rx.borrow())
    }

    fn under_pressure(&self) -> bool {
        self.memory
            .as_ref()
            .is_some_and(|mem| mem.pressure() > PressureLevel::Normal)
    }

    fn has_waiters(&self) -> bool {
        self.waiting_gate
            .as_ref()
            .is_some_and(|gate| gate.count() > 0)
    }
}

pub(super) fn memory_critical(memory: Option<&MemoryHandle>) -> bool {
    memory.is_some_and(|mem| mem.pressure() == PressureLevel::Critical)
}

pub(crate) async fn handle_read<W: Socket, H: RequestHandler>(
    ctx: StreamCtx<W, H>,
    request_id: u64,
    req: ReadRequest,
) {
    let handler_guard = ctx.handlers.enter();
    if memory_critical(ctx.memory.as_ref()) {
        drop(handler_guard);
        return ctx.refuse(request_id, Opcode::Read, Errno::NOMEM).await;
    }
    let plan = ctx
        .handler
        .on_prepare_read(ctx.connection_id, request_id, req)
        .await;
    let (fd, transfer, offset, size, flags, stop_ahead) = match plan {
        ReadPlan::Ready {
            fd,
            transfer,
            offset,
            size,
            flags,
            stop_ahead,
        } => (fd, transfer, offset, size, flags, stop_ahead),
        ReadPlan::Error(errno) => {
            drop(handler_guard);
            return ctx.refuse(request_id, Opcode::Read, errno).await;
        }
    };

    let Ok(buffer) = PieceBuffer::try_aligned(transfer.piece_len(), transfer.memory_alignment())
    else {
        drop(handler_guard);
        return ctx.refuse(request_id, Opcode::Read, Errno::NOMEM).await;
    };

    let mut cut_fn = |_, rest| wire::cut(transfer.piece_len(), rest, transfer.offset_alignment());
    let mut source = FileSource::new(ctx.io_pool.clone(), fd, transfer, offset);
    let mut first = wire::first_piece(&mut source, &mut [], buffer, size, &mut cut_fn).await;
    if first.is_end() {
        first.release_end_buffer();
    }
    drop(handler_guard);

    let Ok(mut sink) = ctx.writer.acquire(ctx.stopped.clone()).await else {
        ctx.retire(request_id);
        return;
    };
    let ask_ahead = readahead_asked(flags, offset.get(), size, transfer);
    let Ok(mut reply) = ReplySink::new::<ReadResponse>(&mut sink, request_id) else {
        sink.mark_failed();
        ctx.retire(request_id);
        ctx.stop();
        return;
    };
    let spare = if !first.is_end() && size > transfer.piece_len() as u64 {
        PieceBuffer::try_aligned(transfer.piece_len(), transfer.memory_alignment()).ok()
    } else {
        None
    };

    let carried = wire::carry_from(&mut source, &mut [], &mut reply, first, spare, cut_fn).await;
    drop(carried.buffer);
    let ending = match carried.ending {
        Ending::Delivered if ask_ahead => {
            ReadAhead {
                transfer,
                stopped: ctx.stopped.clone(),
                draining: ctx.draining.clone(),
                stop_ahead,
                memory: ctx.memory.clone(),
                waiting_gate: Some(Arc::clone(&ctx.waiting_gate)),
            }
            .read(&mut source, &mut reply)
            .await
        }
        other => other,
    };

    ctx.retire(request_id);
    if reply.finish(ending).await.is_err() || sink.flush().await.is_err() {
        sink.mark_failed();
        ctx.stop();
    }
}
