// SPDX-License-Identifier: AGPL-3.0-only

use voidport_actor::{Reply, try_push_vec, try_reserve_deque};
use voidport_host::HostIdentity;

use crate::actor::CoherenceActor;
use crate::dax::ActiveWindowRecall;
use crate::msg::Ctx;
use crate::recalls::{RecallCovers, RecallSpec, RecallTarget};
use crate::types::{CoherenceError, CutGuard, DaxWindowBackend, NoticeSink, SessionId};

impl<N: NoticeSink, D: DaxWindowBackend> CoherenceActor<N, D> {
    pub(crate) fn handle_begin_cut(
        &mut self,
        file: HostIdentity,
        new_size: u64,
        reply: Reply<Result<CutGuard, CoherenceError>>,
        ctx: &mut Ctx,
    ) {
        if self.is_stopping() {
            return reply.send(Err(CoherenceError::Stopping));
        }
        let f = match self.dax.file_mut(file) {
            Ok(f) => f,
            Err(oom) => return reply.send(Err(CoherenceError::Oom(oom))),
        };
        if let Err(oom) = try_reserve_deque(&mut f.parked_cuts, 1) {
            self.dax.prune_file(file);
            return reply.send(Err(CoherenceError::Oom(oom)));
        }
        f.cuts += 1;
        f.parked_cuts.push_back((new_size, reply));
        self.advance_cuts(file, ctx);
    }

    pub(crate) fn handle_end_cut(&mut self, file: HostIdentity, ctx: &mut Ctx) {
        let mut wake = Vec::new();
        if let Some(f) = self.dax.files.get_mut(&file) {
            f.cuts = f.cuts.saturating_sub(1);
            if f.cuts == 0 {
                wake.extend(f.parked_maps.drain(..));
            }
        }
        self.dax.prune_file(file);
        for (req, reply) in wake {
            self.handle_map_window(req, reply, ctx);
        }
    }

    pub(crate) fn advance_cuts(&mut self, file: HostIdentity, ctx: &mut Ctx) {
        let Some(min_size) = self.dax.files.get(&file).and_then(|f| {
            (f.maps_in_flight == 0 && !f.parked_cuts.is_empty())
                .then(|| f.parked_cuts.iter().map(|&(sz, _)| sz).min())
                .flatten()
        }) else {
            return;
        };
        if self
            .dax
            .has_slot_matching(file, |s| s.file_range.end > min_size)
        {
            for (session, node_id) in self.dax.sessions_past(file, min_size) {
                let covered = self.dax.files.get(&file).is_some_and(|f| {
                    f.recalls
                        .iter()
                        .any(|r| r.session == session && r.from <= min_size)
                });
                if !covered {
                    self.open_window_recall(file, session, node_id, min_size, ctx);
                }
            }
            return;
        }
        let weak = ctx.weak_self();
        if let Some(f) = self.dax.files.get_mut(&file) {
            while let Some((_, reply)) = f.parked_cuts.pop_front() {
                reply.send(Ok(CutGuard {
                    file,
                    actor: weak.clone(),
                }));
            }
        }
    }

    pub(crate) fn open_window_recall(
        &mut self,
        file: HostIdentity,
        session: SessionId,
        node_id: u64,
        from: u64,
        ctx: &mut Ctx,
    ) {
        let spec = RecallSpec {
            session,
            node_id,
            covers: RecallCovers::WindowFrom(from),
            target: RecallTarget::Window(file),
        };
        let rid = self
            .recalls
            .open_recall(spec, &self.sink, ctx, ctx.weak_self())
            .ok();
        let ok = rid.is_some_and(|recall_id| {
            self.dax
                .file_mut(file)
                .and_then(|f| {
                    try_push_vec(
                        &mut f.recalls,
                        ActiveWindowRecall {
                            session,
                            from,
                            recall_id,
                        },
                    )
                })
                .is_ok()
        });
        if !ok {
            if let Some(id) = rid
                && self.recalls.cancel_recall(session, id)
            {
                self.wake_session_page_fills(session, ctx);
            }
            self.unmap_matching(|s| s.key == (session, file) && s.file_range.end > from, ctx);
        }
    }

    pub(crate) fn settle_window_recall_by_id(
        &mut self,
        file: HostIdentity,
        recall_id: u64,
        ctx: &mut Ctx,
    ) {
        if let Some(rec) = self.dax.files.get_mut(&file).and_then(|f| {
            f.recalls
                .iter()
                .position(|r| r.recall_id == recall_id)
                .map(|idx| f.recalls.swap_remove(idx))
        }) {
            self.unmap_matching(
                |s| s.key == (rec.session, file) && s.file_range.end > rec.from,
                ctx,
            );
        }
        self.dax.prune_file(file);
        self.advance_cuts(file, ctx);
        self.advance_stop(ctx);
    }
}
