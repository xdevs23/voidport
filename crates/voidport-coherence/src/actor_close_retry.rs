// SPDX-License-Identifier: AGPL-3.0-only

use tokio::sync::oneshot;

use crate::actor::CoherenceActor;
use crate::lease::{LeaseState as Ls, PendingCloseRetry};
use crate::msg::{CoherenceMsg, Ctx, Key, send_to};
use crate::types::{DaxWindowBackend, NoticeSink};

impl<N: NoticeSink, D: DaxWindowBackend> CoherenceActor<N, D> {
    pub(crate) fn schedule_close_retry(&mut self, k: Key, ctx: &mut Ctx) {
        if self.is_stopping() {
            return;
        }
        if self.has_pending_give_up(k.1) {
            if let Some(e) = self.lease_mut(k)
                && matches!(e.state, Ls::Waiting { failed: None, .. })
                && e.close_retry.is_some()
            {
                e.retry_waiting = true;
            }
            return;
        }
        let Some(delay) = self.lease_mut(k).and_then(|e| {
            if !matches!(e.state, Ls::Waiting { failed: None, .. }) {
                return None;
            }
            let retry = e.close_retry.as_mut().filter(|r| r.pending.is_none())?;
            let drawn = retry.pauses.draw();
            if !drawn.grew {
                e.cancel_close_retry();
                return None;
            }
            Some(drawn.pause.duration())
        }) else {
            return;
        };
        let op = self.leases.inner.next_seq();
        let (cancel_tx, cancel_rx) = oneshot::channel();
        if let Some(retry) = self.lease_mut(k).and_then(|e| e.close_retry.as_mut()) {
            retry.pending = Some(PendingCloseRetry {
                op,
                cancel: cancel_tx,
            });
        }
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            tokio::select! {
                _ = cancel_rx => {}
                () = tokio::time::sleep(delay) => {
                    send_to(&weak, CoherenceMsg::CloseRetryDue(k, op));
                }
            }
        });
    }

    pub(crate) fn handle_close_retry_due(&mut self, k: Key, op: u64, ctx: &mut Ctx) {
        if self.is_stopping() {
            return;
        }
        let Some(is_waiting) = self.lease_mut(k).and_then(|e| {
            let retry = e
                .close_retry
                .as_mut()
                .filter(|r| r.pending.as_ref().is_some_and(|p| p.op == op))?;
            retry.cancel_pending();
            Some(matches!(e.state, Ls::Waiting { failed: None, .. }))
        }) else {
            return;
        };
        if !is_waiting {
            return;
        }
        self.try_recover_waiting(k, ctx);
    }
}
