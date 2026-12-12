// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::Arc;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::connection::{
    OutcomeRequest, OutcomeResponse, RetireRequest, RetireResponse,
};
use voidport_session::backoff::Pauses;
use voidport_session::cleanup::{Discharge, Disposition, Written};
use voidport_session::pool::{Loss, Retire};
use voidport_session::replay::Decision;
use voidport_session::settling::{
    attempted, forget_settled, read_outcome, settled, AfterLoss, Attempted, Fate, OutcomeAnswer,
    Settled, Unsettled,
};
use voidport_transport::wire::Caller;
use zerocopy::byteorder::little_endian::U64;

use crate::cleanup::{Callerless, Connections};
use crate::connection::{
    record_owed, Connection, Death, Forgotten, Landing, Owed, Pending, Pieces, Reply, ReplyTail,
};
use crate::diag::warn_limited;
use crate::ops::{Expect, Operation, Request};
use crate::pool::{Member, Pool};
use crate::session::{Attempt, ExtractError, Owned, Session};

impl Operation for OutcomeRequest {
    type Response = OutcomeResponse;
    type Output = OutcomeAnswer;

    fn extract(
        &self,
        response: &OutcomeResponse,
        _: &[u8],
        tail: ReplyTail<'_>,
    ) -> core::result::Result<OutcomeAnswer, ExtractError> {
        Ok(OutcomeAnswer::of_state(
            response.state.get(),
            tail.closing(),
            stale(),
        )?)
    }

    fn refused(&self, status: i32) -> core::result::Result<OutcomeAnswer, ExtractError> {
        Ok(OutcomeAnswer::of_refusal(status, stale())?)
    }
}

impl Operation for RetireRequest {
    type Response = RetireResponse;
    type Output = ();

    fn extract(
        &self,
        _: &RetireResponse,
        _: &[u8],
        _: ReplyTail<'_>,
    ) -> core::result::Result<(), ExtractError> {
        Ok(())
    }

    fn refused(&self, _: i32) -> core::result::Result<(), ExtractError> {
        Ok(())
    }
}

impl Session {
    pub(crate) fn settle_loss(&self, pool: &Arc<Pool>, lost: &Member, death: Death) {
        lost.connection.wait_for_senders();
        let forgets = lost.connection.take_forgets();
        let owed = lost.connection.take_owed();
        let streamed = lost.connection.take_stream();
        match pool.lost(lost, forgets.len()) {
            Loss::Left { .. } | Loss::SubscriptionEnded { .. } => {}
            Loss::Handled | Loss::SessionEnds => {
                for forgotten in forgets.iter() {
                    record_owed(
                        forgotten.count(),
                        forgotten.forget.nlookup,
                        Discharge::Teardown,
                    );
                }
                for owed in owed {
                    owed.end();
                }
                if pool.is_ended() {
                    self.session_ended(pool, pool.ended_by(death));
                }
                return;
            }
        }
        if !forgets.is_empty() {
            for forgotten in forgets.iter() {
                self.settle_forget(pool, &lost.connection, forgotten);
            }
            pool.forgets_settled(lost);
        }
        if !owed.is_empty() {
            for owed in owed {
                self.settle_owed(pool, &lost.connection, owed);
            }
            pool.give_back(lost);
        }
        if streamed {
            pool.give_back(lost);
        }
        let retire = pool.retire_of(lost);
        if let Some(left) = lost.connection.take_left() {
            self.settle_owed(pool, &lost.connection, left);
        }
        if let Some(retire) = retire {
            self.send_retire(pool, retire);
        }
    }

    fn retry_with_backoff<T>(&self, mut step: impl FnMut() -> Option<T>) -> Option<T> {
        let mut pauses = Pauses::seeded(crate::random::seed());
        loop {
            if let Some(done) = step() {
                return Some(done);
            }
            if !self.wait_backoff(pauses.draw().pause.duration()) {
                return None;
            }
        }
    }

    fn send_retire(&self, pool: &Arc<Pool>, retire: Retire) {
        let connection_id = retire.connection_id;
        let body = RetireRequest {
            connection_id: U64::new(connection_id),
        };
        let retire = request(body, Expect::Nothing);
        if self
            .retry_with_backoff(|| match self.on_pool(pool, &retire) {
                Ok(Some((owned, body))) => {
                    if let Err(error) = self.interpret(&owned, &body) {
                        warn_limited!(Transport, "retire reply failed: {error:?}");
                    }
                    Some(())
                }
                Ok(None) => Some(()),
                Err(error) => {
                    warn_limited!(
                        Transport,
                        "retire request for connection {connection_id} failed; retrying: {error:?}"
                    );
                    None
                }
            })
            .is_none()
        {
            warn_limited!(
                Transport,
                "stopped retrying retire for connection {connection_id}"
            );
        }
    }

    fn settle_forget(&self, pool: &Arc<Pool>, lost: &Connection, forgotten: &Forgotten) {
        let fate = self
            .fate_after_loss(pool, lost, Opcode::Forget, forgotten.request_id, 0, true)
            .unwrap_or(Fate::Unsettled(Unsettled::Unanswerable));
        match forget_settled(&fate).discharge() {
            Some(by) => record_owed(forgotten.count(), forgotten.forget.nlookup, by),
            None => {
                if self
                    .write_until_settled(&mut || {
                        self.write_forget(
                            pool.generation(),
                            forgotten.forget.caller,
                            forgotten.forget.node_id,
                            forgotten.forget.nlookup,
                            forgotten.count(),
                        )
                    })
                    .is_none()
                {
                    record_owed(
                        forgotten.count(),
                        forgotten.forget.nlookup,
                        Discharge::Teardown,
                    );
                }
            }
        }
    }

    fn settle_owed(&self, pool: &Arc<Pool>, lost: &Arc<Connection>, owed: Owed) {
        let ask = |landing: &Landing| {
            let fate = self.fate_after_loss(
                pool,
                lost,
                owed.opcode,
                owed.request_id,
                landing.kept_bound(),
                true,
            );
            settled(fate.unwrap_or(Fate::Unsettled(Unsettled::Unanswerable)))
        };
        match owed.reply.take_unsettled() {
            Some(Pending::Admitting {
                mut landing,
                mut orphan,
            }) => {
                if let Settled::Answered(kept) = ask(&landing) {
                    if landing.read_kept(&kept, owed.request_id).is_ok() {
                        orphan.carry(landing);
                        self.record(lost.clone(), orphan, Disposition::GiveBack);
                    }
                }
            }
            Some(Pending::Callerless {
                landing,
                completion,
            }) => match ask(&landing) {
                Settled::Again => self.send_again(pool, &owed.reply, landing, completion),
                Settled::Answered(_) | Settled::Failed(_) => completion.finish(true),
                Settled::Ended => completion.finish(false),
            },
            Some(Pending::Other(_)) | None => {}
        }
    }

    fn send_again(
        &self,
        pool: &Pool,
        reply: &Arc<Reply>,
        landing: Landing,
        completion: Callerless,
    ) {
        let notice = completion.notice();
        reply.rearm(landing, completion);
        let written = self.write_until_settled(&mut || {
            self.write_cleanup(pool.generation(), &mut |connection| {
                notice.send(connection, reply.clone()).map(|()| true)
            })
        });
        if matches!(written, None | Some(Written::Ended)) {
            if let Some(completion) = reply.withdraw_callerless() {
                completion.finish(false);
            }
        }
    }

    fn write_until_settled(&self, write: &mut dyn FnMut() -> Written) -> Option<Written> {
        self.retry_with_backoff(|| match write() {
            Written::Later => None,
            written => Some(written),
        })
    }

    fn on_pool<Q: Operation>(
        &self,
        pool: &Arc<Pool>,
        request: &Request<'_, Q>,
    ) -> Result<Option<(Owned, Q)>> {
        loop {
            let taken = if request.fatal_only {
                pool.take_killable(self)?
            } else {
                pool.take(self)?
            };
            let Some(lent) = taken else {
                return Ok(None);
            };
            let attempt = self.attempt(lent.connection(), request);
            if matches!(attempt, Attempt::Left(_) | Attempt::Handed) {
                lent.leave_to_thread();
            }
            if let Attempted::Answered(answered) = attempted(answer_of(attempt)?) {
                return Ok(Some(answered));
            }
        }
    }

    pub(crate) fn fate_after_loss(
        &self,
        pool: &Arc<Pool>,
        lost: &Connection,
        opcode: Opcode,
        request_id: u64,
        kept: usize,
        fatal_only: bool,
    ) -> Result<Fate<KVVec<u8>>> {
        match pool.after_loss(opcode) {
            AfterLoss::Settled(unasked) => Ok(unasked.into()),
            AfterLoss::Ask => self.ask_pool(pool, lost, request_id, kept, fatal_only),
        }
    }

    fn ask_pool(
        &self,
        pool: &Arc<Pool>,
        lost: &Connection,
        request_id: u64,
        kept: usize,
        fatal_only: bool,
    ) -> Result<Fate<KVVec<u8>>> {
        let question = OutcomeRequest {
            connection_id: U64::new(lost.id()),
            request_id: U64::new(request_id),
        };
        let mut ask = request(question, Expect::Bytes(kept));
        if fatal_only {
            ask = ask.fatal_interrupt();
        }
        let Some((owned, question)) = self.on_pool(pool, &ask)? else {
            return Ok(Fate::Ended);
        };
        let answer = self.interpret(&owned, &question);
        let Pieces::Bytes { buffer, .. } = owned.into_pieces() else {
            return Err(answer.err().unwrap_or(EIO));
        };
        Ok(match answer {
            Ok(answer) => read_outcome(answer, buffer),
            Err(_) => Fate::Unsettled(Unsettled::Unanswerable),
        })
    }
}

fn answer_of<Q>(attempt: Attempt<Q>) -> Result<core::result::Result<(Owned, Q), Decision>> {
    match attempt {
        Attempt::Answered(owned, body) => Ok(Ok((owned, body))),
        Attempt::Dead => Ok(Err(Decision::Resend)),
        Attempt::Lost(lost) => Ok(Err(lost.decision)),
        Attempt::Failed(error) | Attempt::Left(error) => Err(error),
        Attempt::Handed => Err(ERESTARTSYS),
    }
}

fn request<Q>(body: Q, expect: Expect) -> Request<'static, Q> {
    Request::new(Caller::default(), 0, body).expecting(expect)
}

fn stale() -> i32 {
    -voidport_transport::errno::estale().to_errno()
}
