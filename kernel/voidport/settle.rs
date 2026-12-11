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
use zerocopy::byteorder::little_endian::U64;

use crate::cleanup::{Callerless, Connections};
use crate::connection::{
    record_owed, Connection, Death, Forgotten, Landing, Owed, Pending, Pieces, Reply,
};
use crate::ops::{Expect, Operation, Request};
use crate::pool::{Member, Pool};
use crate::session::{Attempt, ExtractError, Owned, Session};
use crate::wire::Caller;

impl Operation for OutcomeRequest {
    type Response = OutcomeResponse;
    type Output = OutcomeAnswer;

    fn extract(
        &self,
        response: &OutcomeResponse,
        _: &[u8],
        landing: &Landing,
    ) -> core::result::Result<OutcomeAnswer, ExtractError> {
        Ok(OutcomeAnswer::of_state(
            response.state.get(),
            landing.closing(),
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
        _: &Landing,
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
                if let Some(owed) = owed {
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
        if let Some(owed) = owed {
            self.settle_owed(pool, &lost.connection, owed);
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

    fn send_retire(&self, pool: &Arc<Pool>, retire: Retire) {
        let body = RetireRequest {
            connection_id: U64::new(retire.connection_id),
        };
        let retire = request(body, Expect::Nothing);
        let mut pauses = Pauses::seeded(crate::random::seed());
        loop {
            match self.on_pool(pool, &retire) {
                Ok(Some((owned, body))) => {
                    let _ = self.interpret(&owned, &body);
                    return;
                }
                Ok(None) => return,
                Err(_) => self.wait_backoff(pauses.draw().pause.duration()),
            }
        }
    }

    fn settle_forget(&self, pool: &Arc<Pool>, lost: &Connection, forgotten: &Forgotten) {
        let fate = self
            .fate_after_loss(pool, lost, Opcode::Forget, forgotten.request_id, 0)
            .unwrap_or(Fate::Unsettled(Unsettled::Unanswerable));
        match forget_settled(&fate).discharge() {
            Some(by) => record_owed(forgotten.count(), forgotten.forget.nlookup, by),
            None => {
                self.write_until_settled(&mut || {
                    self.write_forget(
                        pool.generation(),
                        forgotten.forget.caller,
                        forgotten.forget.node_id,
                        forgotten.forget.nlookup,
                        forgotten.count(),
                    )
                });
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
            Some(Pending::Other) | None => {}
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
        if written == Written::Ended {
            if let Some(completion) = reply.withdraw_callerless() {
                completion.finish(false);
            }
        }
    }

    fn write_until_settled(&self, write: &mut dyn FnMut() -> Written) -> Written {
        let mut pauses = Pauses::seeded(crate::random::seed());
        loop {
            match write() {
                Written::Later => self.wait_backoff(pauses.draw().pause.duration()),
                written => return written,
            }
        }
    }

    fn on_pool<Q: Operation>(
        &self,
        pool: &Arc<Pool>,
        request: &Request<'_, Q>,
    ) -> Result<Option<(Owned, Q)>> {
        loop {
            let Some(lent) = pool.take(self)? else {
                return Ok(None);
            };
            let attempt = self.attempt(lent.connection(), request);
            if let Attempt::Left(_) = attempt {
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
    ) -> Result<Fate<KVVec<u8>>> {
        match pool.after_loss(opcode) {
            AfterLoss::Settled(unasked) => Ok(unasked.into()),
            AfterLoss::Ask => self.ask_pool(pool, lost, request_id, kept),
        }
    }

    fn ask_pool(
        &self,
        pool: &Arc<Pool>,
        lost: &Connection,
        request_id: u64,
        kept: usize,
    ) -> Result<Fate<KVVec<u8>>> {
        let question = OutcomeRequest {
            connection_id: U64::new(lost.id()),
            request_id: U64::new(request_id),
        };
        let Some((owned, question)) =
            self.on_pool(pool, &request(question, Expect::Bytes(kept)))?
        else {
            return Ok(Fate::Ended);
        };
        let answer = self.interpret(&owned, &question);
        let Pieces::Bytes { mut buffer, len } = owned.into_pieces() else {
            return Err(EIO);
        };
        buffer.truncate(len);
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
    }
}

fn request<Q>(body: Q, expect: Expect) -> Request<'static, Q> {
    Request::new(Caller::default(), 0, body).expecting(expect)
}

fn stale() -> i32 {
    -crate::errno::estale().to_errno()
}
