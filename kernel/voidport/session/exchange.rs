// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::Arc;
use voidport_proto::frame::Frame;
use voidport_proto::message::ResponseOutcome;
use voidport_proto::ops::file::ReadRequest;
use voidport_session::cleanup::Disposition;
use voidport_session::interrupt::{self, InterruptClass};
use voidport_session::replay::{self, Decision};
use voidport_session::settling::{conclude, settled, Concluded};
use voidport_transport::part::fitting;
use voidport_transport::wire::{encode, request_len, LIMITS};

use super::{CallError, ExtractError, Session};
use crate::aops::Read;
use crate::cleanup::Cleanup;
use crate::connection::ahead::AheadStream;
use crate::connection::{
    reply_area, sent_of, Claim, Connection, Interrupt, Landing, Left, Outbound, Owed, PageData,
    Pieces, Reply, Transmit, Wait,
};
use crate::ops::{Expect, Operation, Request, Unserved};
use crate::pool::StreamConnection;
use crate::stats;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExchangeError {
    Failed(Error),
    Handed,
}

impl ExchangeError {
    pub(crate) fn into_error(self) -> Error {
        match self {
            Self::Failed(error) => error,
            Self::Handed => ERESTARTSYS,
        }
    }
}

impl From<Error> for ExchangeError {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

pub(crate) struct Owned {
    landing: Landing,
    source: Arc<Connection>,
    orphan: Option<KBox<Cleanup>>,
}

impl Owned {
    pub(crate) fn bytes(&self) -> &[u8] {
        self.landing.bytes()
    }

    pub(crate) fn into_pieces(self) -> Pieces {
        self.landing.pieces
    }
}

pub(crate) enum Attempt<Q> {
    Answered(Owned, Q),
    Dead,
    Lost(Unanswered<Q>),
    Failed(Error),
    Left(Error),
    Handed,
}

pub(crate) struct Unanswered<Q> {
    pub(crate) decision: Decision,
    request_id: u64,
    body: Q,
    landing: Landing,
    orphan: Option<KBox<Cleanup>>,
    reply: Arc<Reply>,
}

impl<Q> Unanswered<Q> {
    fn into_owed(self, opcode: voidport_proto::opcode::Opcode) -> Owed {
        let Unanswered {
            request_id,
            landing,
            orphan,
            reply,
            ..
        } = self;
        reply.leave_unsettled(landing, orphan);
        Owed {
            request_id,
            opcode,
            reply,
        }
    }
}

struct Claimed<'a> {
    connection: Option<&'a Connection>,
    ticket: voidport_session::table::Ticket,
}

impl Drop for Claimed<'_> {
    fn drop(&mut self) {
        if let Some(connection) = self.connection {
            connection.abandon_claim(&mut self.ticket);
        }
    }
}

struct RequestAttempt<'a, Q> {
    claim: Claimed<'a>,
    body: Q,
    frame: KVVec<u8>,
    reply_len: usize,
    data_len: usize,
    reply: Arc<Reply>,
    interrupt: Interrupt,
}

enum AttemptBuildError {
    Claim(Claim),
    Local(Error),
}

impl From<Error> for AttemptBuildError {
    fn from(error: Error) -> Self {
        Self::Local(error)
    }
}

impl<'a, Q: Operation> RequestAttempt<'a, Q> {
    fn new(
        connection: &'a Connection,
        request: &Request<'a, Q>,
        data: &PageData<'_>,
        orphan: Option<KBox<Cleanup>>,
        replay: replay::Replay,
    ) -> core::result::Result<Self, AttemptBuildError> {
        let claim = Claimed {
            connection: Some(connection),
            ticket: connection
                .claim(Q::OPCODE, replay)
                .map_err(AttemptBuildError::Claim)?,
        };
        let request_len = request_len::<Q>(request.payload.len());
        let (pieces, budget) = match &request.expect {
            Expect::Nothing => (Pieces::None, 0),
            Expect::Read(range) => (Pieces::Read(range.clone()), 0),
            Expect::Entries(max_reply) => {
                let limit = connection.entries_budget(request_len, *max_reply)?;
                (
                    Pieces::Entries {
                        buffer: KVVec::new(),
                        limit: limit as usize,
                    },
                    limit,
                )
            }
            Expect::Bytes(limit) => (
                Pieces::Bytes {
                    buffer: KVVec::new(),
                    limit: *limit,
                },
                0,
            ),
        };
        let body = request.body.prepare(budget);
        let reply_len = reply_area(body.reply_capacity(), &pieces);
        let (body, data_len) = match connection.data_room(request_len, reply_len)? {
            Some(count) => cut(body, request, data, count)?,
            None => (body, data.len()),
        };
        let mut frame = KVVec::from_elem(0u8, request_len, GFP_KERNEL).map_err(|_| ENOMEM)?;
        let frame_len = encode(
            &mut frame,
            claim.ticket.request_id(),
            request.caller,
            request.node_id,
            &body,
            request.payload,
        )
        .map_err(|_| voidport_transport::errno::enametoolong())?
        .len();
        frame.truncate(frame_len);
        let interrupt = interrupt_of(replay, body.interrupt_class(), &pieces, request.fatal_only);
        let reply = Reply::new(body.reply_capacity(), pieces, orphan)?;
        Ok(Self {
            claim,
            body,
            frame,
            reply_len,
            data_len,
            reply,
            interrupt,
        })
    }
}

fn cut<Q>(
    body: Q,
    request: &Request<'_, Q>,
    data: &PageData<'_>,
    count: usize,
) -> Result<(Q, usize)> {
    let Some(cut) = request.cut else {
        return Ok((body, 0));
    };
    let len = fitting(count, |visit| data.parts(visit))?;
    if len == 0 && data.len() != 0 {
        return Err(EIO);
    }
    Ok((cut(body, len), len))
}

fn interrupt_of(
    replay: replay::Replay,
    class: InterruptClass,
    pieces: &Pieces,
    fatal_only: bool,
) -> Interrupt {
    if fatal_only {
        return Interrupt::Fatal;
    }
    match (replay, class, pieces) {
        (_, _, Pieces::Read(range)) => range.pages().interrupt(),
        (replay::Replay::Once, InterruptClass::CutShort(interrupt::Ending::CancelAndWait), _) => {
            Interrupt::CancelAndWait
        }
        (replay::Replay::Once, _, _) => Interrupt::Fatal,
        (replay::Replay::Idempotent | replay::Replay::Moot, _, _) => Interrupt::Any,
    }
}

impl Session {
    fn exchange<Q: Operation>(
        &self,
        request: &Request<'_, Q>,
    ) -> core::result::Result<Option<(Owned, Q)>, ExchangeError> {
        self.exchange_in(None, request)
    }

    pub(super) fn exchange_in<Q: Operation>(
        &self,
        generation: Option<u64>,
        request: &Request<'_, Q>,
    ) -> core::result::Result<Option<(Owned, Q)>, ExchangeError> {
        let since = self.refusals();
        loop {
            let pool = match (generation, request.unserved) {
                (None, Unserved::Waits) if request.fatal_only => self.connected_killable(since)?,
                (None, Unserved::Waits) => self.connected(since)?,
                (None, Unserved::Fails) => self.connected_now(since)?,
                (Some(generation), _) => match self.serving(generation) {
                    Some(pool) => pool,
                    None => return Ok(None),
                },
            };
            let lent = if request.fatal_only {
                pool.take_killable(self)?
            } else {
                pool.take(self)?
            };
            let Some(lent) = lent else {
                if generation.is_some() {
                    return Ok(None);
                }
                if request.fatal_only {
                    self.replaced_killable(&pool)?;
                } else {
                    self.replaced(&pool)?;
                }
                continue;
            };
            let lost = match self.attempt(lent.connection(), request) {
                Attempt::Answered(mut owned, body) => {
                    if owned.landing.has_stream() {
                        if let StreamConnection::Reclaimed = lent.leave_to_stream() {
                            drop(owned.landing.take_stream());
                        }
                    }
                    return Ok(Some((owned, body)));
                }
                Attempt::Dead => continue,
                Attempt::Failed(error) => return Err(ExchangeError::Failed(error)),
                Attempt::Left(error) => {
                    lent.leave_to_thread();
                    return Err(ExchangeError::Failed(error));
                }
                Attempt::Handed => {
                    lent.leave_to_thread();
                    return Err(ExchangeError::Handed);
                }
                Attempt::Lost(lost) => lost,
            };
            let source = lent.connection().clone();
            let once = replay::of(Q::OPCODE, request.body.open_flags()) == replay::Replay::Once;
            let fate = self.fate_after_loss(
                &pool,
                &source,
                Q::OPCODE,
                lost.request_id,
                lost.landing.kept_bound(),
                request.fatal_only || once,
            );
            let fate = match fate {
                Ok(fate) => fate,
                Err(error) => {
                    source.leave(lost.into_owed(Q::OPCODE));
                    return Err(ExchangeError::Failed(error));
                }
            };
            drop(lent);
            let ended = match generation {
                Some(_) => Decision::Moot,
                None => lost.decision,
            };
            match conclude(settled(fate), ended, true) {
                Concluded::Answer(kept) => return self.kept(&kept, lost, &source).map(Some).map_err(Into::into),
                Concluded::SendAgain => {}
                Concluded::Fail => return Err(ExchangeError::Failed(EIO)),
                Concluded::Moot => return Ok(None),
            }
        }
    }

    fn kept<Q: Operation>(
        &self,
        kept: &[u8],
        lost: Unanswered<Q>,
        source: &Arc<Connection>,
    ) -> Result<(Owned, Q)> {
        let Unanswered {
            request_id,
            body,
            mut landing,
            orphan,
            ..
        } = lost;
        landing.read_kept(kept, request_id)?;
        Ok((
            Owned {
                landing,
                source: source.clone(),
                orphan,
            },
            body,
        ))
    }

    pub(crate) fn attempt<Q: Operation>(
        &self,
        connection: &Arc<Connection>,
        request: &Request<'_, Q>,
    ) -> Attempt<Q> {
        let replay = replay::of(Q::OPCODE, request.body.open_flags());
        let orphan = match request.body.cleanup(request.caller, request.node_id) {
            Ok(orphan) => orphan,
            Err(error) => return Attempt::Failed(error),
        };
        let data = request.page_data();
        let attempt = match RequestAttempt::new(connection, request, &data, orphan, replay) {
            Ok(attempt) => attempt,
            Err(AttemptBuildError::Claim(Claim::Dead)) => return Attempt::Dead,
            Err(AttemptBuildError::Claim(Claim::Allocation)) => return Attempt::Failed(ENOMEM),
            Err(AttemptBuildError::Local(error)) => return Attempt::Failed(error),
        };
        self.finish_attempt(connection, attempt, data)
    }

    fn finish_attempt<Q: Operation>(
        &self,
        connection: &Arc<Connection>,
        mut attempt: RequestAttempt<'_, Q>,
        data: PageData<'_>,
    ) -> Attempt<Q> {
        let outbound = Outbound {
            frame: &attempt.frame,
            reply_len: attempt.reply_len,
            data,
            data_len: attempt.data_len,
        };
        let transmit = connection.transmit(
            &mut attempt.claim.ticket,
            &outbound,
            attempt.interrupt,
            attempt.reply.clone(),
        );
        attempt.claim.connection = None;
        let request_id = attempt.claim.ticket.request_id();
        let wait = match transmit {
            Transmit::Written => attempt
                .reply
                .wait(attempt.interrupt, || connection.cancel(request_id)),
            Transmit::Cancelled => {
                stats::record(stats::Event::Cancelled);
                return Attempt::Failed(ERESTARTSYS);
            }
            Transmit::Failed(error) => return Attempt::Failed(error),
            Transmit::Dead => {
                match attempt.reply.fail() {
                    crate::connection::Failed::Caller | crate::connection::Failed::Thread => {}
                }
                attempt.reply.wait(attempt.interrupt, || {})
            }
        };
        match wait {
            Wait::Answered { landing, orphan } => {
                let owned = Owned {
                    landing,
                    source: connection.clone(),
                    orphan,
                };
                Attempt::Answered(owned, attempt.body)
            }
            Wait::Left(Left::Interrupted(error)) => {
                stats::record(stats::Event::Interrupted);
                Attempt::Left(error)
            }
            Wait::Left(Left::Handed) => {
                stats::record(stats::Event::Interrupted);
                Attempt::Handed
            }
            Wait::Lost { landing, orphan } => Attempt::Lost(Unanswered {
                decision: attempt.claim.ticket.decide(sent_of(transmit)),
                request_id: attempt.claim.ticket.request_id(),
                body: attempt.body,
                landing,
                orphan,
                reply: attempt.reply,
            }),
        }
    }

    pub(crate) fn call<Q: Operation>(&self, request: Request<'_, Q>) -> Result<Q::Output> {
        self.call_from(request).map(|(output, _)| output)
    }

    pub(crate) fn call_from<Q: Operation>(
        &self,
        request: Request<'_, Q>,
    ) -> Result<(Q::Output, Arc<Connection>)> {
        self.call_telling(request).map_err(Error::from)
    }

    pub(crate) fn call_telling<Q: Operation>(
        &self,
        request: Request<'_, Q>,
    ) -> core::result::Result<(Q::Output, Arc<Connection>), CallError> {
        let _scope = voidport_transport::task::NoFsScope::enter();
        let (owned, body) = self
            .exchange(&request)
            .map_err(|error| CallError::Unknown(error.into_error()))?
            .ok_or(CallError::Unknown(EIO))?;
        self.settle(owned, &body)
    }

    pub(crate) fn call_in<Q: Operation>(
        &self,
        generation: u64,
        request: Request<'_, Q>,
    ) -> core::result::Result<Option<Q::Output>, CallError> {
        let _scope = voidport_transport::task::NoFsScope::enter();
        let exchanged = self
            .exchange_in(Some(generation), &request)
            .map_err(|error| CallError::Unknown(error.into_error()))?;
        let Some((owned, body)) = exchanged else {
            return Ok(None);
        };
        self.settle(owned, &body).map(|(output, _)| Some(output))
    }

    fn settle<Q: Operation>(
        &self,
        mut owned: Owned,
        body: &Q,
    ) -> core::result::Result<(Q::Output, Arc<Connection>), CallError> {
        let result = self.outcome(&owned, body);
        let source = owned.source.clone();
        if let Some(mut cleanup) = owned.orphan.take() {
            let disposition = if result.is_ok() {
                Disposition::Retain
            } else {
                Disposition::GiveBack
            };
            cleanup.carry(owned.landing);
            self.record(owned.source, cleanup, disposition);
        }
        result.map(|output| (output, source))
    }

    pub(crate) fn call_read(
        &self,
        request: Request<'_, ReadRequest>,
    ) -> core::result::Result<Read, ExchangeError> {
        let _scope = voidport_transport::task::NoFsScope::enter();
        let (owned, body) = self
            .exchange(&request)?
            .ok_or(ExchangeError::Failed(EIO))?;
        self.interpret(&owned, &body).map_err(ExchangeError::Failed)
    }

    pub(crate) fn call_ahead(
        &self,
        request: Request<'_, ReadRequest>,
    ) -> core::result::Result<(Read, Option<AheadStream>), ExchangeError> {
        let _scope = voidport_transport::task::NoFsScope::enter();
        let (mut owned, body) = self
            .exchange(&request)?
            .ok_or(ExchangeError::Failed(EIO))?;
        let read = self
            .interpret(&owned, &body)
            .map_err(ExchangeError::Failed)?;
        Ok((read, owned.landing.take_stream()))
    }

    pub(crate) fn interpret<Q: Operation>(&self, owned: &Owned, body: &Q) -> Result<Q::Output> {
        self.outcome(owned, body).map_err(Error::from)
    }

    fn outcome<Q: Operation>(
        &self,
        owned: &Owned,
        body: &Q,
    ) -> core::result::Result<Q::Output, CallError> {
        if let Some(error) = owned.landing.error() {
            return Err(CallError::Unknown(error));
        }
        let frame = match Frame::parse(owned.bytes(), &LIMITS) {
            Ok(frame) => frame,
            Err(fault) => {
                owned.source.poison(fault);
                return Err(CallError::Unknown(EIO));
            }
        };
        let (read, failed): (_, fn(Error) -> CallError) = match frame.response::<Q::Response>() {
            Ok(ResponseOutcome::Success(response)) => (
                body.extract(response.body(), response.payload(), owned.landing.tail()),
                CallError::Unknown,
            ),
            Ok(ResponseOutcome::Error(status)) => (body.refused(status), CallError::Unchanged),
            Err(fault) => {
                owned.source.poison(fault);
                return Err(CallError::Unknown(EIO));
            }
        };
        read.map_err(|error| match error {
            ExtractError::Local(error) => failed(error),
            ExtractError::Protocol(fault) => {
                owned.source.poison_fault(fault);
                CallError::Unknown(EIO)
            }
        })
    }
}
