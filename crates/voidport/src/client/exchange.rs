use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use rustix::io::Errno;
use voidport_memory::{Buffer, Memory};
use voidport_proto::message::RequestBody;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::connection::OutcomeRequest;
use voidport_session::interrupt::{Ending, InterruptClass};
use voidport_session::owed::{self, Owed};
use voidport_session::replay::OpenFlags;
use voidport_session::settling::{
    AfterLoss, Concluded, Fate, Settled, Unsettled, conclude, settled,
};
use voidport_session::table::Ticket;
use zerocopy::byteorder::little_endian::U64;

use super::connection::{
    Answer, Connection, Data, Destination, Overflow, Payload, Tail, Unread, Unsent, kept_answer,
};
use super::pool::{Checkout, Counted, Placed, Pool};
use super::streams::StreamEvents;
use super::{Caller, Client, Interrupt, Origin, Outgoing, unencodable};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interrupted;

pub(super) enum Reply {
    Answered(Arc<Connection>, Answer),
    Moot,
}

pub(super) enum Exchanged<D> {
    Finished(D, Result<Reply, Errno>),
    Interrupted(Late<D>),
}

impl<D: Send + 'static> Exchanged<D> {
    pub(super) fn or_hand_over(
        self,
        counted: impl FnMut(&D, &Answer, &voidport_memory::Attempt<'_>) -> Result<Counted, Unread>
        + Send
        + 'static,
    ) -> Result<(D, Result<Reply, Errno>), Interrupted> {
        match self {
            Self::Finished(destination, outcome) => Ok((destination, outcome)),
            Self::Interrupted(late) => {
                let pool = Arc::clone(&late.pool);
                pool.spawn(late.finish(counted));
                Err(Interrupted)
            }
        }
    }
}

pub(super) struct Late<D> {
    pool: Arc<Pool>,
    caller: Caller,
    opcode: Opcode,
    request_id: u64,
    attempt: Pin<Box<dyn Future<Output = (D, AttemptOutcome)> + Send>>,
}

impl<D> Late<D> {
    async fn finish(
        self,
        mut counted: impl FnMut(&D, &Answer, &voidport_memory::Attempt<'_>) -> Result<Counted, Unread>,
    ) {
        let (mut destination, outcome) = self.attempt.await;
        match outcome {
            AttemptOutcome::Finished(Ok(Reply::Answered(connection, answer))) => {
                let destination = &mut destination;
                let read = self
                    .pool
                    .memory()
                    .try_obtain(move |attempt| counted(destination, &answer, attempt))
                    .await;
                match read {
                    Ok(counted) => self.pool.undo_counted(self.caller, counted).await,
                    Err(fault) => {
                        tracing::error!(
                            %fault,
                            opcode = %self.opcode,
                            request_id = self.request_id,
                            "a late answer is unreadable"
                        );
                        connection.poison(fault);
                    }
                }
            }
            AttemptOutcome::Finished(Err(errno)) if owed::of(self.opcode) != Owed::NOTHING => {
                tracing::warn!(
                    %errno,
                    opcode = %self.opcode,
                    request_id = self.request_id,
                    "what an interrupted request counted on the server is unknown"
                );
            }
            AttemptOutcome::Finished(Ok(Reply::Moot) | Err(_)) | AttemptOutcome::SendAgain => {}
        }
    }
}

pub(super) struct Cutoff(Option<(Interrupt, Ending)>);

impl Cutoff {
    pub(super) fn of(interrupt: &Interrupt, opcode: Opcode, open: OpenFlags) -> Self {
        match voidport_session::interrupt::of(opcode, open) {
            InterruptClass::NeverCutShort => Self(None),
            InterruptClass::CutShort(ending) => Self(Some((interrupt.clone(), ending))),
        }
    }

    pub(super) fn ending(&self) -> Option<Ending> {
        self.0.as_ref().map(|&(_, ending)| ending)
    }

    pub(super) fn raised(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|(interrupt, _)| interrupt.raised())
    }

    async fn wait(&mut self) {
        match &mut self.0 {
            Some((interrupt, _)) => interrupt.wait().await,
            None => std::future::pending().await,
        }
    }

    pub(super) async fn race<F: Future + Unpin>(&mut self, mut attempt: F) -> Result<F::Output, F> {
        tokio::select! {
            biased;
            done = &mut attempt => Ok(done),
            () = self.wait() => Err(attempt),
        }
    }
}

struct Cancel {
    carrier: Placed,
    request_id: u64,
}

impl Cancel {
    async fn joined<F: Future>(self, attempt: F) -> F::Output {
        let ((), outcome) = tokio::join!(self.carrier.cancel(self.request_id), attempt);
        outcome
    }
}

enum AttemptOutcome {
    Finished(Result<Reply, Errno>),
    SendAgain,
}

struct Attempt {
    pool: Arc<Pool>,
    connection: Checkout,
    opcode: Opcode,
    overflow: Overflow,
    kept: usize,
}

impl Attempt {
    async fn run<D: Destination>(
        self,
        ticket: Ticket,
        frame: Buffer,
        data: Payload,
        destination: D,
    ) -> (D, AttemptOutcome) {
        let Self {
            pool,
            connection,
            opcode,
            overflow,
            kept,
        } = self;
        let request_id = ticket.request_id();
        let (mut destination, outcome) = connection
            .send_request(ticket, frame, data, destination, overflow)
            .await
            .answer()
            .await;
        let decision = match outcome {
            Ok(answer) => {
                let connection = match &answer.tail {
                    Tail::Parked(stream) => {
                        let shared = Arc::clone(connection.connection());
                        stream.release_with(Box::new(connection));
                        shared
                    }
                    Tail::Nothing | Tail::Closed(_) => connection.give_back(),
                };
                let reply = Reply::Answered(connection, answer);
                return (destination, AttemptOutcome::Finished(Ok(reply)));
            }
            Err(decision) => decision,
        };
        connection.lost();
        let settled = match pool.after_loss(opcode) {
            AfterLoss::Settled(unasked) => unasked.into(),
            AfterLoss::Ask => {
                let question = OutcomeRequest {
                    connection_id: U64::new(connection.id()),
                    request_id: U64::new(request_id),
                };
                settle(&pool, question, opcode, kept).await
            }
        };
        let connection = connection.give_back();
        let outcome = match conclude(settled, decision, destination.restartable()) {
            Concluded::Answer(reply) => {
                let kept = read_kept(pool.memory(), &reply, request_id, opcode, &mut destination);
                let answer = kept.await;
                AttemptOutcome::Finished(answer.map(|answer| Reply::Answered(connection, answer)))
            }
            Concluded::SendAgain => AttemptOutcome::SendAgain,
            Concluded::Fail => AttemptOutcome::Finished(Err(Errno::IO)),
            Concluded::Moot => AttemptOutcome::Finished(Ok(Reply::Moot)),
        };
        (destination, outcome)
    }
}

impl Client {
    pub(super) async fn exchange<Q: RequestBody + StreamEvents, D: Destination + 'static>(
        &self,
        origin: Origin<'_>,
        opcode: Opcode,
        request: &Outgoing<'_, Q>,
        destination: D,
        kept: usize,
    ) -> Exchanged<D> {
        let mut changing =
            self.streams
                .sending(&self.memory, request.node_id, request.body.stream_event());
        let exchanged = self
            .attempts(origin, opcode, request, destination, kept)
            .await;
        if let Exchanged::Finished(_, Ok(Reply::Answered(connection, answer))) = &exchanged {
            changing.answered(connection.generation(), &answer.frame);
        }
        exchanged
    }

    async fn attempts<Q: RequestBody, D: Destination + 'static>(
        &self,
        origin: Origin<'_>,
        opcode: Opcode,
        request: &Outgoing<'_, Q>,
        mut destination: D,
        kept: usize,
    ) -> Exchanged<D> {
        let Outgoing {
            node_id,
            open,
            body,
            payload,
            ref data,
            overflow,
        } = *request;
        let mut cutoff = Cutoff::of(origin.interrupt, opcode, open);
        let since = self.refusals();
        loop {
            if cutoff.raised() {
                return Exchanged::Finished(destination, Err(Errno::INTR));
            }
            let pool = tokio::select! {
                biased;
                () = cutoff.wait() => continue,
                connected = self.connected(since) => match connected {
                    Ok(pool) => pool,
                    Err(errno) => return Exchanged::Finished(destination, Err(errno)),
                },
            };
            let taken = tokio::select! {
                biased;
                () = cutoff.wait() => continue,
                taken = pool.take() => taken,
            };
            let Ok(connection) = taken else {
                tokio::select! {
                    biased;
                    () = cutoff.wait() => {}
                    () = self.moved_on_from(&pool) => {}
                }
                continue;
            };
            let composed = connection
                .compose(opcode, open, origin.caller, node_id, body, payload)
                .await;
            let (ticket, frame) = match composed {
                Ok(composed) => composed,
                Err(unsent) => {
                    drop(connection.give_back());
                    return Exchanged::Finished(destination, Err(unsent_errno(unsent)));
                }
            };
            let cancel = Cancel {
                carrier: Placed::clone(&connection),
                request_id: ticket.request_id(),
            };
            let attempt = Attempt {
                pool: Arc::clone(&pool),
                connection,
                opcode,
                overflow,
                kept,
            };
            let (returned, outcome) = if cutoff.ending() == Some(Ending::AnswerNow) {
                let data = data.clone();
                let attempt =
                    Box::pin(async move { attempt.run(ticket, frame, data, destination).await });
                match cutoff.race(attempt).await {
                    Ok(done) => done,
                    Err(attempt) => {
                        return Exchanged::Interrupted(Late {
                            pool,
                            caller: origin.caller,
                            opcode,
                            request_id: cancel.request_id,
                            attempt: Box::pin(cancel.joined(attempt)),
                        });
                    }
                }
            } else {
                let attempt = attempt.run(ticket, frame, data.clone(), destination);
                tokio::pin!(attempt);
                match cutoff.race(attempt.as_mut()).await {
                    Ok(done) => done,
                    Err(attempt) => cancel.joined(attempt).await,
                }
            };
            destination = returned;
            match outcome {
                AttemptOutcome::Finished(outcome) => {
                    return Exchanged::Finished(destination, outcome);
                }
                AttemptOutcome::SendAgain => destination.restart(),
            }
        }
    }
}

async fn settle(
    pool: &Arc<Pool>,
    question: OutcomeRequest,
    opcode: Opcode,
    bound: usize,
) -> Settled<Data> {
    let fate = pool.ask(question, bound).await;
    if let Fate::Unsettled(unsettled) = &fate {
        let errno = match unsettled {
            Unsettled::Refused(errno) => Errno::from_raw_os_error(errno.get()),
            Unsettled::Unanswerable => Errno::IO,
        };
        tracing::warn!(%errno, %opcode, "the server refused to say what became of a request");
    }
    settled(fate)
}

async fn read_kept<D: Destination>(
    memory: &Arc<Memory>,
    reply: &Data,
    request_id: u64,
    opcode: Opcode,
    destination: &mut D,
) -> Result<Answer, Errno> {
    kept_answer(memory, reply.filled(), request_id, opcode, destination)
        .await
        .map_err(|reason| {
            tracing::warn!(%reason, %opcode, "a kept reply could not be read");
            Errno::IO
        })
}

fn unsent_errno(unsent: Unsent) -> Errno {
    match unsent {
        Unsent::Claim(voidport_session::table::InvariantError) => Errno::IO,
        Unsent::Encode(error) => unencodable(error),
    }
}
