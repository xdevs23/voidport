use core::num::NonZeroI32;

use voidport_proto::error::FramingError;
use voidport_proto::message::is_error_status;
use voidport_proto::ops::connection::outcome_state;
use voidport_proto::piece::Closing;

use crate::cleanup::Discharge;
use crate::replay::{Decision, Sent};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Errno(NonZeroI32);

impl Errno {
    #[must_use]
    pub(crate) fn of_status(status: i32) -> Option<Self> {
        if !is_error_status(status) {
            return None;
        }
        NonZeroI32::new(status.checked_neg()?).map(Self)
    }

    #[must_use]
    pub fn get(self) -> i32 {
        self.0.get()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerErrno {
    Stale,
    Other(Errno),
}

impl ServerErrno {
    pub(crate) fn of_status(status: i32, estale: i32) -> Result<Self, FramingError> {
        let errno = Errno::of_status(status).ok_or(FramingError::InvalidStatus { status })?;
        Ok(if errno.get() == estale {
            Self::Stale
        } else {
            Self::Other(errno)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PiecesEnded {
    Missing,
    Clean,
    Refused(ServerErrno),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeAnswer {
    Refused(ServerErrno),
    State { state: u32, closing: PiecesEnded },
}

impl OutcomeAnswer {
    pub fn of_state(
        state: u32,
        closing: Option<Closing>,
        estale: i32,
    ) -> Result<Self, FramingError> {
        let closing = match closing {
            None => PiecesEnded::Missing,
            Some(closing) if closing.status == 0 => PiecesEnded::Clean,
            Some(closing) => PiecesEnded::Refused(ServerErrno::of_status(closing.status, estale)?),
        };
        Ok(Self::State { state, closing })
    }

    pub fn of_refusal(status: i32, estale: i32) -> Result<Self, FramingError> {
        Ok(Self::Refused(ServerErrno::of_status(status, estale)?))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsettled {
    Refused(Errno),
    Unanswerable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Fate<R> {
    NotStarted,
    Applied,
    Replied(R),
    Unsettled(Unsettled),
    Ended,
}

pub fn read_outcome<R>(answer: OutcomeAnswer, reply: R) -> Fate<R> {
    let state = match answer {
        OutcomeAnswer::Refused(refused)
        | OutcomeAnswer::State {
            closing: PiecesEnded::Refused(refused),
            ..
        } => {
            return match refused {
                ServerErrno::Stale => Fate::NotStarted,
                ServerErrno::Other(errno) => Fate::Unsettled(Unsettled::Refused(errno)),
            };
        }
        OutcomeAnswer::State {
            closing: PiecesEnded::Missing,
            ..
        } => return Fate::Unsettled(Unsettled::Unanswerable),
        OutcomeAnswer::State {
            state,
            closing: PiecesEnded::Clean,
        } => state,
    };
    match state {
        outcome_state::NOT_STARTED => Fate::NotStarted,
        outcome_state::APPLIED => Fate::Applied,
        outcome_state::REPLIED => Fate::Replied(reply),
        _ => Fate::Unsettled(Unsettled::Unanswerable),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum AfterLoss {
    Settled(Unasked),
    Ask,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unasked {
    Again,
    Ended,
}

impl<R> From<Unasked> for Fate<R> {
    fn from(unasked: Unasked) -> Self {
        match unasked {
            Unasked::Again => Self::NotStarted,
            Unasked::Ended => Self::Ended,
        }
    }
}

impl<R> From<Unasked> for Settled<R> {
    fn from(unasked: Unasked) -> Self {
        match unasked {
            Unasked::Again => Self::Again,
            Unasked::Ended => Self::Ended,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Settled<R> {
    Answered(R),
    Again,
    Failed(Unsettled),
    Ended,
}

pub fn settled<R>(fate: Fate<R>) -> Settled<R> {
    match fate {
        Fate::NotStarted => Settled::Again,
        Fate::Replied(kept) => Settled::Answered(kept),
        Fate::Applied => Settled::Failed(Unsettled::Unanswerable),
        Fate::Unsettled(unsettled) => Settled::Failed(unsettled),
        Fate::Ended => Settled::Ended,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Concluded<R> {
    Answer(R),
    SendAgain,
    Fail,
    Moot,
}

pub fn conclude<R>(settled: Settled<R>, ended: Decision, restartable: bool) -> Concluded<R> {
    match settled {
        Settled::Answered(kept) => Concluded::Answer(kept),
        Settled::Again if restartable => Concluded::SendAgain,
        Settled::Failed(_) | Settled::Again => Concluded::Fail,
        Settled::Ended => match ended {
            Decision::Resend => Concluded::SendAgain,
            Decision::Fail => Concluded::Fail,
            Decision::Moot => Concluded::Moot,
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum ForgetSettled {
    Done,
    SendAgain,
    Unknown(Unsettled),
    SessionEnded,
}

pub fn forget_settled<R>(fate: &Fate<R>) -> ForgetSettled {
    match fate {
        Fate::NotStarted => ForgetSettled::SendAgain,
        Fate::Applied | Fate::Replied(_) => ForgetSettled::Done,
        Fate::Unsettled(unsettled) => ForgetSettled::Unknown(*unsettled),
        Fate::Ended => ForgetSettled::SessionEnded,
    }
}

impl ForgetSettled {
    #[must_use]
    pub fn discharge(self) -> Option<Discharge> {
        match self {
            ForgetSettled::Done => Some(Discharge::Sent),
            ForgetSettled::Unknown(_) | ForgetSettled::SessionEnded => Some(Discharge::Teardown),
            ForgetSettled::SendAgain => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum ForgetSent {
    Written,
    Lost,
}

pub fn forget_sent(sent: Sent) -> ForgetSent {
    match sent {
        Sent::Written => ForgetSent::Written,
        Sent::Queued => ForgetSent::Lost,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Attempted<A> {
    Answered(A),
    SendAgain,
}

pub fn attempted<A>(attempt: Result<A, Decision>) -> Attempted<A> {
    match attempt {
        Ok(answer) => Attempted::Answered(answer),
        Err(_) => Attempted::SendAgain,
    }
}

#[cfg(test)]
mod tests;
