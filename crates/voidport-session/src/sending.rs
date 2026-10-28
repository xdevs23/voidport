//! The sending side of a connection on a stream, which writes one whole frame
//! at a time. The adapter wraps it in one lock and shuts the stream as its
//! transitions return.

use crate::forgets::SenderAtLoss;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Idle,
    Frame,
    /// A clean close was requested while a frame was being written. The
    /// sending direction is shut once that frame ends.
    EndsAfterFrame,
    /// The stream was shut while a frame was being written, which decides
    /// the fate of that write. Sending has ended once the frame ends.
    CutFrame,
    /// Sending has ended, and the stream is shut as the ending required.
    Ended,
}

#[derive(Debug, Default)]
pub struct Sending(State);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Start {
    Started,
    Busy,
    Ended,
}

/// What the adapter shuts of the stream after a transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Shutdown {
    SendingDirection,
    Nothing,
}

impl Sending {
    pub fn start(&mut self) -> Start {
        match self.0 {
            State::Idle => {
                self.0 = State::Frame;
                Start::Started
            }
            State::Frame => Start::Busy,
            State::EndsAfterFrame | State::CutFrame | State::Ended => Start::Ended,
        }
    }

    pub fn end_frame(&mut self) -> Shutdown {
        match self.0 {
            State::Frame => {
                self.0 = State::Idle;
                Shutdown::Nothing
            }
            State::EndsAfterFrame => {
                self.0 = State::Ended;
                Shutdown::SendingDirection
            }
            State::CutFrame => {
                self.0 = State::Ended;
                Shutdown::Nothing
            }
            State::Idle | State::Ended => Shutdown::Nothing,
        }
    }

    #[must_use]
    pub fn ended(&self) -> bool {
        matches!(
            self.0,
            State::EndsAfterFrame | State::CutFrame | State::Ended
        )
    }

    /// The frame that a clean close lets end is read to its end only by the
    /// server, so the loss does not wait for it.
    #[must_use]
    pub fn sender_at_loss(&self) -> SenderAtLoss {
        match self.0 {
            State::CutFrame => SenderAtLoss::Recording,
            State::Idle | State::Frame | State::EndsAfterFrame | State::Ended => {
                SenderAtLoss::Clear
            }
        }
    }

    pub fn shut(&mut self) {
        self.0 = match self.0 {
            State::Frame | State::EndsAfterFrame | State::CutFrame => State::CutFrame,
            State::Idle | State::Ended => State::Ended,
        };
    }

    pub fn close(&mut self) -> Shutdown {
        match self.0 {
            State::Idle => {
                self.0 = State::Ended;
                Shutdown::SendingDirection
            }
            State::Frame => {
                self.0 = State::EndsAfterFrame;
                Shutdown::Nothing
            }
            State::EndsAfterFrame | State::CutFrame | State::Ended => Shutdown::Nothing,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_frame_is_written_at_a_time() {
        let mut sending = Sending::default();
        assert_eq!(sending.start(), Start::Started);
        assert_eq!(sending.start(), Start::Busy);
        assert_eq!(sending.end_frame(), Shutdown::Nothing);
        assert_eq!(sending.start(), Start::Started);
    }

    #[test]
    fn a_clean_close_shuts_the_sending_direction_after_the_frame_in_progress() {
        let mut idle = Sending::default();
        assert_eq!(idle.close(), Shutdown::SendingDirection);
        assert!(idle.ended());
        assert_eq!(idle.close(), Shutdown::Nothing);

        let mut writing = Sending::default();
        assert_eq!(writing.start(), Start::Started);
        assert_eq!(writing.close(), Shutdown::Nothing);
        assert!(writing.ended());
        assert_eq!(writing.start(), Start::Ended);
        assert_eq!(
            writing.sender_at_loss(),
            SenderAtLoss::Clear,
            "only the server ends this frame"
        );
        assert_eq!(
            writing.close(),
            Shutdown::Nothing,
            "the frame still ends first"
        );
        assert_eq!(writing.end_frame(), Shutdown::SendingDirection);
        assert_eq!(writing.end_frame(), Shutdown::Nothing);
    }

    #[test]
    fn a_frame_that_a_shutdown_cut_holds_a_loss_until_its_sender_ends_it() {
        let mut idle = Sending::default();
        idle.shut();
        assert!(idle.ended());
        assert_eq!(idle.sender_at_loss(), SenderAtLoss::Clear);

        let mut writing = Sending::default();
        assert_eq!(writing.start(), Start::Started);
        writing.shut();
        assert!(writing.ended());
        assert_eq!(writing.start(), Start::Ended);
        assert_eq!(writing.close(), Shutdown::Nothing);
        assert_eq!(writing.sender_at_loss(), SenderAtLoss::Recording);
        assert_eq!(writing.end_frame(), Shutdown::Nothing);
        assert_eq!(writing.sender_at_loss(), SenderAtLoss::Clear);
    }

    #[test]
    fn a_shutdown_after_a_clean_close_cuts_the_frame_in_progress() {
        let mut sending = Sending::default();
        assert_eq!(sending.start(), Start::Started);
        assert_eq!(sending.close(), Shutdown::Nothing);
        sending.shut();
        assert_eq!(sending.sender_at_loss(), SenderAtLoss::Recording);
        assert_eq!(
            sending.end_frame(),
            Shutdown::Nothing,
            "the stream is shut already"
        );
    }
}
