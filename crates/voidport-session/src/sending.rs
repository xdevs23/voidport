//! The sending side of a connection on a stream, which writes one whole frame
//! at a time. The adapter wraps it in one lock and shuts the stream as its
//! transitions return.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Idle,
    Frame,
    /// A clean close was requested while a frame was being written. The
    /// sending direction is shut once that frame ends.
    EndsAfterFrame,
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
            State::EndsAfterFrame | State::Ended => Start::Ended,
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
            State::Idle | State::Ended => Shutdown::Nothing,
        }
    }

    #[must_use]
    pub fn ended(&self) -> bool {
        matches!(self.0, State::EndsAfterFrame | State::Ended)
    }

    pub fn shut(&mut self) {
        self.0 = State::Ended;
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
            State::EndsAfterFrame | State::Ended => Shutdown::Nothing,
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
            writing.close(),
            Shutdown::Nothing,
            "the frame still ends first"
        );
        assert_eq!(writing.end_frame(), Shutdown::SendingDirection);
        assert_eq!(writing.end_frame(), Shutdown::Nothing);
    }

    #[test]
    fn a_shutdown_ends_sending() {
        let mut sending = Sending::default();
        assert_eq!(sending.start(), Start::Started);
        sending.shut();
        assert!(sending.ended());
        assert_eq!(sending.start(), Start::Ended);
        assert_eq!(sending.end_frame(), Shutdown::Nothing);
    }
}
