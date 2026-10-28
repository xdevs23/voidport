//! The forgets written on a connection since its last reply. A loss of the
//! connection takes them to settle, and the sender of each counts its lookups
//! once it confirms the write.

use crate::cleanup::{Discharge, Forgot};

/// Whether the statistics still owe the count of the lookups that a forget
/// gives back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Count {
    Owed,
    Recorded,
}

/// What a loss of a connection finds of the sender of the frame being
/// written on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderAtLoss {
    /// No frame is being written, or the fate of the frame being written
    /// waits on the server.
    Clear,
    /// The fate of the frame being written is decided, and the sender that
    /// writes it has yet to record that fate.
    Recording,
}

impl SenderAtLoss {
    /// A sender that records the decided fate of its forget counts the
    /// lookups of that forget, so the loss takes the record after it. A loss
    /// never waits on the server: it takes a forget whose fate the server
    /// holds, and settles that forget by asking.
    #[must_use]
    pub fn lets_loss_take_forgets(self) -> bool {
        self == SenderAtLoss::Clear
    }
}

/// `F` is what the adapter needs to send the forget again.
#[derive(Clone, Copy, Debug)]
pub struct Recorded<F> {
    pub forget: F,
    pub request_id: u64,
    /// `Owed` while a loss that takes the forget counts its lookups. The
    /// sender takes that count when it confirms the write.
    count: Count,
    /// Only a confirmed write lets a reply show that the server read the
    /// forget: a reply that arrives during the write answers an earlier
    /// request.
    written: bool,
}

impl<F> Recorded<F> {
    #[must_use]
    pub fn new(forget: F, request_id: u64, count: Count) -> Self {
        Self {
            forget,
            request_id,
            count,
            written: false,
        }
    }

    #[must_use]
    pub fn count(&self) -> Count {
        self.count
    }

    #[must_use]
    pub fn written(&self) -> bool {
        self.written
    }
}

impl Count {
    /// How lookups given back `by` are counted: not at all once their sender
    /// counted them.
    #[must_use]
    pub fn discharge(self, by: Discharge) -> Option<Discharge> {
        match self {
            Count::Owed => Some(by),
            Count::Recorded => None,
        }
    }
}

/// Marks the forget `request_id` in `record` written, and takes the count of
/// its lookups to its sender, unless a loss of the connection took the forget
/// first.
#[must_use]
pub fn confirm<F>(record: &mut [Recorded<F>], request_id: u64) -> Forgot {
    let Some(forgotten) = record
        .iter_mut()
        .find(|forgotten| forgotten.request_id == request_id)
    else {
        return Forgot::Settling;
    };
    forgotten.written = true;
    forgotten.count = Count::Recorded;
    Forgot::Written
}

#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::cleanup::{Written, forget_discharge};
    use crate::sending::{Sending, Shutdown, Start};

    /// What a loss takes of `record` while the sender is at `sender`, as the
    /// adapter takes it once the rule lets it.
    fn take_on_loss(
        record: &mut Vec<Recorded<()>>,
        sender: SenderAtLoss,
    ) -> Option<Vec<Recorded<()>>> {
        sender
            .lets_loss_take_forgets()
            .then(|| core::mem::take(record))
    }

    #[test]
    fn a_forget_whose_write_finished_before_a_cut_counts_as_sent() {
        let mut record = vec![Recorded::new((), 7, Count::Owed)];
        let mut sending = Sending::default();
        assert_eq!(sending.start(), Start::Started);
        // The write of the forget finished, then the stream was shut before
        // its sender confirmed it.
        sending.shut();
        let taken_first = take_on_loss(&mut record, sending.sender_at_loss());
        let by_sender = forget_discharge(Written::Sent, confirm(&mut record, 7));
        assert_eq!(sending.end_frame(), Shutdown::Nothing);
        let taken = taken_first
            .or_else(|| take_on_loss(&mut record, sending.sender_at_loss()))
            .expect("the loss takes the record once the sender ended its frame");
        let by_loss: Vec<Discharge> = taken
            .iter()
            .filter_map(|forgotten| forgotten.count().discharge(Discharge::Teardown))
            .collect();

        assert_eq!(by_sender, Some(Discharge::Sent));
        assert_eq!(by_loss, [], "the session ended with the loss");
        assert_eq!(taken.len(), 1, "the loss still settles the forget");
    }
}
