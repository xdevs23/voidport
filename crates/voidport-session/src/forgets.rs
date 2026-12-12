use crate::cleanup::{Discharge, Forgot};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Count {
    Owed,
    Recorded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderAtLoss {
    Clear,
    Recording,
}

impl SenderAtLoss {
    #[must_use]
    pub fn lets_loss_take_forgets(self) -> bool {
        self == SenderAtLoss::Clear
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Recorded<F> {
    pub forget: F,
    pub request_id: u64,
    count: Count,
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
    #[must_use]
    pub fn discharge(self, by: Discharge) -> Option<Discharge> {
        match self {
            Count::Owed => Some(by),
            Count::Recorded => None,
        }
    }
}

#[must_use]
pub fn confirm_recorded<F>(record: &mut [Recorded<F>], request_id: u64) -> Option<(Count, &F)> {
    let forgotten = record
        .iter_mut()
        .find(|forgotten| forgotten.request_id == request_id)?;
    let previous = forgotten.count;
    forgotten.written = true;
    forgotten.count = Count::Recorded;
    Some((previous, &forgotten.forget))
}

#[must_use]
pub fn confirm<F>(record: &mut [Recorded<F>], request_id: u64) -> Forgot {
    if confirm_recorded(record, request_id).is_some() {
        Forgot::Written
    } else {
        Forgot::Settling
    }
}

#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::cleanup::{Written, forget_discharge};
    use crate::sending::{Sending, Shutdown, Start};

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

    #[test]
    fn confirm_recorded_returns_previous_count_and_marks_written_once() {
        let mut record = vec![Recorded::new(42u64, 7, Count::Owed)];
        assert_eq!(confirm_recorded(&mut record, 9), None);
        assert_eq!(confirm_recorded(&mut record, 7), Some((Count::Owed, &42)));
        assert!(record[0].written());
        assert_eq!(record[0].count(), Count::Recorded);
        assert_eq!(
            confirm_recorded(&mut record, 7),
            Some((Count::Recorded, &42))
        );
    }
}
