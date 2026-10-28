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
