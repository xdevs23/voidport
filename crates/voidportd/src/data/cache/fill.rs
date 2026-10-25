//! A read that fills the page cache of the guest through an uncached handle
//! goes on only under the lease, so a recall drops the page filled by the read.
//! The read waits while the lease can still come: while an open widens the
//! description, until the guest renews its window, while the budget is full of
//! leases, and while another opener blocks the lease ([`Lease::Wanted`]). It
//! fails with `EIO` where the host fails the lease for good, the changes of the
//! file cannot be watched, or the guest can no longer be recalled.

use std::sync::Arc;

use super::grant::{Unserved, Until};
use super::lease::Lease;
use super::{FileCache, State};
use crate::data::descriptor_budget::{IdleLease, LeaseHolder};
use crate::data::leases::LeaseFile;
use crate::data::recall::Delivery;
use crate::host::Description;
use crate::host::lease::{Kind, LeaseError};

pub(super) enum FillLease {
    Go,
    /// The read waits. A full budget asked back the lease, which the caller
    /// gives back outside the lock.
    Waits(Unserved, Option<Arc<dyn LeaseHolder>>),
    Never,
}

impl FileCache {
    /// `description` is the one of the session, which the read uses.
    pub(super) fn lease_for_fill(
        self: &Arc<Self>,
        state: &mut State,
        description: &Arc<Description>,
    ) -> FillLease {
        if matches!(state.lease, Lease::Held { .. } | Lease::Recalling { .. }) {
            return FillLease::Go;
        }
        if matches!(state.lease, Lease::Wanted { .. }) {
            return FillLease::Waits(self.waiting_for_lease(state), None);
        }
        // The new lease would be on the description that the widening open
        // replaces.
        if state.widening > 0 {
            return FillLease::Waits(self.postponed(Until::Widened), None);
        }
        match self.recalls.delivery() {
            Delivery::Possible => {}
            Delivery::Pending => return FillLease::Waits(self.postponed(Until::Renewed), None),
            Delivery::Impossible => return FillLease::Never,
        }
        let slot = match self.leases.slot(self) {
            Ok(slot) => slot,
            Err(asked) => return FillLease::Waits(self.postponed(Until::Freed), asked),
        };
        let kind = Kind::of(description.access());
        // Watched first, so that no close after the failed lease goes unseen.
        let Some(watch) = self.leases.watch(description.fd(), self, kind) else {
            return FillLease::Never;
        };
        let file = LeaseFile::new(&self.leases, Arc::clone(description), slot, self);
        match self.leases.take(file.fd(), kind) {
            Ok(()) => {
                file.slot().idle(IdleLease::Pages);
                state.lease_taken(file);
                FillLease::Go
            }
            Err(LeaseError::Blocked) => {
                let (description, slot) = file.into_parts();
                state.lease = Lease::Wanted {
                    description,
                    slot,
                    watch,
                    retrying: None,
                };
                FillLease::Waits(self.waiting_for_lease(state), None)
            }
            Err(LeaseError::Unavailable(_)) => FillLease::Never,
        }
    }

    /// The reads that wait go on once the lease is taken, and try again once
    /// the guest can no longer be recalled within a window, or the host fails
    /// the lease for good.
    pub(super) fn retake_wanted(self: &Arc<Self>, state: &mut State) {
        if self.recalls.delivery() != Delivery::Possible {
            state.lease.unwant();
            self.changed.notify_waiters();
            return;
        }
        let Lease::Wanted {
            description,
            slot,
            watch,
            retrying,
        } = std::mem::take(&mut state.lease)
        else {
            return;
        };
        let file = LeaseFile::new(&self.leases, description, slot, self);
        match self.leases.take(file.fd(), file.kind()) {
            Ok(()) => {
                file.slot().idle(IdleLease::Pages);
                state.lease_taken(file);
            }
            Err(LeaseError::Blocked) => {
                let (description, slot) = file.into_parts();
                state.lease = Lease::Wanted {
                    description,
                    slot,
                    watch,
                    retrying,
                };
                return;
            }
            Err(LeaseError::Unavailable(_)) => state.lease = Lease::Open(file.into_parts().0),
        }
        self.changed.notify_waiters();
    }
}
