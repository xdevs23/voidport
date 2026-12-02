//! A read that fills the page cache of the guest through an uncached handle
//! goes on only under the lease, so a recall drops the page filled by the read.
//! The read waits while the lease can still come: while an open widens the
//! description, until the guest renews its window, while the budget is full of
//! leases, and while another opener blocks the lease ([`Lease::Wanted`]). It
//! fails with `EIO` where the host fails the lease for good, the changes of the
//! file cannot be watched, or the guest can no longer be recalled.

use std::sync::Arc;

use super::contend::Claim;
use super::grant::{Postponed, Until};
use super::lease::Lease;
use super::{FileCache, State};
use crate::data::descriptor_budget::{LeaseHolder, LeaseSlot};
use crate::data::leases::{LeaseFile, Watched};
use crate::data::recall::Delivery;
use crate::host::Description;
use crate::host::lease::{Kind, LeaseError};

pub(super) enum FillLease {
    Go,
    /// The read waits. A full budget asked back the lease, which the caller
    /// gives back outside the lock.
    Waits(Postponed, Option<Arc<dyn LeaseHolder>>),
    Never,
}

impl FileCache {
    /// `description` is the one of the session, which the read uses. The read
    /// claims the lease, and waits while another session claims one first or
    /// another opener blocks it ([`super::contend`]).
    pub(super) fn lease_for_fill(
        self: &Arc<Self>,
        state: &mut State,
        description: &Arc<Description>,
    ) -> FillLease {
        if matches!(state.lease, Lease::Held { .. } | Lease::Recalling { .. }) {
            return FillLease::Go;
        }
        if matches!(state.lease, Lease::Wanted { .. }) {
            return FillLease::Waits(self.wait_for_lease(state, Until::Leased), None);
        }
        // The new lease would be on the description that the widening open
        // replaces.
        if state.widening > 0 {
            return FillLease::Waits(self.wait_until(Until::Widened), None);
        }
        match self.recalls.delivery() {
            Delivery::Possible => {}
            Delivery::Pending => return FillLease::Waits(self.wait_until(Until::Renewed), None),
            Delivery::Impossible => return FillLease::Never,
        }
        let slot = match self.leases.slot(self) {
            Ok(slot) => slot,
            Err(asked) => return FillLease::Waits(self.wait_until(Until::Freed), asked),
        };
        let kind = Kind::of(description.access());
        // Watched first, so that no close after the failed lease goes unseen.
        let Some(watch) = self.leases.watch(description.fd(), self, kind) else {
            return FillLease::Never;
        };
        if self.claim(kind, Claim::Contending).is_err() {
            return self.want(state, Arc::clone(description), false, slot, watch);
        }
        let file = LeaseFile::new(&self.leases, Arc::clone(description), slot, self);
        match self.leases.take(file.fd(), kind) {
            Ok(()) => {
                file.slot().idle();
                state.lease_taken(file);
                FillLease::Go
            }
            Err(LeaseError::Blocked) => {
                let (description, slot) = file.into_parts();
                self.want(state, description, true, slot, watch)
            }
            Err(LeaseError::Unavailable(_)) => FillLease::Never,
        }
    }

    /// The read waits for the lease on `description`, which the session keeps
    /// closed while another session claims a lease it would block.
    fn want(
        self: &Arc<Self>,
        state: &mut State,
        description: Arc<Description>,
        claimed: bool,
        slot: LeaseSlot,
        watch: Watched,
    ) -> FillLease {
        state.lease = Lease::Wanted {
            kept: self.keep(description),
            claimed,
            slot,
            watch: Ok(watch),
            retrying: None,
        };
        FillLease::Waits(self.wait_for_lease(state, Until::Leased), None)
    }
}
