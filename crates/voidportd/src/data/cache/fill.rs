//! A read that fills the page cache of the guest through an uncached handle
//! goes on only under the lease, so a recall drops the page filled by the read.
//! The read waits while the lease can still come: while an open widens the
//! description, until the guest renews its window, and while another opener
//! blocks the lease ([`Lease::Wanted`]). It fails with `EIO` where the host
//! fails the lease for good, the changes to the file cannot be watched, or the
//! guest can no longer be recalled. Once the server stops, no lease comes, and
//! the read waits until the plane drains and cancels it, so the guest sends it
//! again after the restart. The lease is placed on the description of
//! the handle, so it needs no slot of the descriptor budget while the handle is
//! open.

use std::sync::Arc;

use super::contend::Claim;
use super::grant::{Postponed, Until};
use super::lease::Lease;
use super::{FileCache, State};
use crate::data::leases::{LeaseFile, LeaseNotPlaced, Watched};
use crate::data::recall::Delivery;
use crate::host::Description;
use crate::host::lease::{Kind, LeaseError};

pub(super) enum FillLease {
    Go,
    Waits(Postponed),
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
            return FillLease::Waits(self.wait_for_lease(state, Until::Leased));
        }
        if state.refused {
            return FillLease::Never;
        }
        if state.widening_replaces(description) {
            return FillLease::Waits(self.wait_until(Until::Widened));
        }
        if self.leases.is_stopping() {
            return FillLease::Waits(self.wait_until(Until::Drained));
        }
        match self.recalls.delivery() {
            Delivery::Possible => {}
            Delivery::Pending => return FillLease::Waits(self.wait_until(Until::Renewed)),
            Delivery::Impossible => return FillLease::Never,
        }
        let kind = Kind::of(description.access());
        // Watched first, so that no close after the failed lease goes unseen.
        let Some(watch) = self.leases.watch(description.fd(), self, kind) else {
            return FillLease::Never;
        };
        if self.claim(kind, Claim::Contending).is_err() {
            return self.want(state, Arc::clone(description), false, watch);
        }
        let file = LeaseFile::new(&self.leases, Arc::clone(description), None, self);
        match self.leases.take(file.fd(), kind) {
            Ok(()) => {
                state.lease_taken(file);
                FillLease::Go
            }
            Err(LeaseNotPlaced::Host(LeaseError::Blocked)) => {
                self.want(state, file.into_description(), true, watch)
            }
            Err(LeaseNotPlaced::Host(refused @ LeaseError::Unavailable(_))) => {
                state.refused = refused.refuses_the_inode();
                FillLease::Never
            }
            Err(LeaseNotPlaced::Stopping) => FillLease::Waits(self.wait_until(Until::Drained)),
        }
    }

    /// The read waits for the lease on `description`, which the session keeps
    /// closed while another session claims a lease it would block.
    fn want(
        self: &Arc<Self>,
        state: &mut State,
        description: Arc<Description>,
        claimed: bool,
        watch: Watched,
    ) -> FillLease {
        state.lease = Lease::Wanted {
            kept: self.keep(description),
            claimed,
            watch: Ok(watch),
            retrying: None,
        };
        FillLease::Waits(self.wait_for_lease(state, Until::Leased))
    }
}
