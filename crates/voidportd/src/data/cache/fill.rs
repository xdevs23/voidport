//! A read that fills the page cache of the guest through an uncached handle
//! goes on only under the lease, so a recall drops the page filled by the read.
//! The read waits while the lease can still come: while an open widens the
//! description, until the guest renews its window, and while another opener
//! blocks the lease ([`Lease::Wanted`]). It fails with `EIO` where the host
//! fails the lease for good, the changes to the file cannot be watched, or the
//! guest can no longer be recalled. The lease is placed on the description of
//! the handle, so it needs no slot of the descriptor budget while the handle is
//! open.

use std::sync::Arc;

use super::grant::{Unserved, Until};
use super::lease::Lease;
use super::{FileCache, State};
use crate::data::leases::LeaseFile;
use crate::data::recall::Delivery;
use crate::host::Description;
use crate::host::lease::{Kind, LeaseError};

pub(super) enum FillLease {
    Go,
    Waits(Unserved),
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
            return FillLease::Waits(self.waiting_for_lease(state));
        }
        // The new lease would be on the description that the widening open
        // replaces.
        if state.widening > 0 {
            return FillLease::Waits(self.postponed(Until::Widened));
        }
        match self.recalls.delivery() {
            Delivery::Possible => {}
            Delivery::Pending => return FillLease::Waits(self.postponed(Until::Renewed)),
            Delivery::Impossible => return FillLease::Never,
        }
        let kind = Kind::of(description.access());
        // Watched first, so that no close after the failed lease goes unseen.
        let Some(watch) = self.leases.watch(description.fd(), self, kind) else {
            return FillLease::Never;
        };
        let file = LeaseFile::new(&self.leases, Arc::clone(description), None, self);
        match self.leases.take(file.fd(), kind) {
            Ok(()) => {
                state.lease_taken(file);
                FillLease::Go
            }
            Err(LeaseError::Blocked) => {
                state.lease = Lease::Wanted {
                    description: file.into_description(),
                    watch,
                    retrying: None,
                };
                FillLease::Waits(self.waiting_for_lease(state))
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
            watch,
            retrying,
        } = std::mem::take(&mut state.lease)
        else {
            return;
        };
        let file = LeaseFile::new(&self.leases, description, None, self);
        match self.leases.take(file.fd(), file.kind()) {
            Ok(()) => state.lease_taken(file),
            Err(LeaseError::Blocked) => {
                state.lease = Lease::Wanted {
                    description: file.into_description(),
                    watch,
                    retrying,
                };
                return;
            }
            Err(LeaseError::Unavailable(_)) => state.lease = Lease::Open(file.into_description()),
        }
        self.changed.notify_waiters();
    }
}
