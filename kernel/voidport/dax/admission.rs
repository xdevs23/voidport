// SPDX-License-Identifier: GPL-2.0

//! Which reads of a file map their range into the window
//! ([`voidport_session::dax_admission`]). A read of a byte no extent maps
//! rents it from the server while the rent paid on the file since its last
//! buy stays below the price of buying a range, and the miss after the one
//! whose rent reached that price buys: it maps the range of the byte into the
//! window. A shared mapping always buys. A buy whose map fails, so the server
//! reads the miss, starts the rent of the file over as a buy that mapped does.
//!
//! The price is the running mean of the maps and unmaps the mount measured,
//! and the rent of a miss is how much longer the server took to read its
//! bytes than a copy of as many bytes from the window takes, at the running
//! mean the mount measured. The rents of a file are kept in a ledger that
//! never fails a read: a rent there is no memory to record is forgotten, and
//! the next miss of the file rents again. The eviction of the inode of a file
//! forgets its rents.

use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use voidport_session::dax_admission::{AdmissionDecision, Miss, Price, Rent};
use voidport_session::Instant;

use super::DaxMount;
use crate::clock::now;
use crate::stats::{self, Event};

/// How many nanoseconds passed since `since`, on the monotonic clock.
pub(super) fn nanos_since(since: Instant) -> u64 {
    now().as_nanos().saturating_sub(since.as_nanos())
}

/// The rent a file paid since its last buy, and what its next miss does.
struct FileRent {
    rent: Rent,
    next_miss: AdmissionDecision,
}

/// The rents of the files of a mount, by node id.
pub(super) struct RentLedger {
    files: RBTree<u64, FileRent>,
}

impl RentLedger {
    pub(super) fn new() -> Self {
        Self {
            files: RBTree::new(),
        }
    }

    /// What the next miss of the file `node_id` does. A file with no rent
    /// recorded rents.
    fn next_miss(&self, node_id: u64) -> AdmissionDecision {
        self.files
            .get(&node_id)
            .map_or(AdmissionDecision::Rent, |file| file.next_miss)
    }

    /// Adds the rent of `miss`, a read of the file `node_id` that the server
    /// served, which sets what the next miss of the file does.
    fn record_rented(&mut self, node_id: u64, price: &Price, miss: Miss) {
        if let Some(file) = self.files.get_mut(&node_id) {
            file.next_miss = file.rent.admit(price, miss);
            return;
        }
        let mut rent = Rent::default();
        let next_miss = rent.admit(price, miss);
        match RBTreeNode::new(node_id, FileRent { rent, next_miss }, GFP_NOWAIT) {
            Ok(file) => drop(self.files.insert(file)),
            Err(_no_memory_for_the_rent) => stats::record(Event::DaxRentUnrecorded),
        }
    }

    /// Starts the rent of the file `node_id` over, so its next miss rents.
    fn start_over(&mut self, node_id: u64) {
        if let Some(file) = self.files.get_mut(&node_id) {
            file.next_miss = AdmissionDecision::Rent;
        }
    }

    fn forget(&mut self, node_id: u64) {
        drop(self.files.remove_node(&node_id));
    }
}

/// A read of a file that the server serves since no extent maps its next
/// byte, which the admission rents, measured once the server answered.
pub(crate) struct RentedMiss {
    dax: &'static DaxMount,
    node_id: u64,
    started: Instant,
}

impl RentedMiss {
    /// Records that the server read `bytes` bytes for the miss.
    pub(crate) fn served(self, bytes: u64) {
        let miss = Miss {
            bytes,
            wire_ns: nanos_since(self.started),
        };
        self.dax.record_rented(self.node_id, miss);
    }
}

impl DaxMount {
    /// What a read of the file `node_id` does at a byte no extent maps.
    pub(crate) fn admit_miss(&self, node_id: u64) -> AdmissionDecision {
        self.state.lock().rents.next_miss(node_id)
    }

    /// Starts a miss of the file `node_id` that the server serves.
    pub(crate) fn rent(&'static self, node_id: u64) -> RentedMiss {
        stats::record(Event::DaxMissRented);
        RentedMiss {
            dax: self,
            node_id,
            started: now(),
        }
    }

    /// A miss of the file `node_id` mapped its range into the window.
    pub(crate) fn bought(&self, node_id: u64) {
        stats::record(Event::DaxMissBought);
        self.state.lock().rents.start_over(node_id);
    }

    /// A miss of the file `node_id` whose map failed is read by the server,
    /// and the rent of the file starts over, so the file pays the price of a
    /// buy again before its next miss maps a range.
    pub(crate) fn record_map_fallback(&self, node_id: u64) {
        stats::record(Event::DaxMapFallback);
        self.state.lock().rents.start_over(node_id);
    }

    fn record_rented(&self, node_id: u64, miss: Miss) {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        state.rents.record_rented(node_id, &state.price, miss);
    }

    /// Forgets the rents of the file `node_id`, whose inode is evicted.
    pub(super) fn forget_rents(&self, node_id: u64) {
        self.state.lock().rents.forget(node_id);
    }
}
