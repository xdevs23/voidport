// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use voidport_session::dax_admission::{AdmissionDecision, Miss, Price, Rent};
use voidport_session::Instant;
use voidport_transport::clock::now;

use super::DaxMount;
use crate::stats::{self, Event};

pub(super) fn nanos_since(since: Instant) -> u64 {
    now().as_nanos().saturating_sub(since.as_nanos())
}

struct FileRent {
    rent: Rent,
    next_miss: AdmissionDecision,
}

pub(super) struct RentLedger {
    files: RBTree<u64, FileRent>,
}

impl RentLedger {
    pub(super) fn new() -> Self {
        Self {
            files: RBTree::new(),
        }
    }

    fn next_miss(&self, node_id: u64) -> AdmissionDecision {
        self.files
            .get(&node_id)
            .map_or(AdmissionDecision::Rent, |file| file.next_miss)
    }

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

    fn start_over(&mut self, node_id: u64) {
        if let Some(file) = self.files.get_mut(&node_id) {
            file.next_miss = AdmissionDecision::Rent;
        }
    }

    fn forget(&mut self, node_id: u64) {
        drop(self.files.remove_node(&node_id));
    }
}

pub(crate) struct RentedMiss<'a> {
    dax: &'a DaxMount,
    node_id: u64,
    started: Instant,
}

impl RentedMiss<'_> {
    pub(crate) fn served(self, bytes: u64) {
        let miss = Miss {
            bytes,
            wire_ns: nanos_since(self.started),
        };
        self.dax.record_rented(self.node_id, miss);
    }
}

impl DaxMount {
    pub(crate) fn admit_miss(&self, node_id: u64) -> AdmissionDecision {
        self.state.lock().rents.next_miss(node_id)
    }

    pub(crate) fn rent(&self, node_id: u64) -> RentedMiss<'_> {
        stats::record(Event::DaxMissRented);
        RentedMiss {
            dax: self,
            node_id,
            started: now(),
        }
    }

    pub(crate) fn bought(&self, node_id: u64) {
        stats::record(Event::DaxMissBought);
        self.state.lock().rents.start_over(node_id);
    }

    pub(crate) fn record_map_fallback(&self, node_id: u64) {
        stats::record(Event::DaxMapFallback);
        self.state.lock().rents.start_over(node_id);
    }

    fn record_rented(&self, node_id: u64, miss: Miss) {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        self.flush_copy_price(state);
        state.rents.record_rented(node_id, &state.price, miss);
    }

    pub(super) fn forget_rents(&self, node_id: u64) {
        self.state.lock().rents.forget(node_id);
    }
}
