use core::marker::PhantomData;

use crate::forgets::SenderAtLoss;
use crate::table::{AllocationRefused, InvariantError};

#[derive(Debug)]
pub struct FlightSlot<R> {
    entry: Option<InFlight<R>>,
}

#[derive(Debug)]
struct InFlight<R> {
    chain_id: u64,
    request: R,
    generation: bool,
}

impl<R> FlightSlot<R> {
    #[must_use]
    pub const fn vacant() -> Self {
        Self { entry: None }
    }
}

impl<R> Default for FlightSlot<R> {
    fn default() -> Self {
        Self::vacant()
    }
}

pub trait FlightSlots<R> {
    fn slots(&self) -> &[FlightSlot<R>];
    fn slots_mut(&mut self) -> &mut [FlightSlot<R>];
}

pub trait GrowFlightSlots<R>: FlightSlots<R> {
    fn grow(&mut self, len: usize) -> Result<(), AllocationRefused>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForgetFlight {
    Awaited(u64),
    Returned,
    Abandoned(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum StartForget {
    Started,
    Busy,
    Ended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum ForgetReturned {
    Wake,
    Consumed,
    NotForget,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum ReserveRequest {
    Ready,
    NoRoom { wanted: usize },
    Ended,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum StartRequest<R> {
    Started,
    Duplicate(R),
    NoRoom { request: R, wanted: usize },
    Ended(R),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum ListenStart {
    Added,
    Ended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum ListenReturn {
    Active,
    Ended,
}

#[derive(Debug)]
pub struct Flights<R, S, D = ()> {
    storage: S,
    active: usize,
    generation: bool,
    drain_cursor: usize,
    forget: Option<ForgetFlight>,
    listening: usize,
    replied: bool,
    direct_installed: bool,
    ended: Option<D>,
    request: PhantomData<R>,
}

impl<R, S: FlightSlots<R>, D> Flights<R, S, D> {
    #[must_use]
    pub fn new(storage: S) -> Self {
        Self {
            storage,
            active: 0,
            generation: false,
            drain_cursor: 0,
            forget: None,
            listening: 0,
            replied: false,
            direct_installed: false,
            ended: None,
            request: PhantomData,
        }
    }

    #[must_use]
    pub fn in_flight_requests(&self) -> usize {
        self.active
    }

    pub fn requests(&self) -> impl Iterator<Item = (u64, &R)> {
        self.storage.slots().iter().filter_map(|slot| {
            slot.entry
                .as_ref()
                .map(|entry| (entry.chain_id, &entry.request))
        })
    }

    pub fn reserve_request_with(
        &mut self,
        mut grow: impl FnMut(&mut S, usize) -> Result<(), AllocationRefused>,
    ) -> Result<ReserveRequest, InvariantError> {
        if self.ended.is_some() {
            return Ok(ReserveRequest::Ended);
        }
        let len = self.storage.slots().len();
        if self.active > len || (len != 0 && !len.is_power_of_two()) {
            return Err(InvariantError);
        }
        let needs_growth = len == 0 || self.active.saturating_add(1).saturating_mul(2) > len;
        if !needs_growth {
            return Ok(ReserveRequest::Ready);
        }
        let grown = if len == 0 {
            1
        } else {
            len.checked_mul(2).ok_or(InvariantError)?
        };
        if grow(&mut self.storage, grown).is_err() {
            if self.active < len {
                return Ok(ReserveRequest::Ready);
            }
            return Ok(ReserveRequest::NoRoom { wanted: grown });
        }
        let new_len = self.storage.slots().len();
        if new_len <= len || !new_len.is_power_of_two() {
            return Err(InvariantError);
        }
        self.rehash();
        Ok(ReserveRequest::Ready)
    }

    pub fn start_request_with(
        &mut self,
        chain_id: u64,
        request: R,
        grow: impl FnMut(&mut S, usize) -> Result<(), AllocationRefused>,
    ) -> Result<StartRequest<R>, InvariantError> {
        if self.ended.is_some() {
            return Ok(StartRequest::Ended(request));
        }
        if self.find_index(chain_id).is_some() {
            return Ok(StartRequest::Duplicate(request));
        }
        match self.reserve_request_with(grow)? {
            ReserveRequest::Ready => {}
            ReserveRequest::NoRoom { wanted } => {
                return Ok(StartRequest::NoRoom { request, wanted });
            }
            ReserveRequest::Ended => return Ok(StartRequest::Ended(request)),
        }
        let generation = self.generation;
        let slots = self.storage.slots_mut();
        let len = slots.len();
        if len == 0 || !len.is_power_of_two() {
            return Err(InvariantError);
        }
        let mask = len - 1;
        let start = slot_index(chain_id, mask);
        for step in 0..len {
            let index = (start + step) & mask;
            if slots[index].entry.is_none() {
                slots[index].entry = Some(InFlight {
                    chain_id,
                    request,
                    generation,
                });
                self.active += 1;
                return Ok(StartRequest::Started);
            }
        }
        Err(InvariantError)
    }

    #[must_use]
    pub fn take_request(&mut self, chain_id: u64) -> Option<R> {
        self.take_request_if(chain_id, |_| true)
    }

    #[must_use]
    pub fn take_request_if(
        &mut self,
        chain_id: u64,
        predicate: impl FnOnce(&R) -> bool,
    ) -> Option<R> {
        let index = self.find_index(chain_id)?;
        let matches = self
            .storage
            .slots()
            .get(index)
            .and_then(|slot| slot.entry.as_ref())
            .is_some_and(|entry| predicate(&entry.request));
        if !matches {
            return None;
        }
        self.remove_at(index).map(|entry| entry.request)
    }

    #[must_use]
    pub fn take_any_request(&mut self) -> Option<(u64, R)> {
        if self.active == 0 {
            return None;
        }
        let slots = self.storage.slots();
        let len = slots.len();
        if len == 0 {
            return None;
        }
        let start = self.drain_cursor % len;
        let index = (0..len)
            .map(|step| (start + step) % len)
            .find(|&index| slots[index].entry.is_some())?;
        self.drain_cursor = index;
        self.remove_at(index)
            .map(|entry| (entry.chain_id, entry.request))
    }

    #[must_use]
    pub fn forget(&self) -> Option<ForgetFlight> {
        self.forget
    }

    #[must_use]
    pub fn sender_at_loss(&self) -> SenderAtLoss {
        match self.forget {
            Some(ForgetFlight::Returned) => SenderAtLoss::Recording,
            Some(ForgetFlight::Awaited(_) | ForgetFlight::Abandoned(_)) | None => {
                SenderAtLoss::Clear
            }
        }
    }

    pub fn start_forget(&mut self, chain_id: u64) -> StartForget {
        if self.ended.is_some() {
            return StartForget::Ended;
        }
        if self.forget.is_some() {
            return StartForget::Busy;
        }
        self.forget = Some(ForgetFlight::Awaited(chain_id));
        StartForget::Started
    }

    pub fn cancel_forget(&mut self, chain_id: u64) {
        if self.forget == Some(ForgetFlight::Awaited(chain_id)) {
            self.forget = None;
        }
    }

    #[must_use]
    pub fn is_forget_awaited(&self, chain_id: u64) -> bool {
        self.forget == Some(ForgetFlight::Awaited(chain_id)) && self.ended.is_none()
    }

    pub fn forget_returned(&mut self, chain_id: u64) -> ForgetReturned {
        match self.forget {
            Some(ForgetFlight::Awaited(awaited)) if awaited == chain_id => {
                self.forget = Some(ForgetFlight::Returned);
                ForgetReturned::Wake
            }
            Some(ForgetFlight::Abandoned(abandoned)) if abandoned == chain_id => {
                self.forget = None;
                ForgetReturned::Consumed
            }
            _ => ForgetReturned::NotForget,
        }
    }

    pub fn abandon_forget(&mut self) {
        if let Some(ForgetFlight::Awaited(id)) = self.forget {
            self.forget = Some(ForgetFlight::Abandoned(id));
        }
    }

    pub fn record_forget_ended(&mut self) {
        self.forget = match self.forget {
            Some(ForgetFlight::Awaited(id)) => Some(ForgetFlight::Abandoned(id)),
            Some(ForgetFlight::Returned | ForgetFlight::Abandoned(_)) | None => None,
        };
    }

    #[must_use]
    pub fn listening(&self) -> usize {
        self.listening
    }

    pub fn add_listening(&mut self) -> ListenStart {
        if self.ended.is_some() {
            return ListenStart::Ended;
        }
        self.listening += 1;
        ListenStart::Added
    }

    pub fn cancel_listening(&mut self) -> Result<(), InvariantError> {
        self.listening = self.listening.checked_sub(1).ok_or(InvariantError)?;
        Ok(())
    }

    pub fn listening_returned(&mut self) -> Result<ListenReturn, InvariantError> {
        self.listening = self.listening.checked_sub(1).ok_or(InvariantError)?;
        Ok(if self.ended.is_some() {
            ListenReturn::Ended
        } else {
            ListenReturn::Active
        })
    }

    pub fn record_replied(&mut self) {
        self.replied = true;
    }

    #[must_use]
    pub fn has_replied(&self) -> bool {
        self.replied
    }

    #[must_use]
    pub fn should_install_direct(&self) -> bool {
        !self.direct_installed && self.ended.is_none()
    }

    #[must_use]
    pub fn mark_direct_installed(&mut self) -> bool {
        if !self.should_install_direct() {
            return false;
        }
        self.direct_installed = true;
        true
    }

    #[must_use]
    pub fn is_direct_installed(&self) -> bool {
        self.direct_installed
    }

    pub fn mark_ended(&mut self, death: D) -> Result<(), D> {
        if self.ended.is_some() {
            return Err(death);
        }
        self.ended = Some(death);
        Ok(())
    }

    #[must_use]
    pub fn ended(&self) -> Option<&D> {
        self.ended.as_ref()
    }

    #[must_use]
    pub fn is_ended(&self) -> bool {
        self.ended.is_some()
    }

    fn find_index(&self, chain_id: u64) -> Option<usize> {
        let slots = self.storage.slots();
        let len = slots.len();
        if len == 0 || self.active == 0 || !len.is_power_of_two() {
            return None;
        }
        let mask = len - 1;
        let start = slot_index(chain_id, mask);
        for step in 0..len {
            let index = (start + step) & mask;
            match slots[index].entry.as_ref() {
                Some(entry) if entry.chain_id == chain_id => return Some(index),
                Some(_) => {}
                None => return None,
            }
        }
        None
    }

    fn rehash(&mut self) {
        let new_gen = !self.generation;
        self.generation = new_gen;
        let slots = self.storage.slots_mut();
        let len = slots.len();
        if len == 0 || self.active == 0 || !len.is_power_of_two() {
            return;
        }
        let mask = len - 1;
        for start in 0..len {
            while slots[start]
                .entry
                .as_ref()
                .is_some_and(|entry| entry.generation != new_gen)
            {
                let mut moving = slots[start].entry.take();
                while let Some(mut entry) = moving {
                    entry.generation = new_gen;
                    let mut index = slot_index(entry.chain_id, mask);
                    while slots[index]
                        .entry
                        .as_ref()
                        .is_some_and(|placed| placed.generation == new_gen)
                    {
                        index = (index + 1) & mask;
                    }
                    moving = slots[index].entry.replace(entry);
                }
            }
        }
    }

    fn remove_at(&mut self, index: usize) -> Option<InFlight<R>> {
        let next_active = self.active.checked_sub(1)?;
        let slots = self.storage.slots_mut();
        let len = slots.len();
        if len == 0 || !len.is_power_of_two() {
            return None;
        }
        let mask = len - 1;
        let removed = slots.get_mut(index)?.entry.take()?;
        let mut vacant = index;
        let mut probe = (index + 1) & mask;
        while probe != index {
            let Some(entry) = slots[probe].entry.as_ref() else {
                break;
            };
            let home = slot_index(entry.chain_id, mask);
            if (vacant.wrapping_sub(home) & mask) < (probe.wrapping_sub(home) & mask) {
                slots[vacant].entry = slots[probe].entry.take();
                vacant = probe;
            }
            probe = (probe + 1) & mask;
        }
        self.active = next_active;
        Some(removed)
    }
}

fn slot_index(chain_id: u64, mask: usize) -> usize {
    let mut mixed = chain_id.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    mixed ^= mixed >> 33;
    mixed = mixed.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    mixed ^= mixed >> 33;
    u64::try_from(mask).map_or(0, |mask| usize::try_from(mixed & mask).unwrap_or(0))
}

impl<R, S: GrowFlightSlots<R>, D> Flights<R, S, D> {
    pub fn reserve_request(&mut self) -> Result<ReserveRequest, InvariantError> {
        self.reserve_request_with(S::grow)
    }

    pub fn start_request(
        &mut self,
        chain_id: u64,
        request: R,
    ) -> Result<StartRequest<R>, InvariantError> {
        self.start_request_with(chain_id, request, S::grow)
    }
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;

    struct Limited<R> {
        slots: Vec<FlightSlot<R>>,
        limit: usize,
    }

    impl<R> Limited<R> {
        fn new(limit: usize) -> Self {
            Self {
                slots: Vec::new(),
                limit,
            }
        }
    }

    impl<R> FlightSlots<R> for Limited<R> {
        fn slots(&self) -> &[FlightSlot<R>] {
            &self.slots
        }

        fn slots_mut(&mut self) -> &mut [FlightSlot<R>] {
            &mut self.slots
        }
    }

    impl<R> GrowFlightSlots<R> for Limited<R> {
        fn grow(&mut self, len: usize) -> Result<(), AllocationRefused> {
            if len > self.limit {
                return Err(AllocationRefused);
            }
            self.slots.resize_with(len, FlightSlot::vacant);
            Ok(())
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Req {
        request_id: u64,
        direct: bool,
    }

    #[test]
    fn multiple_concurrent_requests_grow_match_and_remove_out_of_order() {
        let mut flights: Flights<Req, Limited<Req>, &'static str> = Flights::new(Limited::new(4));
        assert_eq!(flights.in_flight_requests(), 0);
        assert_eq!(flights.reserve_request(), Ok(ReserveRequest::Ready));

        for (chain_id, request_id, direct) in
            [(10, 1, true), (20, 2, false), (30, 3, true), (40, 4, true)]
        {
            assert_eq!(
                flights.start_request(chain_id, Req { request_id, direct }),
                Ok(StartRequest::Started)
            );
        }
        assert_eq!(flights.in_flight_requests(), 4);
        assert_eq!(
            flights.start_request(
                20,
                Req {
                    request_id: 99,
                    direct: false,
                }
            ),
            Ok(StartRequest::Duplicate(Req {
                request_id: 99,
                direct: false,
            }))
        );
        assert_eq!(
            flights.start_request(
                50,
                Req {
                    request_id: 5,
                    direct: true,
                }
            ),
            Ok(StartRequest::NoRoom {
                request: Req {
                    request_id: 5,
                    direct: true,
                },
                wanted: 8,
            })
        );

        assert_eq!(flights.take_request_if(20, |req| req.direct), None);
        assert_eq!(
            flights.take_request_if(10, |req| req.direct),
            Some(Req {
                request_id: 1,
                direct: true,
            })
        );
        assert_eq!(flights.in_flight_requests(), 3);
        assert_eq!(
            flights.take_request(30),
            Some(Req {
                request_id: 3,
                direct: true,
            })
        );
        assert_eq!(
            flights.start_request(
                50,
                Req {
                    request_id: 5,
                    direct: true,
                }
            ),
            Ok(StartRequest::Started)
        );

        let mut ids: Vec<u64> = flights.requests().map(|(id, _)| id).collect();
        ids.sort_unstable();
        assert_eq!(ids, [20, 40, 50]);

        let mut drained = Vec::new();
        while let Some((chain_id, _)) = flights.take_any_request() {
            drained.push(chain_id);
        }
        drained.sort_unstable();
        assert_eq!(drained, [20, 40, 50]);
        assert_eq!(flights.in_flight_requests(), 0);
    }

    #[test]
    fn forget_flight_holds_loss_only_while_returned_before_recorded_ended() {
        let mut flights: Flights<(), Limited<()>, &'static str> = Flights::new(Limited::new(2));
        assert_eq!(flights.sender_at_loss(), SenderAtLoss::Clear);
        assert_eq!(flights.start_forget(7), StartForget::Started);
        assert_eq!(flights.start_forget(8), StartForget::Busy);
        assert!(flights.is_forget_awaited(7));
        assert_eq!(flights.sender_at_loss(), SenderAtLoss::Clear);

        assert_eq!(flights.forget_returned(99), ForgetReturned::NotForget);
        assert_eq!(flights.forget_returned(7), ForgetReturned::Wake);
        assert!(!flights.is_forget_awaited(7));
        assert_eq!(flights.sender_at_loss(), SenderAtLoss::Recording);

        flights.record_forget_ended();
        assert_eq!(flights.sender_at_loss(), SenderAtLoss::Clear);
        assert_eq!(flights.forget(), None);
    }

    #[test]
    fn forget_abandoned_on_end_is_consumed_when_chain_returns_later() {
        let mut flights: Flights<(), Limited<()>, &'static str> = Flights::new(Limited::new(2));
        assert_eq!(flights.start_forget(11), StartForget::Started);
        assert_eq!(flights.mark_ended("closed"), Ok(()));
        assert!(!flights.is_forget_awaited(11));
        assert_eq!(flights.sender_at_loss(), SenderAtLoss::Clear);

        flights.record_forget_ended();
        assert_eq!(flights.forget(), Some(ForgetFlight::Abandoned(11)));
        assert_eq!(flights.sender_at_loss(), SenderAtLoss::Clear);
        assert_eq!(flights.forget_returned(11), ForgetReturned::Consumed);
        assert_eq!(flights.forget(), None);
        assert_eq!(flights.start_forget(12), StartForget::Ended);
    }

    #[test]
    fn cancel_forget_and_abandon_forget_transitions() {
        let mut flights: Flights<(), Limited<()>, &'static str> = Flights::new(Limited::new(2));
        assert_eq!(flights.start_forget(3), StartForget::Started);
        flights.cancel_forget(4);
        assert_eq!(flights.forget(), Some(ForgetFlight::Awaited(3)));
        flights.cancel_forget(3);
        assert_eq!(flights.forget(), None);

        assert_eq!(flights.start_forget(5), StartForget::Started);
        flights.abandon_forget();
        assert_eq!(flights.forget(), Some(ForgetFlight::Abandoned(5)));
        assert_eq!(flights.forget_returned(5), ForgetReturned::Consumed);
    }

    #[test]
    fn listening_direct_replied_and_ended_flags_track_lifecycle() {
        let mut flights: Flights<u32, Limited<u32>, &'static str> = Flights::new(Limited::new(2));
        assert!(!flights.has_replied());
        assert!(flights.should_install_direct());
        assert!(flights.mark_direct_installed());
        assert!(!flights.mark_direct_installed());
        assert!(flights.is_direct_installed());

        flights.record_replied();
        assert!(flights.has_replied());

        assert_eq!(flights.add_listening(), ListenStart::Added);
        assert_eq!(flights.add_listening(), ListenStart::Added);
        assert_eq!(flights.listening(), 2);
        assert_eq!(flights.cancel_listening(), Ok(()));
        assert_eq!(flights.listening(), 1);
        assert_eq!(flights.listening_returned(), Ok(ListenReturn::Active));
        assert_eq!(flights.listening_returned(), Err(InvariantError));

        assert_eq!(flights.add_listening(), ListenStart::Added);
        assert_eq!(flights.mark_ended("transport"), Ok(()));
        assert_eq!(flights.mark_ended("again"), Err("again"));
        assert_eq!(flights.ended(), Some(&"transport"));
        assert!(!flights.should_install_direct());
        assert_eq!(flights.add_listening(), ListenStart::Ended);
        assert_eq!(flights.listening_returned(), Ok(ListenReturn::Ended));
        assert_eq!(flights.reserve_request(), Ok(ReserveRequest::Ended));
        assert_eq!(flights.start_request(1, 42), Ok(StartRequest::Ended(42)));
    }

    #[test]
    fn hash_table_grows_rehashes_and_backward_shifts_under_churn() {
        let mut flights: Flights<u64, Limited<u64>, &'static str> =
            Flights::new(Limited::new(2048));
        for id in 1..=512u64 {
            assert_eq!(
                flights.start_request(id, id * 10),
                Ok(StartRequest::Started)
            );
        }
        assert_eq!(flights.in_flight_requests(), 512);
        assert!(flights.storage.slots().len() >= 1024);

        for id in (1..=512u64).step_by(2) {
            assert_eq!(flights.take_request(id), Some(id * 10));
            assert_eq!(flights.take_request(id), None);
        }
        assert_eq!(flights.in_flight_requests(), 256);

        for id in (2..=512u64).step_by(2) {
            assert_eq!(flights.start_request(id, 0), Ok(StartRequest::Duplicate(0)));
        }
        for id in 513..=768u64 {
            assert_eq!(
                flights.start_request(id, id * 10),
                Ok(StartRequest::Started)
            );
        }
        assert_eq!(flights.in_flight_requests(), 512);

        for id in (2..=512u64).step_by(2) {
            assert_eq!(flights.take_request(id), Some(id * 10));
        }
        let mut drained = Vec::new();
        while let Some((chain_id, value)) = flights.take_any_request() {
            assert_eq!(value, chain_id * 10);
            drained.push(chain_id);
        }
        drained.sort_unstable();
        assert_eq!(drained, (513..=768u64).collect::<Vec<_>>());
        assert_eq!(flights.in_flight_requests(), 0);
    }
}
