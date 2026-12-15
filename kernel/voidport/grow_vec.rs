// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use voidport_session::flights::{FlightSlot, FlightSlots, GrowFlightSlots};
use voidport_session::pool::{Cell, Cells, GrowCells};
use voidport_session::table::{AllocationRefused, GrowSlots, Slot, Slots};

pub(crate) struct GrowVec<T>(KVVec<T>);

impl<T> GrowVec<T> {
    pub(crate) fn new() -> Self {
        Self(KVVec::new())
    }

    pub(crate) fn with_initial(len: usize) -> Result<Self>
    where
        T: Default,
    {
        let mut storage = Self::new();
        storage.grow_default(len).map_err(|_| ENOMEM)?;
        Ok(storage)
    }

    fn grow_default(&mut self, len: usize) -> core::result::Result<(), AllocationRefused>
    where
        T: Default,
    {
        if len <= self.0.len() {
            return Ok(());
        }
        let old = self.0.len();
        self.0
            .reserve(len - old, GFP_KERNEL)
            .map_err(|_| AllocationRefused)?;
        for _ in old..len {
            if self.0.push(T::default(), GFP_KERNEL).is_err() {
                self.0.truncate(old);
                return Err(AllocationRefused);
            }
        }
        Ok(())
    }
}

impl<T> Slots<T> for GrowVec<Slot<T>> {
    fn slots(&self) -> &[Slot<T>] {
        &self.0
    }

    fn slots_mut(&mut self) -> &mut [Slot<T>] {
        &mut self.0
    }
}

impl<T> GrowSlots<T> for GrowVec<Slot<T>> {
    fn grow(&mut self, len: usize) -> core::result::Result<(), AllocationRefused> {
        self.grow_default(len)
    }
}

impl<T> Cells<T> for GrowVec<Cell<T>> {
    fn cells(&self) -> &[Cell<T>] {
        &self.0
    }

    fn cells_mut(&mut self) -> &mut [Cell<T>] {
        &mut self.0
    }
}

impl<T> GrowCells<T> for GrowVec<Cell<T>> {
    fn grow(&mut self, len: usize) -> core::result::Result<(), AllocationRefused> {
        self.grow_default(len)
    }
}

impl<T> FlightSlots<T> for GrowVec<FlightSlot<T>> {
    fn slots(&self) -> &[FlightSlot<T>] {
        &self.0
    }

    fn slots_mut(&mut self) -> &mut [FlightSlot<T>] {
        &mut self.0
    }
}

impl<T> GrowFlightSlots<T> for GrowVec<FlightSlot<T>> {
    fn grow(&mut self, len: usize) -> core::result::Result<(), AllocationRefused> {
        self.grow_default(len)
    }
}
