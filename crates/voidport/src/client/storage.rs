use std::sync::Arc;

use voidport_memory::{Memory, Reserved};
use voidport_session::table::AllocationRefused;

/// Grows only into room reserved through the memory of the mount and handed
/// in, so that the lock the storage is kept under is never held while a
/// reservation parks.
#[derive(Debug)]
pub(super) struct Grown<T> {
    cells: Reserved<T>,
}

impl<T> Grown<T> {
    /// The room of the storage is the capacity of `cells`.
    pub(super) fn new(cells: Reserved<T>) -> Self {
        Self { cells }
    }

    pub(super) fn cells(&self) -> &[T] {
        &self.cells
    }

    pub(super) fn cells_mut(&mut self) -> &mut [T] {
        &mut self.cells
    }

    /// The cells are left as they were when the room is too small.
    pub(super) fn grow(
        &mut self,
        len: usize,
        vacant: impl FnMut() -> T,
    ) -> Result<(), AllocationRefused> {
        if len > self.cells.capacity() {
            return Err(AllocationRefused);
        }
        if len > self.cells.len() {
            self.cells.resize_with(len, vacant);
        }
        Ok(())
    }

    /// Moves the cells into `room` when it has more room for them.
    pub(super) fn give_room(&mut self, mut room: Reserved<T>) {
        if room.capacity() > self.cells.capacity() {
            room.append(&mut self.cells);
            self.cells = room;
        }
    }
}

/// Runs `attempt`, which locks the storage, with the room the last run
/// wanted. A run that wants room for a growth returns its length, and the
/// room is reserved with the lock let go, parking while the host refuses it.
pub(super) async fn retry_with_room<T: 'static, R>(
    memory: &Arc<Memory>,
    mut attempt: impl FnMut(Option<Reserved<T>>) -> Result<R, usize>,
) -> R {
    let mut room = None;
    loop {
        match attempt(room.take()) {
            Ok(done) => return done,
            Err(wanted) => room = Some(memory.reserved(wanted).await),
        }
    }
}

#[cfg(test)]
mod tests {
    use voidport_memory::Memory;

    use super::*;

    fn room(len: usize) -> Reserved<u8> {
        Memory::host()
            .optional(|attempt| attempt.reserved(len))
            .expect("room")
    }

    #[test]
    fn a_growth_past_its_room_is_refused_and_uses_room_when_given() {
        let mut grown = Grown::new(room(2));
        assert_eq!(grown.grow(2, || 0), Ok(()));
        grown.cells_mut()[1] = 7;
        assert_eq!(grown.grow(4, || 0), Err(AllocationRefused));
        assert_eq!(grown.cells(), [0, 7], "unchanged");

        grown.give_room(room(4));
        assert_eq!(grown.grow(4, || 0), Ok(()));
        assert_eq!(grown.cells(), [0, 7, 0, 0]);
        assert_eq!(
            grown.grow(3, || 1),
            Ok(()),
            "a shorter length changes nothing"
        );
        assert_eq!(grown.cells(), [0, 7, 0, 0]);
    }

    #[test]
    fn room_smaller_than_the_cells_have_is_not_used() {
        let mut grown = Grown::new(room(4));
        grown.give_room(room(2));
        assert_eq!(grown.grow(4, || 0), Ok(()));
        assert_eq!(grown.cells().len(), 4);
    }
}
