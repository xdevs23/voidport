use std::sync::Arc;

use voidport_memory::{Attempt, Memory, Refused, Reserved, Room as _, Spare};
use voidport_session::table::AllocationRefused;

/// Cells that grow into room reserved through the memory the mount uses. The
/// reservation runs under the storage lock without waiting; the caller parks
/// with that lock released ([`retry_with_room`]).
#[derive(Debug)]
pub(super) struct Grown<T> {
    cells: Reserved<T>,
    spare: Spare,
}

impl<T: 'static> Grown<T> {
    pub(super) fn new(cells: Reserved<T>, memory: &Arc<Memory>) -> Self {
        let mut spare = Spare::new(memory);
        spare.credit(cells.spare());
        Self { cells, spare }
    }

    pub(super) fn cells(&self) -> &[T] {
        &self.cells
    }

    pub(super) fn cells_mut(&mut self) -> &mut [T] {
        &mut self.cells
    }

    /// Reserves and spends the growth through `attempt`. The cells are left as
    /// they were when the host fails the reservation.
    pub(super) fn grow(
        &mut self,
        attempt: &Attempt<'_>,
        len: usize,
        vacant: impl FnMut() -> T,
    ) -> Result<(), AllocationRefused> {
        let Some(count) = len.checked_sub(self.cells.len()).filter(|&count| count > 0) else {
            return Ok(());
        };
        let Self { cells, spare } = self;
        let mut promise = spare
            .promise(attempt, count, |attempt, places| {
                attempt.reserve(&mut **cells, places)?;
                Ok(cells.spare())
            })
            .map_err(|Refused| AllocationRefused)?;
        assert!(spare.spend_many(&mut promise, count).is_ok());
        // Within the room the promise covers, so this cannot allocate again.
        cells.resize_with(len, vacant);
        Ok(())
    }
}

/// Runs `attempt`, which locks the cells, through one memory attempt. A failed
/// reservation parks with the cell lock released and runs again after a wake.
pub(super) async fn retry_with_room<R>(
    memory: &Arc<Memory>,
    mut attempt: impl FnMut(&Attempt<'_>) -> Result<R, AllocationRefused>,
) -> R {
    memory
        .obtain(|current| attempt(current).map_err(|AllocationRefused| Refused))
        .await
}

#[cfg(test)]
mod tests {
    use voidport_memory::Memory;

    use super::*;

    fn room(memory: &Arc<Memory>, len: usize) -> Reserved<u8> {
        memory
            .optional(|attempt| attempt.reserved(len))
            .expect("room")
    }

    #[test]
    fn a_growth_beyond_spare_room_uses_the_next_reservation() {
        let memory = Memory::host();
        let mut grown = Grown::new(room(&memory, 2), &memory);
        memory
            .optional(|attempt| {
                assert_eq!(grown.grow(attempt, 2, || 0), Ok(()));
                grown.cells_mut()[1] = 7;
                assert_eq!(grown.grow(attempt, 4, || 0), Ok(()));
                assert_eq!(grown.cells(), [0, 7, 0, 0]);
                assert_eq!(
                    grown.grow(attempt, 3, || 1),
                    Ok(()),
                    "a shorter length changes nothing"
                );
                assert_eq!(grown.cells(), [0, 7, 0, 0]);
                Ok(())
            })
            .expect("room for the growth");
    }

    #[test]
    fn a_failed_growth_leaves_the_cells_unchanged_after_one_reservation() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let refusing = Arc::new(AtomicBool::new(false));
        let reservations = Arc::new(AtomicUsize::new(0));
        let memory = Memory::refusing({
            let refusing = Arc::clone(&refusing);
            let reservations = Arc::clone(&reservations);
            move |ask| {
                if !ask.is::<u8>() || !refusing.load(Ordering::SeqCst) {
                    return false;
                }
                let _previous = reservations.fetch_add(1, Ordering::SeqCst);
                true
            }
        });
        let mut grown = Grown::new(room(&memory, 1), &memory);
        let initialized = memory.optional(|attempt| {
            grown
                .grow(attempt, 1, || 0)
                .map_err(|AllocationRefused| Refused)
        });
        assert_eq!(initialized, Some(()));
        grown.cells_mut()[0] = 7;
        refusing.store(true, Ordering::SeqCst);

        let grown_result = memory.optional(|attempt| {
            grown
                .grow(attempt, 2, || 0)
                .map_err(|AllocationRefused| Refused)
        });
        assert_eq!(grown_result, None);
        assert_eq!(grown.cells(), [7]);
        assert_eq!(reservations.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_growth_runs_again_through_the_current_attempt() {
        let memory = Memory::host();
        let cells = std::sync::Mutex::new(Grown::new(room(&memory, 1), &memory));
        let grown = retry_with_room(&memory, |attempt| {
            let mut cells = cells.lock().expect("not poisoned");
            cells.grow(attempt, 2, || 0)?;
            Ok(cells.cells().to_vec())
        })
        .await;
        assert_eq!(grown, [0, 0]);
    }
}
