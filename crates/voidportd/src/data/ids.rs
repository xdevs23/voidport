// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::data::node::ROOT_NODE_ID;

const FIRST_ID: u64 = ROOT_NODE_ID + 1;

static NEXT_ID: AtomicU64 = AtomicU64::new(FIRST_ID);

#[derive(Debug, thiserror::Error)]
pub enum ClockError {
    #[error(
        "cannot start voidportd because the system clock is earlier than 1970-01-01 UTC; correct the system clock and start voidportd again"
    )]
    BeforeUnixEpoch { before_epoch: Duration },
    #[error(
        "cannot start voidportd because the system clock exceeds the 64-bit nanosecond range since 1970-01-01 UTC; correct the system clock and start voidportd again"
    )]
    BeyondU64Nanoseconds { nanos_since_epoch: u128 },
}

#[derive(Clone, Copy, Debug)]
pub struct IdSpace {
    next: &'static AtomicU64,
}

impl IdSpace {
    pub fn seeded() -> Result<Self, ClockError> {
        Self::seeded_at(&NEXT_ID, SystemTime::now())
    }

    fn seeded_at(next: &'static AtomicU64, now: SystemTime) -> Result<Self, ClockError> {
        let elapsed =
            now.duration_since(UNIX_EPOCH)
                .map_err(|err| ClockError::BeforeUnixEpoch {
                    before_epoch: err.duration(),
                })?;
        let nanos_since_epoch = elapsed.as_nanos();
        let nanos = u64::try_from(nanos_since_epoch)
            .map_err(|_| ClockError::BeyondU64Nanoseconds { nanos_since_epoch })?;
        let previous = next.fetch_max(nanos, Ordering::Relaxed);
        tracing::trace!(previous, seed = nanos, "seeded id counter");
        Ok(Self { next })
    }

    #[must_use]
    pub fn take(self) -> u64 {
        self.next
            .update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.max(FIRST_ID).checked_add(1).unwrap_or(FIRST_ID)
            })
            .max(FIRST_ID)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::thread;

    use super::*;

    fn fresh_counter() -> &'static AtomicU64 {
        Box::leak(Box::new(AtomicU64::new(FIRST_ID)))
    }

    fn clock_at(nanos: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_nanos(nanos)
    }

    #[test]
    fn ids_rise_monotonically() -> Result<(), ClockError> {
        let space = IdSpace::seeded_at(fresh_counter(), clock_at(1_700_000_000_000_000_000))?;
        let ids: Vec<u64> = (0..1000).map(|_| space.take()).collect();
        assert!(ids.is_sorted_by(|earlier, later| earlier < later));
        Ok(())
    }

    #[test]
    fn ids_never_collide_with_zero_or_root_node_id() -> Result<(), ClockError> {
        for nanos in [0, 1] {
            let first = IdSpace::seeded_at(fresh_counter(), clock_at(nanos))?.take();
            assert!(first > ROOT_NODE_ID);
        }
        Ok(())
    }

    #[test]
    fn concurrent_spaces_in_one_process_share_no_ids() -> Result<(), Box<dyn std::error::Error>> {
        let counter = fresh_counter();
        let first = IdSpace::seeded_at(counter, clock_at(1_700_000_000_000_000_000))?;
        let second = IdSpace::seeded_at(counter, clock_at(1_700_000_000_000_000_000))?;

        let t1 = thread::spawn(move || (0..1000).map(|_| first.take()).collect::<Vec<_>>());
        let t2 = thread::spawn(move || (0..1000).map(|_| second.take()).collect::<Vec<_>>());

        let mut all = t1
            .join()
            .map_err(|_| "first id allocation thread panicked")?;
        all.extend(
            t2.join()
                .map_err(|_| "second id allocation thread panicked")?,
        );
        let distinct: HashSet<u64> = all.iter().copied().collect();
        assert_eq!(distinct.len(), all.len());
        Ok(())
    }

    #[test]
    fn second_server_with_earlier_clock_starts_above_first() -> Result<(), ClockError> {
        let counter = fresh_counter();
        let first = IdSpace::seeded_at(counter, clock_at(1_700_000_000_000_000_000))?;
        let mut highest = 0;
        for _ in 0..64 {
            highest = first.take();
        }
        let second = IdSpace::seeded_at(counter, clock_at(1_699_999_999_999_999_000))?;
        assert!(second.take() > highest);
        Ok(())
    }

    #[test]
    fn restart_reissues_no_ids_while_rate_is_at_most_one_per_nanosecond() -> Result<(), ClockError>
    {
        let start = 1_700_000_000_000_000_000;
        let uptime = 1000;
        let last_of = |taken: u64| -> Result<u64, ClockError> {
            let earlier = IdSpace::seeded_at(fresh_counter(), clock_at(start))?;
            let mut last = 0;
            for _ in 0..taken {
                last = earlier.take();
            }
            Ok(last)
        };
        let next_start = IdSpace::seeded_at(fresh_counter(), clock_at(start + uptime))?.take();
        assert!(last_of(uptime)? < next_start);
        assert_eq!(last_of(uptime + 1)?, next_start);
        Ok(())
    }

    #[test]
    fn clock_before_unix_epoch_returns_typed_error() {
        let before = UNIX_EPOCH - Duration::from_nanos(1);
        let result = IdSpace::seeded_at(fresh_counter(), before);
        assert!(matches!(
            result,
            Err(ClockError::BeforeUnixEpoch { before_epoch })
                if before_epoch == Duration::from_nanos(1)
        ));
        if let Err(err) = result {
            let rendered = crate::error::render(&err);
            assert!(rendered.contains("1970-01-01 UTC"));
            assert!(std::error::Error::source(&err).is_none());
        }
    }

    #[test]
    fn ids_wrap_past_u64_max_without_issuing_zero_or_root_node_id() -> Result<(), ClockError> {
        let space = IdSpace::seeded_at(fresh_counter(), clock_at(u64::MAX))?;
        let taken = [space.take(), space.take(), space.take()];
        assert_eq!(taken, [u64::MAX, FIRST_ID, FIRST_ID + 1]);
        assert!(taken.iter().all(|&id| id != 0 && id != ROOT_NODE_ID));
        Ok(())
    }

    #[test]
    fn clock_past_u64_nanoseconds_returns_typed_error() -> Result<(), ClockError> {
        let at_max = IdSpace::seeded_at(fresh_counter(), clock_at(u64::MAX))?;
        assert_eq!(at_max.take(), u64::MAX);

        let beyond = clock_at(u64::MAX) + Duration::from_nanos(1);
        let result = IdSpace::seeded_at(fresh_counter(), beyond);
        assert!(matches!(
            result,
            Err(ClockError::BeyondU64Nanoseconds { nanos_since_epoch })
                if nanos_since_epoch == u128::from(u64::MAX) + 1
        ));
        if let Err(err) = result {
            let rendered = crate::error::render(&err);
            assert!(rendered.contains("64-bit nanosecond range"));
            assert!(rendered.contains("1970-01-01 UTC"));
            assert!(std::error::Error::source(&err).is_none());
        }
        Ok(())
    }
}
