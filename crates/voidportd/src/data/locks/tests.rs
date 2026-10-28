use super::*;
use crate::host::attr::HostAttr;
use crate::host::open::reopen;
use std::fs;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use voidport_memory::Memory;
use voidport_test_host::TempDir;

const READ_ONLY: LockAccess = LockAccess {
    read: true,
    write: false,
};
const READ_WRITE: LockAccess = LockAccess {
    read: true,
    write: true,
};

/// A lock asked for without waiting is placed at once or refused.
#[track_caller]
fn placed(placed: Result<Placed, Errno>, expected: &str) {
    assert!(
        matches!(placed.expect(expected), Placed::Done),
        "{expected}"
    );
}

/// The calls of the set with room from the host for the record.
impl FileLocks {
    fn place_with_room(
        self: &Arc<Self>,
        holder: u64,
        kind: LockKind,
        range: LockRange,
        wait: bool,
        description: &Arc<Description>,
    ) -> Result<Placed, Errno> {
        self.place(holder, kind, range, wait, description, LockRoom::default())
    }

    fn retry_with_room(
        self: &Arc<Self>,
        holder: u64,
        kind: LockKind,
        range: LockRange,
    ) -> Result<Placed, Errno> {
        self.retry(holder, kind, range, LockRoom::default())
    }
}

fn pin(path: &std::path::Path) -> Arc<OwnedFd> {
    Arc::new(
        rustix::fs::openat(
            rustix::fs::CWD,
            path,
            OFlags::PATH,
            rustix::fs::Mode::empty(),
        )
        .expect("the file pins"),
    )
}

fn identity(pinned: &Arc<OwnedFd>) -> NodeIdentity {
    HostAttr::of(pinned.as_fd())
        .expect("stattable")
        .node_identity()
}

/// The lock sets of a session, with the memory their places are promised
/// through.
struct Sets {
    sets: Arc<LockSets>,
    memory: Arc<Memory>,
}

impl Sets {
    fn new() -> Self {
        let memory = Memory::host();
        Self {
            sets: Arc::new(LockSets::new(&memory)),
            memory,
        }
    }

    fn place(&self) -> Promise {
        self.memory
            .optional(|attempt| self.sets.promise(attempt))
            .expect("a place")
    }

    fn join(&self, pinned: &Arc<OwnedFd>) -> Membership {
        self.sets.join(identity(pinned), &mut self.place())
    }
}

fn described(pinned: &OwnedFd, flags: OFlags) -> Arc<Description> {
    Description::open(pinned.as_fd(), flags).expect("reopens")
}

fn file(scratch: &TempDir, name: &str) -> (Arc<FileLocks>, Arc<Description>, OwnedFd) {
    file_in(&Memory::host(), scratch, name)
}

/// [`file`] with the places of its holders in `memory`.
fn file_in(
    memory: &Arc<Memory>,
    scratch: &TempDir,
    name: &str,
) -> (Arc<FileLocks>, Arc<Description>, OwnedFd) {
    let path = scratch.write(name, &[0u8; 64]);
    let pinned = pin(&path);
    let probe = reopen(pinned.as_fd(), OFlags::RDWR).expect("reopens");
    (
        Arc::new(FileLocks::new(memory)),
        described(&pinned, OFlags::RDWR),
        probe,
    )
}

fn range(start: u64, end: u64) -> LockRange {
    LockRange::new(start, end)
}

fn taken(probe: &OwnedFd, span: LockRange) -> bool {
    test(probe.as_fd(), LockKind::Write, span)
        .expect("testable")
        .is_some()
}

#[test]
fn a_holder_locks_through_any_handle_and_never_conflicts_with_itself() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    for _ in 0..2 {
        placed(
            locks.place_with_room(1, LockKind::Write, range(0, 9), false, &description),
            "the holder's own lock",
        );
    }
    assert_eq!(
        locks
            .test(1, LockKind::Write, range(0, 9), &description)
            .expect("testable"),
        None,
        "a holder does not conflict with itself"
    );
    assert_eq!(
        locks
            .place_with_room(2, LockKind::Write, range(5, 6), false, &description)
            .expect_err("another holder does"),
        Errno::AGAIN
    );
    assert!(taken(&probe, range(0, 9)));

    locks.release_holder(1);
    assert!(!taken(&probe, range(0, 9)));
    assert_eq!(locks.state().holders.len(), 0);
}

#[test]
fn a_record_is_kept_only_while_its_holder_has_a_lock_or_a_wait() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    placed(
        locks.place_with_room(1, LockKind::Unlock, range(0, 9), false, &description),
        "nothing to release",
    );
    assert_eq!(
        locks.state().holders.len(),
        0,
        "releasing nothing opens nothing"
    );

    placed(
        locks.place_with_room(1, LockKind::Write, range(0, 9), false, &description),
        "free",
    );
    assert_eq!(
        locks
            .place_with_room(2, LockKind::Write, range(0, 9), false, &description)
            .expect_err("locked by lock holder 1"),
        Errno::AGAIN
    );
    assert_eq!(
        locks.state().holders.len(),
        1,
        "a refused lock holder has no record"
    );

    placed(
        locks.place_with_room(2, LockKind::Write, range(20, 29), false, &description),
        "free",
    );
    assert_eq!(
        locks
            .place_with_room(2, LockKind::Write, range(0, 9), false, &description)
            .expect_err("still locked by lock holder 1"),
        Errno::AGAIN
    );
    assert!(
        taken(&probe, range(20, 29)),
        "lock holder 2's range survives"
    );

    placed(
        locks.place_with_room(1, LockKind::Unlock, range(0, 4), false, &description),
        "releases",
    );
    assert_eq!(locks.state().holders.len(), 2);
    placed(
        locks.place_with_room(1, LockKind::Unlock, range(5, 9), false, &description),
        "releases",
    );
    assert_eq!(locks.state().holders.len(), 1);
    assert!(!taken(&probe, range(0, 9)));
}

#[test]
fn read_locks_move_to_the_description_the_session_opens_again() {
    let scratch = TempDir::new("locks");
    let path = scratch.write("file", &[0u8; 64]);
    let pinned = pin(&path);
    let probe = reopen(pinned.as_fd(), OFlags::RDWR).expect("reopens");
    let locks = Arc::new(FileLocks::new(&Memory::host()));
    let read_only = described(&pinned, OFlags::RDONLY);
    for span in [range(0, 9), range(20, 29)] {
        placed(
            locks.place_with_room(1, LockKind::Read, span, false, &read_only),
            "free",
        );
    }
    assert_eq!(
        locks
            .place_with_room(1, LockKind::Write, range(40, 49), false, &read_only)
            .expect_err("a read-only description has no write lock"),
        Errno::BADF
    );

    let both = described(&pinned, OFlags::RDWR);
    locks.move_to(&both).expect("read locks move");
    assert!(
        test(read_only.fd(), LockKind::Write, range(0, 29))
            .expect("testable")
            .is_some(),
        "the old description is another opener's now, and meets the set's locks"
    );
    placed(
        locks.place_with_room(1, LockKind::Write, range(40, 49), false, &both),
        "the new description accepts it",
    );
    for span in [range(0, 9), range(20, 29), range(40, 49)] {
        assert!(taken(&probe, span), "{span:?} is still the holder's");
    }
    placed(
        locks.place_with_room(1, LockKind::Write, range(0, 9), false, &both),
        "converts",
    );
    assert!(
        test(probe.as_fd(), LockKind::Read, range(0, 9))
            .expect("testable")
            .is_some(),
        "now exclusive"
    );
}

fn waiting(locks: &Arc<FileLocks>, description: &Arc<Description>, holder: u64, span: LockRange) {
    assert!(
        matches!(
            locks.place_with_room(holder, LockKind::Write, span, true, description),
            Ok(Placed::Waiting)
        ),
        "the range is locked, so the request waits"
    );
}

#[test]
fn a_waiting_request_keeps_its_record_until_it_ends() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    placed(
        locks.place_with_room(1, LockKind::Write, range(0, 9), false, &description),
        "free",
    );
    waiting(&locks, &description, 2, range(0, 9));
    let retry = |holder| locks.retry_with_room(holder, LockKind::Write, range(0, 9));
    assert!(matches!(retry(2), Ok(Placed::Waiting)), "still held");
    locks.release_holder(1);
    placed(retry(2), "placed");

    // A close of another descriptor of the lock holder releases what it has
    // locked and leaves its pending wait waiting, as it does locally.
    placed(
        locks.place_with_room(3, LockKind::Read, range(20, 29), false, &description),
        "free",
    );
    waiting(&locks, &description, 3, range(0, 9));
    locks.release_holder(3);
    assert!(!taken(&probe, range(20, 29)), "lock holder 3's lock went");
    assert!(matches!(retry(3), Ok(Placed::Waiting)), "waits on");

    waiting(&locks, &description, 4, range(0, 9));
    assert_eq!(locks.state().holders.len(), 3);
    locks.abandon(4);
    assert_eq!(locks.state().holders.len(), 2);

    locks.release_holder(2);
    placed(retry(3), "placed");
}

fn refusing() -> (Arc<Memory>, Arc<AtomicBool>) {
    let refusing = Arc::new(AtomicBool::new(true));
    let memory = Memory::refusing({
        let refusing = Arc::clone(&refusing);
        move |_| refusing.load(Ordering::SeqCst)
    });
    (memory, refusing)
}

#[tokio::test]
async fn a_refused_place_for_a_holder_changes_nothing_and_parks_until_a_wake() {
    let scratch = TempDir::new("locks");
    let (memory, refusing) = refusing();
    let (locks, description, probe) = file_in(&memory, &scratch, "file");
    let place = |room| locks.place(1, LockKind::Write, range(0, 9), false, &description, room);
    let Ok(Placed::NeedsRoom(wanted)) = place(LockRoom::default()) else {
        panic!("the host refuses a place for the holder");
    };
    assert!(!taken(&probe, range(0, 9)), "nothing was locked");
    assert_eq!(locks.state().holders.len(), 0);

    let mut obtained = std::pin::pin!(wanted.obtain());
    assert!(crate::data::pending(&mut obtained).await, "the room parks");
    assert_eq!(memory.parked(), 1);
    refusing.store(false, Ordering::SeqCst);
    memory.wake();
    let room = obtained.await.expect("the set is still there");
    refusing.store(true, Ordering::SeqCst);
    placed(place(room), "placed with the room it waited for");
    assert!(taken(&probe, range(0, 9)));
}

#[tokio::test]
async fn a_conflict_whose_waiting_holder_is_refused_a_place_parks_and_then_waits() {
    let scratch = TempDir::new("locks");
    let (memory, refusing) = refusing();
    let (locks, description, _probe) = file_in(&memory, &scratch, "file");
    refusing.store(false, Ordering::SeqCst);
    placed(
        locks.place_with_room(1, LockKind::Write, range(0, 9), false, &description),
        "free",
    );
    let places: Vec<Promise> =
        std::iter::from_fn(|| locks.state().spare.places().take(1)).collect();
    refusing.store(true, Ordering::SeqCst);
    let wait = |room| locks.place(2, LockKind::Write, range(0, 9), true, &description, room);
    let Ok(Placed::NeedsRoom(wanted)) = wait(LockRoom::default()) else {
        panic!("the host refuses a place for the waiting holder");
    };
    assert_eq!(locks.waiting_requests(), 0, "nothing waits yet");

    let mut obtained = std::pin::pin!(wanted.obtain());
    assert!(crate::data::pending(&mut obtained).await, "the room parks");
    drop(places);
    refusing.store(false, Ordering::SeqCst);
    memory.wake();
    let room = obtained.await.expect("the set is still there");
    refusing.store(true, Ordering::SeqCst);
    assert!(matches!(wait(room), Ok(Placed::Waiting)));
    assert_eq!(locks.waiting_requests(), 1);
}

#[tokio::test]
async fn a_wait_for_room_ends_when_the_set_is_gone() {
    let scratch = TempDir::new("locks");
    let (memory, _refusing) = refusing();
    let (locks, description, probe) = file_in(&memory, &scratch, "file");
    let Ok(Placed::NeedsRoom(wanted)) =
        locks.place_with_room(1, LockKind::Write, range(0, 9), false, &description)
    else {
        panic!("the host refuses a place for the holder");
    };
    let mut obtained = std::pin::pin!(wanted.obtain());
    assert!(crate::data::pending(&mut obtained).await, "the room parks");
    drop(locks);
    memory.wake();
    assert!(obtained.await.is_none(), "the set is gone");
    assert!(!taken(&probe, range(0, 9)));
}

#[test]
fn a_failed_request_leaves_the_wait_of_its_holder_alone() {
    let scratch = TempDir::new("locks");
    let (locks, description, _probe) = file(&scratch, "file");
    placed(
        locks.place_with_room(1, LockKind::Write, range(0, 9), false, &description),
        "free",
    );
    waiting(&locks, &description, 2, range(0, 9));
    assert_eq!(
        locks
            .place_with_room(2, LockKind::Write, range(0, 9), false, &description)
            .expect_err("still held"),
        Errno::AGAIN
    );
    locks.release_holder(1);
    placed(
        locks.retry_with_room(2, LockKind::Write, range(0, 9)),
        "placed",
    );
}

#[test]
fn a_lock_to_the_end_of_the_file_ends_at_the_kernels_last_offset() {
    let scratch = TempDir::new("locks");
    let (locks, description, _probe) = file(&scratch, "file");
    let last = u64::try_from(i64::MAX).expect("positive");
    placed(
        locks.place_with_room(
            1,
            LockKind::Read,
            LockRange::whole_file(),
            false,
            &description,
        ),
        "free",
    );
    placed(
        locks.place_with_room(1, LockKind::Unlock, range(0, last - 1), false, &description),
        "releases",
    );
    placed(
        locks.place_with_room(1, LockKind::Unlock, range(last, last), false, &description),
        "releases",
    );
    assert_eq!(
        locks.state().holders.len(),
        0,
        "nothing is left past the last offset"
    );
}

#[test]
fn ranges_are_kept_as_the_kernel_holds_them() {
    let scratch = TempDir::new("locks");
    let (locks, description, _probe) = file(&scratch, "file");
    let last = u64::try_from(i64::MAX).expect("positive");
    // The kernel holds a lock past its offset range at the last offset.
    placed(
        locks.place_with_room(
            1,
            LockKind::Read,
            range(last + 1, last + 1),
            false,
            &description,
        ),
        "free",
    );
    placed(
        locks.place_with_room(1, LockKind::Unlock, range(last, last), false, &description),
        "releases",
    );
    assert_eq!(
        locks.state().holders.len(),
        0,
        "the lock holder has no lock any more"
    );
}

#[test]
fn the_last_handle_closing_releases_every_lock_a_wait_still_has() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    let other = Arc::new(FileLocks::new(&Memory::host()));
    let theirs = Description::of(
        reopen(probe.as_fd(), OFlags::RDWR).expect("reopens"),
        OFlags::RDWR,
    );
    placed(
        other.place_with_room(9, LockKind::Write, range(20, 29), false, &theirs),
        "free",
    );
    placed(
        locks.place_with_room(1, LockKind::Write, range(0, 9), false, &description),
        "free",
    );
    waiting(&locks, &description, 1, range(20, 29));

    locks.release_all();
    assert!(
        !taken(&probe, range(0, 9)),
        "the holder's placed lock went with the file's last handle"
    );
    assert_eq!(
        locks
            .retry_with_room(1, LockKind::Write, range(20, 29))
            .expect_err("the set is released"),
        Errno::BADF
    );
}

#[test]
fn the_union_of_the_lock_holders_locks_remains_on_the_description() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    placed(
        locks.place_with_room(1, LockKind::Read, range(0, 9), false, &description),
        "free",
    );
    placed(
        locks.place_with_room(2, LockKind::Read, range(5, 14), false, &description),
        "read locks of two lock holders share a range",
    );
    assert_eq!(
        locks
            .test(3, LockKind::Write, range(7, 7), &description)
            .expect("testable")
            .map(|conflict| conflict.range),
        Some(range(0, 9)),
        "another lock holder of the session meets the first lock in the way"
    );

    locks.release_holder(1);
    assert!(!taken(&probe, range(0, 4)));
    assert!(taken(&probe, range(5, 14)));
    placed(
        locks.place_with_room(2, LockKind::Unlock, range(5, 9), false, &description),
        "releases",
    );
    assert!(!taken(&probe, range(0, 9)) && taken(&probe, range(10, 14)));
}

#[test]
fn the_set_drops_the_description_once_it_has_no_lock() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    placed(
        locks.place_with_room(1, LockKind::Read, range(0, 9), false, &description),
        "free",
    );
    assert_eq!(
        Arc::strong_count(&description),
        2,
        "the set references the description its lock is on"
    );
    locks.release_holder(1);
    assert_eq!(
        Arc::strong_count(&description),
        1,
        "and drops it once it has no lock"
    );
    assert!(!taken(&probe, range(0, 9)));
}

#[test]
fn write_locks_remain_on_the_description_they_are_on() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    placed(
        locks.place_with_room(1, LockKind::Write, range(0, 9), false, &description),
        "free",
    );
    let again = Description::of(
        reopen(probe.as_fd(), OFlags::RDWR).expect("reopens"),
        OFlags::RDWR,
    );
    locks.move_to(&again).expect("nothing moves");
    placed(
        locks.place_with_room(2, LockKind::Write, range(20, 29), false, &again),
        "free",
    );
    for span in [range(0, 9), range(20, 29)] {
        assert!(
            test(again.fd(), LockKind::Write, span)
                .expect("testable")
                .is_some(),
            "{span:?} is on the description the set's locks are on"
        );
        assert!(taken(&probe, span));
    }
}

fn apply(held: &mut Held, kind: LockKind, range: LockRange) {
    let room = Memory::host()
        .optional(|attempt| attempt.reserved(ranges_after_change(held.ranges.len())))
        .expect("room for the ranges");
    held.ranges = held.applied(kind, range, room);
}

#[test]
fn adjacent_ranges_of_one_kind_are_one_range() {
    let mut held = Held::default();
    apply(&mut held, LockKind::Read, range(0, 99));
    for byte in 0..50 {
        apply(&mut held, LockKind::Read, range(byte, byte));
    }
    assert_eq!(*held.ranges, vec![(LockKind::Read, range(0, 99))]);
    apply(&mut held, LockKind::Read, range(100, 109));
    assert_eq!(*held.ranges, vec![(LockKind::Read, range(0, 109))]);
}

#[test]
fn held_ranges_follow_the_kernels_record_of_them() {
    let mut held = Held::default();
    apply(&mut held, LockKind::Read, range(0, 99));
    apply(&mut held, LockKind::Write, range(10, 19));
    apply(&mut held, LockKind::Unlock, range(50, 59));
    assert_eq!(
        *held.ranges,
        vec![
            (LockKind::Read, range(0, 9)),
            (LockKind::Write, range(10, 19)),
            (LockKind::Read, range(20, 49)),
            (LockKind::Read, range(60, 99)),
        ]
    );
    apply(&mut held, LockKind::Write, LockRange::whole_file());
    assert_eq!(
        *held.ranges,
        vec![(LockKind::Write, LockRange::whole_file())]
    );
    apply(&mut held, LockKind::Unlock, range(0, 0));
    assert_eq!(*held.ranges, vec![(LockKind::Write, range(1, u64::MAX))]);
    apply(&mut held, LockKind::Unlock, LockRange::whole_file());
    assert!(held.is_empty());
}

#[test]
fn the_uncovered_parts_of_a_range_skip_every_taken_span() {
    let taken = [range(10, 12), range(0, 5), range(11, 30), range(40, 49)];
    let free: Vec<_> = uncovered(range(4, 45), || taken.iter().copied()).collect();
    assert_eq!(free, vec![range(6, 9), range(31, 39)]);
    let to_the_end = [range(40, u64::MAX)];
    assert_eq!(
        uncovered(range(45, u64::MAX), || to_the_end.iter().copied()).count(),
        0,
        "a span to the last byte covers the rest"
    );
}

#[test]
fn a_handle_permits_the_lock_kinds_its_access_covers() {
    let reader = LockAccess::of(OFlags::RDONLY);
    let writer = LockAccess::of(OFlags::WRONLY);
    let both = LockAccess::of(OFlags::RDWR);
    assert_eq!((reader, both), (READ_ONLY, READ_WRITE));
    assert!(reader.permits(LockKind::Read) && !reader.permits(LockKind::Write));
    assert!(!writer.permits(LockKind::Read) && writer.permits(LockKind::Write));
    assert!(both.permits(LockKind::Read) && both.permits(LockKind::Write));
    for access in [reader, writer, both] {
        assert!(
            access.permits(LockKind::Unlock),
            "releasing needs no access"
        );
    }
    assert_eq!(
        LockAccess::of(OFlags::RDONLY | OFlags::TRUNC),
        READ_ONLY,
        "truncating does not make a descriptor writable"
    );
    let neither = LockAccess::of(OFlags::WRONLY | OFlags::RDWR);
    assert!(
        !neither.permits(LockKind::Read) && !neither.permits(LockKind::Write),
        "the access mode with both bits set opens for neither"
    );
}

#[test]
fn every_handle_on_a_file_shares_its_lock_set() {
    let scratch = TempDir::new("locks");
    let path = scratch.write("file", &[0u8; 64]);
    let sets = Sets::new();
    let (one, two) = (pin(&path), pin(&path));
    let first = sets.join(&one);
    let second = sets.join(&two);
    assert!(
        Arc::ptr_eq(first.locks(), second.locks()),
        "one set per file"
    );

    let other = pin(&scratch.write("other", &[0u8; 64]));
    assert!(!Arc::ptr_eq(first.locks(), sets.join(&other).locks()));
}

#[test]
fn the_last_handle_to_leave_releases_the_set_before_another_starts() {
    let scratch = TempDir::new("locks");
    let path = scratch.write("file", &[0u8; 64]);
    let pinned = pin(&path);
    let probe = reopen(pinned.as_fd(), OFlags::RDWR).expect("reopens");
    let description = described(&pinned, OFlags::RDWR);
    let sets = Sets::new();
    let first = sets.join(&pinned);
    let second = sets.join(&pinned);
    placed(
        first
            .locks()
            .place_with_room(1, LockKind::Write, range(0, 9), false, &description),
        "free",
    );
    let old = Arc::clone(first.locks());

    drop(first);
    assert!(taken(&probe, range(0, 9)), "a handle is still open");
    drop(second);
    assert!(
        !taken(&probe, range(0, 9)),
        "the last handle released the set's locks"
    );

    let again = sets.join(&pinned);
    assert!(
        !Arc::ptr_eq(&old, again.locks()),
        "a new set, not the old one"
    );
    placed(
        again
            .locks()
            .place_with_room(1, LockKind::Write, range(0, 9), false, &description),
        "the holder meets nothing of the old set",
    );
}

#[test]
fn a_waiting_request_is_counted_until_it_ends() {
    let scratch = TempDir::new("locks");
    let sets = Sets::new();
    let locked = |name| {
        let pinned = pin(&scratch.write(name, &[0u8; 64]));
        let joined = sets.join(&pinned);
        let description = described(&pinned, OFlags::RDWR);
        placed(
            joined
                .locks()
                .place_with_room(1, LockKind::Write, range(0, 9), false, &description),
            "free",
        );
        (joined, description)
    };
    let (one, one_description) = locked("one");
    let (two, two_description) = locked("two");
    waiting(one.locks(), &one_description, 2, range(0, 9));
    waiting(one.locks(), &one_description, 3, range(0, 9));
    waiting(two.locks(), &two_description, 2, range(0, 9));
    assert_eq!(sets.sets.waiting_requests(), 3);

    one.locks().release_holder(1);
    placed(
        one.locks().retry_with_room(2, LockKind::Write, range(0, 9)),
        "placed",
    );
    two.locks().abandon(2);
    assert_eq!(
        sets.sets.waiting_requests(),
        1,
        "only lock holder 3 still waits"
    );
}

#[test]
fn two_names_of_one_file_share_its_lock_set() {
    let scratch = TempDir::new("locks");
    let path = scratch.write("file", &[0u8; 64]);
    let link = path.with_file_name("link");
    fs::hard_link(&path, &link).expect("linkable");
    let sets = Sets::new();
    let (one, two) = (pin(&path), pin(&link));
    assert!(Arc::ptr_eq(
        sets.join(&one).locks(),
        sets.join(&two).locks()
    ));
}

#[test]
fn a_file_joined_again_spends_no_place() {
    let scratch = TempDir::new("locks");
    let pinned = pin(&scratch.write("file", &[0u8; 64]));
    let sets = Sets::new();
    let mut place = sets.place();
    let first = sets.sets.join(identity(&pinned), &mut place);
    assert!(place.is_spent());
    let second = sets.sets.join(identity(&pinned), &mut place);
    assert!(Arc::ptr_eq(first.locks(), second.locks()));
}
