use super::*;
use crate::host::attr::HostAttr;
use crate::host::open::reopen;
use crate::tests::ALLOC;
use std::alloc::Layout;
use std::fs;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::LazyLock;
use voidport_memory::Memory;
use voidport_test_alloc::{Allocations, Refusal};
use voidport_test_host::TempDir;

const READ_ONLY: LockAccess = LockAccess {
    read: true,
    write: false,
};
const READ_WRITE: LockAccess = LockAccess {
    read: true,
    write: true,
};

/// The [`HandleRelease`] of a handle that the guest never releases.
static UNRELEASED: LazyLock<HandleRelease> = LazyLock::new(HandleRelease::default);

/// A request for `holder` through a handle that the guest never releases.
pub(super) fn unreleased(holder: u64) -> LockRequester<'static> {
    UNRELEASED.lock_requester(holder)
}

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
        self.place(
            unreleased(holder),
            kind,
            range,
            wait,
            description,
            LockRoom::default(),
        )
    }

    fn retry_with_room(
        self: &Arc<Self>,
        holder: u64,
        kind: LockKind,
        range: LockRange,
    ) -> Result<Placed, Errno> {
        self.retry(
            unreleased(holder),
            kind,
            range,
            true,
            LockRoom::default(),
            None,
        )
    }
}

/// The steps of [`FileLocks::wait_on_host`] around the host call, for a test
/// that leaves a read request among the sleepers.
impl FileLocks {
    pub(crate) fn enter_sleeping_read(
        &self,
        range: LockRange,
        interrupt: &Arc<Interrupt>,
        place: &mut Promise,
    ) {
        let read = (LockKind::Read, range.as_held().expect("a valid range"));
        self.state()
            .sleepers
            .enter(read, interrupt, place)
            .expect("the place is unspent");
    }

    pub(crate) fn leave_sleepers(&self, interrupt: &Arc<Interrupt>) {
        self.state().sleepers.leave(interrupt);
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
        self.sets
            .join(identity(pinned), &mut self.place())
            .expect("the place of the set")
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
    probe_taken(probe, span).expect("testable")
}

/// [`taken`] without a panic, for a test that holds a refusal: a panic
/// allocates its message.
fn probe_taken(probe: &OwnedFd, span: LockRange) -> Result<bool, Errno> {
    test(probe.as_fd(), LockKind::Write, span).map(|holder| holder.is_some())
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
    assert_eq!(locks.state().holders.map.len(), 0);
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
        locks.state().holders.map.len(),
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
        locks.state().holders.map.len(),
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
    assert_eq!(locks.state().holders.map.len(), 2);
    placed(
        locks.place_with_room(1, LockKind::Unlock, range(5, 9), false, &description),
        "releases",
    );
    assert_eq!(locks.state().holders.map.len(), 1);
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
            Ok(Placed::Waiting(_))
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
    assert!(matches!(retry(2), Ok(Placed::Waiting(_))), "still held");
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
    assert!(matches!(retry(3), Ok(Placed::Waiting(_))), "waits on");

    waiting(&locks, &description, 4, range(0, 9));
    assert_eq!(locks.state().holders.map.len(), 3);
    locks.abandon(4);
    assert_eq!(locks.state().holders.map.len(), 2);

    locks.release_holder(2);
    placed(retry(3), "placed");
}

/// The room of a record lock holder that enters the set: its place in the
/// map of the holders, and the record of its ranges once its first one is
/// placed.
fn holder_room() -> [Allocations; 2] {
    [
        Allocations::tables_of::<(u64, Holder)>(),
        Allocations::Exactly(
            Layout::array::<(LockKind, LockRange)>(ranges_after_change(0)).expect("two ranges"),
        ),
    ]
}

/// Refuses the room of a record lock holder on the thread of the test.
fn refusing_holder_room() -> Refusal {
    let refusal = ALLOC.refusal();
    refusal.refuse(&holder_room());
    refusal
}

#[tokio::test]
async fn a_refused_place_for_a_holder_changes_nothing_and_parks_until_a_wake() {
    let scratch = TempDir::new("locks");
    let memory = Memory::host();
    let (locks, description, probe) = file_in(&memory, &scratch, "file");
    let refusal = refusing_holder_room();
    let place = |room| {
        locks.place(
            unreleased(1),
            LockKind::Write,
            range(0, 9),
            false,
            &description,
            room,
        )
    };
    let Ok(Placed::NeedsRoom(wanted)) = place(LockRoom::default()) else {
        refusal.lift();
        panic!("the host refuses a place for the holder");
    };
    let locked_while_refused = probe_taken(&probe, range(0, 9));
    let holders = locks.state().holders.map.len();
    let mut obtained = std::pin::pin!(wanted.obtain());
    let room_pending = crate::data::tests::pending(&mut obtained).await;
    let parked = memory.parked();
    refusal.lift();
    assert_eq!(locked_while_refused, Ok(false), "nothing was locked");
    assert_eq!(holders, 0);
    assert!(room_pending, "the room parks");
    assert_eq!(parked, 1);

    memory.wake();
    let room = obtained.await.expect("the set is still there");
    refusal.refuse(&holder_room());
    let placed_with_room = place(room);
    refusal.lift();
    placed(placed_with_room, "placed with the room it waited for");
    assert!(taken(&probe, range(0, 9)));
    assert_eq!(refusal.refused(), 0, "the room was enough");
}

#[tokio::test]
async fn a_conflict_whose_waiting_holder_is_refused_a_place_parks_and_then_waits() {
    let scratch = TempDir::new("locks");
    let memory = Memory::host();
    let (locks, description, _probe) = file_in(&memory, &scratch, "file");
    placed(
        locks.place_with_room(1, LockKind::Write, range(0, 9), false, &description),
        "free",
    );
    let places: Vec<Promise> =
        std::iter::from_fn(|| locks.state().holders.spare.places().take(1)).collect();
    let refusal = refusing_holder_room();
    let wait = |room| {
        locks.place(
            unreleased(2),
            LockKind::Write,
            range(0, 9),
            true,
            &description,
            room,
        )
    };
    let Ok(Placed::NeedsRoom(wanted)) = wait(LockRoom::default()) else {
        refusal.lift();
        panic!("the host refuses a place for the waiting holder");
    };
    let waiting_while_refused = locks.waiting_requests();
    let mut obtained = std::pin::pin!(wanted.obtain());
    let room_pending = crate::data::tests::pending(&mut obtained).await;
    drop(places);
    refusal.lift();
    assert_eq!(waiting_while_refused, 0, "nothing waits yet");
    assert!(room_pending, "the room parks");

    memory.wake();
    let room = obtained.await.expect("the set is still there");
    refusal.refuse(&holder_room());
    let is_waiting = matches!(wait(room), Ok(Placed::Waiting(_)));
    refusal.lift();
    assert!(is_waiting);
    assert_eq!(locks.waiting_requests(), 1);
    assert_eq!(refusal.refused(), 0, "the room was enough");
}

#[tokio::test]
async fn a_wait_for_room_ends_when_the_set_is_gone() {
    let scratch = TempDir::new("locks");
    let memory = Memory::host();
    let (locks, description, probe) = file_in(&memory, &scratch, "file");
    let refusal = refusing_holder_room();
    let Ok(Placed::NeedsRoom(wanted)) =
        locks.place_with_room(1, LockKind::Write, range(0, 9), false, &description)
    else {
        refusal.lift();
        panic!("the host refuses a place for the holder");
    };
    let mut obtained = std::pin::pin!(wanted.obtain());
    let room_pending = crate::data::tests::pending(&mut obtained).await;
    drop(locks);
    memory.wake();
    let gone = obtained.await.is_none();
    refusal.lift();
    assert!(room_pending, "the room parks");
    assert!(gone, "the set is gone");
    assert!(refusal.refused() > 0);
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
        locks.state().holders.map.len(),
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
        locks.state().holders.map.len(),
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
    let first = sets
        .sets
        .join(identity(&pinned), &mut place)
        .expect("the place of the set");
    assert!(place.is_spent());
    let second = sets
        .sets
        .join(identity(&pinned), &mut place)
        .expect("joined already");
    assert!(Arc::ptr_eq(first.locks(), second.locks()));
    assert!(Arc::ptr_eq(first.flocks(), second.flocks()));
}

#[test]
fn a_file_not_joined_yet_with_its_room_spent_fails_with_enomem() {
    let scratch = TempDir::new("locks");
    let one = pin(&scratch.write("one", &[0u8; 64]));
    let two = pin(&scratch.write("two", &[0u8; 64]));
    let sets = Sets::new();
    let mut place = sets.place();
    let joined = sets
        .sets
        .join(identity(&one), &mut place)
        .expect("the place of the set");
    assert!(place.is_spent());
    assert_eq!(
        sets.sets.join(identity(&two), &mut place).err(),
        Some(Errno::NOMEM)
    );
    drop(joined);
}

/// The calls of the `flock` set with room from the host for the holder, on
/// `description` where the set has none.
impl FileFlocks {
    fn place_with_room(
        self: &Arc<Self>,
        holder: u64,
        mode: FlockMode,
        wait: bool,
        description: &Arc<Description>,
    ) -> Result<Placed, Errno> {
        self.place(
            unreleased(holder),
            mode,
            wait,
            || Ok(Arc::clone(description)),
            LockRoom::default(),
        )
    }
}

/// A `flock` set of a regular file, the description it is lent, and a
/// description of another opener of the file.
fn flock_file(scratch: &TempDir, name: &str) -> (Arc<FileFlocks>, Arc<Description>, OwnedFd) {
    flock_file_in(&Memory::host(), scratch, name)
}

fn flock_file_in(
    memory: &Arc<Memory>,
    scratch: &TempDir,
    name: &str,
) -> (Arc<FileFlocks>, Arc<Description>, OwnedFd) {
    let pinned = pin(&scratch.write(name, &[0u8; 64]));
    let other_opener = reopen(pinned.as_fd(), OFlags::RDONLY).expect("reopens");
    (
        Arc::new(FileFlocks::new(memory)),
        described(&pinned, OFlags::RDONLY),
        other_opener,
    )
}

/// Whether another opener of the file is refused a `flock` lock of `mode`.
/// One it is given is released at once.
fn flock_refused(other_opener: &OwnedFd, mode: FlockMode) -> bool {
    match set_flock(other_opener.as_fd(), mode) {
        Ok(()) => {
            remove_flock(other_opener.as_fd()).expect("releasable");
            false
        }
        Err(error) if is_conflict(error) => true,
        Err(error) => panic!("flock failed: {error}"),
    }
}

#[test]
fn flock_holders_of_a_session_share_or_exclude_each_other_and_the_host_meets_their_lock() {
    let scratch = TempDir::new("flocks");
    let (flocks, description, other) = flock_file(&scratch, "file");
    placed(
        flocks.place_with_room(1, FlockMode::Shared, false, &description),
        "free",
    );
    assert!(flock_refused(&other, FlockMode::Exclusive));
    assert!(!flock_refused(&other, FlockMode::Shared));
    placed(
        flocks.place_with_room(2, FlockMode::Shared, false, &description),
        "shared locks share",
    );
    assert_eq!(
        flocks
            .place_with_room(3, FlockMode::Exclusive, false, &description)
            .expect_err("two holders share the file"),
        Errno::AGAIN
    );
    assert_eq!(
        flocks.state().holders.map.len(),
        2,
        "a refused holder is not kept"
    );

    flocks.release_holder(1);
    assert!(
        flock_refused(&other, FlockMode::Exclusive),
        "the second holder still shares the file"
    );
    flocks.release_holder(2);
    assert!(!flock_refused(&other, FlockMode::Exclusive));
    assert_eq!(
        Arc::strong_count(&description),
        1,
        "the set lets the lent description go once nobody holds a lock"
    );
}

#[test]
fn an_exclusive_flock_holder_downgrades_without_letting_another_opener_in() {
    let scratch = TempDir::new("flocks");
    let (flocks, description, other) = flock_file(&scratch, "file");
    placed(
        flocks.place_with_room(1, FlockMode::Exclusive, false, &description),
        "free",
    );
    placed(
        flocks.place_with_room(1, FlockMode::Exclusive, false, &description),
        "a holder never conflicts with its own lock",
    );
    assert!(flock_refused(&other, FlockMode::Shared));
    placed(
        flocks.place_with_room(1, FlockMode::Shared, false, &description),
        "downgrades",
    );
    assert!(!flock_refused(&other, FlockMode::Shared));
    assert!(flock_refused(&other, FlockMode::Exclusive));
    placed(
        flocks.place_with_room(1, FlockMode::Exclusive, false, &description),
        "upgrades, with no other holder in the way",
    );
    assert!(flock_refused(&other, FlockMode::Shared));
}

#[test]
fn a_conversion_another_opener_refuses_leaves_the_holder_without_its_lock() {
    let scratch = TempDir::new("flocks");
    let (flocks, description, other) = flock_file(&scratch, "file");
    placed(
        flocks.place_with_room(1, FlockMode::Shared, false, &description),
        "free",
    );
    set_flock(other.as_fd(), FlockMode::Shared).expect("shared locks share");
    let refused = flocks
        .place_with_room(1, FlockMode::Exclusive, false, &description)
        .expect_err("the other opener shares the file");
    assert!(is_conflict(refused), "{refused}");
    assert_eq!(flocks.state().holders.map.len(), 0);
    set_flock(other.as_fd(), FlockMode::Exclusive)
        .expect("the refused conversion removed the shared lock of the session");
}

#[test]
fn a_conversion_another_holder_is_in_the_way_of_drops_the_lock_it_converts() {
    let scratch = TempDir::new("flocks");
    let (flocks, description, other) = flock_file(&scratch, "file");
    for holder in [1, 2] {
        placed(
            flocks.place_with_room(holder, FlockMode::Shared, false, &description),
            "shared locks share",
        );
    }
    assert_eq!(
        flocks
            .place_with_room(1, FlockMode::Exclusive, false, &description)
            .expect_err("the second holder shares the file"),
        Errno::AGAIN
    );
    flocks.release_holder(2);
    assert!(
        !flock_refused(&other, FlockMode::Exclusive),
        "the first holder lost its shared lock in the refused conversion"
    );
}

#[test]
fn a_waiting_flock_request_is_placed_once_the_holder_in_its_way_releases() {
    let scratch = TempDir::new("flocks");
    let (flocks, description, other) = flock_file(&scratch, "file");
    placed(
        flocks.place_with_room(1, FlockMode::Exclusive, false, &description),
        "free",
    );
    assert!(matches!(
        flocks.place_with_room(2, FlockMode::Exclusive, true, &description),
        Ok(Placed::Waiting(_))
    ));
    assert_eq!(flocks.waiting_requests(), 1);
    assert!(matches!(
        flocks.retry(
            unreleased(2),
            FlockMode::Exclusive,
            true,
            LockRoom::default(),
            None
        ),
        Ok(Placed::Waiting(_))
    ));
    flocks.release_holder(1);
    placed(
        flocks.retry(
            unreleased(2),
            FlockMode::Exclusive,
            true,
            LockRoom::default(),
            None,
        ),
        "the holder in the way released",
    );
    assert_eq!(flocks.waiting_requests(), 0);
    assert!(flock_refused(&other, FlockMode::Shared));
}

#[test]
fn a_flock_request_waits_on_another_opener_and_gives_up_its_wait() {
    let scratch = TempDir::new("flocks");
    let (flocks, description, other) = flock_file(&scratch, "file");
    set_flock(other.as_fd(), FlockMode::Exclusive).expect("free");
    assert!(matches!(
        flocks.place_with_room(1, FlockMode::Shared, true, &description),
        Ok(Placed::Waiting(_))
    ));
    assert_eq!(
        Arc::strong_count(&description),
        2,
        "a waiting request keeps the description of the set"
    );
    flocks.abandon(1);
    assert_eq!(flocks.waiting_requests(), 0);
    assert_eq!(flocks.state().holders.map.len(), 0);
    assert_eq!(Arc::strong_count(&description), 1);
}

#[test]
fn flock_locks_and_record_locks_of_one_file_never_meet() {
    let scratch = TempDir::new("flocks");
    let pinned = pin(&scratch.write("file", &[0u8; 64]));
    let other = reopen(pinned.as_fd(), OFlags::RDWR).expect("reopens");
    let description = described(&pinned, OFlags::RDWR);
    let sets = Sets::new();
    let joined = sets.join(&pinned);
    placed(
        joined.locks().place_with_room(
            1,
            LockKind::Write,
            LockRange::whole_file(),
            false,
            &description,
        ),
        "free",
    );
    placed(
        joined
            .flocks()
            .place_with_room(2, FlockMode::Exclusive, false, &description),
        "a record lock is no flock lock",
    );
    assert!(taken(&other, range(0, 9)));
    assert!(flock_refused(&other, FlockMode::Shared));

    joined.locks().release_holder(1);
    assert!(!taken(&other, range(0, 9)));
    assert!(
        flock_refused(&other, FlockMode::Shared),
        "a release of record locks leaves the flock lock alone"
    );
    joined.flocks().release_holder(2);
    assert!(!flock_refused(&other, FlockMode::Exclusive));
}

#[test]
fn the_last_handle_to_leave_releases_the_flock_locks_and_ends_their_waits() {
    let scratch = TempDir::new("flocks");
    let pinned = pin(&scratch.write("file", &[0u8; 64]));
    let other = reopen(pinned.as_fd(), OFlags::RDONLY).expect("reopens");
    let description = described(&pinned, OFlags::RDONLY);
    let sets = Sets::new();
    let (first, second) = (sets.join(&pinned), sets.join(&pinned));
    placed(
        first
            .flocks()
            .place_with_room(1, FlockMode::Exclusive, false, &description),
        "free",
    );
    assert!(matches!(
        first
            .flocks()
            .place_with_room(2, FlockMode::Shared, true, &description),
        Ok(Placed::Waiting(_))
    ));
    assert_eq!(sets.sets.waiting_requests(), 1);
    let flocks = Arc::clone(first.flocks());

    drop(first);
    assert!(
        flock_refused(&other, FlockMode::Shared),
        "a handle is still open"
    );
    drop(second);
    assert!(
        !flock_refused(&other, FlockMode::Exclusive),
        "the last handle released the set's lock"
    );
    assert_eq!(
        flocks
            .retry(
                unreleased(2),
                FlockMode::Shared,
                true,
                LockRoom::default(),
                None
            )
            .expect_err("the set is released"),
        Errno::BADF
    );
}

#[test]
fn a_directory_takes_flock_locks_through_the_one_description_the_set_opens() {
    let scratch = TempDir::new("flocks");
    let path = scratch.join("dir");
    voidport_test_host::create_directory(&path);
    let pinned = pin(&path);
    let directory = OFlags::RDONLY | OFlags::DIRECTORY;
    let other = reopen(pinned.as_fd(), directory).expect("reopens");
    let flocks = Arc::new(FileFlocks::new(&Memory::host()));
    let opened = || Description::open(pinned.as_fd(), directory);
    placed(
        flocks.place(
            unreleased(1),
            FlockMode::Shared,
            false,
            opened,
            LockRoom::default(),
        ),
        "free",
    );
    placed(
        flocks.place(
            unreleased(2),
            FlockMode::Shared,
            false,
            || panic!("the set opens its description once"),
            LockRoom::default(),
        ),
        "shared locks share",
    );
    assert!(flock_refused(&other, FlockMode::Exclusive));
    flocks.release_holder(1);
    flocks.release_holder(2);
    assert!(!flock_refused(&other, FlockMode::Exclusive));
}

#[tokio::test]
async fn a_refused_place_for_a_flock_holder_changes_nothing_and_parks_until_a_wake() {
    let scratch = TempDir::new("flocks");
    let memory = Memory::host();
    let (flocks, description, other) = flock_file_in(&memory, &scratch, "file");
    let holder_place = [Allocations::tables_of::<(u64, FlockHolder)>()];
    let refusal = ALLOC.refusal();
    refusal.refuse(&holder_place);
    let place = |room| {
        flocks.place(
            unreleased(1),
            FlockMode::Exclusive,
            false,
            || Ok(Arc::clone(&description)),
            room,
        )
    };
    let Ok(Placed::NeedsRoom(wanted)) = place(LockRoom::default()) else {
        refusal.lift();
        panic!("the host refuses a place for the holder");
    };
    let mut obtained = std::pin::pin!(wanted.obtain());
    let room_pending = crate::data::tests::pending(&mut obtained).await;
    refusal.lift();
    assert!(
        !flock_refused(&other, FlockMode::Exclusive),
        "nothing was locked while the room parked"
    );
    assert!(room_pending, "the room parks");

    memory.wake();
    let room = obtained.await.expect("the set is still there");
    refusal.refuse(&holder_place);
    let placed_with_room = place(room);
    refusal.lift();
    placed(placed_with_room, "placed with the room it waited for");
    assert!(flock_refused(&other, FlockMode::Shared));
    assert_eq!(refusal.refused(), 0, "the room was enough");
}

/// A file with a description for reading and one for reading and writing, as
/// the session opens it again once it writes, and another opener.
struct Widened {
    pinned: Arc<OwnedFd>,
    reading: Arc<Description>,
    writing: Arc<Description>,
    other: OwnedFd,
}

impl Widened {
    fn new(scratch: &TempDir) -> Self {
        let pinned = pin(&scratch.write("file", &[0u8; 64]));
        Self {
            reading: described(&pinned, OFlags::RDONLY),
            writing: described(&pinned, OFlags::RDWR),
            other: reopen(pinned.as_fd(), OFlags::RDWR).expect("reopens"),
            pinned,
        }
    }
}

#[test]
fn a_shared_flock_lock_follows_the_session_to_its_wider_description() {
    let scratch = TempDir::new("flocks");
    let file = Widened::new(&scratch);
    let flocks = Arc::new(FileFlocks::new(&Memory::host()));
    placed(
        flocks.place_with_room(1, FlockMode::Shared, false, &file.reading),
        "free",
    );
    flocks.move_to(&file.writing).expect("a shared lock moves");
    assert_eq!(
        Arc::strong_count(&file.reading),
        1,
        "the set lets the description it moved from go"
    );
    assert!(
        flock_refused(&file.other, FlockMode::Exclusive),
        "the lock is on the wider description"
    );
    flocks.release_holder(1);
    assert!(!flock_refused(&file.other, FlockMode::Exclusive));
    assert_eq!(Arc::strong_count(&file.writing), 1);
}

/// An exclusive lock cannot be on two descriptions at once, and a gap between
/// its removal and its placement would let another opener in: the set keeps
/// the description it is on until its holders release it.
#[test]
fn an_exclusive_flock_lock_stays_on_its_description_when_the_session_widens() {
    let scratch = TempDir::new("flocks");
    let file = Widened::new(&scratch);
    let flocks = Arc::new(FileFlocks::new(&Memory::host()));
    placed(
        flocks.place_with_room(1, FlockMode::Exclusive, false, &file.reading),
        "free",
    );
    flocks.move_to(&file.writing).expect("nothing moves");
    assert_eq!(Arc::strong_count(&file.reading), 2);
    assert_eq!(Arc::strong_count(&file.writing), 1);
    assert!(flock_refused(&file.other, FlockMode::Shared));
}

#[test]
fn the_record_locks_and_the_flock_lock_of_a_session_follow_its_description_together() {
    let scratch = TempDir::new("flocks");
    let file = Widened::new(&scratch);
    let sets = Sets::new();
    let joined = sets.join(&file.pinned);
    placed(
        joined.locks().place_with_room(
            1,
            LockKind::Read,
            LockRange::whole_file(),
            false,
            &file.reading,
        ),
        "free",
    );
    placed(
        joined
            .flocks()
            .place_with_room(2, FlockMode::Shared, false, &file.reading),
        "a record lock is no flock lock",
    );
    joined.follow(&file.writing).expect("shared locks move");
    assert_eq!(
        Arc::strong_count(&file.reading),
        1,
        "no lock keeps the description the session replaced open"
    );
    assert!(taken(&file.other, range(0, 9)));
    assert!(flock_refused(&file.other, FlockMode::Exclusive));
}

/// What a waiting request met, from a [`Placed`] of one.
#[track_caller]
fn blocked(placed: Result<Placed, Errno>) -> Blocked {
    match placed {
        Ok(Placed::Waiting(blocked)) => blocked,
        other => panic!("the request waits, not {other:?}"),
    }
}

#[test]
fn a_request_another_holder_is_in_the_way_of_wakes_when_that_holder_releases() {
    let scratch = TempDir::new("locks");
    let (locks, description, _probe) = file(&scratch, "file");
    placed(
        locks.place_with_room(1, LockKind::Write, range(0, 9), false, &description),
        "free",
    );
    let Blocked::ServerLock(changes) =
        blocked(locks.place_with_room(2, LockKind::Read, range(5, 6), true, &description))
    else {
        panic!("another holder of the set is in the way");
    };
    assert!(!changes.has_changed().expect("the set is there"));
    locks.release_holder(1);
    assert!(changes.has_changed().expect("the set is there"));
    placed(
        locks.retry_with_room(2, LockKind::Read, range(5, 6)),
        "the holder in the way released",
    );
}

/// The place among the sleepers of a request that waits in a host call.
#[track_caller]
fn sleeper_place(placed: Result<Placed, Errno>) -> Promise {
    match blocked(placed) {
        Blocked::HostLock(place) => place,
        other => panic!("another opener is in the way, not {other:?}"),
    }
}

#[test]
fn a_request_another_opener_is_in_the_way_of_is_granted_in_its_host_call() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    set(probe.as_fd(), LockKind::Write, range(0, 9)).expect("free");
    let place =
        sleeper_place(locks.place_with_room(2, LockKind::Write, range(0, 9), true, &description));
    let interrupt = Arc::new(Interrupt::default());
    let mut grant = std::thread::scope(|scope| {
        let waiting =
            scope.spawn(|| locks.wait_on_host(2, LockKind::Write, range(0, 9), &interrupt, place));
        set(probe.as_fd(), LockKind::Unlock, range(0, 9)).expect("releasable");
        waiting.join().expect("the waiter does not panic")
    })
    .expect("granted")
    .expect("nothing else came first");
    placed(
        locks.retry(
            unreleased(2),
            LockKind::Write,
            range(0, 9),
            true,
            LockRoom::default(),
            Some(&mut grant),
        ),
        "the grant is recorded",
    );
    drop(grant);
    assert!(taken(&probe, range(0, 9)), "the recorded grant stays");
    assert_eq!(locks.waiting_requests(), 0);
}

/// Another holder of the set placed a lock in the range between the grant and
/// its record: the grant is given back, and only that holder's lock stays.
#[test]
fn a_grant_the_set_cannot_record_leaves_the_host_with_what_the_holders_hold() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    set(probe.as_fd(), LockKind::Write, range(0, 9)).expect("free");
    let place =
        sleeper_place(locks.place_with_room(2, LockKind::Write, range(0, 9), true, &description));
    set(probe.as_fd(), LockKind::Unlock, range(0, 9)).expect("releasable");
    let interrupt = Arc::new(Interrupt::default());
    let mut grant = locks
        .wait_on_host(2, LockKind::Write, range(0, 9), &interrupt, place)
        .expect("granted")
        .expect("nothing else came first");
    placed(
        locks.place_with_room(1, LockKind::Read, range(5, 6), false, &description),
        "the grant is not recorded yet",
    );
    let recorded = locks.retry(
        unreleased(2),
        LockKind::Write,
        range(0, 9),
        true,
        LockRoom::default(),
        Some(&mut grant),
    );
    assert!(matches!(blocked(recorded), Blocked::ServerLock(_)));
    drop(grant);
    assert!(!taken(&probe, range(0, 4)), "given back");
    assert!(!taken(&probe, range(7, 9)), "given back");
    assert!(
        test(probe.as_fd(), LockKind::Write, range(5, 6))
            .expect("testable")
            .is_some_and(|conflict| conflict.kind == LockKind::Read),
        "the read lock of the other holder stays as it was"
    );
}

/// The grant of a read request would turn the write lock into a read lock, so
/// a write request, also one that does not wait, ends the host call of the
/// sleeping read request and waits, holding no thread, until it has left.
/// While the write request is queued, the read request waits behind it
/// instead of sleeping in the host again.
///
/// The read request enters the sleepers as [`FileLocks::wait_on_host`] does
/// before its call, so the write request finds it there.
#[tokio::test]
async fn a_write_lock_ends_the_host_call_of_an_overlapping_read_request_first() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    set(probe.as_fd(), LockKind::Write, range(5, 5)).expect("free");
    let mut place =
        sleeper_place(locks.place_with_room(2, LockKind::Read, range(0, 9), true, &description));
    let read = (
        LockKind::Read,
        range(0, 9).as_held().expect("a valid range"),
    );
    let sleeping = Arc::new(Interrupt::default());
    locks
        .state()
        .sleepers
        .enter(read, &sleeping, &mut place)
        .expect("the place is unspent");

    let Blocked::Sleepers(mut leaving) =
        blocked(locks.place_with_room(1, LockKind::Write, range(0, 2), false, &description))
    else {
        panic!("the read request sleeps in the way");
    };
    assert_eq!(
        set_waiting(description.fd(), LockKind::Read, range(0, 9), &sleeping),
        Err(Errno::INTR),
        "the call of the read request is ended"
    );
    assert!(!sleeping.cancelled(), "the read request is tried again");
    {
        let mut left = std::pin::pin!(leaving.left());
        assert!(
            crate::data::tests::pending(&mut left).await,
            "it has not left yet"
        );
        locks.state().sleepers.leave(&sleeping);
        left.await.expect("the set is there");
    }

    let Blocked::ServerLock(mut behind) =
        blocked(locks.retry_with_room(2, LockKind::Read, range(0, 9)))
    else {
        panic!("the read request waits behind the queued write request");
    };
    let place = locks
        .state()
        .sleepers
        .place(&mut LockRoom::default())
        .expect("room for a sleeper");
    assert!(
        matches!(
            locks.wait_on_host(2, LockKind::Read, range(0, 9), &sleeping, place),
            Ok(None)
        ),
        "the read request does not sleep in the host again"
    );
    assert_eq!(locks.state().sleepers.len(), 0);

    placed(
        locks.retry(
            unreleased(1),
            LockKind::Write,
            range(0, 2),
            false,
            LockRoom::default(),
            None,
        ),
        "free of the host lock",
    );
    behind.mark_unchanged();
    drop(leaving);
    assert!(
        behind.has_changed().expect("the set is there"),
        "the read request is told the queue is clear"
    );
    assert!(
        test(probe.as_fd(), LockKind::Read, range(0, 2))
            .expect("testable")
            .is_some_and(|conflict| conflict.kind == LockKind::Write),
        "the write lock is whole"
    );
    assert_eq!(locks.waiting_requests(), 1, "only the read request waits");
}

/// The host refuses the room for the entry of a request among the sleepers:
/// the request parks on the memory instead of failing, and then sleeps.
#[tokio::test]
async fn a_request_refused_a_place_among_the_sleepers_parks_and_then_sleeps() {
    let scratch = TempDir::new("locks");
    let memory = Memory::host();
    let (locks, description, probe) = file_in(&memory, &scratch, "file");
    set(probe.as_fd(), LockKind::Write, range(0, 9)).expect("free");
    let refusal = ALLOC.refusal();
    let first_sleeper = [refusal
        .first_growth_of_vec::<sleepers::Sleeper<(LockKind, LockRange)>>()
        .expect("a sleeper has a size")];
    refusal.refuse(&first_sleeper);
    let wait = |room| {
        locks.place(
            unreleased(2),
            LockKind::Write,
            range(0, 9),
            true,
            &description,
            room,
        )
    };
    let Ok(Placed::NeedsRoom(wanted)) = wait(LockRoom::default()) else {
        refusal.lift();
        panic!("the host refuses the request a place among the sleepers");
    };
    let waiting_while_refused = locks.waiting_requests();
    let mut obtained = std::pin::pin!(wanted.obtain());
    let room_pending = crate::data::tests::pending(&mut obtained).await;
    refusal.lift();
    assert_eq!(waiting_while_refused, 0, "nothing waits yet");
    assert!(room_pending, "the room parks");

    memory.wake();
    let room = obtained.await.expect("the set is still there");
    refusal.refuse(&first_sleeper);
    let outcome = wait(room);
    let waiting_with_room = locks.waiting_requests();
    let released = set(probe.as_fd(), LockKind::Unlock, range(0, 9));
    let interrupt = Arc::new(Interrupt::default());
    let slept = match (outcome, released) {
        (Ok(Placed::Waiting(Blocked::HostLock(place))), Ok(())) => {
            Ok(locks.wait_on_host(2, LockKind::Write, range(0, 9), &interrupt, place))
        }
        other => Err(other),
    };
    refusal.lift();
    assert_eq!(waiting_with_room, 1);
    let mut grant = slept
        .unwrap_or_else(|other| {
            panic!("a request asleep in the host once another opener released, not {other:?}")
        })
        .expect("the place lets it sleep while the host refuses")
        .expect("nothing else came first");
    placed(
        locks.retry(
            unreleased(2),
            LockKind::Write,
            range(0, 9),
            true,
            LockRoom::default(),
            Some(&mut grant),
        ),
        "the grant is recorded",
    );
    assert_eq!(refusal.refused(), 0, "the place was enough");
}

#[test]
fn releasing_the_set_ends_a_host_call_with_ebadf() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    set(probe.as_fd(), LockKind::Write, range(0, 9)).expect("free");
    let place =
        sleeper_place(locks.place_with_room(2, LockKind::Write, range(0, 9), true, &description));
    let interrupt = Arc::new(Interrupt::default());
    std::thread::scope(|scope| {
        let waiting =
            scope.spawn(|| locks.wait_on_host(2, LockKind::Write, range(0, 9), &interrupt, place));
        locks.release_all();
        assert!(matches!(
            waiting.join().expect("the waiter does not panic"),
            Err(errno) if errno == Errno::BADF
        ));
    });
    set(probe.as_fd(), LockKind::Unlock, range(0, 9)).expect("releasable");
    assert!(
        test(probe.as_fd(), LockKind::Write, range(0, 9))
            .expect("testable")
            .is_none(),
        "the released set took nothing"
    );
}

#[test]
fn a_flock_request_another_opener_is_in_the_way_of_is_granted_in_its_host_call() {
    let scratch = TempDir::new("flocks");
    let (flocks, description, other) = flock_file(&scratch, "file");
    set_flock(other.as_fd(), FlockMode::Exclusive).expect("free");
    let place = sleeper_place(flocks.place_with_room(1, FlockMode::Shared, true, &description));
    let interrupt = Arc::new(Interrupt::default());
    let mut grant = std::thread::scope(|scope| {
        let waiting = scope.spawn(|| flocks.wait_on_host(1, FlockMode::Shared, &interrupt, place));
        remove_flock(other.as_fd()).expect("releasable");
        waiting.join().expect("the waiter does not panic")
    })
    .expect("granted")
    .expect("nothing else came first");
    placed(
        flocks.retry(
            unreleased(1),
            FlockMode::Shared,
            true,
            LockRoom::default(),
            Some(&mut grant),
        ),
        "the grant is recorded",
    );
    drop(grant);
    assert!(flock_refused(&other, FlockMode::Exclusive));
    assert!(!flock_refused(&other, FlockMode::Shared));
}

/// [`FileFlocks::retry`] fails with `EBADF` after the guest released the handle
/// that carried the request, also after the blocking holder unlocks.
#[test]
fn a_waiting_flock_request_through_a_released_handle_never_takes_the_lock() {
    let scratch = TempDir::new("flocks");
    let (flocks, description, other) = flock_file(&scratch, "file");
    placed(
        flocks.place_with_room(1, FlockMode::Exclusive, false, &description),
        "free",
    );
    let handle_release = HandleRelease::default();
    let waiting = handle_release.lock_requester(2);
    let retry = || {
        flocks.retry(
            waiting,
            FlockMode::Exclusive,
            true,
            LockRoom::default(),
            None,
        )
    };
    assert!(matches!(
        flocks.place(
            waiting,
            FlockMode::Exclusive,
            true,
            || Ok(Arc::clone(&description)),
            LockRoom::default(),
        ),
        Ok(Placed::Waiting(_))
    ));

    handle_release.release();
    assert_eq!(retry().expect_err("the handle is released"), Errno::BADF);
    flocks.release_holder(1);
    assert_eq!(
        retry().expect_err("the handle is released"),
        Errno::BADF,
        "the blocking holder unlocked, and the request still fails"
    );
    flocks.abandon(waiting.holder);
    assert!(flocks.state().holders.map.is_empty());
    assert!(
        !flock_refused(&other, FlockMode::Exclusive),
        "the host file is free to `flock`"
    );
}

/// [`a_waiting_flock_request_through_a_released_handle_never_takes_the_lock`]
/// for a record lock that an open file description owns.
#[test]
fn a_waiting_record_request_through_a_released_handle_never_takes_the_lock() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    placed(
        locks.place_with_room(1, LockKind::Write, range(0, 9), false, &description),
        "free",
    );
    let handle_release = HandleRelease::default();
    let waiting = handle_release.lock_requester(2);
    let retry = || {
        locks.retry(
            waiting,
            LockKind::Write,
            range(0, 9),
            true,
            LockRoom::default(),
            None,
        )
    };
    assert!(matches!(
        locks.place(
            waiting,
            LockKind::Write,
            range(0, 9),
            true,
            &description,
            LockRoom::default(),
        ),
        Ok(Placed::Waiting(_))
    ));

    handle_release.release();
    assert_eq!(retry().expect_err("the handle is released"), Errno::BADF);
    locks.release_holder(1);
    assert_eq!(
        retry().expect_err("the handle is released"),
        Errno::BADF,
        "the blocking holder unlocked, and the request still fails"
    );
    locks.abandon(waiting.holder);
    assert!(locks.state().holders.map.is_empty());
    assert!(!taken(&probe, range(0, 9)), "the range is free on the host");
}

/// [`FileLocks::unlock`], also through [`FileLocks::place`], fails with
/// `EBADF` after the guest released the handle that carried the request, and
/// leaves the record lock that the lock owner placed through another handle.
#[test]
fn a_record_unlock_through_a_released_handle_fails_with_ebadf_and_unlocks_nothing() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    let owner = 7;
    placed(
        locks.place_with_room(owner, LockKind::Write, range(0, 9), false, &description),
        "free",
    );
    let handle_release = HandleRelease::default();
    let released = handle_release.lock_requester(owner);
    handle_release.release();

    let unlocked = locks.unlock(released, range(0, 9), LockRoom::default());
    assert_eq!(unlocked.expect_err("the handle is released"), Errno::BADF);
    let placed_unlock = locks.place(
        released,
        LockKind::Unlock,
        range(0, 9),
        false,
        &description,
        LockRoom::default(),
    );
    assert_eq!(
        placed_unlock.expect_err("the handle is released"),
        Errno::BADF
    );
    assert!(
        taken(&probe, range(0, 9)),
        "the owner keeps its lock on the host"
    );
    assert_eq!(
        locks
            .place_with_room(2, LockKind::Write, range(0, 9), false, &description)
            .expect_err("the owner keeps its lock in the set"),
        Errno::AGAIN
    );
    placed(
        locks.place_with_room(owner, LockKind::Unlock, range(0, 9), false, &description),
        "the owner unlocks through the handle it locked through",
    );
    assert!(!taken(&probe, range(0, 9)), "the range is free on the host");
}

/// [`FileFlocks::unlock`] fails with `EBADF` after the guest released the
/// handle that carried the request. The lock of the handle stays until
/// [`FileFlocks::release_holder`] unlocks it, as `Release` does.
#[test]
fn a_flock_unlock_through_a_released_handle_fails_with_ebadf_and_unlocks_nothing() {
    let scratch = TempDir::new("flocks");
    let (flocks, description, other) = flock_file(&scratch, "file");
    let handle_release = HandleRelease::default();
    let holding = handle_release.lock_requester(2);
    placed(
        flocks.place(
            holding,
            FlockMode::Exclusive,
            false,
            || Ok(Arc::clone(&description)),
            LockRoom::default(),
        ),
        "free",
    );
    handle_release.release();

    assert_eq!(
        flocks.unlock(holding).expect_err("the handle is released"),
        Errno::BADF
    );
    assert!(
        flock_refused(&other, FlockMode::Shared),
        "the handle keeps its lock on the host"
    );
    assert_eq!(
        flocks
            .place_with_room(1, FlockMode::Shared, false, &description)
            .expect_err("the handle keeps its lock in the set"),
        Errno::AGAIN
    );
    flocks.release_holder(holding.holder);
    assert!(
        !flock_refused(&other, FlockMode::Exclusive),
        "the host file is free to `flock`"
    );
}

/// The host call grants the record lock, and the guest releases the handle
/// before [`FileLocks::retry`] records the lock. The retry fails with `EBADF`,
/// and dropping the [`HostGrant`] unlocks the range on the host.
#[test]
fn a_record_retry_with_a_host_grant_through_a_released_handle_unlocks_the_host() {
    let scratch = TempDir::new("locks");
    let (locks, description, probe) = file(&scratch, "file");
    set(probe.as_fd(), LockKind::Write, range(0, 9)).expect("free");
    let handle_release = HandleRelease::default();
    let waiting = handle_release.lock_requester(2);
    let place = sleeper_place(locks.place(
        waiting,
        LockKind::Write,
        range(0, 9),
        true,
        &description,
        LockRoom::default(),
    ));
    set(probe.as_fd(), LockKind::Unlock, range(0, 9)).expect("releasable");
    let interrupt = Arc::new(Interrupt::default());
    let mut grant = locks
        .wait_on_host(
            waiting.holder,
            LockKind::Write,
            range(0, 9),
            &interrupt,
            place,
        )
        .expect("the host call succeeds")
        .expect("the host call returns a `HostGrant`");
    assert!(taken(&probe, range(0, 9)), "the host call placed the lock");

    handle_release.release();
    let retried = locks.retry(
        waiting,
        LockKind::Write,
        range(0, 9),
        true,
        LockRoom::default(),
        Some(&mut grant),
    );
    assert_eq!(retried.expect_err("the handle is released"), Errno::BADF);
    drop(grant);
    assert!(!taken(&probe, range(0, 9)), "the range is free on the host");
    locks.abandon(waiting.holder);
    assert_eq!(locks.waiting_requests(), 0);
    assert!(locks.state().holders.map.is_empty());
}

/// [`a_record_retry_with_a_host_grant_through_a_released_handle_unlocks_the_host`]
/// for a `flock(2)` lock and [`FileFlocks::retry`].
#[test]
fn a_flock_retry_with_a_host_grant_through_a_released_handle_unlocks_the_host() {
    let scratch = TempDir::new("flocks");
    let (flocks, description, other) = flock_file(&scratch, "file");
    set_flock(other.as_fd(), FlockMode::Exclusive).expect("free");
    let handle_release = HandleRelease::default();
    let waiting = handle_release.lock_requester(2);
    let place = sleeper_place(flocks.place(
        waiting,
        FlockMode::Exclusive,
        true,
        || Ok(Arc::clone(&description)),
        LockRoom::default(),
    ));
    remove_flock(other.as_fd()).expect("releasable");
    let interrupt = Arc::new(Interrupt::default());
    let mut grant = flocks
        .wait_on_host(waiting.holder, FlockMode::Exclusive, &interrupt, place)
        .expect("the host call succeeds")
        .expect("the host call returns a `HostGrant`");
    assert!(
        flock_refused(&other, FlockMode::Shared),
        "the host call placed the lock"
    );

    handle_release.release();
    let retried = flocks.retry(
        waiting,
        FlockMode::Exclusive,
        true,
        LockRoom::default(),
        Some(&mut grant),
    );
    assert_eq!(retried.expect_err("the handle is released"), Errno::BADF);
    drop(grant);
    assert!(
        !flock_refused(&other, FlockMode::Exclusive),
        "the host file is free to `flock`"
    );
    flocks.abandon(waiting.holder);
    assert_eq!(flocks.waiting_requests(), 0);
    assert!(flocks.state().holders.map.is_empty());
}
