use std::sync::Arc;

use rustix::io::Errno;
use voidport_memory::Memory;

use super::SynthesizedFlocks;
use crate::data::locks::tests::unreleased;
use crate::data::locks::{Blocked, FileFlocks, LockRoom, Placed};
use crate::host::lock::FlockMode;

const DIRECTORY: u64 = 7;

/// A lock call through the set of one open, which has no host directory to
/// open a description of.
fn place(
    flocks: &Arc<FileFlocks>,
    holder: u64,
    mode: FlockMode,
    wait: bool,
) -> Result<Placed, Errno> {
    flocks.place(
        unreleased(holder),
        mode,
        wait,
        || panic!("a synthesized directory has no host directory to open"),
        LockRoom::default(),
    )
}

#[track_caller]
fn done(placed: Result<Placed, Errno>, expected: &str) {
    let placed = placed.expect(expected);
    assert!(matches!(placed, Placed::Done), "{expected}");
}

#[test]
fn the_opens_of_a_synthesized_directory_exclude_and_share_as_descriptions_do() {
    let registry = SynthesizedFlocks::new(&Memory::host());
    let (first, second) = (registry.open(DIRECTORY), registry.open(DIRECTORY));
    done(
        place(&first, 1, FlockMode::Shared, false),
        "the directory is free",
    );
    done(
        place(&second, 1, FlockMode::Shared, false),
        "shared locks of two opens share, though their holders have one id",
    );
    assert_eq!(
        place(&second, 1, FlockMode::Exclusive, false).expect_err("the first open shares"),
        Errno::AGAIN
    );
    first.release_holder(1);
    done(
        place(&second, 1, FlockMode::Exclusive, false),
        "the released open is out of the way",
    );
    assert_eq!(
        place(&first, 2, FlockMode::Shared, false).expect_err("the second open has it alone"),
        Errno::AGAIN
    );
}

#[test]
fn a_conversion_refused_by_another_open_loses_the_lock_it_converts() {
    let registry = SynthesizedFlocks::new(&Memory::host());
    let (converting, sharing, probing) = (
        registry.open(DIRECTORY),
        registry.open(DIRECTORY),
        registry.open(DIRECTORY),
    );
    done(
        place(&converting, 1, FlockMode::Shared, false),
        "the directory is free",
    );
    done(
        place(&sharing, 2, FlockMode::Shared, false),
        "shared locks share",
    );
    assert!(
        matches!(
            place(&converting, 1, FlockMode::Exclusive, true),
            Ok(Placed::Waiting(_))
        ),
        "another open shares"
    );
    sharing.release_holder(2);
    done(
        place(&probing, 3, FlockMode::Exclusive, false),
        "as flock(2) does, the waiting conversion holds no lock",
    );
    assert!(matches!(
        converting.retry(
            unreleased(1),
            FlockMode::Exclusive,
            true,
            LockRoom::default(),
            None
        ),
        Ok(Placed::Waiting(_))
    ));
}

#[test]
fn the_lock_of_an_open_ends_with_its_set() {
    let registry = SynthesizedFlocks::new(&Memory::host());
    let (held, other) = (registry.open(DIRECTORY), registry.open(DIRECTORY));
    done(
        place(&held, 1, FlockMode::Exclusive, false),
        "the directory is free",
    );
    assert_eq!(
        place(&other, 2, FlockMode::Shared, false).expect_err("the first open has it"),
        Errno::AGAIN
    );
    drop(held);
    done(
        place(&other, 2, FlockMode::Shared, false),
        "a handle gone without a release leaves no lock behind",
    );
}

#[test]
fn a_waiting_request_is_placed_once_the_open_in_its_way_releases() {
    let registry = SynthesizedFlocks::new(&Memory::host());
    let (holding, waiting) = (registry.open(DIRECTORY), registry.open(DIRECTORY));
    done(
        place(&holding, 1, FlockMode::Exclusive, false),
        "the directory is free",
    );
    assert!(matches!(
        place(&waiting, 2, FlockMode::Exclusive, true),
        Ok(Placed::Waiting(_))
    ));
    assert!(matches!(
        waiting.retry(
            unreleased(2),
            FlockMode::Exclusive,
            true,
            LockRoom::default(),
            None
        ),
        Ok(Placed::Waiting(_))
    ));
    holding.release_holder(1);
    done(
        waiting.retry(
            unreleased(2),
            FlockMode::Exclusive,
            true,
            LockRoom::default(),
            None,
        ),
        "the holder in the way released",
    );
    assert_eq!(waiting.waiting_requests(), 0);
}

#[test]
fn a_refused_request_wakes_no_waiter_and_a_release_wakes_it() {
    let registry = SynthesizedFlocks::new(&Memory::host());
    let (holding, waiting) = (registry.open(DIRECTORY), registry.open(DIRECTORY));
    done(
        place(&holding, 1, FlockMode::Exclusive, false),
        "the directory is free",
    );
    let Ok(Placed::Waiting(Blocked::ServerLock(changes))) =
        place(&waiting, 2, FlockMode::Exclusive, true)
    else {
        panic!("the first open holds the directory");
    };
    assert!(
        !changes.has_changed().expect("the lock lives"),
        "the refused request changed nothing"
    );
    let Ok(Placed::Waiting(Blocked::ServerLock(changes))) = waiting.retry(
        unreleased(2),
        FlockMode::Exclusive,
        true,
        LockRoom::default(),
        None,
    ) else {
        panic!("the first open still holds the directory");
    };
    assert!(
        !changes.has_changed().expect("the lock lives"),
        "the refused retry changed nothing"
    );
    holding.release_holder(1);
    assert!(
        changes.has_changed().expect("the lock lives"),
        "the release wakes the waiting open"
    );
}

#[test]
fn synthesized_directories_lock_apart_and_their_locks_go_with_their_last_open() {
    let registry = SynthesizedFlocks::new(&Memory::host());
    let (one, other) = (registry.open(DIRECTORY), registry.open(DIRECTORY + 1));
    done(
        place(&one, 1, FlockMode::Exclusive, false),
        "the directory is free",
    );
    done(
        place(&other, 1, FlockMode::Exclusive, false),
        "another directory has a lock of its own",
    );
    assert_eq!(registry.locks().len(), 2);
    drop(one);
    assert_eq!(registry.locks().len(), 1, "no open of the first is left");
    drop(other);
    assert!(registry.locks().is_empty());

    let again = registry.open(DIRECTORY);
    done(
        place(&again, 1, FlockMode::Exclusive, false),
        "a later open starts from a free directory",
    );
}
