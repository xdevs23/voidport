use voidport_test_client as support;

use std::fs::{File, OpenOptions};
use std::path::Path;

use rustix::fs::{FlockOperation, fcntl_lock, flock};
use rustix::io::Errno;
use support::Fixture;

fn open_read_write(path: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("openable")
}

#[test]
fn a_flock_lock_conflict_is_observable_across_mounts() {
    support::preflight();
    let fixture = Fixture::start("flocks");
    let first = fixture.mount("flock-a", "plain", "/tree");
    let second = fixture.mount("flock-b", "plain", "/tree");

    let held = File::open(first.path("data.bin")).expect("openable");
    flock(&held, FlockOperation::NonBlockingLockExclusive)
        .expect("a read-only descriptor takes an exclusive flock lock");
    let other = File::open(second.path("data.bin")).expect("openable");
    assert_eq!(
        flock(&other, FlockOperation::NonBlockingLockShared),
        Err(Errno::WOULDBLOCK),
        "the other mount holds the file"
    );

    flock(&held, FlockOperation::Unlock).expect("releasable");
    flock(&other, FlockOperation::NonBlockingLockShared).expect("the file is free again");
}

#[test]
fn a_flock_lock_in_a_mount_and_one_on_the_host_exclude_each_other() {
    support::preflight();
    let fixture = Fixture::start("flocks-host");
    let guest = fixture.mount("flock-host", "plain", "/tree");
    let in_guest = File::open(guest.path("data.bin")).expect("openable");
    let host_path = fixture.host("tree/data.bin");
    let on_host = File::open(host_path).expect("openable");

    flock(&in_guest, FlockOperation::NonBlockingLockExclusive).expect("free");
    assert_eq!(
        flock(&on_host, FlockOperation::NonBlockingLockShared),
        Err(Errno::WOULDBLOCK),
        "the lock of the guest reaches the host as a flock lock"
    );

    flock(&in_guest, FlockOperation::Unlock).expect("releasable");
    flock(&on_host, FlockOperation::NonBlockingLockExclusive).expect("the guest let go");
    assert_eq!(
        flock(&in_guest, FlockOperation::NonBlockingLockShared),
        Err(Errno::WOULDBLOCK),
        "the lock on the host is in the way of the guest"
    );
}

#[test]
fn a_flock_lock_lives_until_the_last_duplicate_of_its_descriptor_closes() {
    support::preflight();
    let fixture = Fixture::start("flocks-dup");
    let guest = fixture.mount("flock-dup", "plain", "/tree");
    let host_path = fixture.host("tree/data.bin");
    let on_host = File::open(host_path).expect("openable");
    let unlocked_open = File::open(guest.path("data.bin")).expect("openable");

    let held = File::open(guest.path("data.bin")).expect("openable");
    flock(&held, FlockOperation::NonBlockingLockExclusive).expect("free");
    let duplicate = held.try_clone().expect("duplicable");
    drop(held);
    assert_eq!(
        flock(&on_host, FlockOperation::NonBlockingLockShared),
        Err(Errno::WOULDBLOCK),
        "the duplicate keeps the lock of the open file description"
    );

    drop(duplicate);
    flock(&on_host, FlockOperation::LockExclusive)
        .expect("the last close ends the lock that no LOCK_UN ended, while another open stays");
    drop(unlocked_open);
}

#[test]
fn flock_locks_and_record_locks_of_mounts_never_meet() {
    support::preflight();
    let fixture = Fixture::start("flocks-records");
    let first = fixture.mount("flock-record-a", "plain", "/tree");
    let second = fixture.mount("flock-record-b", "plain", "/tree");

    let flocking = open_read_write(&first.path("data.bin"));
    flock(&flocking, FlockOperation::NonBlockingLockExclusive).expect("free");
    let recording = open_read_write(&second.path("data.bin"));
    fcntl_lock(&recording, FlockOperation::NonBlockingLockExclusive)
        .expect("a flock lock is in the way of no record lock");

    flock(&flocking, FlockOperation::Unlock).expect("releasable");
    flock(&recording, FlockOperation::NonBlockingLockExclusive)
        .expect("a record lock is in the way of no flock lock");
    assert_eq!(
        flock(&flocking, FlockOperation::NonBlockingLockShared),
        Err(Errno::WOULDBLOCK),
        "the flock lock of the other mount is in the way"
    );
}
