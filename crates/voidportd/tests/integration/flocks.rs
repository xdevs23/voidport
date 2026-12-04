#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs::File;

use rustix::fs::{FlockOperation, OFlags, flock};
use rustix::io::Errno;
use support::Dial as _;
use support::fixture::Fixture;
use support::wire::{ROOT, WireClient, status, whole_file_lock};
use voidport_proto::ops::file::{LockDomain, SetlkRequest, SetlkResponse, lock_type, setlk_flags};
use zerocopy::byteorder::little_endian::{U32, U64};

/// The guest derives the lock holder id of a `flock(2)` lock from the address
/// of the open file description, and a description opened after a close
/// reuses that address while the unlock and the Release of the closed one are
/// still on their way to the server.
const REUSED_OWNER: u64 = 7;

fn flock_whole(client: &mut WireClient, handle: u64, owner: u64, kind: u32) -> Result<(), i32> {
    client.flock(handle, whole_file_lock(owner, kind), false)
}

#[test]
fn a_flock_lock_excludes_the_flock_of_another_mount_and_no_record_lock() {
    let fixture = Fixture::start("flock-file");
    let mut holder = fixture.server.mount("plain", "/tree");
    let mut other = fixture.server.mount("plain", "/tree");

    let file = holder.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let held = holder.open(file, OFlags::RDONLY).expect("opens");
    flock_whole(&mut holder, held, 1, lock_type::WRITE)
        .expect("a read-only open takes an exclusive flock lock");

    let file = other.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let asking = other.open(file, OFlags::RDWR).expect("opens");
    assert_eq!(
        flock_whole(&mut other, asking, 2, lock_type::READ),
        Err(status::AGAIN),
        "the exclusive flock lock of another mount is in the way"
    );
    let record_lock = whole_file_lock(2, lock_type::WRITE);
    assert_eq!(
        other.setlk(asking, record_lock, false),
        Ok(()),
        "the same request without FLOCK is a record lock, which no flock lock is in the way of"
    );

    flock_whole(&mut holder, held, 1, lock_type::UNLOCK).expect("unlocks");
    assert_eq!(
        flock_whole(&mut holder, held, 1, lock_type::WRITE),
        Ok(()),
        "the record lock of another mount is in the way of no flock lock"
    );
}

#[test]
fn a_flock_lock_of_a_mount_and_a_flock_lock_on_the_host_exclude_each_other() {
    let fixture = Fixture::start("flock-host");
    let mut guest = fixture.server.mount("plain", "/tree");
    let file = guest.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let handle = guest.open(file, OFlags::RDONLY).expect("opens");
    let host = File::open(fixture.tree("data.bin")).expect("opens");

    flock_whole(&mut guest, handle, 1, lock_type::WRITE).expect("free");
    assert_eq!(
        flock(&host, FlockOperation::NonBlockingLockShared),
        Err(Errno::WOULDBLOCK),
        "the lock of the guest is a host flock lock"
    );

    flock_whole(&mut guest, handle, 1, lock_type::UNLOCK).expect("unlocks");
    flock(&host, FlockOperation::NonBlockingLockExclusive).expect("the guest let go");
    assert_eq!(
        flock_whole(&mut guest, handle, 1, lock_type::READ),
        Err(status::AGAIN),
        "the exclusive lock on the host is in the way of the guest"
    );
}

#[test]
fn the_release_of_a_directory_handle_ends_its_flock_lock_and_no_other() {
    let fixture = Fixture::start("flock-directory");
    let mut guest = fixture.server.mount("plain", "/tree");
    let locking = guest.open(ROOT, OFlags::RDONLY).expect("opens");
    let same_owner = guest.open(ROOT, OFlags::RDONLY).expect("opens");
    let kept_open = guest.open(ROOT, OFlags::RDONLY).expect("opens");
    let host = File::open(fixture.graft_root()).expect("opens");

    flock_whole(&mut guest, locking, 1, lock_type::WRITE).expect("a directory takes a flock lock");
    assert_eq!(
        flock(&host, FlockOperation::NonBlockingLockShared),
        Err(Errno::WOULDBLOCK),
        "the lock of the guest is a host flock lock on the directory"
    );

    guest.release_unlocking(same_owner, 1).expect("releases");
    assert_eq!(
        flock(&host, FlockOperation::NonBlockingLockShared),
        Err(Errno::WOULDBLOCK),
        "the release of another handle that names the owner id of the lock leaves it"
    );

    guest.release(locking).expect("releases");
    flock(&host, FlockOperation::NonBlockingLockExclusive)
        .expect("the release ended the lock of its handle while another handle is open");
    guest.release(kept_open).expect("releases");
}

#[test]
fn a_reused_owner_id_conflicts_until_the_late_unlock_and_outlives_the_late_release() {
    let fixture = Fixture::start("flock-reused-owner-exclusive");
    let mut guest = fixture.server.mount("plain", "/tree");
    let host = File::open(fixture.tree("data.bin")).expect("opens");
    let file = guest.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let closed = guest.open(file, OFlags::RDWR).expect("opens");
    flock_whole(&mut guest, closed, REUSED_OWNER, lock_type::WRITE).expect("free");

    let reopened = guest.open(file, OFlags::RDWR).expect("opens");
    assert_eq!(
        flock_whole(&mut guest, reopened, REUSED_OWNER, lock_type::WRITE),
        Err(status::AGAIN),
        "the closed description holds its lock until its unlock arrives"
    );

    flock_whole(&mut guest, closed, REUSED_OWNER, lock_type::UNLOCK)
        .expect("the late unlock of the closed description");
    flock_whole(&mut guest, reopened, REUSED_OWNER, lock_type::WRITE)
        .expect("the closed description let go");

    guest
        .release_unlocking(closed, REUSED_OWNER)
        .expect("the late release of the closed description");
    assert_eq!(
        flock(&host, FlockOperation::NonBlockingLockShared),
        Err(Errno::WOULDBLOCK),
        "the late release of the closed description leaves the lock of the reopen"
    );
}

#[test]
fn late_unlocks_of_a_closed_description_leave_the_shared_lock_of_a_reused_owner_id() {
    let fixture = Fixture::start("flock-reused-owner-shared");
    let mut guest = fixture.server.mount("plain", "/tree");
    let host = File::open(fixture.tree("data.bin")).expect("opens");
    let file = guest.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let closed = guest.open(file, OFlags::RDONLY).expect("opens");
    let reopened = guest.open(file, OFlags::RDONLY).expect("opens");
    flock_whole(&mut guest, closed, REUSED_OWNER, lock_type::READ).expect("free");
    flock_whole(&mut guest, reopened, REUSED_OWNER, lock_type::READ).expect("shared locks share");

    flock_whole(&mut guest, closed, REUSED_OWNER, lock_type::UNLOCK)
        .expect("the late unlock of the closed description");
    assert_eq!(
        flock(&host, FlockOperation::NonBlockingLockExclusive),
        Err(Errno::WOULDBLOCK),
        "the late unlock of the closed description leaves the lock of the reopen"
    );
    guest
        .release_unlocking(closed, REUSED_OWNER)
        .expect("the late release of the closed description");
    assert_eq!(
        flock(&host, FlockOperation::NonBlockingLockExclusive),
        Err(Errno::WOULDBLOCK),
        "the late release of the closed description leaves the lock of the reopen"
    );

    flock_whole(&mut guest, reopened, REUSED_OWNER, lock_type::UNLOCK).expect("unlocks");
    flock(&host, FlockOperation::NonBlockingLockExclusive)
        .expect("the lock that stayed was the lock of the reopen");
}

#[test]
fn the_opens_of_a_synthesized_directory_exclude_each_other_across_mounts() {
    let fixture = Fixture::start("flock-synthesized");
    let mut holder = fixture.server.mount("deep", "/deep");
    let mut other = fixture.server.mount("deep", "/deep");

    let held = holder.open(ROOT, OFlags::RDONLY).expect("opens");
    flock_whole(&mut holder, held, 1, lock_type::WRITE)
        .expect("a synthesized directory takes a flock lock");

    let asking = other.open(ROOT, OFlags::RDONLY).expect("opens");
    assert_eq!(
        flock_whole(&mut other, asking, 1, lock_type::READ),
        Err(status::AGAIN),
        "the lock of another mount is in the way, whatever its owner id"
    );
    let inside = other.lookup(ROOT, "inside").expect("resolves").node_id;
    let beside = other.open(inside, OFlags::RDONLY).expect("opens");
    assert_eq!(
        flock_whole(&mut other, beside, 1, lock_type::WRITE),
        Ok(()),
        "another synthesized directory locks apart"
    );

    holder.release_unlocking(held, 1).expect("releases");
    assert_eq!(
        flock_whole(&mut other, asking, 1, lock_type::WRITE),
        Ok(()),
        "the unlocking release ended the lock"
    );
}

#[test]
fn shared_flock_locks_of_a_synthesized_directory_share() {
    let fixture = Fixture::start("flock-synthesized-shared");
    let mut first = fixture.server.mount("deep", "/deep");
    let mut second = fixture.server.mount("deep", "/deep");

    let first_handle = first.open(ROOT, OFlags::RDONLY).expect("opens");
    let second_handle = second.open(ROOT, OFlags::RDONLY).expect("opens");
    flock_whole(&mut first, first_handle, 1, lock_type::READ).expect("free");
    flock_whole(&mut second, second_handle, 2, lock_type::READ).expect("shared locks share");
    assert_eq!(
        flock_whole(&mut second, second_handle, 2, lock_type::WRITE),
        Err(status::AGAIN),
        "the shared lock of the other mount is in the way of an exclusive one"
    );
}

#[test]
fn the_flock_lock_of_a_synthesized_directory_ends_with_its_session() {
    let fixture = Fixture::start("flock-synthesized-teardown");
    let mut holder = fixture.server.mount("deep", "/deep");
    let mut other = fixture.server.mount("deep", "/deep");

    let held = holder.open(ROOT, OFlags::RDONLY).expect("opens");
    flock_whole(&mut holder, held, 1, lock_type::WRITE).expect("free");
    let asking = other.open(ROOT, OFlags::RDONLY).expect("opens");
    assert_eq!(
        flock_whole(&mut other, asking, 2, lock_type::WRITE),
        Err(status::AGAIN)
    );

    holder.disconnect(&fixture.server);
    assert_eq!(
        flock_whole(&mut other, asking, 2, lock_type::WRITE),
        Ok(()),
        "the session that held the lock is gone, and its lock with it"
    );
}

#[test]
fn a_waiting_flock_on_a_synthesized_directory_is_granted_once_the_holder_releases() {
    let fixture = Fixture::start("flock-synthesized-wait");
    let mut holder = fixture.server.mount("deep", "/deep");
    let mut waiter = fixture.server.mount("deep", "/deep");

    let held = holder.open(ROOT, OFlags::RDONLY).expect("opens");
    flock_whole(&mut holder, held, 1, lock_type::WRITE).expect("free");
    let asking = waiter.open(ROOT, OFlags::RDONLY).expect("opens");
    let waiting = waiter.send(
        0,
        &SetlkRequest {
            handle: U64::new(asking),
            lock: whole_file_lock(2, lock_type::WRITE),
            flags: U32::new(setlk_flags::WAIT | LockDomain::Flock.flags()),
            reserved: U32::ZERO,
        },
        &[],
    );
    waiter.fence();

    holder.release_unlocking(held, 1).expect("releases");
    assert_eq!(
        waiter.receive_status::<SetlkResponse>(),
        (waiting, 0),
        "the waiting lock is granted"
    );
}
