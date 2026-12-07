//! `Release` of a handle ends a lock request that waits through that handle
//! with `EBADF` while the blocking lock stays in place, and the server never
//! grants the lock to that request. Each test opens another handle on the file,
//! so the lock set of the file outlives `Release`.

#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::collections::HashMap;
use std::fs::File;

use rustix::fs::{FlockOperation, OFlags, flock};
use support::Dial as _;
use support::fixture::Fixture;
use support::wire::{ROOT, WireClient, status, whole_file_lock};
use voidport_proto::ops::file::{
    FileLock, FlushRequest, LockDomain, ReleaseRequest, SetlkRequest, lock_type, release_flags,
    setlk_flags,
};
use zerocopy::byteorder::little_endian::{U32, U64};

fn blocking_lock(handle: u64, lock: FileLock, domain: LockDomain) -> SetlkRequest {
    SetlkRequest {
        handle: U64::new(handle),
        lock,
        flags: U32::new(setlk_flags::WAIT | domain.flags()),
        reserved: U32::ZERO,
    }
}

/// The `Release` that the guest sends after the last descriptor of an open
/// file description closes. `description_owner` owns the record locks of the
/// description.
fn last_close(handle: u64, description_owner: u64) -> ReleaseRequest {
    ReleaseRequest {
        handle: U64::new(handle),
        lock_owner: U64::new(description_owner),
        flags: U32::ZERO,
        release_flags: U32::new(release_flags::UNLOCK),
    }
}

/// The `Release` that the guest sends without `release_flags::UNLOCK`, as
/// when process lock owners own the record locks of the file.
fn close_without_unlock(handle: u64) -> ReleaseRequest {
    ReleaseRequest {
        handle: U64::new(handle),
        lock_owner: U64::ZERO,
        flags: U32::ZERO,
        release_flags: U32::ZERO,
    }
}

/// Counts the lock requests that wait in every session of the server.
fn parked_lock_requests(fixture: &Fixture) -> usize {
    let sessions = fixture.server.service().sessions();
    let mut total = 0;
    sessions.walk(|session| total += session.locks().waiting_requests());
    total
}

/// Reads replies into `answered` until each of `requests` has one. The server
/// replies to a waiting request when the request ends, before or after the
/// replies to later requests.
fn await_answers(client: &mut WireClient, answered: &mut HashMap<u64, i32>, requests: &[u64]) {
    while !requests.iter().all(|id| answered.contains_key(id)) {
        let received = client.receive_message().expect("the server replies");
        let frame = received.parsed();
        let earlier = answered.insert(frame.request_id(), frame.status().expect("a reply"));
        assert_eq!(earlier, None, "the server replies to each request once");
    }
}

/// Sends the waiting `request`, waits until the server counts the request as
/// waiting, and sends `released`. Returns the status of the waiting request
/// after both requests have replies, while the blocking lock stays in place.
/// Then runs `after_release`, which removes the blocking lock and returns the
/// ids of the requests that `after_release` sent, and asserts status 0 for
/// each of them.
fn release_while_waiting(
    fixture: &Fixture,
    guest: &mut WireClient,
    request: &SetlkRequest,
    released: ReleaseRequest,
    after_release: impl FnOnce(&mut WireClient) -> Vec<u64>,
) -> i32 {
    let parked_before = parked_lock_requests(fixture);
    let waiting = guest.send(0, request, &[]);
    fixture
        .server
        .until(|| parked_lock_requests(fixture) == parked_before + 1);
    let release = guest.send(0, &released, &[]);
    let mut answered = HashMap::new();
    await_answers(guest, &mut answered, &[release, waiting]);
    assert_eq!(answered[&release], 0, "`Release` succeeds");
    assert_eq!(
        parked_lock_requests(fixture),
        parked_before,
        "the released request left the lock set"
    );
    let later = after_release(guest);
    await_answers(guest, &mut answered, &later);
    for id in &later {
        assert_eq!(answered[id], 0, "request {id} after `Release` succeeds");
    }
    answered[&waiting]
}

fn unlock(guest: &mut WireClient, handle: u64, owner: u64, domain: LockDomain) -> u64 {
    guest.send(
        0,
        &SetlkRequest {
            handle: U64::new(handle),
            lock: whole_file_lock(owner, lock_type::UNLOCK),
            flags: U32::new(domain.flags()),
            reserved: U32::ZERO,
        },
        &[],
    )
}

#[test]
fn release_ends_a_flock_request_waiting_on_another_handle() {
    let fixture = Fixture::start("released-flock-wait");
    let mut guest = fixture.server.mount("plain", "/tree");
    let host = File::open(fixture.tree("data.bin")).expect("opens");
    let file = guest.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let holding = guest.open(file, OFlags::RDONLY).expect("opens");
    let released = guest.open(file, OFlags::RDONLY).expect("opens");
    guest
        .flock(holding, whole_file_lock(1, lock_type::WRITE), false)
        .expect("free");

    let waited = release_while_waiting(
        &fixture,
        &mut guest,
        &blocking_lock(
            released,
            whole_file_lock(2, lock_type::WRITE),
            LockDomain::Flock,
        ),
        last_close(released, 2),
        |guest| vec![unlock(guest, holding, 1, LockDomain::Flock)],
    );

    assert_eq!(waited, status::BADF, "`Release` ended the request");
    flock(&host, FlockOperation::NonBlockingLockExclusive)
        .expect("the host file is free to `flock`");
}

#[test]
fn release_ends_a_flock_request_waiting_on_the_host() {
    let fixture = Fixture::start("released-flock-host-wait");
    let mut guest = fixture.server.mount("plain", "/tree");
    let host = File::open(fixture.tree("data.bin")).expect("opens");
    let file = guest.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let kept_open = guest.open(file, OFlags::RDONLY).expect("opens");
    let released = guest.open(file, OFlags::RDONLY).expect("opens");
    flock(&host, FlockOperation::NonBlockingLockExclusive).expect("free");

    let waited = release_while_waiting(
        &fixture,
        &mut guest,
        &blocking_lock(
            released,
            whole_file_lock(2, lock_type::WRITE),
            LockDomain::Flock,
        ),
        last_close(released, 2),
        |_| {
            flock(&host, FlockOperation::Unlock).expect("unlocks");
            Vec::new()
        },
    );

    assert_eq!(waited, status::BADF, "`Release` ended the request");
    flock(&host, FlockOperation::NonBlockingLockExclusive)
        .expect("the host file is free to `flock`");
    guest.release(kept_open).expect("releases");
}

#[test]
fn release_ends_a_description_lock_waiting_on_another_handle() {
    let fixture = Fixture::start("released-record-wait");
    let mut guest = fixture.server.mount("plain", "/tree");
    let mut other_mount = fixture.server.mount("plain", "/tree");
    let file = guest.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let holding = guest.open(file, OFlags::RDWR).expect("opens");
    let released = guest.open(file, OFlags::RDWR).expect("opens");
    guest
        .setlk(holding, whole_file_lock(1, lock_type::WRITE), false)
        .expect("free");

    let description_owner = 2;
    let waited = release_while_waiting(
        &fixture,
        &mut guest,
        &blocking_lock(
            released,
            whole_file_lock(description_owner, lock_type::WRITE),
            LockDomain::Record,
        ),
        last_close(released, description_owner),
        |guest| vec![unlock(guest, holding, 1, LockDomain::Record)],
    );

    assert_eq!(waited, status::BADF, "`Release` ended the request");
    let file = other_mount
        .lookup(ROOT, "data.bin")
        .expect("resolves")
        .node_id;
    let elsewhere = other_mount.open(file, OFlags::RDWR).expect("opens");
    other_mount
        .setlk(elsewhere, whole_file_lock(9, lock_type::WRITE), false)
        .expect("the range is free for another mount");
}

/// Another mount locks the file on the host, so the request of this mount
/// waits in `F_OFD_SETLKW`.
#[test]
fn release_ends_a_description_lock_waiting_on_the_host() {
    let fixture = Fixture::start("released-record-host-wait");
    let mut guest = fixture.server.mount("plain", "/tree");
    let mut other_mount = fixture.server.mount("plain", "/tree");
    let file = guest.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let kept_open = guest.open(file, OFlags::RDWR).expect("opens");
    let released = guest.open(file, OFlags::RDWR).expect("opens");
    let elsewhere = {
        let file = other_mount
            .lookup(ROOT, "data.bin")
            .expect("resolves")
            .node_id;
        other_mount.open(file, OFlags::RDWR).expect("opens")
    };
    other_mount
        .setlk(elsewhere, whole_file_lock(9, lock_type::WRITE), false)
        .expect("free");

    let description_owner = 2;
    let waited = release_while_waiting(
        &fixture,
        &mut guest,
        &blocking_lock(
            released,
            whole_file_lock(description_owner, lock_type::WRITE),
            LockDomain::Record,
        ),
        last_close(released, description_owner),
        |_| {
            other_mount
                .setlk(elsewhere, whole_file_lock(9, lock_type::UNLOCK), false)
                .expect("unlocks");
            Vec::new()
        },
    );

    assert_eq!(waited, status::BADF, "`Release` ended the request");
    other_mount
        .setlk(elsewhere, whole_file_lock(9, lock_type::WRITE), false)
        .expect("the range is free for another mount");
    guest.release(kept_open).expect("releases");
}

/// A process lock owner waits through one handle and another process lock
/// owner waits through a second handle. `Flush` of the first handle leaves
/// both requests waiting. `Release` without `release_flags::UNLOCK` ends the
/// request through the released handle with `EBADF`, and the server grants the
/// lock to the request through the second handle once holder 1 unlocks.
#[test]
fn release_without_unlock_ends_only_the_process_lock_request_through_that_handle() {
    let fixture = Fixture::start("released-process-lock-wait");
    let mut guest = fixture.server.mount("plain", "/tree");
    let mut other_mount = fixture.server.mount("plain", "/tree");
    let file = guest.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let holding = guest.open(file, OFlags::RDWR).expect("opens");
    let released = guest.open(file, OFlags::RDWR).expect("opens");
    let second = guest.open(file, OFlags::RDWR).expect("opens");
    guest
        .setlk(holding, whole_file_lock(1, lock_type::WRITE), false)
        .expect("free");
    let (released_owner, second_owner) = (2, 3);
    let parked = || parked_lock_requests(&fixture);

    let waiting_second = guest.send(
        0,
        &blocking_lock(
            second,
            whole_file_lock(second_owner, lock_type::WRITE),
            LockDomain::Record,
        ),
        &[],
    );
    fixture.server.until(|| parked() == 1);
    let waiting = guest.send(
        0,
        &blocking_lock(
            released,
            whole_file_lock(released_owner, lock_type::WRITE),
            LockDomain::Record,
        ),
        &[],
    );
    fixture.server.until(|| parked() == 2);
    let flush = guest.send(
        0,
        &FlushRequest {
            handle: U64::new(released),
            lock_owner: U64::new(released_owner),
        },
        &[],
    );
    let mut answered = HashMap::new();
    await_answers(&mut guest, &mut answered, &[flush]);
    assert_eq!(answered[&flush], 0, "`Flush` succeeds");
    assert_eq!(parked(), 2, "`Flush` leaves both requests waiting");

    let release = guest.send(0, &close_without_unlock(released), &[]);
    await_answers(&mut guest, &mut answered, &[release, waiting]);
    assert_eq!(answered[&release], 0, "`Release` succeeds");
    assert_eq!(
        answered[&waiting],
        status::BADF,
        "`Release` ended the request"
    );
    assert_eq!(parked(), 1, "the request through the second handle waits");
    assert!(!answered.contains_key(&waiting_second));

    let unlocked = unlock(&mut guest, holding, 1, LockDomain::Record);
    await_answers(&mut guest, &mut answered, &[unlocked, waiting_second]);
    assert_eq!(answered[&unlocked], 0, "holder 1 unlocks");
    assert_eq!(
        answered[&waiting_second], 0,
        "the server grants the lock to the request through the second handle"
    );
    let elsewhere = {
        let file = other_mount
            .lookup(ROOT, "data.bin")
            .expect("resolves")
            .node_id;
        other_mount.open(file, OFlags::RDWR).expect("opens")
    };
    assert_eq!(
        other_mount.setlk(elsewhere, whole_file_lock(9, lock_type::WRITE), false),
        Err(status::AGAIN),
        "the owner of the second request locks the file"
    );
    guest
        .setlk(
            second,
            whole_file_lock(second_owner, lock_type::UNLOCK),
            false,
        )
        .expect("unlocks");
    other_mount
        .setlk(elsewhere, whole_file_lock(9, lock_type::WRITE), false)
        .expect("the range is free for another mount");
}
