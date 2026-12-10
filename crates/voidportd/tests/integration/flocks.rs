#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs::File;

use rustix::fs::{FlockOperation, OFlags, flock};
use rustix::io::Errno;
use support::Dial as _;
use support::fixture::Fixture;
use support::wire::{
    ROOT, ShareNotification, WireClient, decode_notification, host_writer, open_request, recall_of,
    status, whole_file_lock,
};
use voidport_proto::frame::FrameKind;
use voidport_proto::message::ResponseOutcome;
use voidport_proto::ops::file::{
    FileLock, LockDomain, OpenResponse, ReadInto, ReadRequest, SetlkRequest, SetlkResponse,
    lock_type, setlk_flags,
};
use voidport_proto::ops::recall::RecalledRequest;
use zerocopy::byteorder::little_endian::{U32, U64};

/// The guest derives the lock holder id of a `flock(2)` lock from the address
/// of the open file description, and a description opened after a close
/// reuses that address while the unlock and the Release of the closed one are
/// still on their way to the server.
const REUSED_OWNER: u64 = 7;

fn flock_whole(client: &mut WireClient, handle: u64, owner: u64, kind: u32) -> Result<(), i32> {
    client.flock(handle, whole_file_lock(owner, kind), false)
}

fn range_lock(owner: u64, kind: u32, start: u64, end: u64) -> FileLock {
    FileLock {
        start: U64::new(start),
        end: U64::new(end),
        lock_type: U32::new(kind),
        pid: U32::ZERO,
        owner: U64::new(owner),
    }
}

fn parked_lock_requests(fixture: &Fixture) -> usize {
    let sessions = fixture.server.service().sessions();
    let mut total = 0;
    sessions.walk(|session| total += session.locks().waiting_requests());
    total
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

#[test]
fn non_blocking_record_and_flock_locks_do_not_deadlock_sibling_give_way() {
    let fixture = Fixture::start("nonblocking-lock-give-way");
    let mut holder = fixture.server.mount("plain", "/tree");
    let mut other = fixture.server.mount("plain", "/tree");
    other.lease_files();

    let holder_file = holder.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let held = holder.open(holder_file, OFlags::RDWR).expect("opens");
    holder
        .setlk(held, whole_file_lock(1, lock_type::WRITE), false)
        .expect("takes non-blocking record lock");

    let other_file = other.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let sibling = other.open(other_file, OFlags::RDWR).expect("opens");
    assert_eq!(
        other.setlk(sibling, whole_file_lock(2, lock_type::WRITE), false),
        Err(status::AGAIN),
        "holder record lock stays held on host after sibling give-way"
    );
    assert_eq!(
        other.setlk(sibling, whole_file_lock(2, lock_type::READ), false),
        Err(status::AGAIN),
        "holder exclusive record lock blocks sibling shared lock after give-way"
    );
    assert_eq!(other.read(sibling, 0, 10).expect("reads"), b"0123456789");
    assert_eq!(other.write(sibling, 0, b"BB").expect("writes"), 2);
    assert_eq!(holder.read(held, 0, 2).expect("holder reads"), b"BB");
    assert_eq!(holder.write(held, 0, b"AA").expect("holder writes"), 2);
    holder
        .setlk(held, whole_file_lock(1, lock_type::UNLOCK), false)
        .expect("unlocks record lock");
    other
        .setlk(sibling, whole_file_lock(2, lock_type::WRITE), false)
        .expect("sibling acquires record lock after unlock");
    other
        .setlk(sibling, whole_file_lock(2, lock_type::UNLOCK), false)
        .expect("sibling unlocks record lock");
    other.release(sibling).expect("releases sibling");

    flock_whole(&mut holder, held, 1, lock_type::WRITE).expect("takes non-blocking flock");
    let sibling = other.open(other_file, OFlags::RDWR).expect("reopens");
    assert_eq!(
        flock_whole(&mut other, sibling, 2, lock_type::WRITE),
        Err(status::AGAIN),
        "holder flock stays held on host after sibling give-way"
    );
    assert_eq!(
        flock_whole(&mut other, sibling, 2, lock_type::READ),
        Err(status::AGAIN),
        "holder exclusive flock blocks sibling shared flock after give-way"
    );
    assert_eq!(other.read(sibling, 0, 2).expect("reads"), b"AA");
    assert_eq!(other.write(sibling, 0, b"FF").expect("writes"), 2);
    assert_eq!(holder.read(held, 0, 2).expect("holder reads"), b"FF");
    assert_eq!(holder.write(held, 0, b"GG").expect("holder writes"), 2);
    flock_whole(&mut holder, held, 1, lock_type::UNLOCK).expect("unlocks flock");
    flock_whole(&mut other, sibling, 2, lock_type::WRITE).expect("sibling acquires flock");
    flock_whole(&mut other, sibling, 2, lock_type::UNLOCK).expect("sibling unlocks flock");
    other.release(sibling).expect("releases sibling");
    holder.release(held).expect("releases holder");
}

#[test]
fn ro_and_rw_handles_sharing_coherence_fd_preserve_record_locks_on_host() {
    let fixture = Fixture::start("shared-fd-lock-token");
    let mut guest = fixture.server.mount("plain", "/tree");
    let mut other = fixture.server.mount("plain", "/tree");

    let g_file = guest.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let o_file = other.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let other_h = other.open(o_file, OFlags::RDWR).expect("opens other");

    let rw = guest.open(g_file, OFlags::RDWR).expect("opens rw");
    let ro = guest.open(g_file, OFlags::RDONLY).expect("opens ro");

    guest
        .setlk(ro, range_lock(1, lock_type::READ, 0, 3), false)
        .expect("ro handle takes read lock");
    guest
        .setlk(rw, range_lock(2, lock_type::WRITE, 5, 8), false)
        .expect("rw handle takes write lock on another range");

    assert_eq!(
        other.setlk(other_h, range_lock(9, lock_type::WRITE, 0, 3), false),
        Err(status::AGAIN),
        "read lock on [0, 3] remains held on host when rw handle locks [5, 8]"
    );
    assert_eq!(
        other.setlk(other_h, range_lock(9, lock_type::READ, 5, 8), false),
        Err(status::AGAIN),
        "write lock on [5, 8] is held on host"
    );

    guest.release_unlocking(ro, 1).expect("releases ro");
    guest.release_unlocking(rw, 2).expect("releases rw");

    let ro2 = guest.open(g_file, OFlags::RDONLY).expect("opens ro first");
    guest
        .setlk(ro2, range_lock(3, lock_type::READ, 0, 3), false)
        .expect("ro handle takes read lock before widening");
    let rw2 = guest
        .open(g_file, OFlags::RDWR)
        .expect("widens shared fd to rw");
    guest
        .setlk(rw2, range_lock(4, lock_type::WRITE, 5, 8), false)
        .expect("rw handle takes write lock after fd upgrade");

    assert_eq!(
        other.setlk(other_h, range_lock(9, lock_type::WRITE, 0, 3), false),
        Err(status::AGAIN),
        "read lock survives real fd upgrade from RO to RW"
    );
    assert_eq!(
        other.setlk(other_h, range_lock(9, lock_type::READ, 5, 8), false),
        Err(status::AGAIN),
        "write lock after upgrade is held on host"
    );

    guest.release_unlocking(ro2, 3).expect("releases ro2");
    guest.release_unlocking(rw2, 4).expect("releases rw2");
    other.release(other_h).expect("releases other");
}

#[test]
fn page_cache_fill_succeeds_after_sibling_give_way_while_holding_lock() {
    let fixture = Fixture::start("page-fill-while-locked");
    assert!(
        support::grants_leases(fixture.graft_root()),
        "the fixture filesystem grants leases"
    );
    let mut holder = fixture.server.mount("plain", "/tree");
    let mut other = fixture.server.mount("plain", "/tree");
    let holder_file = holder.lookup(ROOT, "data.bin").expect("resolves").node_id;
    holder.lease_files();

    let (held, flags) = holder
        .open_replying(holder_file, OFlags::RDWR)
        .expect("opens cached");
    assert_eq!(flags, 0, "holder took a cached write lease");

    holder
        .setlk(held, whole_file_lock(1, lock_type::WRITE), false)
        .expect("holder takes non-blocking write record lock");

    let other_file = other.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let opening = other.send(other_file, &open_request(OFlags::RDWR), &[]);
    let recall = recall_of(&mut holder, holder_file);
    holder
        .recalled(holder_file, recall)
        .expect("holder acks give-way recall");

    let open_msg = other.receive_message().expect("other open completes");
    let open_frame = open_msg.parsed();
    assert_eq!(open_frame.request_id(), opening);
    let ResponseOutcome::Success(opened) = open_frame
        .response::<OpenResponse>()
        .expect("valid open response")
    else {
        panic!("sibling open succeeds");
    };
    let sibling = opened.body().handle.get();

    assert_eq!(
        other.setlk(sibling, whole_file_lock(2, lock_type::WRITE), false),
        Err(status::AGAIN),
        "holder lock remains active on host after give-way"
    );

    let fill_req = holder.send(0, &ReadRequest::new(held, 0, 10, ReadInto::PageCache), &[]);
    let mut fill_data = None;
    let mut stale_recall = None;
    while fill_data.is_none() || stale_recall.is_none() {
        let received = holder.receive_message().expect("holder receives");
        let frame = received.parsed();
        if frame.kind() == FrameKind::Notification {
            let ShareNotification::Recall {
                node_id, recall, ..
            } = decode_notification(&received)
            else {
                panic!("expected stale pages recall");
            };
            assert_eq!(node_id, holder_file);
            stale_recall = Some(recall);
        } else {
            assert_eq!(frame.request_id(), fill_req);
            assert_eq!(frame.status(), Ok(0));
            fill_data = Some(received.pieces.concat());
        }
    }
    assert_eq!(fill_data.as_deref(), Some(b"0123456789".as_slice()));
    holder
        .recalled(holder_file, stale_recall.expect("stale recall"))
        .expect("acks stale pages recall");

    let probe = other.send(
        0,
        &SetlkRequest {
            handle: U64::new(sibling),
            lock: whole_file_lock(2, lock_type::WRITE),
            flags: U32::new(LockDomain::Record.flags()),
            reserved: U32::ZERO,
        },
        &[],
    );
    let give_way_recall = recall_of(&mut holder, holder_file);
    holder
        .recalled(holder_file, give_way_recall)
        .expect("holder acks second give-way recall");
    assert_eq!(
        other.receive_status::<SetlkResponse>(),
        (probe, status::AGAIN),
        "holder lock stays active through page-cache fill"
    );

    holder
        .setlk(held, whole_file_lock(1, lock_type::UNLOCK), false)
        .expect("unlocks holder");
    other
        .setlk(sibling, whole_file_lock(2, lock_type::WRITE), false)
        .expect("sibling acquires lock after holder unlocks");
    other
        .setlk(sibling, whole_file_lock(2, lock_type::UNLOCK), false)
        .expect("unlocks sibling");
    holder.release(held).expect("releases holder");
    other.release(sibling).expect("releases sibling");
}

#[test]
fn open_with_o_trunc_truncates_existing_regular_file() {
    let fixture = Fixture::start("open-trunc-regular");
    let mut guest = fixture.server.mount("plain", "/tree");
    let path = fixture.tree("data.bin");
    let file = guest.lookup(ROOT, "data.bin").expect("resolves").node_id;

    let h1 = guest
        .open(file, OFlags::WRONLY | OFlags::TRUNC)
        .expect("opens with O_TRUNC");
    assert_eq!(guest.getattr(file).expect("stat").size.get(), 0);
    assert_eq!(std::fs::read(&path).expect("reads host"), b"");
    assert_eq!(guest.write(h1, 0, b"hello").expect("writes"), 5);
    guest.release(h1).expect("releases h1");
    assert_eq!(std::fs::read(&path).expect("reads host"), b"hello");

    let ro = guest.open(file, OFlags::RDONLY).expect("opens ro");
    let h2 = guest
        .open(file, OFlags::WRONLY | OFlags::TRUNC)
        .expect("opens with O_TRUNC while ro open");
    assert_eq!(guest.getattr(file).expect("stat").size.get(), 0);
    assert_eq!(guest.read(ro, 0, 16).expect("reads ro"), b"");
    assert_eq!(guest.write(h2, 0, b"world").expect("writes"), 5);
    guest.release(ro).expect("releases ro");
    guest.release(h2).expect("releases h2");
    assert_eq!(std::fs::read(&path).expect("reads host"), b"world");

    guest.lease_files();
    let rw = guest.open(file, OFlags::RDWR).expect("opens leased rw");
    assert_eq!(guest.read(rw, 0, 16).expect("reads"), b"world");
    let h3 = guest
        .open(file, OFlags::WRONLY | OFlags::TRUNC)
        .expect("opens with O_TRUNC while leased rw open");
    assert_eq!(guest.getattr(file).expect("stat").size.get(), 0);
    assert_eq!(guest.read(rw, 0, 16).expect("reads truncated"), b"");
    guest.release(h3).expect("releases h3");
    guest.release(rw).expect("releases rw");
    guest.relinquish().expect("relinquishes leases");
    assert_eq!(std::fs::read(&path).expect("reads host"), b"");
}

#[test]
fn blocking_setlk_remains_cancellable_after_page_recall() {
    let fixture = Fixture::start("cancel-lock-after-recall");
    assert!(
        support::grants_leases(fixture.graft_root()),
        "the fixture filesystem grants leases"
    );
    let recall_path = fixture.tree("recall_target.bin");
    std::fs::write(&recall_path, b"recall-me").expect("creates recall target");

    let mut waiter = fixture.server.mount("plain", "/tree");
    let mut other = fixture.server.mount("plain", "/tree");
    let recall_node = waiter
        .lookup(ROOT, "recall_target.bin")
        .expect("resolves recall target")
        .node_id;
    let lock_node = waiter.lookup(ROOT, "data.bin").expect("resolves").node_id;
    waiter.lease_files();

    let (recall_h, recall_flags) = waiter
        .open_replying(recall_node, OFlags::RDONLY)
        .expect("opens recall target leased");
    assert_eq!(recall_flags, 0, "took read lease on recall target");

    let other_node = other.lookup(ROOT, "data.bin").expect("resolves").node_id;
    let other_h = other.open(other_node, OFlags::RDWR).expect("opens other");
    other
        .setlk(other_h, whole_file_lock(1, lock_type::WRITE), false)
        .expect("other takes write lock");

    let waiter_h = waiter
        .open(lock_node, OFlags::RDWR)
        .expect("opens lock file");

    let parked_before = parked_lock_requests(&fixture);
    let waiting_req = waiter.send(
        0,
        &SetlkRequest {
            handle: U64::new(waiter_h),
            lock: whole_file_lock(2, lock_type::WRITE),
            flags: U32::new(setlk_flags::WAIT | LockDomain::Record.flags()),
            reserved: U32::ZERO,
        },
        &[],
    );
    fixture
        .server
        .until(|| parked_lock_requests(&fixture) == parked_before + 1);
    waiter.assert_getattr_answered(ROOT);
    let conflict = other
        .getlk(other_h, whole_file_lock(99, lock_type::WRITE))
        .expect("getlk probes held lock");
    assert_eq!(
        conflict.lock_type.get(),
        lock_type::WRITE,
        "other still holds the conflicting write lock while waiter is parked"
    );

    let host_open = host_writer(&recall_path);
    assert_eq!(
        host_open.err().and_then(|e| Errno::from_io_error(&e)),
        Some(Errno::WOULDBLOCK),
        "host writer breaks the read lease"
    );
    let recall_id = recall_of(&mut waiter, recall_node);
    let ack_req = waiter.send(
        recall_node,
        &RecalledRequest {
            recall: U64::new(recall_id),
        },
        &[],
    );
    let ack_msg = waiter.receive_message().expect("recalled ack reply");
    let ack_frame = ack_msg.parsed();
    assert_eq!(ack_frame.request_id(), ack_req);
    assert_eq!(ack_frame.status(), Ok(0));
    assert_eq!(
        parked_lock_requests(&fixture),
        parked_before + 1,
        "blocking setlk remains parked after page recall ack"
    );

    waiter.cancel(waiting_req);
    let cancelled_msg = waiter.receive_message().expect("cancelled setlk reply");
    let cancelled_frame = cancelled_msg.parsed();
    assert_eq!(cancelled_frame.request_id(), waiting_req);
    assert_eq!(
        cancelled_frame.status(),
        Ok(status::INTR),
        "blocking setlk remains cancellable after a page recall"
    );
    fixture
        .server
        .until(|| parked_lock_requests(&fixture) == parked_before);

    other
        .setlk(other_h, whole_file_lock(1, lock_type::UNLOCK), false)
        .expect("other unlocks");
    other.release(other_h).expect("releases other");
    waiter
        .release(waiter_h)
        .expect("releases waiter lock handle");
    waiter.release(recall_h).expect("releases recall handle");
}

#[test]
fn o_trunc_on_non_regular_files_does_not_strip_privileged_bits_or_truncate() {
    let fixture = Fixture::start("open-non-regular-trunc");
    let mut guest = fixture.server.mount("plain", "/tree");

    let fifo = guest
        .mknod(
            ROOT,
            "pipe.fifo",
            rustix::fs::FileType::Fifo.as_raw_mode() | 0o4644,
        )
        .expect("creates setuid fifo")
        .node_id;
    let enxio = -Errno::NXIO.raw_os_error();
    assert_eq!(
        guest.open(fifo, OFlags::WRONLY | OFlags::NONBLOCK),
        Err(enxio),
        "opening a FIFO O_WRONLY|O_NONBLOCK with no reader returns ENXIO"
    );
    let h = guest
        .open(fifo, OFlags::RDWR | OFlags::TRUNC)
        .expect("opening a FIFO O_RDWR|O_TRUNC succeeds");
    assert_eq!(
        guest.getattr(fifo).expect("stat fifo").mode.get() & 0o7777,
        0o4644,
        "O_TRUNC on a FIFO must not strip privileged bits"
    );
    guest.release(h).expect("releases fifo");

    let link = guest
        .symlink(ROOT, "data.link", "data.bin")
        .expect("creates symlink")
        .node_id;
    assert!(
        guest.open(link, OFlags::WRONLY | OFlags::TRUNC).is_err(),
        "opening a symlink node with O_TRUNC fails cleanly"
    );
    assert_eq!(
        std::fs::read(fixture.tree("data.bin")).expect("reads target"),
        b"0123456789",
        "O_TRUNC on a non-regular symlink node must not truncate its target"
    );
}
