//! Whether a filesystem grants a lease depends on the filesystem, so every test
//! asks it first, on a separate file in the same directory.

use voidport_test_server as support;

use std::fs::{self, File, OpenOptions};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::Path;

use rustix::fs::{OFlags, inotify};
use rustix::io::Errno;
use support::Dial as _;
use support::fixture::Fixture;
use support::wire::Received;
use support::wire::{
    ROOT, ShareNotification, WireClient, decode_notification, host_writer, open_request,
    read_reply, recall_of, status,
};
use voidport_control::{NamespaceName, Request, Rule, ShareMode};
use voidport_proto::frame::FrameKind;
use voidport_proto::message::ResponseOutcome;
use voidport_proto::ops::file::open_flags::{KEEP_CACHE, UNCACHED};
use voidport_proto::ops::file::{
    FileLock, OpenResponse, ReadInto, ReadRequest, ReleaseRequest, lock_type,
};
use voidport_proto::ops::recall::{Grants, RecalledRequest, RelinquishRequest, RenewRequest};
use voidport_session::Window;
use voidportd::host::lease;
use voidportd::host::lock::{self, LockKind, LockRange};
use zerocopy::byteorder::little_endian::{U32, U64};

const DATA: &[u8] = b"0123456789";

fn leased_reply(directory: &Path) -> u32 {
    if support::grants_leases(directory) {
        KEEP_CACHE
    } else {
        UNCACHED
    }
}

/// The reply of the open that gets the lease, given by `held`: it caches no pages
/// beyond its handle, so the guest drops the pages it read before the lease.
fn taken(held: u32) -> u32 {
    if held == KEEP_CACHE { 0 } else { held }
}

fn mounted(fixture: &Fixture, subscribe: bool) -> (WireClient, u64) {
    let mut guest = fixture.server.mount("plain", "/tree");
    let file = guest.lookup(ROOT, "data.bin").expect("the file").node_id;
    if subscribe {
        guest.lease_files();
    }
    (guest, file)
}

fn leased(fixture: &Fixture) -> (WireClient, u64) {
    assert_eq!(
        leased_reply(fixture.graft_root()),
        KEEP_CACHE,
        "the filesystem of the fixture grants a lease"
    );
    let (mut guest, file) = mounted(fixture, true);
    assert_eq!(read_reply(&mut guest, file), 0);
    assert_eq!(read_reply(&mut guest, file), KEEP_CACHE);
    (guest, file)
}

fn held_back(path: &Path) -> bool {
    refused(host_writer(path))
}

fn reader_held_back(path: &Path) -> bool {
    refused(
        OpenOptions::new()
            .read(true)
            .custom_flags(OFlags::NONBLOCK.bits().cast_signed())
            .open(path),
    )
}

fn refused(opened: io::Result<File>) -> bool {
    match opened {
        Ok(_) => false,
        Err(error) => {
            assert_eq!(Errno::from_io_error(&error), Some(Errno::WOULDBLOCK));
            true
        }
    }
}

fn writing(fixture: &Fixture) -> (WireClient, u64, u64) {
    assert_eq!(
        leased_reply(fixture.graft_root()),
        KEEP_CACHE,
        "the filesystem of the fixture grants a lease"
    );
    let (mut guest, file) = mounted(fixture, true);
    let (written, flags) = guest
        .open_replying(file, OFlags::RDWR)
        .expect("the file opens");
    assert_eq!(flags, 0, "the pages of the handle are cached");
    (guest, file, written)
}

#[test]
fn the_open_reply_relays_whether_the_file_is_leased() {
    let fixture = Fixture::start("lease-relayed");
    let path = fixture.tree("data.bin");
    let held = leased_reply(fixture.graft_root());
    let (mut guest, file) = mounted(&fixture, true);

    let writer = OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("the host writer opens");
    assert_eq!(read_reply(&mut guest, file), UNCACHED);

    drop(writer);
    assert_eq!(read_reply(&mut guest, file), taken(held));
    assert_eq!(read_reply(&mut guest, file), held);
}

#[test]
fn opens_reuse_the_pages_only_after_the_guest_kernel_finished_an_open_under_the_lease() {
    let fixture = Fixture::start("lease-covered");
    let held = leased_reply(fixture.graft_root());
    let (mut guest, file) = mounted(&fixture, true);

    let (first, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, taken(held));
    let (second, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, taken(held));

    drop(guest.read(second, 0, 1).expect("the handle reads"));
    assert_eq!(read_reply(&mut guest, file), held);
    guest.release(first).expect("the handle releases");
    guest.release(second).expect("the handle releases");
}

#[test]
fn a_host_writer_waits_until_the_guest_has_dropped_the_pages() {
    let fixture = Fixture::start("lease-recalled");
    let path = fixture.tree("data.bin");
    let (mut guest, file) = leased(&fixture);

    assert!(held_back(&path), "the lease outlives the handle");
    let recall = recall_of(&mut guest, file);
    assert!(held_back(&path), "the writer waits for the reply");
    assert_eq!(
        read_reply(&mut guest, file),
        UNCACHED,
        "an open while the pages are recalled caches none"
    );

    guest.recalled(file, recall).expect("the reply is received");
    assert!(
        !held_back(&path),
        "the writer goes ahead once the guest replied"
    );
    guest
        .recalled(file, recall)
        .expect("a reply sent again is received the same way");
}

#[test]
fn a_recall_without_a_reply_is_sent_again_on_the_next_subscription() {
    let fixture = Fixture::start("lease-resent");
    let path = fixture.tree("data.bin");
    let (mut guest, file) = leased(&fixture);
    assert!(held_back(&path));
    let recall = recall_of(&mut guest, file);

    guest.unsubscribe().expect("the session unsubscribes");
    guest.subscribe().expect("the session subscribes again");
    // The recall and the snapshot are queued together, in either order.
    let (mut again, mut snapshot) = (None, false);
    while again.is_none() || !snapshot {
        match guest.share_event() {
            ShareNotification::Recall {
                node_id, recall, ..
            } => again = Some((node_id, recall)),
            ShareNotification::SnapshotEnd => snapshot = true,
            _ => {}
        }
    }
    assert_eq!(again, Some((file, recall)));

    guest.recalled(file, recall).expect("the reply is received");
    assert!(!held_back(&path));
}

#[test]
fn a_session_without_a_subscription_is_not_leased_a_file() {
    let fixture = Fixture::start("lease-unsubscribed");
    let path = fixture.tree("data.bin");
    let (mut guest, file) = mounted(&fixture, false);

    assert_eq!(read_reply(&mut guest, file), UNCACHED);
    assert!(!held_back(&path));
}

#[test]
fn an_open_for_writing_takes_a_write_lease_once_the_read_lease_is_recalled() {
    let fixture = Fixture::start("lease-written");
    let path = fixture.tree("data.bin");
    let (mut guest, file) = leased(&fixture);

    let opening = guest.send(file, &open_request(OFlags::RDWR), &[]);
    let recall = recall_of(&mut guest, file);
    assert!(
        held_back(&path),
        "the read lease remains until the guest replies"
    );
    assert_eq!(
        read_reply(&mut guest, file),
        UNCACHED,
        "an open while the pages are recalled caches none"
    );

    // The open for writing gets its reply once the recall closed, before or
    // after the reply to the recall.
    let replying = guest.send(
        file,
        &RecalledRequest {
            recall: U64::new(recall),
        },
        &[],
    );
    let mut written = None;
    for _ in 0..2 {
        let received = guest.receive_message().expect("the server replies");
        let frame = received.parsed();
        if frame.request_id() == opening {
            let ResponseOutcome::Success(opened) =
                frame.response::<OpenResponse>().expect("an open reply")
            else {
                panic!("the file opens for writing");
            };
            written = Some((opened.body().handle.get(), opened.body().flags.get()));
        } else {
            assert_eq!(frame.request_id(), replying);
            assert_eq!(
                frame.status().expect("a reply"),
                0,
                "the reply to the recall is received"
            );
        }
    }
    let (written, flags) = written.expect("the open for writing got its reply");
    assert_eq!(flags, 0, "the pages of the written file are cached");
    assert_eq!(
        read_reply(&mut guest, file),
        0,
        "a reader of the session reads through its description"
    );

    assert!(reader_held_back(&path));
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    assert!(
        !reader_held_back(&path),
        "the reader goes ahead once the guest replied"
    );
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    guest.release(written).expect("the handle releases");
}

#[test]
fn a_second_open_for_writing_waits_for_the_recall_of_the_first() {
    let fixture = Fixture::start("lease-written-twice");
    let (mut guest, file) = leased(&fixture);
    let writing = open_request(OFlags::RDWR);

    let first = guest.send(file, &writing, &[]);
    let recall = recall_of(&mut guest, file);
    let second = guest.send(file, &writing, &[]);
    guest.assert_getattr_answered(ROOT);

    let replying = guest.send(
        file,
        &RecalledRequest {
            recall: U64::new(recall),
        },
        &[],
    );
    let mut replied: Vec<u64> = (0..3)
        .map(|_| {
            let received = guest.receive_message().expect("the server replies");
            let frame = received.parsed();
            assert_eq!(frame.status().expect("a reply"), 0);
            frame.request_id()
        })
        .collect();
    replied.sort_unstable();
    assert_eq!(replied, [first, second, replying]);
    guest
        .renew()
        .map(drop)
        .expect("no recall is left open, so the window renews");
}

#[test]
fn an_open_for_writing_while_the_host_has_the_file_open_is_uncached() {
    let fixture = Fixture::start("lease-written-beside");
    let path = fixture.tree("data.bin");
    assert_eq!(leased_reply(fixture.graft_root()), KEEP_CACHE);
    let (mut guest, file) = mounted(&fixture, true);

    let reader = File::open(&path).expect("the host reader opens");
    let (written, flags) = guest
        .open_replying(file, OFlags::RDWR)
        .expect("the file opens");
    assert_eq!(flags, UNCACHED);
    drop(reader);
    assert_eq!(
        read_reply(&mut guest, file),
        0,
        "the uncached writer reads and writes through the session's one \
         description, which keeps no lease from it"
    );
    guest.release(written).expect("the handle releases");
}

#[test]
fn a_handle_the_session_opened_while_it_waited_keeps_no_lease_from_its_writer() {
    let fixture = Fixture::start("lease-own-handle");
    let path = fixture.tree("data.bin");
    let (mut guest, file) = leased(&fixture);
    let (_cached, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, KEEP_CACHE);

    assert!(held_back(&path));
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    let writer = OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("the host writer goes ahead");
    let (beside, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(
        flags, UNCACHED,
        "an open while the handles wait caches none"
    );
    let read = send_read(&mut guest, beside, 10);
    drop(writer);
    let replies = replied_and_settled(&mut guest, &[read], file);
    assert_eq!(replies[0].pieces.concat(), DATA);

    let opening = guest.send(file, &open_request(OFlags::RDWR), &[]);
    let recall = recall_of(&mut guest, file);
    let replying = guest.send(
        file,
        &RecalledRequest {
            recall: U64::new(recall),
        },
        &[],
    );
    let replies = replied_and_settled(&mut guest, &[opening, replying], file);
    let ResponseOutcome::Success(opened) = replies[0]
        .parsed()
        .response::<OpenResponse>()
        .expect("an open reply")
    else {
        panic!("the file opens for writing");
    };
    assert_eq!(opened.body().flags.get(), 0, "the pages are cached");
    assert_eq!(
        guest.read(beside, 0, 10).expect("the handle reads"),
        DATA,
        "the handles of the session go on under the write lease"
    );
    assert!(reader_held_back(&path), "nothing else may open the file");
}

#[test]
fn the_handles_of_a_writing_guest_wait_until_a_host_reader_closes_the_file() {
    let fixture = Fixture::start("lease-written-waits");
    let path = fixture.tree("data.bin");
    let (mut guest, file, written) = writing(&fixture);
    assert_eq!(
        guest.write(written, 0, b"guest").expect("the guest writes"),
        5
    );

    assert!(reader_held_back(&path));
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    let reader = File::open(&path).expect("the host reader goes ahead");
    let mut seen = [0u8; 5];
    reader.read_exact_at(&mut seen, 0).expect("the host reads");
    assert_eq!(&seen, b"guest", "the host reads what the guest wrote");

    let (write, bytes) = guest.write_request(written, 5, b"again");
    guest.send_bytes(&bytes);
    let read = send_read(&mut guest, written, 5);
    guest.assert_getattr_answered(ROOT);

    drop(reader);
    let replies = replied_and_settled(&mut guest, &[write, read], file);
    assert_eq!(replies[0].parsed().status().expect("a reply"), 0);
    assert_eq!(replies[1].pieces.concat(), b"guest");
    assert_eq!(
        guest.read(written, 0, 64).expect("the guest reads"),
        b"guestagain"
    );
}

#[test]
fn a_cancelled_write_that_waits_for_a_host_reader_writes_nothing() {
    let fixture = Fixture::start("lease-cancelled-write");
    let path = fixture.tree("data.bin");
    let (mut guest, file, written) = writing(&fixture);
    assert!(reader_held_back(&path));
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    let reader = File::open(&path).expect("the host reader goes ahead");

    let (write, bytes) = guest.write_request(written, 0, b"guest");
    guest.send_bytes(&bytes);
    guest.cancel(write);
    assert_eq!(guest.receive_written(), (write, Err(status::INTR)));

    drop(reader);
    let read = send_read(&mut guest, written, 64);
    assert_eq!(
        read_and_settle(&mut guest, read, file),
        DATA,
        "the cancelled write wrote nothing"
    );
}

#[test]
fn another_session_opening_the_file_recalls_the_writing_session_first() {
    let fixture = Fixture::start("lease-written-shared");
    let (mut guest, file, written) = writing(&fixture);
    assert_eq!(
        guest.write(written, 0, b"first").expect("the guest writes"),
        5
    );
    let (mut other, other_file) = mounted(&fixture, true);

    let opening = other.send(other_file, &open_request(OFlags::RDONLY), &[]);
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    let opened = other.receive_message().expect("the open receives a reply");
    let frame = opened.parsed();
    assert_eq!(frame.request_id(), opening);
    let ResponseOutcome::Success(opened) = frame.response::<OpenResponse>().expect("an open reply")
    else {
        panic!("the other session opens the file");
    };
    let handle = opened.body().handle.get();
    assert_eq!(
        opened.body().flags.get(),
        0,
        "the writing session's handles wait, so the other session is leased \
         the file"
    );
    assert_eq!(
        other.read(handle, 0, 5).expect("the other session reads"),
        b"first"
    );

    let read = send_read(&mut guest, written, 5);
    guest.assert_getattr_answered(ROOT);
    let released = send_release(&mut other, handle);
    drop(replied_and_settled(&mut other, &[released], other_file));
    let replies = replied_and_settled(&mut guest, &[read], file);
    assert_eq!(replies[0].pieces.concat(), b"first");
}

#[test]
fn a_write_while_the_cached_handles_wait_closes_the_unleased_description_of_another_session() {
    let fixture = Fixture::start("lease-wait-ends");
    let path = fixture.tree("data.bin");
    let (mut guest, file, cached) = writing(&fixture);

    assert!(held_back(&path));
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    let writer = host_writer(&path).expect("the host writer goes ahead");
    let (mut other, other_file) = mounted(&fixture, true);
    let (reading, flags) = other
        .open_replying(other_file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, UNCACHED);
    drop(writer);

    // The description of the other session holds no lease, so the write that
    // waits for the lease closes it, and the lease gained again recalls the
    // pages of the cached handle.
    let (again, flags) = guest
        .open_replying(file, OFlags::RDWR)
        .expect("the file opens");
    assert_eq!(
        flags, UNCACHED,
        "an open while the cached handles wait caches none"
    );
    let (write, bytes) = guest.write_request(again, 0, b"guest");
    guest.send_bytes(&bytes);
    let replies = replied_and_settled(&mut guest, &[write], file);
    assert_eq!(replies[0].parsed().status().expect("a reply"), 0);

    // The other session opens its description again, once the write lease is
    // recalled.
    let read = send_read(&mut other, reading, 5);
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    let read_reply = other.receive_message().expect("the read is replied to");
    assert_eq!(read_reply.parsed().request_id(), read);
    assert_eq!(read_reply.pieces.concat(), b"guest");
    let released = send_release(&mut guest, cached);
    assert_eq!(statuses(&mut guest, &[released]), [0]);
}

/// The guest kernel forgets an inode whose pages it dropped, as it does with
/// one that a rename replaced, and the forget can reach the server before the
/// reply to the recall that dropped them. The open of the other session holds
/// the lease meanwhile.
#[test]
fn a_reply_to_a_recall_gives_the_lease_up_after_the_guest_forgot_the_node() {
    let fixture = Fixture::start("lease-forgotten");
    let path = fixture.tree("data.bin");
    let (mut first, file) = leased(&fixture);
    let (mut second, second_file) = mounted(&fixture, false);

    let opening = second.send(second_file, &open_request(OFlags::RDWR), &[]);
    let recall = recall_of(&mut first, file);
    first.forget(file, 1);
    first.fence();
    first.recalled(file, recall).expect("the reply is received");
    assert!(!held_back(&path), "the reply gave the read lease up");
    assert_eq!(
        statuses(&mut second, &[opening]),
        [0],
        "the open for writing goes on"
    );
}

#[test]
fn two_sessions_that_read_the_file_hand_it_over_to_the_one_that_writes() {
    let fixture = Fixture::start("lease-two-sessions");
    let (mut first, file) = leased(&fixture);
    let (cached, flags) = first
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, KEEP_CACHE);
    let (mut second, second_file) = leased(&fixture);
    let (reading, flags) = second
        .open_replying(second_file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, KEEP_CACHE, "both sessions have a read lease");

    let opening = first.send(file, &open_request(OFlags::RDWR), &[]);
    let recall = recall_of(&mut second, second_file);
    second
        .recalled(second_file, recall)
        .expect("the reply is received");
    let recall = recall_of(&mut first, file);
    let replying = first.send(
        file,
        &RecalledRequest {
            recall: U64::new(recall),
        },
        &[],
    );
    let replies = replied_and_settled(&mut first, &[opening, replying], file);
    let ResponseOutcome::Success(opened) = replies[0]
        .parsed()
        .response::<OpenResponse>()
        .expect("an open reply")
    else {
        panic!("the file opens for writing");
    };
    assert_eq!(
        opened.body().flags.get(),
        0,
        "the writing session is leased the file"
    );
    let written = opened.body().handle.get();
    assert_eq!(
        first
            .write(written, 0, b"first")
            .expect("the session writes"),
        5
    );
    assert_eq!(
        first.read(cached, 0, 5).expect("the session reads"),
        b"first"
    );

    // The read of the second session, whose cached handle waits, recalls the
    // write lease, and the read lease it gains recalls the pages it cached
    // before.
    let read = send_read(&mut second, reading, 5);
    let recall = recall_of(&mut first, file);
    first.recalled(file, recall).expect("the reply is received");
    let replies = replied_and_settled(&mut second, &[read], second_file);
    assert_eq!(replies[0].pieces.concat(), b"first");
    first.release(written).expect("the handle releases");
    let released = send_release(&mut first, cached);
    assert_eq!(statuses(&mut first, &[released]), [0]);
}

#[test]
fn the_locks_of_a_writing_guest_hold_against_host_processes() {
    let fixture = Fixture::start("lease-written-locks");
    let path = fixture.tree("data.bin");
    let (mut guest, file, written) = writing(&fixture);
    let lock = FileLock {
        start: U64::ZERO,
        end: U64::new(9),
        owner: U64::new(1),
        pid: U32::new(1),
        lock_type: U32::new(lock_type::WRITE),
    };
    guest.setlk(written, lock, false).expect("the guest locks");
    assert!(
        reader_held_back(&path),
        "the lock lies on the description under the write lease"
    );

    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    let reader = File::open(&path).expect("the host reader goes ahead");
    let conflict = lock::test(reader.as_fd(), LockKind::Read, LockRange::new(0, 9))
        .expect("the host tests the lock");
    assert_eq!(
        conflict.map(|conflict| conflict.kind),
        Some(LockKind::Write),
        "the guest's lock still applies against a host process after the lease broke"
    );
}

#[test]
fn appends_of_a_writing_guest_land_at_the_end_of_the_file() {
    let fixture = Fixture::start("lease-written-appends");
    let path = fixture.tree("data.bin");
    let (mut guest, file, written) = writing(&fixture);
    let appending = guest
        .open(file, OFlags::RDWR | OFlags::APPEND)
        .expect("the file opens to append");

    assert_eq!(
        guest
            .write(appending, 0, b"tail")
            .expect("the guest appends"),
        4
    );
    assert_eq!(
        fs::metadata(&path).expect("the file stats").len(),
        (DATA.len() + 4) as u64
    );
    assert_eq!(
        guest
            .read(written, 0, 64)
            .expect("the guest reads the file"),
        [DATA, b"tail"].concat()
    );
}

#[test]
fn a_lease_tried_again_while_a_host_reader_stays_opens_and_closes_nothing() {
    let fixture = Fixture::start("lease-tried-quietly");
    let path = fixture.tree("data.bin");
    let (mut guest, file, written) = writing(&fixture);
    assert!(reader_held_back(&path));
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    let reader = File::open(&path).expect("the host reader goes ahead");

    // From here on the host kernel reports every open of the file, and every
    // close of a description open for writing, which only the server has.
    let seen = inotify::init(inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK)
        .expect("an inotify instance");
    inotify::add_watch(
        &seen,
        &path,
        inotify::WatchFlags::OPEN | inotify::WatchFlags::CLOSE_WRITE,
    )
    .map(drop)
    .expect("the file is watched");

    // A second host reader opens and closes the file, and a read of the
    // session waits: both try the lease again, which the first reader has
    // and the server does not get.
    drop(File::open(&path).expect("a second host reader opens"));
    let read = send_read(&mut guest, written, 5);
    guest.assert_getattr_answered(ROOT);

    drop(reader);
    let replies = replied_and_settled(&mut guest, &[read], file);
    assert_eq!(replies[0].pieces.concat(), &DATA[..5]);
    assert_eq!(
        events(&seen),
        [inotify::ReadFlags::OPEN],
        "the host kernel saw the open of the second reader, and no open or close by the server"
    );
}

fn events(inotify: &OwnedFd) -> Vec<inotify::ReadFlags> {
    let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
    let mut reader = inotify::Reader::new(inotify, &mut buffer);
    let mut events = Vec::new();
    loop {
        match reader.next() {
            Ok(event) => events.push(event.events()),
            Err(Errno::AGAIN) => return events,
            Err(errno) => panic!("the events of the file cannot be read: {errno}"),
        }
    }
}

fn send_read(guest: &mut WireClient, handle: u64, size: u32) -> u64 {
    guest.send(0, &ReadRequest::new(handle, 0, size, ReadInto::Caller), &[])
}

/// A read into the page cache of the guest, as a fault on a mapping sends it.
fn send_page_cache_read(guest: &mut WireClient, handle: u64, size: u32) -> u64 {
    guest.send(
        0,
        &ReadRequest::new(handle, 0, size, ReadInto::PageCache),
        &[],
    )
}

fn send_release(guest: &mut WireClient, handle: u64) -> u64 {
    guest.send(
        0,
        &ReleaseRequest {
            handle: U64::new(handle),
            lock_owner: U64::ZERO,
            flags: U32::ZERO,
            release_flags: U32::ZERO,
        },
        &[],
    )
}

fn statuses(guest: &mut WireClient, requests: &[u64]) -> Vec<i32> {
    let mut statuses = vec![0; requests.len()];
    for _ in requests {
        let received = guest.receive_message().expect("the server replies");
        let frame = received.parsed();
        let at = requests
            .iter()
            .position(|request| *request == frame.request_id())
            .expect("a reply to one of the requests");
        statuses[at] = frame.status().expect("a reply");
    }
    statuses
}

fn replied_and_settled(guest: &mut WireClient, requests: &[u64], file: u64) -> Vec<Received> {
    let mut replies: Vec<Option<Received>> = requests.iter().map(|_| None).collect();
    let mut recall = None;
    while recall.is_none() || replies.iter().any(Option::is_none) {
        let received = guest.receive_message().expect("the server sends");
        let frame = received.parsed();
        if frame.kind() == FrameKind::Notification {
            let ShareNotification::Recall {
                node_id,
                recall: id,
                ..
            } = decode_notification(&received)
            else {
                panic!("the lease gained again recalls the pages");
            };
            assert_eq!(node_id, file);
            recall = Some(id);
        } else {
            let at = requests
                .iter()
                .position(|request| *request == frame.request_id())
                .expect("a reply to one of the requests");
            replies[at] = Some(received);
        }
    }
    let recall = recall.expect("a recall");
    guest.recalled(file, recall).expect("the reply is received");
    replies.into_iter().flatten().collect()
}

fn read_and_settle(guest: &mut WireClient, read: u64, file: u64) -> Vec<u8> {
    let mut replies = replied_and_settled(guest, &[read], file);
    replies.remove(0).pieces.concat()
}

#[test]
fn a_cached_handle_reads_once_the_host_writer_has_closed_the_file() {
    let fixture = Fixture::start("lease-waited");
    let path = fixture.tree("data.bin");
    assert_eq!(leased_reply(fixture.graft_root()), KEEP_CACHE);
    let (mut guest, file) = mounted(&fixture, true);
    let writer = OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("the host writer opens");
    let (uncached, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, UNCACHED);
    drop(writer);
    assert_eq!(read_reply(&mut guest, file), 0);
    let (cached, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, KEEP_CACHE);

    assert!(held_back(&path));
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    let writer = OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("the host writer goes ahead");
    writer.write_all_at(b"written", 0).expect("the host writes");
    let (joined, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(
        flags, UNCACHED,
        "an open while the cached handles wait caches none"
    );

    let read = send_read(&mut guest, cached, 7);
    // A private mapping of the uncached handle would read into the pages the
    // cached handle reads from, so its reads wait too.
    let beside = send_page_cache_read(&mut guest, uncached, 7);
    let joining = send_page_cache_read(&mut guest, joined, 7);
    guest.assert_getattr_answered(ROOT);

    drop(writer);
    let replies = replied_and_settled(&mut guest, &[read, beside, joining], file);
    for reply in &replies {
        assert_eq!(reply.pieces.concat(), b"written");
    }
    guest.release(joined).expect("the handle releases");
    guest.release(uncached).expect("the handle releases");
    assert_eq!(
        read_reply(&mut guest, file),
        KEEP_CACHE,
        "the file is leased again"
    );
}

#[test]
fn a_cached_handle_reads_once_a_host_truncate_by_path_is_done() {
    let fixture = Fixture::start("lease-truncated");
    let path = fixture.tree("data.bin");
    let (mut guest, file) = leased(&fixture);
    let (cached, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, KEEP_CACHE);

    // A truncate by path opens nothing, so no close ever follows it.
    let truncated =
        std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("a path without NUL");
    let truncating = std::thread::spawn(move || {
        // SAFETY: Unavoidable: `File::set_len` of std and `ftruncate` of rustix,
        // the safe forms, truncate through a descriptor, and an open is what
        // this test leaves out. The path is a NUL-terminated string that
        // outlives the call.
        let result = unsafe { libc::truncate(truncated.as_ptr(), 3) };
        assert_eq!(result, 0, "the host truncates the file");
    });
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    truncating.join().expect("the truncate returns");

    let read = send_read(&mut guest, cached, 64);
    let bytes = read_and_settle(&mut guest, read, file);
    assert_eq!(bytes.len(), 3, "the read sees the truncated file");
}

#[test]
fn a_renewal_grants_the_window_the_lease_break_time_leaves() {
    let fixture = Fixture::start("lease-window");
    let (mut guest, _) = mounted(&fixture, true);
    let break_time = lease::break_time().expect("the lease break time");

    assert_eq!(
        guest.renew().expect("the window renews"),
        Window::to_nanos(Window::of(break_time))
    );
}

#[test]
fn a_session_that_never_renewed_is_not_leased_a_file() {
    let fixture = Fixture::start("lease-unrenewed");
    let path = fixture.tree("data.bin");
    let mut guest = fixture.server.mount("plain", "/tree");
    guest.subscribe().expect("the session subscribes");
    drop(guest.share_snapshot());
    let file = guest.lookup(ROOT, "data.bin").expect("the file").node_id;

    assert_eq!(read_reply(&mut guest, file), UNCACHED);
    assert!(!held_back(&path));
}

#[test]
fn a_renewal_waits_until_the_open_recalls_are_replied_to() {
    let fixture = Fixture::start("lease-renewal-waits");
    let path = fixture.tree("data.bin");
    let (mut guest, file) = leased(&fixture);
    assert!(held_back(&path));
    let recall = recall_of(&mut guest, file);

    let renewal = guest.send(0, &RenewRequest::default(), &[]);
    guest.assert_getattr_answered(ROOT);

    let reply = guest.send(
        file,
        &RecalledRequest {
            recall: U64::new(recall),
        },
        &[],
    );
    let mut replies = [0; 2].map(|_| {
        let reply = guest.receive_message().expect("the server replies");
        assert_eq!(reply.parsed().status().expect("a reply"), 0);
        reply.parsed().request_id()
    });
    replies.sort_unstable();
    assert_eq!(replies, [renewal, reply]);
}

#[test]
fn a_lease_outlives_the_session_of_the_guest_caching_the_pages() {
    let fixture = Fixture::start("lease-lingers");
    let path = fixture.tree("data.bin");
    let (guest, _) = leased(&fixture);

    guest.disconnect(&fixture.server);
    assert!(
        held_back(&path),
        "the pages may still be cached until the window has passed"
    );
}

#[test]
fn a_relinquish_gives_up_at_once_a_lease_whose_recall_has_no_reply() {
    let fixture = Fixture::start("lease-relinquished");
    let path = fixture.tree("data.bin");
    let (mut guest, file) = leased(&fixture);
    assert!(
        held_back(&path),
        "a host writer waits while the guest may cache the pages"
    );
    assert!(
        matches!(
            guest.share_event(),
            ShareNotification::Recall { node_id, .. } if node_id == file
        ),
        "a lease break recalls the pages"
    );

    guest.relinquish().expect("the server gives the leases up");
    assert!(
        !held_back(&path),
        "the lease went without a reply to its recall"
    );
    assert_eq!(read_reply(&mut guest, file), UNCACHED);
    assert_eq!(guest.renew(), Ok((0, 0)), "a renewal grants no window");
}

#[test]
fn a_relinquish_gives_up_at_once_a_lease_held_for_cached_handles() {
    let fixture = Fixture::start("lease-relinquished-held");
    let path = fixture.tree("data.bin");
    let (mut guest, file) = leased(&fixture);
    let (cached, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, KEEP_CACHE);

    guest.relinquish().expect("the server gives the leases up");
    assert!(!held_back(&path), "the lease went without a recall");
    assert_eq!(
        guest.read(cached, 0, 1),
        Err(status::IO),
        "a handle that caches pages fails, since nothing bounds them"
    );
}

#[test]
fn a_relinquish_fails_the_requests_that_wait_for_a_host_writer() {
    let fixture = Fixture::start("lease-relinquished-waiting");
    let path = fixture.tree("data.bin");
    let (mut guest, file) = leased(&fixture);
    let (cached, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, KEEP_CACHE);
    assert!(held_back(&path));
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    let _writer = OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("the host writer goes ahead");

    let read = send_read(&mut guest, cached, 1);
    guest.assert_getattr_answered(ROOT);
    let relinquishing = guest.send(0, &RelinquishRequest::default(), &[]);
    assert_eq!(
        statuses(&mut guest, &[read, relinquishing]),
        [status::IO, 0],
        "the read fails, since the host writer may never be watched again"
    );
}

#[test]
fn an_open_after_a_relinquish_does_not_get_a_lease() {
    let fixture = Fixture::start("lease-relinquished-open");
    let path = fixture.tree("data.bin");
    let (mut guest, file) = leased(&fixture);

    guest.relinquish().expect("the server gives the leases up");
    assert!(!held_back(&path), "the lease went without a recall");
    assert_eq!(read_reply(&mut guest, file), UNCACHED);
    assert!(!held_back(&path), "the open did not take a lease");
}

#[test]
fn a_read_after_a_relinquish_waits_for_the_release_of_a_handle_that_cached_pages() {
    let fixture = Fixture::start("lease-relinquished-released-late");
    let (mut guest, file) = leased(&fixture);
    let (cached, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, KEEP_CACHE);
    guest.relinquish().expect("the server gives the leases up");
    let (uncached, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, UNCACHED);

    let read = send_read(&mut guest, uncached, 1);
    guest.assert_getattr_answered(ROOT);
    let released = send_release(&mut guest, cached);
    assert_eq!(
        statuses(&mut guest, &[read, released]),
        [0, 0],
        "the read goes on once no handle caches the pages"
    );
}

/// An open beside a host writer does not get a lease, so a read into the page
/// cache through its handle gets the lease first.
fn uncached_beside_a_host_writer(fixture: &Fixture) -> (WireClient, u64, u64, File) {
    assert_eq!(leased_reply(fixture.graft_root()), KEEP_CACHE);
    let (mut guest, file) = mounted(fixture, true);
    let writer = OpenOptions::new()
        .write(true)
        .open(fixture.tree("data.bin"))
        .expect("the host writer opens");
    let (uncached, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, UNCACHED);
    assert_eq!(
        guest.read(uncached, 0, 7),
        Ok(DATA[..7].to_vec()),
        "a read past the page cache goes on"
    );
    (guest, file, uncached, writer)
}

fn written_reply(guest: &mut WireClient, read: u64) {
    let reply = guest.receive_message().expect("the server replies");
    assert_eq!(reply.parsed().request_id(), read);
    assert_eq!(reply.pieces.concat(), b"written");
}

#[test]
fn a_read_into_the_page_cache_through_an_uncached_handle_waits_for_the_host_writer() {
    let fixture = Fixture::start("lease-filled");
    let (mut guest, file, uncached, writer) = uncached_beside_a_host_writer(&fixture);

    let read = send_page_cache_read(&mut guest, uncached, 7);
    guest.assert_getattr_answered(ROOT);
    writer.write_all_at(b"written", 0).expect("the host writes");
    drop(writer);
    written_reply(&mut guest, read);

    assert!(
        held_back(&fixture.tree("data.bin")),
        "the page read into the page cache is leased"
    );
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
}

#[test]
fn a_renewal_is_answered_while_a_read_into_the_page_cache_waits_for_the_lease() {
    let fixture = Fixture::start("lease-fill-renewed");
    let (mut guest, _file, uncached, writer) = uncached_beside_a_host_writer(&fixture);

    let read = send_page_cache_read(&mut guest, uncached, 7);
    guest.assert_getattr_answered(ROOT);
    assert_ne!(
        guest.renew(),
        Ok((0, 0)),
        "the window renews while the read waits"
    );
    writer.write_all_at(b"written", 0).expect("the host writes");
    drop(writer);
    written_reply(&mut guest, read);
}

#[test]
fn a_read_into_the_page_cache_waiting_for_the_lease_ends_with_eintr_on_a_cancel() {
    let fixture = Fixture::start("lease-fill-cancelled");
    let (mut guest, _file, uncached, writer) = uncached_beside_a_host_writer(&fixture);

    let read = send_page_cache_read(&mut guest, uncached, 7);
    guest.assert_getattr_answered(ROOT);
    guest.cancel(read);
    assert_eq!(
        statuses(&mut guest, &[read]),
        [status::INTR],
        "the read ends while the host writer still has the file open"
    );
    drop(writer);
}

#[test]
fn a_read_into_the_page_cache_past_the_last_file_offset_takes_no_lease() {
    let fixture = Fixture::start("lease-fill-offset");
    let (mut guest, _file, uncached, writer) = uncached_beside_a_host_writer(&fixture);

    let read = guest.send(
        0,
        &ReadRequest::new(uncached, u64::MAX, 7, ReadInto::PageCache),
        &[],
    );
    drop(writer);
    assert_eq!(statuses(&mut guest, &[read]), [status::INVAL]);
    assert!(
        !held_back(&fixture.tree("data.bin")),
        "no lease was taken for the refused read"
    );
}

#[test]
fn a_read_into_the_page_cache_waits_for_the_first_renewal() {
    let fixture = Fixture::start("lease-fill-unrenewed");
    assert_eq!(leased_reply(fixture.graft_root()), KEEP_CACHE);
    let mut guest = fixture.server.mount("plain", "/tree");
    guest.subscribe().expect("the session subscribes");
    drop(guest.share_snapshot());
    let file = guest.lookup(ROOT, "data.bin").expect("the file").node_id;
    let (uncached, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, UNCACHED, "the session has no window yet");

    let read = send_page_cache_read(&mut guest, uncached, 7);
    guest.assert_getattr_answered(ROOT);
    let renewal = guest.send(0, &RenewRequest::default(), &[]);
    let mut replies = [0; 2].map(|_| {
        let reply = guest.receive_message().expect("the server replies");
        assert_eq!(reply.parsed().status().expect("a reply"), 0);
        reply.parsed().request_id()
    });
    replies.sort_unstable();
    assert_eq!(
        replies,
        [read, renewal],
        "the read goes on with the renewal"
    );
    assert!(
        held_back(&fixture.tree("data.bin")),
        "the page read into the page cache is leased"
    );
}

#[test]
fn a_read_into_the_page_cache_during_a_break_waits_for_the_cached_handles_and_the_writer() {
    let fixture = Fixture::start("lease-fill-broken");
    let path = fixture.tree("data.bin");
    let (mut guest, file) = leased(&fixture);
    let (cached, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, KEEP_CACHE);
    assert!(held_back(&path));
    let recall = recall_of(&mut guest, file);
    guest.recalled(file, recall).expect("the reply is received");
    let writer = OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("the host writer goes ahead");
    let (uncached, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, UNCACHED);

    let read = send_page_cache_read(&mut guest, uncached, 7);
    guest.assert_getattr_answered(ROOT);
    guest.release(cached).expect("the handle releases");
    guest
        .getattr(file)
        .map(drop)
        .expect("the read waits for the host writer now");
    writer.write_all_at(b"written", 0).expect("the host writes");
    drop(writer);
    written_reply(&mut guest, read);
}

/// The session can never be recalled, so no lease can ever come.
fn assert_page_cache_read_fails(guest: &mut WireClient, file: u64) {
    let (uncached, flags) = guest
        .open_replying(file, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, UNCACHED);

    let read = send_page_cache_read(guest, uncached, 1);
    assert_eq!(statuses(guest, &[read]), [status::IO]);
    assert_eq!(
        guest.read(uncached, 0, 1),
        Ok(DATA[..1].to_vec()),
        "a read past the page cache goes on"
    );
}

#[test]
fn a_read_into_the_page_cache_fails_with_eio_after_a_relinquish() {
    let fixture = Fixture::start("lease-fill-relinquished");
    let (mut guest, file) = leased(&fixture);
    guest.relinquish().expect("the server gives the leases up");
    assert_page_cache_read_fails(&mut guest, file);
}

#[test]
fn a_read_into_the_page_cache_fails_with_eio_without_a_subscription() {
    let fixture = Fixture::start("lease-fill-unsubscribed");
    let (mut guest, file) = mounted(&fixture, false);
    assert_page_cache_read_fails(&mut guest, file);
}

#[test]
fn graceful_stop_recalls_leases_and_delegations_before_draining_connections() {
    let fixture = Fixture::start("lease-stop-recall");
    assert_eq!(leased_reply(fixture.graft_root()), KEEP_CACHE);

    let namespace = NamespaceName::new("plain").expect("valid namespace");
    fixture.server.connect().apply(&Request::RuleAdd {
        namespace,
        rule: Rule::new("/tree/sub", ShareMode::Immutable),
    });

    let mut mount = fixture.server.mount("plain", "/tree");
    let mut route = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    route.join(mount.token()).map(drop).expect("joins session");
    route.subscribe().expect("subscribes");
    drop(route.share_snapshot());
    assert_ne!(mount.renew().expect("renews window").0, 0);

    let path = fixture.tree("data.bin");
    let file = mount
        .lookup(ROOT, "data.bin")
        .expect("lookup data.bin")
        .node_id;
    assert_eq!(read_reply(&mut mount, file), 0);
    assert_eq!(read_reply(&mut mount, file), KEEP_CACHE);
    assert!(held_back(&path), "host lease must be active before stop");

    let sub = mount.lookup(ROOT, "sub").expect("lookup sub").node_id;
    let (inner, names_grant) = mount
        .lookup_granted(sub, "inner")
        .expect("lookup granted under immutable sub");
    assert!(names_grant.contains(Grants::NAMES));
    let (_, attr_grant) = mount
        .getattr_granted(inner.node_id)
        .expect("getattr granted under immutable sub");
    assert!(attr_grant.contains(Grants::ATTRIBUTES));

    let _keep_dir = fixture.directory;
    let mut server = fixture.server;
    let mut saw_lease_recall = false;
    let mut saw_names_recall = false;
    let mut saw_attr_recall = false;

    std::thread::scope(|scope| {
        let stopping = scope.spawn(move || {
            server.stop();
        });

        while let Some(received) = route.receive_message() {
            let frame = received.parsed();
            if frame.kind() != FrameKind::Notification {
                continue;
            }
            if let ShareNotification::Recall {
                node_id,
                recall,
                covers,
            } = decode_notification(&received)
            {
                if node_id == file && covers.contains(Grants::PAGES) {
                    saw_lease_recall = true;
                }
                if node_id == sub && covers.contains(Grants::NAMES) {
                    saw_names_recall = true;
                }
                if node_id == inner.node_id && covers.contains(Grants::ATTRIBUTES) {
                    saw_attr_recall = true;
                }
                mount
                    .recalled(node_id, recall)
                    .expect("server accepts recall ack before closing connections");
            }
        }

        stopping.join().expect("server stopped cleanly");
    });

    assert!(saw_lease_recall, "expected page lease recall before drain");
    assert!(
        saw_names_recall,
        "expected names delegation recall before drain"
    );
    assert!(
        saw_attr_recall,
        "expected attributes delegation recall before drain"
    );
    assert!(
        !held_back(&path),
        "host lease must be released once stop completes"
    );
}

#[test]
fn host_refused_file_rejects_ro_page_cache_fill_and_serves_caller_and_immutable_reads() {
    let proc_version = Path::new("/proc/version");
    let Ok(expected) = fs::read(proc_version) else {
        return;
    };
    assert_ne!(expected, [] as [u8; 0]);

    let fixture = Fixture::start("lease-host-refused");
    let namespace = NamespaceName::new("plain").expect("valid namespace");
    let mut control = fixture.server.connect();
    control.apply(&Request::RuleAdd {
        namespace: namespace.clone(),
        rule: Rule::new("/proc-ver", ShareMode::Ro).with_target("/proc/version".to_owned()),
    });
    control.apply(&Request::RuleAdd {
        namespace,
        rule: Rule::new("/proc-ver-imm", ShareMode::Immutable)
            .with_target("/proc/version".to_owned()),
    });

    let mut guest = fixture.server.mount("plain", "/");
    guest.lease_files();

    let ro_node = guest
        .lookup(ROOT, "proc-ver")
        .expect("lookup /proc-ver")
        .node_id;
    let (ro_handle1, flags1) = guest
        .open_replying(ro_node, OFlags::RDONLY)
        .expect("open host-refused ro file");
    assert_eq!(flags1, UNCACHED);
    let (ro_handle2, flags2) = guest
        .open_replying(ro_node, OFlags::RDONLY)
        .expect("second open after HostRefused latch");
    assert_eq!(flags2, UNCACHED);
    assert_eq!(
        guest
            .read(ro_handle1, 0, 4096)
            .expect("caller read on host-refused file succeeds"),
        expected
    );
    let ro_fill = send_page_cache_read(&mut guest, ro_handle1, 4096);
    assert_eq!(statuses(&mut guest, &[ro_fill]), [status::IO]);
    guest.release(ro_handle1).expect("release ro 1");
    guest.release(ro_handle2).expect("release ro 2");

    let mut imm_guest = fixture.server.mount("plain", "/");
    imm_guest.lease_files();
    let imm_node = imm_guest
        .lookup(ROOT, "proc-ver-imm")
        .expect("lookup /proc-ver-imm")
        .node_id;
    let (imm_handle, imm_flags) = imm_guest
        .open_replying(imm_node, OFlags::RDONLY)
        .expect("open host-refused file under immutable rule");
    assert_eq!(imm_flags, KEEP_CACHE);
    let imm_fill = send_page_cache_read(&mut imm_guest, imm_handle, 4096);
    let reply = imm_guest.receive_message().expect("page cache read reply");
    assert_eq!(reply.parsed().request_id(), imm_fill);
    assert_eq!(reply.parsed().status().expect("status"), 0);
    assert_eq!(reply.pieces.concat(), expected);
    assert_eq!(
        imm_guest
            .read(imm_handle, 0, 4096)
            .expect("caller read on immutable file succeeds"),
        expected
    );
    imm_guest.release(imm_handle).expect("release imm");
}
