//! The tests read through a unix connection, whose unread bytes count against
//! the send buffer of the server socket. Each file is larger than that buffer
//! and two pieces, so a stream cannot reach the end of the file while the test
//! reads nothing. Both ends of a unix connection start with the same buffer
//! size, so the size of the client end stands for the server end.
//!
//! Whether a filesystem grants a lease depends on the filesystem, so every test
//! that needs one asks it first, on a separate file in the same directory.

#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs::{self, OpenOptions};
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::sync::mpsc;

use rustix::fs::{OFlags, inotify};
use support::fixture::Fixture;
use support::grants_leases;
use support::wire::{ROOT, ShareNotification, WireClient};
use voidport_control::{HostDirectIo, NamespaceName, Request};
use voidport_proto::length::wire_len;
use voidport_proto::ops::dir::MkdirRequest;
use voidport_proto::ops::file::open_flags::UNCACHED;
use voidport_proto::piece::Closing;
use voidport_test_support::{
    AlignedBuffer, DirectIoAlignment, for_each_filesystem, open_direct, serves_direct_io,
};
use zerocopy::byteorder::little_endian::U32;

const NAME: &str = "ahead.bin";

struct Written {
    node: u64,
    contents: Vec<u8>,
    piece: u32,
}

impl Written {
    fn len_of_piece(&self) -> usize {
        usize::try_from(self.piece).expect("a block size")
    }
}

/// Where the file `NAME` ends.
#[derive(Clone, Copy, Debug)]
enum FileEnd {
    /// Two pieces past twice the send buffer.
    Full,
    /// Half a piece and a byte before [`FileEnd::Full`], inside a piece.
    InsideAPiece,
}

/// A session that looked `NAME` up, then subscribed, with a window, so that
/// the server leases files to the session. A lookup under a window would
/// delegate the tree and the file to the session, and every host change of
/// them, such as the write of the file or an open of it for writing, would
/// then wait for the reply to a recall that the thread of the test sends only
/// after the change. The file is written and looked up before the window, so
/// the session holds no delegation.
fn mounted(fixture: &Fixture, end: FileEnd) -> (WireClient, Written) {
    let mut guest =
        WireClient::unix(fixture.server.data_unix()).expect("the unix listener accepts");
    guest
        .hello("plain", "/tree")
        .map(drop)
        .expect("the session opens");
    let file = written(fixture, &mut guest, end);
    guest.lease_files();
    (guest, file)
}

fn written(fixture: &Fixture, guest: &mut WireClient, end: FileEnd) -> Written {
    let piece = fs::metadata(fixture.graft_root())
        .expect("the tree")
        .blksize();
    let len_of_piece = usize::try_from(piece).expect("a block size");
    let full = 2 * (guest.send_buffer_size() + len_of_piece);
    let len = match end {
        FileEnd::Full => full,
        FileEnd::InsideAPiece => full - len_of_piece / 2 - 1,
    };
    let contents: Vec<u8> = (0..=250u8).cycle().take(len).collect();
    fs::write(fixture.tree(NAME), &contents).expect("writable");
    Written {
        node: guest.lookup(ROOT, NAME).expect("the file").node_id,
        contents,
        piece: u32::try_from(piece).expect("a block size"),
    }
}

fn leased_handle(fixture: &Fixture, guest: &mut WireClient, node: u64) -> u64 {
    assert!(
        grants_leases(fixture.graft_root()),
        "the filesystem of the fixture grants a lease"
    );
    let (handle, flags) = guest
        .open_replying(node, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags & UNCACHED, 0, "the session leases the file");
    handle
}

fn replied(guest: &mut WireClient, request: u64) -> (Vec<u8>, Closing) {
    let received = guest.receive_message().expect("the server replies");
    let frame = received.parsed();
    assert_eq!(frame.request_id(), request);
    assert_eq!(frame.status(), Ok(0));
    let closing = received.closing.expect("a closing piece");
    (received.pieces.concat(), closing)
}

/// The namespace reads and writes the host files with `O_DIRECT` from the next
/// open on.
fn uncached_on_the_host(fixture: &Fixture) {
    fixture.server.connect().apply(&Request::DirectIoSet {
        namespace: NamespaceName::new("plain").expect("a valid namespace name"),
        posture: HostDirectIo::Always,
    });
}

/// Runs `check` on a fixture whose namespace reads its host files with
/// `O_DIRECT`: on the scratch filesystem where it serves `O_DIRECT`, and on an
/// ext4 and a btrfs image, which differ in what they do with a misaligned
/// transfer.
fn under_host_direct_io(label: &str, mut check: impl FnMut(&Fixture)) {
    let scratch = Fixture::start(label);
    if serves_direct_io(scratch.graft_root()) {
        uncached_on_the_host(&scratch);
        check(&scratch);
    } else {
        eprintln!("skipping {label} on the scratch filesystem: it serves no direct I/O");
    }
    drop(scratch);
    for_each_filesystem(label, |filesystem, image| {
        let kind = filesystem.name();
        let fixture = Fixture::start_with_graft(&format!("{label}-{kind}"), "", image.root());
        uncached_on_the_host(&fixture);
        check(&fixture);
    });
}

/// Blocks until `name` is created in the watched directory.
fn created(watch: &OwnedFd, name: &str) {
    let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
    let mut events = inotify::Reader::new(watch, &mut buffer);
    loop {
        let event = events.next().expect("an event of the directory");
        if event
            .file_name()
            .is_some_and(|created| created.to_bytes() == name.as_bytes())
        {
            return;
        }
    }
}

#[test]
fn a_read_ahead_of_a_leased_handle_returns_the_rest_of_the_file() {
    let fixture = Fixture::start("readahead-leased");
    let (mut guest, file) = mounted(&fixture, FileEnd::Full);
    let handle = leased_handle(&fixture, &mut guest, file.node);

    let read = guest.read_ahead(handle, 0, file.piece);
    let (data, closing) = replied(&mut guest, read);
    assert_eq!(data, file.contents);
    assert_eq!(closing, Closing::done(true));
}

#[test]
fn a_read_ahead_of_a_handle_without_a_lease_returns_its_size() {
    let fixture = Fixture::start("readahead-unleased");
    let (mut guest, file) = mounted(&fixture, FileEnd::Full);
    let host_writer = OpenOptions::new()
        .write(true)
        .open(fixture.tree(NAME))
        .expect("the host opens the file for writing");
    let (handle, flags) = guest
        .open_replying(file.node, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags & UNCACHED, UNCACHED, "a host writer leaves no lease");

    let read = guest.read_ahead(handle, 0, file.piece);
    let (data, closing) = replied(&mut guest, read);
    assert_eq!(data, file.contents[..file.len_of_piece()]);
    assert_eq!(closing, Closing::done(false));
    drop(host_writer);
}

/// The server reads the requests of a connection in order, so the directory
/// made by the request behind the cancel shows that the cancel was read.
#[test]
fn a_cancel_closes_a_read_ahead_and_the_connection_goes_on() {
    let fixture = Fixture::start("readahead-cancel");
    let (mut guest, file) = mounted(&fixture, FileEnd::Full);
    let handle = leased_handle(&fixture, &mut guest, file.node);
    let watch = inotify::init(inotify::CreateFlags::CLOEXEC).expect("an inotify instance");
    inotify::add_watch(&watch, fixture.graft_root(), inotify::WatchFlags::CREATE)
        .map(drop)
        .expect("the tree is watched");

    let read = guest.read_ahead(handle, 0, file.piece);
    guest.cancel(read);
    let marker = "after-cancel";
    let made = guest.send(
        ROOT,
        &MkdirRequest {
            mode: U32::new(0o755),
            umask: U32::ZERO,
            name_len: wire_len(marker.len()).expect("a short name"),
            reserved: U32::ZERO,
        },
        marker.as_bytes(),
    );
    created(&watch, marker);

    let (data, closing) = replied(&mut guest, read);
    assert_eq!(closing, Closing::done(false));
    assert!(data.len() < file.contents.len(), "the stream stopped");
    assert_eq!(data, file.contents[..data.len()]);
    let reply = guest.receive_message().expect("the server replies");
    assert_eq!(reply.parsed().request_id(), made);
    assert_eq!(reply.parsed().status(), Ok(0));
    assert_eq!(
        guest.read(handle, 0, file.piece).expect("a plain read"),
        file.contents[..file.len_of_piece()]
    );
}

/// The requests go through a connection joined to the subscribed one, which
/// receives the recall while the stream waits for its socket.
#[test]
fn a_host_writer_stops_a_read_ahead_and_waits_for_the_reply_to_the_recall() {
    let fixture = Fixture::start("readahead-recall");
    let (mut guest, file) = mounted(&fixture, FileEnd::Full);
    let mut reader =
        WireClient::unix(fixture.server.data_unix()).expect("the unix listener accepts");
    reader
        .join(guest.token())
        .map(drop)
        .expect("the connection joins");
    let handle = leased_handle(&fixture, &mut reader, file.node);
    let read = reader.read_ahead(handle, 0, file.piece);

    let fresh = b"fresh bytes";
    let path = fixture.tree(NAME);
    let (opened, open_returned) = mpsc::channel();
    let host_writer = std::thread::spawn(move || {
        let host = OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("the host opens the file for writing");
        opened.send(()).expect("the test waits for the open");
        host.write_all_at(fresh, 0).expect("the host writes");
    });
    let ShareNotification::Recall {
        node_id, recall, ..
    } = guest.share_event()
    else {
        panic!("the host writer breaks the lease, which recalls the pages");
    };
    assert_eq!(node_id, file.node);

    let (data, closing) = replied(&mut reader, read);
    assert_eq!(closing, Closing::done(false));
    assert!(data.len() < file.contents.len(), "the stream stopped");
    assert_eq!(data, file.contents[..data.len()]);
    assert!(
        open_returned.try_recv().is_err(),
        "the host open waits for the reply to the recall"
    );

    guest
        .recalled(file.node, recall)
        .expect("the server receives the reply");
    open_returned.recv().expect("the host open returns");
    host_writer.join().expect("the host writer ends");
    assert_eq!(
        reader
            .read(handle, 0, wire_len(fresh.len()).expect("a short write"))
            .expect("a read after the host write"),
        fresh
    );
}

/// The file ends inside a piece, so the last piece read with `O_DIRECT` is
/// short and ends the file.
#[test]
fn a_read_ahead_under_host_direct_io_returns_the_rest_of_the_file() {
    under_host_direct_io("readahead-direct", |fixture| {
        let (mut guest, file) = mounted(fixture, FileEnd::InsideAPiece);
        let handle = leased_handle(fixture, &mut guest, file.node);

        let read = guest.read_ahead(handle, 0, file.piece);
        let (data, closing) = replied(&mut guest, read);
        assert_eq!(data, file.contents);
        assert_eq!(closing, Closing::done(true));
    });
}

/// A read of one byte with `O_DIRECT` is misaligned: some filesystems refuse it
/// and others read it through the page cache. The server relays the answer of
/// the host, and in neither case reads past the byte.
#[test]
fn a_read_ahead_under_host_direct_io_with_an_unaligned_end_returns_its_size() {
    under_host_direct_io("readahead-direct-unaligned", |fixture| {
        let (mut guest, file) = mounted(fixture, FileEnd::Full);
        let path = fixture.tree(NAME);
        let host = open_direct(&path).expect("the probed filesystem opens files O_DIRECT");
        let mut byte = AlignedBuffer::zeroed(1, DirectIoAlignment::of(&path).memory);
        let host_read = host.read_at(&mut byte, 0);
        let handle = leased_handle(fixture, &mut guest, file.node);

        let read = guest.read_ahead(handle, 0, 1);
        match host_read {
            Ok(_) => {
                let (data, closing) = replied(&mut guest, read);
                assert_eq!(data, file.contents[..1]);
                assert_eq!(closing, Closing::done(false));
            }
            Err(error) => {
                let errno = error.raw_os_error().expect("an errno");
                let received = guest.receive_message().expect("the server replies");
                assert_eq!(received.parsed().request_id(), read);
                assert_eq!(received.parsed().status(), Ok(-errno));
            }
        }
    });
}
