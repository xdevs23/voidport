//! The attributes and the entries are cached for an hour, which is longer than
//! any test runs. The host filesystem must grant this process a lease, which is
//! asked first on a separate file: a test of the lease fails without one.

use voidport_test_client as support;

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsFd as _;
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::sync::mpsc;
use std::thread;

use rustix::io::Errno;
use support::mapping::SharedMapping;
use support::relay::{Cut, Latch, Relay};
use support::signal;
use support::{Fixture, Guest};
use voidport::mount::{Mount, MountError};
use voidport::url::MountUrl;
use voidport_proto::opcode::Opcode;
use voidport_spawn::{Program, Stream};

use crate::page_cache::{
    PAGE, a_mapped_page_follows_a_host_write, cached_for_an_hour, in_use, page_at_zero,
    require_leases, rewrite_unnoticed,
};

/// Reads the file at `path` twice and asserts that the second read is served
/// from the pages cached by the guest kernel under a lease. The returned
/// descriptor comes from [`in_use`] before the first read, so a failed
/// assertion here shows a lease defect only once page reclaim and a write of
/// 1 or 3 to `drop_caches` are excluded.
#[must_use]
fn cached_under_a_lease(relay: &Relay, path: &Path) -> File {
    let in_use = in_use(path);
    assert_eq!(fs::read(path).expect("readable"), vec![b'a'; PAGE]);
    let read = relay.carried(Opcode::Read);
    assert_eq!(fs::read(path).expect("readable"), vec![b'a'; PAGE]);
    assert_eq!(
        relay.carried(Opcode::Read),
        read,
        "the guest caches the file under a lease"
    );
    in_use
}

#[test]
fn a_leased_file_is_read_from_guest_memory_until_a_host_writer_recalls_it() {
    support::preflight();
    let fixture = Fixture::start("lease-kept");
    let host = fixture.host("tree/kept.bin");
    fs::write(&host, vec![b'a'; PAGE]).expect("the host file is created");
    require_leases(&fixture);

    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_with("kept", &relay.url("plain", "/tree"), &cached_for_an_hour());
    let path = guest.path("kept.bin");

    let in_use = cached_under_a_lease(&relay, &path);
    let read = relay.carried(Opcode::Read);
    let held = File::open(&path).expect("readable");
    drop(in_use);
    assert_eq!(page_at_zero(&held), vec![b'a'; PAGE]);
    assert_eq!(
        relay.carried(Opcode::Read),
        read,
        "the pages of a leased file are cached across opens"
    );

    rewrite_unnoticed(&host, b'b');

    assert_eq!(page_at_zero(&held), vec![b'b'; PAGE], "the open handle");
    assert_eq!(
        fs::read(&path).expect("readable"),
        vec![b'b'; PAGE],
        "a new open"
    );
}

#[test]
fn a_recall_drops_the_pages_a_guest_has_mapped() {
    a_mapped_page_follows_a_host_write("lease-mapped", &cached_for_an_hour());
}

#[test]
fn an_unmount_gives_the_lease_of_a_cached_file_up_before_it_returns() {
    support::preflight();
    let fixture = Fixture::start("lease-unmounted");
    let host = fixture.host("tree/unmounted.bin");
    fs::write(&host, vec![b'a'; PAGE]).expect("the host file is created");
    require_leases(&fixture);
    let relay = Relay::start(fixture.server.data_unix());
    let mut guest = fixture.mount_with(
        "unmounted",
        &relay.url("plain", "/tree"),
        &cached_for_an_hour(),
    );
    drop(cached_under_a_lease(&relay, &guest.path("unmounted.bin")));

    guest
        .unmount_patiently()
        .expect("a quiet mountpoint unmounts");
    OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&host)
        .expect("no lease of the ended mount holds a host writer back");
}

#[test]
fn a_mount_whose_guardian_is_killed_gives_its_leases_up() {
    support::preflight();
    let fixture = Fixture::start("lease-guardian");
    let host = fixture.host("tree/guarded.bin");
    fs::write(&host, vec![b'a'; PAGE]).expect("the host file is created");
    require_leases(&fixture);
    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_with(
        "guarded",
        &relay.url("plain", "/tree"),
        &cached_for_an_hour(),
    );
    let path = guest.path("guarded.bin");
    let in_use = cached_under_a_lease(&relay, &path);
    let read = relay.carried(Opcode::Read);

    let relinquished = relay.arm(Opcode::Relinquish, Cut::HoldReply(Latch::released()));
    kill_the_guardian_of(&guest);
    relinquished
        .recv()
        .expect("the server has given the leases of the session up");
    drop(
        OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&host)
            .expect("no lease of the mount holds a host writer back"),
    );
    assert_eq!(fs::read(&path).expect("readable"), vec![b'a'; PAGE]);
    assert!(
        relay.carried(Opcode::Read) > read,
        "the mount reads the file from the server"
    );
    drop(in_use);
}

pub(crate) fn kill_the_guardian_of(guest: &support::Guest) {
    let guardian = guest
        .guardian_id()
        .and_then(|id| i32::try_from(id).ok())
        .and_then(rustix::process::Pid::from_raw)
        .expect("the mount has a guardian");
    rustix::process::kill_process(guardian, rustix::process::Signal::KILL)
        .expect("the guardian is killed");
}

#[test]
fn a_handle_beside_a_writer_reads_what_a_host_writer_wrote() {
    support::preflight();
    let fixture = Fixture::start("lease-written");
    let host = fixture.host("tree/written.bin");
    fs::write(&host, vec![b'a'; PAGE]).expect("the host file is created");
    require_leases(&fixture);
    let guest = fixture.mount_with(
        "written",
        &fixture.unix_url("plain", "/tree"),
        &cached_for_an_hour(),
    );
    let path = guest.path("written.bin");

    let reader = File::open(&path).expect("readable");
    assert_eq!(page_at_zero(&reader), vec![b'a'; PAGE]);
    let writer = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("writable");
    assert_eq!(page_at_zero(&reader), vec![b'a'; PAGE]);

    rewrite_unnoticed(&host, b'b');

    assert_eq!(
        page_at_zero(&reader),
        vec![b'b'; PAGE],
        "the reader reads what the host wrote"
    );
    drop(writer);
}

#[test]
fn a_write_waiting_for_a_host_reader_ends_with_eintr_on_a_signal_and_writes_nothing() {
    support::preflight();
    let fixture = Fixture::start("lease-cancelled-write");
    let host = fixture.host("tree/held.bin");
    fs::write(&host, vec![b'a'; PAGE]).expect("the host file is created");
    require_leases(&fixture);
    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_with("held", &relay.url("plain", "/tree"), &cached_for_an_hour());
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(guest.path("held.bin"))
        .expect("writable");

    // Left open: the writes of the cached handle wait in the server until it is
    // closed.
    let reader = File::open(&host).expect("the host reader goes ahead");
    let reaching = relay.arm(Opcode::Write, Cut::HoldRequest(Latch::released()));
    let writer = thread::spawn(move || file.write_at(&[b'b'; PAGE], 0));
    reaching
        .recv()
        .expect("the write is on its way to the server");
    signal::interrupt(&writer);
    let written = writer.join().expect("the writer finishes");
    assert_eq!(
        written.map_err(|error| error.kind()),
        Err(io::ErrorKind::Interrupted),
        "the write ends while the host reader still has the file open"
    );
    assert_eq!(
        page_at_zero(&reader),
        vec![b'a'; PAGE],
        "the cancelled write wrote nothing"
    );
}

#[test]
fn a_write_applied_before_a_signal_reports_what_it_wrote() {
    support::preflight();
    let fixture = Fixture::start("lease-interrupted-write");
    let host = fixture.host("tree/written.bin");
    fs::write(&host, vec![b'a'; PAGE]).expect("the host file is created");
    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_with(
        "written",
        &relay.url("plain", "/tree"),
        &cached_for_an_hour(),
    );
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(guest.path("written.bin"))
        .expect("writable");

    // The server applies the write, and its reply waits in the relay until
    // the cancel caused by the signal has followed it.
    let latch = Latch::default();
    let answered = relay.arm(Opcode::Write, Cut::HoldReply(latch.clone()));
    let cancelled = relay.arm(Opcode::Cancel, Cut::HoldRequest(Latch::released()));
    let writer = thread::spawn(move || file.write_at(&[b'b'; PAGE], 0));
    answered.recv().expect("the server replied to the write");
    signal::interrupt(&writer);
    cancelled
        .recv()
        .expect("the cancel of the write is on its way to the server");
    latch.release();
    let written = writer.join().expect("the writer finishes");
    assert_eq!(
        written.map_err(|error| error.kind()),
        Ok(PAGE),
        "the write reports what it wrote"
    );
    assert_eq!(fs::read(&host).expect("readable"), vec![b'b'; PAGE]);
}

/// The fields drop in the order of their declaration: the host writer and the
/// guest handle before the mount, and the mount before the relay and the
/// fixture.
struct ReadBehindHostWriter {
    reaching: mpsc::Receiver<usize>,
    writer: File,
    held: File,
    _guest: Guest,
    _relay: Relay,
    _fixture: Fixture,
}

impl ReadBehindHostWriter {
    fn start(label: &str) -> Self {
        let fixture = Fixture::start(label);
        let host = fixture.host("tree/held.bin");
        fs::write(&host, vec![b'a'; PAGE]).expect("the host file is created");
        require_leases(&fixture);
        let relay = Relay::start(fixture.server.data_unix());
        let guest = fixture.mount_with("held", &relay.url("plain", "/tree"), &cached_for_an_hour());
        let held = File::open(guest.path("held.bin")).expect("readable");
        assert_eq!(page_at_zero(&held), vec![b'a'; PAGE]);
        let writer = OpenOptions::new()
            .write(true)
            .open(&host)
            .expect("the host writer can open the file");
        let reaching = relay.arm(Opcode::Read, Cut::HoldRequest(Latch::released()));
        Self {
            reaching,
            writer,
            held,
            _guest: guest,
            _relay: relay,
            _fixture: fixture,
        }
    }
}

#[test]
fn a_cached_read_waiting_for_a_host_writer_ends_with_eintr_on_a_signal() {
    support::preflight();
    let behind = ReadBehindHostWriter::start("lease-interrupted-read");
    let held = behind.held;
    let reader = thread::spawn(move || {
        let read = held.read_at(&mut [0; PAGE], 0);
        (held, read)
    });
    behind
        .reaching
        .recv()
        .expect("the read is on its way to the server");
    signal::interrupt(&reader);
    let (held, read) = reader.join().expect("the reader finishes");
    assert_eq!(
        read.map_err(|error| error.kind()),
        Err(io::ErrorKind::Interrupted),
        "the read ends while the host writer still has the file open"
    );

    behind
        .writer
        .write_all_at(&[b'b'; PAGE], 0)
        .expect("the host file is rewritten");
    drop(behind.writer);
    assert_eq!(
        page_at_zero(&held),
        vec![b'b'; PAGE],
        "the read after the cancelled ones returns what the host wrote"
    );
}

#[test]
fn a_program_held_in_a_cached_read_ends_on_sigkill() {
    support::preflight();
    let behind = ReadBehindHostWriter::start("lease-killed-read");
    let mut reader = Program::new("cat")
        .stdin(Stream::Descriptor(behind.held.as_fd()))
        .stderr(Stream::Inherit)
        .spawn()
        .expect("the reader starts");
    drop(behind.held);
    behind
        .reaching
        .recv()
        .expect("the read is on its way to the server");
    reader.kill().expect("SIGKILL is sent");
    let status = reader.wait().expect("the reader's exit is readable");
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL),
        "the reader ends while the host writer still has the file open"
    );
}

#[test]
fn a_mount_fails_where_the_server_fails_its_subscription_to_recalls() {
    support::preflight();
    let fixture = Fixture::start("lease-subscription-failed");
    let relay = Relay::start(fixture.server.data_unix());
    let failed = relay.arm(Opcode::Subscribe, Cut::Fail(Errno::IO));
    let url = MountUrl::parse(&relay.url("plain", "/tree")).expect("a mount URL");
    let mountpoint = fixture.directory.directory("mnt-subscription-failed");

    let Err(error) = Mount::new(
        &url,
        &mountpoint,
        &cached_for_an_hour(),
        &support::guardian(),
    ) else {
        panic!("a mount that the server cannot recall goes on");
    };
    failed.try_recv().expect("the subscription failed");
    assert!(
        matches!(error, MountError::Subscribe(Errno::IO)),
        "the mount fails with the error of its subscription, and fails with {error:?}"
    );
}

#[test]
fn a_mount_of_a_server_without_recalls_reads_every_page_from_the_server() {
    support::preflight();
    let fixture = Fixture::start("lease-without-recalls");
    fs::write(fixture.host("tree/unleased.bin"), vec![b'a'; PAGE])
        .expect("the host file is created");
    require_leases(&fixture);
    let relay = Relay::start(fixture.server.data_unix());
    let refused = relay.arm(Opcode::Subscribe, Cut::Fail(Errno::OPNOTSUPP));
    let guest = fixture.mount_with(
        "without-recalls",
        &relay.url("plain", "/tree"),
        &cached_for_an_hour(),
    );
    refused
        .try_recv()
        .expect("the server does not send recalls");
    let path = guest.path("unleased.bin");
    let _in_use = in_use(&path);

    for _ in 0..2 {
        let read = relay.carried(Opcode::Read);
        assert_eq!(fs::read(&path).expect("readable"), vec![b'a'; PAGE]);
        assert!(
            relay.carried(Opcode::Read) > read,
            "the read is sent to the server"
        );
    }
    let mapped = SharedMapping::open_read_only(&path, PAGE)
        .expect_err("a shared mapping of a file read past the page cache fails");
    assert_eq!(mapped.raw_os_error(), Some(Errno::NODEV.raw_os_error()));
}
