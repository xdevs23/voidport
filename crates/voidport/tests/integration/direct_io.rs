//! The host filesystem grants the leases the server needs, so a mount without
//! the option would cache the pages of these files.

use voidport_test_client as support;

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::FileExt as _;
use std::path::Path;
use std::thread;

use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
use rustix::io::Errno;
use rustix::process::Signal;
use support::Fixture;
use support::mapping::SharedMapping;
use support::relay::{Cut, Latch, Relay};
use support::{signal, splice};
use voidport::mount::MountOptions;
use voidport_proto::opcode::Opcode;
use voidport_spawn::{Program, Stream};
use voidport_test_support::test_name;

use crate::page_cache::{
    Mapper, PAGE, a_mapped_page_follows_a_host_write, cached_for_an_hour, in_use, page_at_zero,
    require_leases,
};

pub(crate) fn direct_io() -> MountOptions {
    MountOptions {
        direct_io: true,
        ..cached_for_an_hour()
    }
}

#[test]
fn every_read_is_sent_to_the_server_while_the_attributes_are_cached() {
    support::preflight();
    let fixture = Fixture::start("direct-io-reads");
    fs::write(fixture.host("tree/read.bin"), vec![b'a'; PAGE]).expect("the host file is created");
    require_leases(&fixture);

    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_with("direct-io", &relay.url("plain", "/tree"), &direct_io());
    let path = guest.path("read.bin");
    let held = File::open(&path).expect("readable");

    let attributes = || relay.carried(Opcode::Getattr) + relay.carried(Opcode::Lookup);
    let size = u64::try_from(PAGE).expect("a page fits a size");
    let before = attributes();
    for _ in 0..3 {
        assert_eq!(fs::metadata(&path).expect("stat").len(), size);
    }
    assert_eq!(attributes(), before, "the attributes came from the cache");

    let lookups = relay.carried(Opcode::Lookup);
    for _ in 0..3 {
        for file in [&held, &File::open(&path).expect("readable")] {
            let before = relay.carried(Opcode::Read);
            assert_eq!(page_at_zero(file), vec![b'a'; PAGE]);
            assert!(
                relay.carried(Opcode::Read) > before,
                "the read was sent to the server"
            );
        }
    }
    assert_eq!(
        relay.carried(Opcode::Lookup),
        lookups,
        "the opens found the name in the cache"
    );
}

const CAUGHT_SIGCHLD_READER: &str = "VOIDPORT_TEST_CAUGHT_SIGCHLD_READER";

/// A handler for `SIGCHLD` in this process would interrupt the threads of the
/// other tests whenever a child ends, so the reads run in this test binary,
/// run again as [`reads_beside_a_caught_sigchld_in_their_own_process`].
#[test]
fn every_read_of_a_thread_that_catches_sigchld_returns_the_file() {
    support::preflight();
    let fixture = Fixture::start("direct-io-caught-sigchld");
    fs::write(fixture.host("tree/read.bin"), vec![b'a'; PAGE]).expect("the host file is created");
    let guest = fixture.mount_with(
        "direct-io",
        &fixture.unix_url("plain", "/tree"),
        &direct_io(),
    );

    let status = Program::new(std::env::current_exe().expect("the test binary"))
        .args([
            "--exact",
            &test_name!(reads_beside_a_caught_sigchld_in_their_own_process),
            "--test-threads=1",
        ])
        .env(CAUGHT_SIGCHLD_READER, guest.path("read.bin"))
        .stderr(Stream::Inherit)
        .status()
        .expect("the reader runs");
    assert!(
        status.success(),
        "every read returns the file, got {status}"
    );
}

/// A single `pread` each, since `read_exact_at` repeats a read that fails with
/// `EINTR`. Run any other way, it does nothing.
#[test]
fn reads_beside_a_caught_sigchld_in_their_own_process() {
    let Some(path) = std::env::var_os(CAUGHT_SIGCHLD_READER) else {
        return;
    };
    signal::catch(Signal::CHILD);
    let file = File::open(path).expect("readable");
    let reader = thread::spawn(move || {
        let mut page = vec![0; PAGE];
        for _ in 0..1000 {
            page.fill(0);
            assert_eq!(file.read_at(&mut page, 0).expect("the page reads"), PAGE);
            assert_eq!(page, vec![b'a'; PAGE]);
        }
    });
    while !reader.is_finished() {
        signal::send(&reader, Signal::CHILD);
    }
    reader.join().expect("every read returns the file");
}

#[test]
fn a_shared_mapping_of_a_leased_file_shows_a_host_write_after_the_recall() {
    a_mapped_page_follows_a_host_write("direct-io-mapped", &direct_io());
}

/// The host writer opens the file before the guest does.
fn written_on_the_host(fixture: &Fixture, name: &str) -> File {
    let host = fixture.host(&format!("tree/{name}"));
    fs::write(&host, vec![b'a'; PAGE]).expect("the host file is created");
    OpenOptions::new()
        .write(true)
        .open(&host)
        .expect("the host writer opens")
}

#[test]
fn a_mapping_beside_a_host_writer_reads_once_the_writer_has_closed_the_file() {
    support::preflight();
    let fixture = Fixture::start("direct-io-mapped-beside");
    require_leases(&fixture);
    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_with("direct-io", &relay.url("plain", "/tree"), &direct_io());

    // The open does not get a lease while the host writer has the file open.
    let writer = written_on_the_host(&fixture, "written.bin");
    let mut mapping = Mapper::start(&guest.path("written.bin"));
    let reaching = relay.arm(Opcode::Read, Cut::HoldRequest(Latch::released()));
    let faulted = thread::spawn(move || mapping.page());
    reaching
        .recv()
        .expect("the read of the fault is on its way to the server");
    writer
        .write_all_at(&[b'b'; PAGE], 0)
        .expect("the host file is rewritten");
    drop(writer);
    assert_eq!(
        faulted.join().expect("the mapping process finishes"),
        vec![b'b'; PAGE],
        "the read waited until the host writer closed the file"
    );
}

#[test]
fn a_mount_without_the_option_fails_a_shared_mapping_of_an_unleased_file_with_enodev() {
    support::preflight();
    let fixture = Fixture::start("cached-mapped-beside");
    require_leases(&fixture);
    let guest = fixture.mount_with(
        "cached",
        &fixture.unix_url("plain", "/tree"),
        &cached_for_an_hour(),
    );

    let _writer = written_on_the_host(&fixture, "written.bin");
    let refused = SharedMapping::open(&guest.path("written.bin"), PAGE)
        .expect_err("a shared mapping of a file read past the page cache fails");
    assert_eq!(refused.raw_os_error(), Some(Errno::NODEV.raw_os_error()));
}

const SPLICED_PAGES: usize = 64;

/// Splices the file at `path` through a fresh open and returns once the
/// release of that handle reached the server. The client sends the release
/// after it drops the pages.
fn splice_and_release(relay: &Relay, path: &Path) {
    let released = relay.arm(Opcode::Release, Cut::HoldRequest(Latch::released()));
    splice::through_a_pipe(&File::open(path).expect("readable")).expect("the splice succeeds");
    let _connection = released.recv().expect("the handle is released");
}

struct ReadsOfTwoSplices {
    first: usize,
    second: usize,
}

fn reads_of_two_splices(label: &str, options: &MountOptions) -> ReadsOfTwoSplices {
    support::preflight();
    let fixture = Fixture::start(label);
    fs::write(
        fixture.host("tree/spliced.bin"),
        vec![b'a'; SPLICED_PAGES * PAGE],
    )
    .expect("the host file is created");
    require_leases(&fixture);
    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_with(label, &relay.url("plain", "/tree"), options);
    let path = guest.path("spliced.bin");
    let _in_use = in_use(&path);

    splice_and_release(&relay, &path);
    let first = relay.carried(Opcode::Read);
    splice_and_release(&relay, &path);
    ReadsOfTwoSplices {
        first,
        second: relay.carried(Opcode::Read) - first,
    }
}

#[test]
fn the_pages_filled_by_a_splice_are_dropped_with_the_last_handle() {
    let reads = reads_of_two_splices("direct-io-splice", &direct_io());
    assert!(reads.first > 0, "the first splice reads from the server");
    assert_eq!(
        reads.second, reads.first,
        "the second splice finds no page cached"
    );
}

#[test]
fn a_mount_without_the_option_keeps_spliced_pages_across_opens() {
    let reads = reads_of_two_splices("cached-splice", &cached_for_an_hour());
    assert!(reads.first > 0, "the first splice reads from the server");
    assert_eq!(reads.second, 0, "the second splice reads the cached pages");
}

#[test]
fn the_pages_filled_by_a_splice_remain_while_the_created_handle_is_open() {
    support::preflight();
    let fixture = Fixture::start("direct-io-held");
    require_leases(&fixture);
    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_with("direct-io", &relay.url("plain", "/tree"), &direct_io());
    let path = guest.path("held.bin");
    let mut created = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .expect("the file is created through the mount");
    created
        .write_all(&vec![b'a'; SPLICED_PAGES * PAGE])
        .expect("the file is written");
    let _in_use = in_use(&path);

    splice_and_release(&relay, &path);
    let reads = relay.carried(Opcode::Read);
    assert!(reads > 0, "the splice reads from the server");
    splice::through_a_pipe(&created).expect("the splice succeeds");
    assert_eq!(
        relay.carried(Opcode::Read),
        reads,
        "the pages remain cached while the created handle is open"
    );

    let released = relay.arm(Opcode::Release, Cut::HoldRequest(Latch::released()));
    drop(created);
    let _connection = released.recv().expect("the created handle is released");
    splice_and_release(&relay, &path);
    assert!(
        relay.carried(Opcode::Read) > reads,
        "the release of the last handle dropped the pages"
    );
}

#[test]
fn a_direct_read_leaves_the_attributes_cached_after_the_last_close() {
    support::preflight();
    let fixture = Fixture::start("direct-io-attributes");
    fs::write(fixture.host("tree/read.bin"), vec![b'a'; PAGE]).expect("the host file is created");
    require_leases(&fixture);
    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_with("direct-io", &relay.url("plain", "/tree"), &direct_io());
    let path = guest.path("read.bin");
    let _in_use = in_use(&path);
    // The kernel marks the access time stale after every direct read
    // (`fuse_invalidate_atime`), so only a stat without it can come from the
    // cache.
    let size = || {
        statx(CWD, &path, AtFlags::empty(), StatxFlags::SIZE)
            .expect("statx")
            .stx_size
    };
    let attributes = || relay.carried(Opcode::Getattr) + relay.carried(Opcode::Lookup);
    let before = attributes();

    let released = relay.arm(Opcode::Release, Cut::HoldRequest(Latch::released()));
    let file = File::open(&path).expect("readable");
    assert_eq!(page_at_zero(&file), vec![b'a'; PAGE]);
    drop(file);
    let _connection = released.recv().expect("the handle is released");
    assert_eq!(size(), u64::try_from(PAGE).expect("a page fits a size"));
    assert_eq!(attributes(), before, "the attributes came from the cache");
}
