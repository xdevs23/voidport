use voidport_test_client as support;

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::Path;

use support::relay::Relay;
use support::{Fixture, Guest};
use voidport_control::{HostDirectIo, NamespaceName, Request};
use voidport_proto::opcode::Opcode;
use voidport_test_support::{
    AlignedBuffer, DirectIoAlignment, for_each_filesystem, serves_direct_io,
};

use crate::page_cache::{PAGE, page_at_zero};

/// Rewrites a host file in place without changing its length. The server holds
/// a descriptor open for the guest's handle, and replacing the file would leave
/// that descriptor on the old inode.
fn rewrite(path: &Path, byte: u8) {
    let file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("the host file is writable");
    file.write_all_at(&vec![byte; PAGE], 0)
        .expect("the host file is rewritten");
    file.sync_all().expect("the host file is flushed");
}

#[test]
fn a_file_the_server_cannot_lease_is_read_past_the_guest_page_cache() {
    support::preflight();
    let fixture = Fixture::start("unleased-read");
    let host = fixture.host("tree/twice.bin");
    fs::write(&host, vec![b'a'; PAGE]).expect("the host file is created");
    let _writer = fs::OpenOptions::new()
        .write(true)
        .open(&host)
        .expect("the host writer opens");

    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_url("unleased", &relay.url("plain", "/tree"));
    let file = fs::File::open(guest.path("twice.bin")).expect("readable");
    let before = relay.carried(Opcode::Read);
    assert_eq!(page_at_zero(&file), vec![b'a'; PAGE]);
    let first = relay.carried(Opcode::Read);
    assert!(first > before, "the first read reached the server");

    rewrite(&host, b'b');
    assert_eq!(page_at_zero(&file), vec![b'b'; PAGE]);
    let second = relay.carried(Opcode::Read);
    assert!(
        second > first,
        "the second read reached the server in a request of its own"
    );
}

/// Reads in whole pages at page-aligned offsets, which an uncached backing file
/// takes as they are.
fn read_to_end(path: &Path) -> Vec<u8> {
    const CHUNK: usize = 16 * PAGE;
    let file = fs::File::open(path).expect("the file opens");
    let mut contents = Vec::new();
    let mut chunk = vec![0u8; CHUNK];
    loop {
        let read = file
            .read_at(&mut chunk, contents.len() as u64)
            .expect("a whole-page read");
        contents.extend_from_slice(&chunk[..read]);
        if read < CHUNK {
            return contents;
        }
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..251u8).cycle().take(len).collect()
}

#[test]
fn whole_files_read_to_their_end_through_cached_and_uncached_mounts() {
    support::preflight();
    let fixture = Fixture::start("whole-files");
    let contents = pattern(8 * 1024 * 1024 + 123);
    fs::write(fixture.host("tree/whole.bin"), &contents).expect("writable");

    for (label, namespace) in [("cached", "plain"), ("uncached", "uncached")] {
        let guest = fixture.mount(label, namespace, "/tree");
        assert_eq!(
            read_to_end(&guest.path("whole.bin")),
            contents,
            "{label}: the whole file arrives"
        );
    }

    let guest = fixture.mount("pieces", "uncached", "/tree");
    let written = pattern(1024 * 1024);
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(guest.path("pieces.bin"))
        .expect("the file opens");
    for (index, piece) in written.chunks(64 * 1024).enumerate() {
        file.write_all_at(piece, (index * 64 * 1024) as u64)
            .expect("a piece is written");
    }
    let mut read = vec![0u8; written.len()];
    for (index, piece) in read.chunks_mut(64 * 1024).enumerate() {
        file.read_exact_at(piece, (index * 64 * 1024) as u64)
            .expect("a piece is read");
    }
    assert_eq!(read, written, "the pieces read back as written");
    assert_eq!(
        fs::read(fixture.host("tree/pieces.bin")).expect("host bytes"),
        written
    );
}

#[test]
fn an_uncached_append_answers_what_a_local_appender_gets() {
    support::preflight();
    let fixture = Fixture::start("uncached-append");
    let host = fixture.host("tree");
    if !serves_direct_io(&host) {
        eprintln!(
            "skipping the uncached append on the scratch filesystem: {} serves no direct I/O",
            host.display()
        );
        return;
    }
    let guest = fixture.mount("uncached-append", "uncached", "/tree");
    an_uncached_append_answers_what_a_local_one_gets(&host, &guest);
}

/// ext4 refuses an `O_DIRECT` append of a misaligned length and btrfs serves it
/// buffered, so each image is grafted under a namespace that reads and writes
/// its host files with `O_DIRECT`.
#[test]
fn an_uncached_append_on_ext4_and_btrfs_answers_what_a_local_appender_gets() {
    support::preflight();
    for_each_filesystem("uncached-append", |filesystem, image| {
        let label = format!("uncached-append-{}", filesystem.name());
        let fixture = Fixture::start_over(&label, "", Some(image.root()));
        fixture.server.connect().apply(&Request::DirectIoSet {
            namespace: NamespaceName::new("image").expect("a valid namespace name"),
            posture: HostDirectIo::Always,
        });
        let guest = fixture.mount(&label, "image", "/fs");
        an_uncached_append_answers_what_a_local_one_gets(image.root(), &guest);
    });
}

/// What a local uncached appender in `host` gets back is what the guest is
/// owed, and `guest` mounts `host` uncached.
fn an_uncached_append_answers_what_a_local_one_gets(host: &Path, guest: &Guest) {
    let appended = host.join("appended.bin");
    fs::write(&appended, b"").expect("writable");
    let record = pattern(1000);

    let probe = host.join("probe.bin");
    fs::write(&probe, b"").expect("writable");
    let mut local = fs::OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_DIRECT)
        .open(&probe)
        .expect("the probed filesystem serves direct I/O");
    let mut buffer = AlignedBuffer::zeroed(record.len(), DirectIoAlignment::of(&probe).memory);
    buffer.copy_from_slice(&record);
    let locally = local.write(&buffer);

    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(guest.path("appended.bin"))
        .expect("the append handle opens");
    let remotely = file.write(&record);
    assert_eq!(
        remotely.map_err(|error| error.raw_os_error()),
        locally.map_err(|error| error.raw_os_error()),
        "the guest gets what the local appender got"
    );
    assert_eq!(
        fs::read(&appended).expect("host bytes"),
        fs::read(&probe).expect("local bytes"),
        "the file has the content of the local appender's file"
    );
}
