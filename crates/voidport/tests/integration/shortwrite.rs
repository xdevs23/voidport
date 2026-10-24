use voidport_test_client as support;

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use support::{Fixture, preflight};
use voidport::mount::MountOptions;
use voidport_test_support::{ImageFilesystem, LoopMount};

const WRITE_BYTES: usize = 1024 * 1024;

const WRITE_BLOCK: usize = 128 * 1024;

const NEVER: Duration = Duration::from_secs(3600);

/// Bytes that differ by position and are never zero, so a range the server
/// never took reads as zeros.
fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|at| ((at % 251) + 1) as u8).collect()
}

fn options() -> MountOptions {
    MountOptions {
        attr_timeout: NEVER,
        entry_timeout: NEVER,
        ..MountOptions::default()
    }
}

/// `None` where nothing can be loop-mounted. Missing tools fail instead, so a
/// filesystem is never reported as checked when it was not.
fn mount_image(filesystem: ImageFilesystem, mib: u64) -> Option<LoopMount> {
    let kind = filesystem.name();
    if !rustix::process::geteuid().is_root() {
        eprintln!(
            "skipping {kind}: not root, so nothing can be loop-mounted; what one host \
             write does on {kind} was not checked"
        );
        return None;
    }
    LoopMount::create(filesystem, &format!("short-write-{kind}"), mib)
        .inspect_err(|error| {
            eprintln!(
                "skipping {kind}: /dev/loop-control is unusable ({error}); what one host \
                 write does on {kind} was not checked"
            );
        })
        .ok()
}

fn probe_one_pwrite(root: &Path, len: usize) -> usize {
    let path = root.join("pwrite-probe.bin");
    let file = fs::File::create(&path).expect("the probe file is creatable");
    let written = rustix::io::pwrite(&file, &payload(len), 0).expect("the probe write succeeds");
    drop(file);
    fs::remove_file(&path).expect("the probe file is removed");
    written
}

fn short_answers_arm(filesystem: ImageFilesystem, mib: u64) {
    preflight();
    let kind = filesystem.name();
    // Declared before the fixture, so the server that grafts it is gone before
    // the filesystem is unmounted.
    let Some(image) = mount_image(filesystem, mib) else {
        return;
    };
    let probed = probe_one_pwrite(image.root(), WRITE_BLOCK);
    println!("short-write: one {WRITE_BLOCK}-byte pwrite on {kind} wrote {probed} bytes");

    let fixture = Fixture::start_over(&format!("short-write-{kind}"), "", Some(image.root()));
    let guest = fixture.mount_with(kind, &fixture.tcp_url("image", "/fs"), &options());

    let expected = payload(WRITE_BYTES);
    let mut file = fs::File::create(guest.path("written.bin")).expect("the file is created");
    for block in expected.chunks(WRITE_BLOCK) {
        file.write_all(block).expect("the write succeeds");
    }
    drop(file);

    assert_eq!(
        fs::read(image.root().join("written.bin")).expect("the host file reads"),
        expected,
        "{kind}: the write did not place every byte (one {WRITE_BLOCK}-byte pwrite \
         took {probed} here)"
    );
}

#[test]
fn a_write_places_every_byte_whatever_one_ext4_pwrite_takes() {
    short_answers_arm(ImageFilesystem::Ext4, 64);
}

#[test]
fn a_write_places_every_byte_whatever_one_btrfs_pwrite_takes() {
    short_answers_arm(ImageFilesystem::Btrfs, 256);
}
