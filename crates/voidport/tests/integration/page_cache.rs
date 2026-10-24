//! What the tests of the guest page cache share.

use voidport_test_client as support;

use std::fs::{File, OpenOptions};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::time::Duration;

use support::Fixture;
use voidport::mount::MountOptions;

pub(crate) const PAGE: usize = 4096;

/// Reads from an already-open descriptor with `pread`: reopening the path would
/// issue a `lookup` and a fresh `open`.
pub(crate) fn page_at_zero(file: &File) -> Vec<u8> {
    let mut page = vec![0u8; PAGE];
    file.read_exact_at(&mut page, 0).expect("the page reads");
    page
}

/// Opens the file at `path` with `O_PATH`, so the inode is in use until the
/// caller closes the returned descriptor, while the server sees no open
/// handle. An eviction of unused inodes, such as a write of 2 to
/// `/proc/sys/vm/drop_caches` by a test running in parallel, then cannot drop
/// the pages of the file. Page reclaim and a write of 1 or 3 to `drop_caches`
/// still can.
#[must_use]
pub(crate) fn in_use(path: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path)
        .expect("the name resolves")
}

pub(crate) fn require_leases(fixture: &Fixture) {
    assert!(
        voidport_test_support::grants_leases(&fixture.host("tree")),
        "the filesystem of the fixture grants a lease"
    );
}

pub(crate) fn cached_for_an_hour() -> MountOptions {
    MountOptions {
        attr_timeout: Duration::from_secs(3600),
        entry_timeout: Duration::from_secs(3600),
        ..MountOptions::default()
    }
}
