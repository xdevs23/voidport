//! What the tests of the guest page cache share.

use voidport_test_client as support;

use std::fs::File;
use std::os::unix::fs::FileExt as _;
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
