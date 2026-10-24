//! What the tests of the guest page cache share.

use voidport_test_client as support;

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead as _, BufReader, Write as _};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::thread;
use std::time::Duration;

use support::Fixture;
use support::mapping::SharedMapping;
use voidport::mount::MountOptions;
use voidport_spawn::{Program, Stream};
use voidport_test_support::test_name;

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

/// Sets the modification time back, so the change shows in no attribute the
/// guest could notice it by.
pub(crate) fn rewrite_unnoticed(host: &Path, byte: u8) {
    let modified = fs::metadata(host)
        .and_then(|metadata| metadata.modified())
        .expect("a modification time");
    let writer = OpenOptions::new()
        .write(true)
        .open(host)
        .expect("the host writer goes ahead");
    writer
        .write_all_at(&vec![byte; PAGE], 0)
        .expect("the host file is rewritten");
    writer
        .set_modified(modified)
        .expect("the modification time is set back");
}

/// A host write to a leased file recalls the page mapped by the guest, so the
/// mapping shows the new bytes.
pub(crate) fn a_mapped_page_follows_a_host_write(label: &str, options: &MountOptions) {
    support::preflight();
    let fixture = Fixture::start(label);
    let host = fixture.host("tree/mapped.bin");
    fs::write(&host, vec![b'a'; PAGE]).expect("the host file is created");
    require_leases(&fixture);
    let guest = fixture.mount_with(label, &fixture.unix_url("plain", "/tree"), options);

    let mut mapping = Mapper::start(&guest.path("mapped.bin"));
    assert_eq!(mapping.page(), vec![b'a'; PAGE]);
    rewrite_unnoticed(&host, b'b');
    assert_eq!(
        mapping.page(),
        vec![b'b'; PAGE],
        "the mapped page was recalled"
    );
}

const MAPPED_FILE: &str = "VOIDPORT_TEST_MAPPED_FILE";

/// The test harness writes the name of the test on the line before it.
const MAPPED_PAGE: &str = "mapped page: ";

/// A fault on a page of a mount that this process serves waits for a read
/// that a thread of this process replies to, while the fault locks the
/// memory map of this process: another thread that maps or unmaps memory
/// meanwhile, as starting a thread does, waits behind the fault, and the
/// threads that reply to the read wait behind that one. A mapping of such a
/// file is therefore made by this test binary, run again as
/// [`a_mapping_in_its_own_process`].
pub(crate) struct Mapper {
    process: std::process::Child,
    pages: io::Lines<BufReader<std::process::ChildStdout>>,
}

impl Mapper {
    pub(crate) fn start(path: &Path) -> Self {
        let mut process = Program::new(std::env::current_exe().expect("the test binary"))
            .args([
                "--exact",
                &test_name!(a_mapping_in_its_own_process),
                "--test-threads=1",
                "--nocapture",
            ])
            .env(MAPPED_FILE, path)
            .stdin(Stream::Piped)
            .stdout(Stream::Piped)
            .stderr(Stream::Inherit)
            .spawn()
            .expect("the mapping process starts");
        let pages = BufReader::new(process.stdout.take().expect("a piped stdout")).lines();
        Self { process, pages }
    }

    pub(crate) fn page(&mut self) -> Vec<u8> {
        let stdin = self.process.stdin.as_mut().expect("a piped stdin");
        writeln!(stdin).expect("the mapping process is asked for the page");
        self.pages
            .by_ref()
            .map(|line| line.expect("the mapping process writes"))
            .find_map(|line| {
                line.split_once(MAPPED_PAGE)
                    .map(|(_, page)| Vec::from(page))
            })
            .expect("the mapping process writes the page")
    }
}

impl Drop for Mapper {
    fn drop(&mut self) {
        drop(self.process.stdin.take());
        let reaped = self.process.wait();
        // A panic while the test unwinds from a failed assertion would abort
        // the run before that assertion is reported.
        if !thread::panicking() {
            reaped.expect("the mapping process is reaped");
        }
    }
}

/// The process [`Mapper`] starts. Run any other way, it does nothing.
#[test]
fn a_mapping_in_its_own_process() {
    let Some(path) = std::env::var_os(MAPPED_FILE) else {
        return;
    };
    let mapping = SharedMapping::open_read_only(Path::new(&path), PAGE).expect("the file maps");
    for request in io::stdin().lines() {
        request.expect("the test asks");
        println!("{MAPPED_PAGE}{}", String::from_utf8_lossy(mapping.bytes()));
    }
}
