use voidport_test_client as support;

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead as _, BufReader, Write as _};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::thread;

use support::Fixture;
use support::mapping::SharedMapping;
use voidport::mount::MountOptions;
use voidport_spawn::Stream;
use voidport_test_support::test_name;

pub(crate) const PAGE: usize = 4096;

pub(crate) fn page_at_zero(file: &File) -> Vec<u8> {
    let mut page = vec![0u8; PAGE];
    file.read_exact_at(&mut page, 0).expect("the page reads");
    page
}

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

const MAPPED_PAGE: &str = "mapped page: ";

pub(crate) struct Mapper {
    process: std::process::Child,
    pages: io::Lines<BufReader<std::process::ChildStdout>>,
}

impl Mapper {
    pub(crate) fn start(path: &Path) -> Self {
        let mut process = support::this_test_binary()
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
        if !thread::panicking() {
            let status = reaped.expect("the mapping process is reaped");
            assert!(status.success(), "the mapping process failed ({status})");
        }
    }
}

#[test]
fn a_mapping_in_its_own_process() {
    let Some(path) = std::env::var_os(MAPPED_FILE) else {
        return;
    };
    let mapping = SharedMapping::open_read_only(Path::new(&path), PAGE).expect("the file maps");
    for request in io::stdin().lines() {
        drop(request.expect("the test asks"));
        println!("{MAPPED_PAGE}{}", String::from_utf8_lossy(mapping.bytes()));
    }
}
