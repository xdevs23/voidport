// SPDX-License-Identifier: GPL-2.0

use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead as _, BufReader, Lines};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};

use crate::{host, page_recall, Mapping};

const NAMESPACE: &std::ffi::CStr = c"share";

/// The copy of `tree/pattern.bin` on the host that the image contains. Each
/// of its lines contains its line number, so bytes read from or written to
/// the wrong place do not compare equal.
const PATTERN: &str = "/fixture-pattern";

const VIEW: &str = "/view";

const FILESYSTEM_DEVICE: &str = "0x001a";

fn in_tree(point: &Path, name: &str) -> PathBuf {
    point.join("tree").join(name)
}

pub struct Mount {
    point: PathBuf,
    options: String,
}

impl Mount {
    pub fn from_args(mut args: impl Iterator<Item = OsString>) -> Self {
        let point = args.next().expect("the mount point").into();
        let options = args
            .next()
            .and_then(|options| options.into_string().ok())
            .expect("the options of the mount, in UTF-8");
        assert!(args.next().is_none(), "more arguments than one mount");
        Self { point, options }
    }

    fn file(&self, name: &str) -> PathBuf {
        in_tree(&self.point, name)
    }

    fn view(&self) -> io::Result<View> {
        View::mount(&self.options)
    }
}

/// The namespace mounted at [`VIEW`], or at another point, and unmounted when
/// this is dropped. A separate mount has a separate session and nothing
/// cached, so it reads what the server has.
struct View {
    point: &'static str,
}

impl View {
    fn mount(options: &str) -> io::Result<Self> {
        Self::mount_at(VIEW, options)
    }

    fn mount_at(point: &'static str, options: &str) -> io::Result<Self> {
        fs::create_dir_all(point)?;
        let target = CString::new(point)?;
        let options = CString::new(options)?;
        // SAFETY: every argument is a NUL-terminated string that lives
        // across the call.
        let mounted = unsafe {
            libc::mount(
                NAMESPACE.as_ptr(),
                target.as_ptr(),
                c"voidport".as_ptr(),
                0,
                options.as_ptr().cast(),
            )
        };
        if mounted == 0 {
            Ok(Self { point })
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        in_tree(Path::new(self.point), name)
    }
}

impl Drop for View {
    fn drop(&mut self) {
        let target = CString::new(self.point).expect("a path without NUL");
        // SAFETY: the target is a NUL-terminated string that lives across the
        // call.
        assert_eq!(unsafe { libc::umount(target.as_ptr()) }, 0);
    }
}

const MONITORING: &str = "UDEV - the event which udev sends out after rule processing";

struct Processed {
    monitor: Child,
    lines: Lines<BufReader<ChildStdout>>,
}

struct Event(Vec<String>);

impl Event {
    fn has(&self, property: &str) -> bool {
        self.0.iter().any(|given| given == property)
    }
}

impl Processed {
    fn open(subsystems: &[&str]) -> io::Result<Self> {
        let mut monitor = Command::new("/bin/udevadm")
            .args(["monitor", "--udev", "--property"])
            .args(
                subsystems
                    .iter()
                    .map(|subsystem| format!("--subsystem-match={subsystem}")),
            )
            .stdout(Stdio::piped())
            .spawn()?;
        let output = monitor.stdout.take().expect("the output of the monitor");
        let mut processed = Self {
            monitor,
            lines: BufReader::new(output).lines(),
        };
        while processed.line()? != MONITORING {}
        Ok(processed)
    }

    fn line(&mut self) -> io::Result<String> {
        self.lines
            .next()
            .unwrap_or_else(|| Err(io::Error::other("the monitor of udev ended")))
    }

    fn next(&mut self) -> io::Result<Event> {
        while self.line()?.is_empty() {}
        let mut properties = Vec::new();
        loop {
            let line = self.line()?;
            if line.is_empty() {
                return Ok(Event(properties));
            }
            properties.push(line);
        }
    }
}

impl Drop for Processed {
    fn drop(&mut self) {
        // The monitor runs until it is killed, and a monitor that ended
        // already cannot be killed again.
        drop(self.monitor.kill());
        drop(self.monitor.wait());
    }
}

fn filesystem_device() -> io::Result<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/sys/bus/virtio/devices")? {
        let device = entry?.path();
        if fs::read_to_string(device.join("device"))?.trim_end() == FILESYSTEM_DEVICE {
            found.push(device);
        }
    }
    match <[PathBuf; 1]>::try_from(found) {
        Ok([device]) => Ok(device),
        Err(found) => panic!("the guest has {} virtio filesystem devices", found.len()),
    }
}

fn driver_of(device: &Path) -> io::Result<Option<OsString>> {
    match fs::read_link(device.join("driver")) {
        Ok(driver) => Ok(driver.file_name().map(OsStr::to_os_string)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn handover() -> io::Result<()> {
    let mut processed = Processed::open(&["virtio", "virtiofs"])?;
    let device = filesystem_device()?;
    let canonical = fs::canonicalize(&device)?;
    let in_sysfs = canonical.strip_prefix("/sys").expect("a device under /sys");
    let devpath = format!(
        "DEVPATH={}",
        in_sysfs.to_str().expect("a device path in UTF-8")
    );
    let triggered = Command::new("/bin/udevadm")
        .args(["trigger", "--action=add", "--subsystem-match=virtio"])
        .status()?;
    assert!(triggered.success(), "udevadm trigger failed: {triggered}");
    loop {
        let event = processed.next()?;
        if !event.has("ACTION=add") {
            continue;
        }
        let rule_ran = event.has("SUBSYSTEM=virtiofs");
        if !rule_ran && !event.has(&devpath) {
            continue;
        }
        let driver = driver_of(&device)?;
        match driver.as_deref().and_then(OsStr::to_str) {
            Some("voidport") => return Ok(()),
            // The uevent of the virtiofs driver for the device is still on its
            // way through udev: virtiofs binds the device first, and the rule
            // of the module runs for that uevent.
            Some("virtiofs") if !rule_ran => {}
            _ => panic!("udev processed the device, which is bound to {driver:?}"),
        }
    }
}

pub fn absent_tag() -> io::Result<()> {
    let error = View::mount("tag=voidport-absent")
        .map(drop)
        .expect_err("a mount by a tag no device has succeeded");
    assert_eq!(error.raw_os_error(), Some(libc::ENODEV), "{error}");
    Ok(())
}

fn page_size() -> usize {
    // SAFETY: the call takes no pointers.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).expect("the page size")
}

fn require_same(actual: &[u8], expected: &[u8], what: &str) {
    if let Some(at) = actual.iter().zip(expected).position(|(a, e)| a != e) {
        panic!("{what}: byte {at} differs");
    }
    assert_eq!(actual.len(), expected.len(), "{what}: the lengths differ");
}

fn open_direct(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECT)
        .open(path)
}

fn read_direct(path: &Path) -> io::Result<Vec<u8>> {
    let file = open_direct(path)?;
    let len = usize::try_from(file.metadata()?.len()).expect("an addressable file");
    let mut bytes = vec![0; len];
    file.read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}

pub fn read_write(mount: &Mount) -> io::Result<()> {
    let pattern = fs::read(PATTERN)?;
    let served = mount.file("pattern.bin");
    require_same(
        &fs::read(&served)?,
        &pattern,
        "a read through the page cache",
    );
    require_same(&read_direct(&served)?, &pattern, "a direct read");

    let name = "written";
    let offset = page_size() + 1;
    let mut expected = vec![0; offset + pattern.len()];
    let file = File::create(mount.file(name))?;
    file.write_all_at(&pattern, u64::try_from(offset).expect("an offset"))?;
    expected[offset..].copy_from_slice(&pattern);
    let head = &pattern[..=pattern.len() / 2];
    OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_DIRECT)
        .open(mount.file(name))?
        .write_all_at(head, 0)?;
    expected[..head.len()].copy_from_slice(head);
    file.sync_all()?;
    drop(file);

    let view = mount.view()?;
    require_same(&fs::read(view.file(name))?, &expected, "the written file");
    Ok(())
}

/// A virtio mount is subscribed to the recalls of its leases, so its files
/// are cached: every mapping reads the file through the page cache, a shared
/// writable mapping writes it back, a script on the mount runs, and a change
/// on the host recalls the pages read under a lease.
pub fn mapping(mount: &Mount) -> io::Result<()> {
    let pattern = fs::read(PATTERN)?;
    let served = File::open(mount.file("pattern.bin"))?;
    for (flags, what) in [
        (libc::MAP_PRIVATE, "a private mapping"),
        (libc::MAP_SHARED, "a shared mapping"),
    ] {
        let mapping = Mapping::new(&served, pattern.len(), libc::PROT_READ, flags)?;
        mapping.copy_byte_at(0)?;
        require_same(mapping.bytes(), &pattern, what);
    }
    write_through_mapping(mount, &pattern)?;
    run_script(mount)?;
    recall_leased(mount)
}

/// The bytes written through a shared writable mapping reach the server once
/// the mapping is synced, and a separate mount reads them.
fn write_through_mapping(mount: &Mount, pattern: &[u8]) -> io::Result<()> {
    let name = "mapped";
    fs::write(mount.file(name), pattern)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(mount.file(name))?;
    let mapping = Mapping::new(
        &file,
        pattern.len(),
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_SHARED,
    )?;
    let expected: Vec<u8> = pattern.iter().map(|byte| byte ^ 0xff).collect();
    // SAFETY: the mapping is writable, and no slice of it is borrowed.
    unsafe { store(&mapping, &expected) };
    // SAFETY: the address and the length are those of the live mapping.
    if unsafe { libc::msync(mapping.address, mapping.len, libc::MS_SYNC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    drop(mapping);
    drop(file);
    let view = mount.view()?;
    require_same(
        &fs::read(view.file(name))?,
        &expected,
        "the bytes written through a shared mapping",
    );
    Ok(())
}

/// The kernel reads a script on the mount to run it.
fn run_script(mount: &Mount) -> io::Result<()> {
    let output = Command::new(mount.file("hello.sh")).output()?;
    assert!(output.status.success(), "the script ended with {}", output.status);
    require_same(&output.stdout, b"hello from the mount\n", "the output of the script");
    Ok(())
}

/// A page read under a lease is dropped once the host changes the file, which
/// recalls the lease, and the next read shows the new bytes.
fn recall_leased(mount: &Mount) -> io::Result<()> {
    let leased = File::open(mount.file("leased.txt"))?;
    let map = Mapping::new(&leased, 5, libc::PROT_READ, libc::MAP_SHARED)?;
    assert_eq!(map.bytes(), b"first");
    assert!(map.first_page_cached()?, "the page read under a lease");
    host("mutate")?;
    page_recall(&leased, &map)
}

pub fn restart(mount: &Mount) -> io::Result<()> {
    let pattern = fs::read(PATTERN)?;
    let old = open_direct(&mount.file("pattern.bin"))?;
    let mut start = vec![0; page_size()];
    old.read_exact_at(&mut start, 0)?;
    require_same(
        &start,
        &pattern[..start.len()],
        "a direct read before the restart",
    );
    host("restart-server")?;
    let mut byte = [0];
    let error = old
        .read_exact_at(&mut byte, 0)
        .expect_err("a handle of the session before the restart read");
    assert!(
        matches!(error.raw_os_error(), Some(libc::EBADF | libc::ESTALE)),
        "{error}"
    );
    require_same(
        &read_direct(&mount.file("pattern.bin"))?,
        &pattern,
        "a direct read after the restart",
    );
    let name = "restarted";
    fs::write(mount.file(name), &pattern)?;
    let view = mount.view()?;
    require_same(
        &fs::read(view.file(name))?,
        &pattern,
        "a file written after the restart",
    );
    Ok(())
}

/// The fixtures of the DAX window and the bytes each side writes into them,
/// as `run-guest.py` names them. Each fixture is two pages of `DAX_PAGE`
/// bytes, and the host truncates each to one page.
const DAX_PAGE: usize = 4096;
const DAX_LEASED_FILE: &str = "dax-leased.bin";
const DAX_UNLEASED_FILE: &str = "dax-unleased.bin";
const DAX_GUEST_BYTES: &[u8] = b"from-guest-dax";
const DAX_HOST_BYTES: &[u8] = b"from-host-new";
const DAX_HELD_BYTES: &[u8] = b"from-host-held";
/// The fixture of eight pages of zeros that two sessions map at once, which
/// the host holds open for writing meanwhile, so neither leases it.
const DAX_SESSIONS_FILE: &str = "dax-sessions.bin";
const DAX_SESSIONS_LEN: usize = 8 * DAX_PAGE;
/// Where [`dax_sessions`] mounts its second session.
const OTHER_VIEW: &str = "/view-other";
/// The namespace path of the directory an immutable rule shares, and the file
/// of two pages of [`counting_bytes`] in it.
const DAX_IMMUTABLE_PATH: &str = "/frozen";
const DAX_IMMUTABLE_FILE: &str = "dax-immutable.bin";
/// Where the case mounts [`DAX_IMMUTABLE_PATH`].
const DAX_IMMUTABLE_POINT: &str = "/frozen";

/// Copies `bytes` to the start of `mapping`.
///
/// # Safety
///
/// `mapping` is writable, and no slice of it is borrowed.
unsafe fn store(mapping: &Mapping, bytes: &[u8]) {
    // SAFETY: as the caller promises.
    unsafe { store_at(mapping, 0, bytes) };
}

/// Copies `bytes` to `offset` of `mapping`.
///
/// # Safety
///
/// `mapping` is writable, no slice of it is borrowed, and the bytes lie
/// before the end of the file.
unsafe fn store_at(mapping: &Mapping, offset: usize, bytes: &[u8]) {
    assert!(
        offset + bytes.len() <= mapping.len,
        "bytes that fit the mapping"
    );
    // SAFETY: the caller promises a writable mapping of which no slice is
    // borrowed, and the bytes fit it.
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            mapping.address.cast::<u8>().add(offset),
            bytes.len(),
        );
    }
}

/// The `len` bytes of `mapping` at `offset`, all of which lie before the end
/// of the file.
fn bytes_at(mapping: &Mapping, offset: usize, len: usize) -> &[u8] {
    &mapping.first_bytes(offset + len)[offset..]
}

/// Whether `mapping` maps page frames of the DAX window.
fn maps_page_frames(mapping: &Mapping) -> io::Result<bool> {
    Ok(vm_flags(mapping)?.iter().any(|flag| flag == "pf"))
}

/// The flags that `/proc/self/smaps` shows for `mapping`.
fn vm_flags(mapping: &Mapping) -> io::Result<Vec<String>> {
    let start = format!("{:08x}-", mapping.address.addr());
    let smaps = fs::read_to_string("/proc/self/smaps")?;
    let flags = smaps
        .lines()
        .skip_while(|line| !line.starts_with(&start))
        .skip(1)
        .find_map(|line| line.strip_prefix("VmFlags:"))
        .ok_or_else(|| io::Error::other("smaps shows no flags of the mapping"))?;
    Ok(flags.split_whitespace().map(str::to_owned).collect())
}

/// A file maps through the DAX window, whether the server leases it or not.
pub fn dax_coherence(mount: &Mount) -> io::Result<()> {
    assert_eq!(page_size(), DAX_PAGE, "the page size of the fixtures");
    dax_leased(mount)?;
    dax_unleased(mount)
}

/// A shared mapping of a leased file maps the page frames of the DAX window,
/// and so does a shared mapping of a descriptor open for reading only beside
/// it. A read of another descriptor, that mapping, and a private mapping
/// locked in memory show a store through it at once. A change of the file on
/// the host recalls the lease, which takes the one extent of the file back
/// before the host goes ahead, so the mapping shows the bytes the host wrote
/// through a new extent of the two pages, and a truncation on the host takes
/// that extent back and leaves the guest an extent of the page it kept,
/// failing an access past it.
fn dax_leased(mount: &Mount) -> io::Result<()> {
    let path = mount.file(DAX_LEASED_FILE);
    let file = OpenOptions::new().read(true).write(true).open(&path)?;
    let len = 2 * DAX_PAGE;
    assert_eq!(
        file.metadata()?.len(),
        u64::try_from(len).expect("a length"),
        "the size of the leased fixture"
    );
    let mapping = Mapping::new(
        &file,
        len,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_SHARED,
    )?;
    let flags = vm_flags(&mapping)?;
    assert!(
        flags.iter().any(|flag| flag == "pf"),
        "the shared mapping maps page frames of the DAX window: {flags:?}"
    );
    let reader = File::open(&path)?;
    let read_only = Mapping::new(&reader, len, libc::PROT_READ, libc::MAP_SHARED)?;
    let read_only_flags = vm_flags(&read_only)?;
    assert!(
        read_only_flags.iter().any(|flag| flag == "pf"),
        "a read-only shared mapping beside the writable one maps page frames of the DAX \
         window: {read_only_flags:?}"
    );
    // SAFETY: the mapping is writable, and no slice of it is borrowed.
    unsafe { store(&mapping, DAX_GUEST_BYTES) };
    let mut read = vec![0; DAX_GUEST_BYTES.len()];
    reader.read_exact_at(&mut read, 0)?;
    require_same(
        &read,
        DAX_GUEST_BYTES,
        "a read of another descriptor after a store through the DAX mapping",
    );
    require_same(
        read_only.first_bytes(DAX_GUEST_BYTES.len()),
        DAX_GUEST_BYTES,
        "the read-only shared mapping after a store through the writable one",
    );
    let private = Mapping::new(&reader, len, libc::PROT_READ, libc::MAP_PRIVATE)?;
    // The population of the range runs each retry of a fault as a first
    // fault, and each fault of a page that a store through the window may
    // have changed behind the page cache drops its folio.
    private.lock()?;
    require_same(
        private.first_bytes(DAX_GUEST_BYTES.len()),
        DAX_GUEST_BYTES,
        "a locked private mapping beside the DAX mapping",
    );
    drop(private);
    drop(read_only);
    drop(reader);
    let recalled = dax_counts_during(|| host("dax-host-check-and-write"))?;
    assert_eq!(recalled, DaxCounts::one_unmap(), "the recall for the write of the host");
    let refaulted = dax_counts_during(|| {
        require_same(
            mapping.first_bytes(DAX_HOST_BYTES.len()),
            DAX_HOST_BYTES,
            "the mapping after the host wrote under a recall",
        );
        Ok(())
    })?;
    assert_eq!(refaulted, DaxCounts::one_map_of(len), "the fault after the recall");
    let recalled = dax_counts_during(|| host("dax-host-truncate"))?;
    assert_eq!(recalled, DaxCounts::one_unmap(), "the recall for the truncation of the host");
    let refaulted = dax_counts_during(|| {
        require_same(
            mapping.first_bytes(DAX_HOST_BYTES.len()),
            DAX_HOST_BYTES,
            "the page the truncation on the host kept",
        );
        Ok(())
    })?;
    assert_eq!(
        refaulted,
        DaxCounts::one_map_of(DAX_PAGE),
        "the fault after the recall for the truncation"
    );
    let error = mapping
        .copy_byte_at(DAX_PAGE)
        .expect_err("a copy from the mapping past the end the host truncated to");
    assert_eq!(error.raw_os_error(), Some(libc::EFAULT), "{error}");
    Ok(())
}

/// A file the host holds open for writing is not leased, and a shared
/// writable mapping of it maps page frames of the DAX window all the same: it
/// shows the bytes of the host, and a read shows a store through it at once.
/// A shared mapping of the file does not use the DAX window while the file
/// ends inside a page or is empty, as [`dax_unleased_uneven`] describes. Once
/// the mapping and the descriptor are closed, a truncation on the host shows
/// in the next read.
fn dax_unleased(mount: &Mount) -> io::Result<()> {
    host("dax-host-hold")?;
    let path = mount.file(DAX_UNLEASED_FILE);
    let file = OpenOptions::new().read(true).write(true).open(&path)?;
    let mapping = Mapping::new(
        &file,
        2 * DAX_PAGE,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_SHARED,
    )?;
    assert!(
        maps_page_frames(&mapping)?,
        "a shared mapping of a file the server does not lease maps page frames of the DAX \
         window: {:?}",
        vm_flags(&mapping)?
    );
    require_same(
        mapping.first_bytes(DAX_HELD_BYTES.len()),
        DAX_HELD_BYTES,
        "a shared mapping of a file the server does not lease",
    );
    // SAFETY: the mapping is writable, and no slice of it is borrowed.
    unsafe { store(&mapping, DAX_GUEST_BYTES) };
    let mut read = vec![0; DAX_GUEST_BYTES.len()];
    file.read_exact_at(&mut read, 0)?;
    require_same(
        &read,
        DAX_GUEST_BYTES,
        "a read after a store through the mapping of a file the server does not lease",
    );
    drop(mapping);
    dax_unleased_uneven(&file, &path)?;
    drop(file);
    host("dax-host-truncate-held")?;
    let mut expected = vec![0; DAX_PAGE];
    expected[..DAX_GUEST_BYTES.len()].copy_from_slice(DAX_GUEST_BYTES);
    require_same(&fs::read(&path)?, &expected, "the file after the host truncated it");
    Ok(())
}

/// While the file at `path`, which the server does not lease, ends inside a
/// page or is empty, a shared mapping through a read-only descriptor reads
/// each page from the server, with zeros past the end of the file, and a
/// fault past the end fails. A shared mapping through `file`, which is open
/// for writing, fails with `ENODEV`, with or without `PROT_WRITE`. The case
/// restores the bytes of the file afterwards.
fn dax_unleased_uneven(file: &File, path: &Path) -> io::Result<()> {
    let kept = fs::read(path)?;
    for size in [23, DAX_PAGE + 1, 3 * DAX_PAGE + 5, 0] {
        let content = counting_bytes(size);
        file.set_len(0)?;
        file.write_all_at(&content, 0)?;
        let len = size.div_ceil(DAX_PAGE).max(1) * DAX_PAGE;
        let reader = File::open(path)?;
        let mapping = Mapping::new(&reader, len, libc::PROT_READ, libc::MAP_SHARED)?;
        assert!(
            !maps_page_frames(&mapping)?,
            "a shared mapping of {size} bytes of a file the server does not lease does not map \
             page frames of the DAX window: {:?}",
            vm_flags(&mapping)?
        );
        if size == 0 {
            let error = mapping
                .copy_byte_at(0)
                .expect_err("a copy from a mapping of an empty file");
            assert_eq!(error.raw_os_error(), Some(libc::EFAULT), "{error}");
        } else {
            let mut expected = content;
            expected.resize(len, 0);
            require_same(
                mapping.bytes(),
                &expected,
                "a shared read-only mapping of a file the server does not lease that ends \
                 inside a page",
            );
        }
        for protection in [libc::PROT_READ, libc::PROT_READ | libc::PROT_WRITE] {
            let error = Mapping::new(file, len, protection, libc::MAP_SHARED)
                .err()
                .and_then(|error| error.raw_os_error());
            assert_eq!(
                error,
                Some(libc::ENODEV),
                "a shared mapping of {size} bytes through a descriptor open for writing"
            );
        }
    }
    file.set_len(0)?;
    file.write_all_at(&kept, 0)
}

/// Opens `name` in `view` for reading and writing.
fn open_writable(view: &View, name: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(view.file(name))
}

/// A shared writable mapping of the first `len` bytes of `file`, which maps
/// page frames of the DAX window.
fn window_mapping(file: &File, len: usize) -> io::Result<Mapping> {
    let mapping = Mapping::new(
        file,
        len,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_SHARED,
    )?;
    assert!(
        maps_page_frames(&mapping)?,
        "the shared mapping maps page frames of the DAX window: {:?}",
        vm_flags(&mapping)?
    );
    Ok(mapping)
}

/// Reads `len` bytes of `file` at `offset`.
fn read_at(file: &File, offset: usize, len: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; len];
    file.read_exact_at(&mut bytes, byte_count(offset))?;
    Ok(bytes)
}

/// Two sessions of the namespace map a file of whole pages shared and
/// writable through the DAX window, while a host process holds it open for
/// writing, so neither session leases it. A store through either mapping,
/// and a write through either descriptor, shows at once in the mapping and in
/// a read of the other session. The file grows through one session, and a
/// mapping of the other one reaches the new pages. A truncation to three
/// bytes through one session has the other one take its extents back before
/// the server cuts the file: an access of any mapping fails while the last
/// page is partial, and maps again once the file grew back, with the bytes
/// the truncation kept. Each session takes every extent of the file back
/// with an unmap once its mappings closed, by the time its mount ends, which
/// gives up the extents left without an unmap.
/// Once the host lets go of the file too, a session that opens the file alone
/// leases it again, and a read of it goes through the window.
pub fn dax_sessions(mount: &Mount) -> io::Result<()> {
    let len = DAX_SESSIONS_LEN;
    host("dax-host-hold-sessions")?;
    let started = DaxCounts::read()?;
    let one = mount.view()?;
    let other = View::mount_at(OTHER_VIEW, &mount.options)?;
    let one_file = open_writable(&one, DAX_SESSIONS_FILE)?;
    let other_file = open_writable(&other, DAX_SESSIONS_FILE)?;
    let one_map = window_mapping(&one_file, len)?;
    let other_map = window_mapping(&other_file, len)?;

    let one_bytes: &[u8] = b"one-session";
    // SAFETY: the mapping is writable, and no slice of it is borrowed.
    unsafe { store(&one_map, one_bytes) };
    require_same(
        other_map.first_bytes(one_bytes.len()),
        one_bytes,
        "the mapping of the other session after a store through the first",
    );
    require_same(
        &read_at(&other_file, 0, one_bytes.len())?,
        one_bytes,
        "a read of the other session after a store through the first",
    );
    let other_bytes: &[u8] = b"other-session";
    // SAFETY: as above.
    unsafe { store_at(&other_map, DAX_PAGE, other_bytes) };
    require_same(
        bytes_at(&one_map, DAX_PAGE, other_bytes.len()),
        other_bytes,
        "the mapping of the first session after a store through the other",
    );
    require_same(
        &read_at(&one_file, DAX_PAGE, other_bytes.len())?,
        other_bytes,
        "a read of the first session after a store through the other",
    );
    let written: &[u8] = b"written-by-one";
    one_file.write_all_at(written, byte_count(2 * DAX_PAGE))?;
    require_same(
        bytes_at(&other_map, 2 * DAX_PAGE, written.len()),
        written,
        "the mapping of the other session after a write of the first",
    );

    let grown = 2 * len;
    other_file.set_len(byte_count(grown))?;
    let one_grown = window_mapping(&one_file, grown)?;
    let other_grown = window_mapping(&other_file, grown)?;
    let grown_bytes: &[u8] = b"grown-by-one";
    // SAFETY: as above, and the bytes lie before the new end of the file.
    unsafe { store_at(&one_grown, len + DAX_PAGE, grown_bytes) };
    require_same(
        bytes_at(&other_grown, len + DAX_PAGE, grown_bytes.len()),
        grown_bytes,
        "the grown mapping of the other session after a store through the first",
    );
    require_same(
        &read_at(&other_file, len + DAX_PAGE, grown_bytes.len())?,
        grown_bytes,
        "a read of the other session past the old end of the file",
    );

    let mapped = DaxCounts::read()?.since(started);
    let mapped_before = mapped.maps - mapped.unmaps;
    assert!(
        mapped_before >= 4,
        "each session maps extents before and past the old end of the file: {mapped:?}"
    );
    let cut = dax_counts_during(|| one_file.set_len(3))?;
    assert!(
        cut.unmaps == mapped_before && cut.maps == 0,
        "the truncation takes back each of the {mapped_before} extents of both sessions: {cut:?}"
    );
    for (mapping, what) in [
        (&one_map, "the mapping of the first session"),
        (&other_map, "the mapping of the other session"),
        (&one_grown, "the grown mapping of the first session"),
        (&other_grown, "the grown mapping of the other session"),
    ] {
        let error = mapping
            .copy_byte_at(0)
            .expect_err("a copy from a mapping of a file whose only page is partial");
        assert_eq!(error.raw_os_error(), Some(libc::EFAULT), "{what}: {error}");
    }
    require_same(
        &fs::read(other.file(DAX_SESSIONS_FILE))?,
        &one_bytes[..3],
        "a read of the other session after the truncation",
    );

    let regrowing = DaxCounts::read()?;
    other_file.set_len(byte_count(len))?;
    let mut kept = vec![0; len];
    kept[..3].copy_from_slice(&one_bytes[..3]);
    require_same(
        one_map.bytes(),
        &kept,
        "the mapping of the first session after the growth",
    );
    require_same(
        other_map.bytes(),
        &kept,
        "the mapping of the other session after the growth",
    );

    let regrown = DaxCounts::read()?.since(regrowing);
    let mapped_again = regrown.maps - regrown.unmaps;
    assert!(
        mapped_again >= 2,
        "each session maps the file again: {regrown:?}"
    );

    // The work that takes back the extents the closed mappings left runs off
    // the close, and the end of each mount waits for it, so the counts are
    // read once both mounts ended.
    let unmapped = dax_counts_during(|| {
        drop((one_map, other_map, one_grown, other_grown));
        drop((one_file, other_file));
        drop((one, other));
        Ok(())
    })?;
    assert_eq!(
        (unmapped.unmaps, unmapped.maps),
        (mapped_again, 0),
        "each session takes back the extents once the mappings closed: {unmapped:?}"
    );

    host("dax-host-release-sessions")?;
    let alone = OpenOptions::new()
        .read(true)
        .write(true)
        .open(mount.file(DAX_SESSIONS_FILE))?;
    let read = dax_counts_during(|| {
        require_same(
            &read_at(&alone, 0, len)?,
            &kept,
            "a read of the session alone",
        );
        Ok(())
    })?;
    assert_eq!(
        read,
        DaxCounts {
            misses_rented: 1,
            ..DaxCounts::default()
        },
        "the read of a session that opened the file alone, which leases it"
    );
    Ok(())
}

/// An immutable mount of a directory that an immutable rule shares, on a
/// mount with a DAX window, refuses to open a file for writing, and maps it
/// read-only. A handle for reading only reaches the window once the device
/// mapped a range for reading only, which nothing on the new mount tried, so
/// the shared mapping maps the page cache instead of page frames of the
/// window.
pub fn dax_immutable(mount: &Mount) -> io::Result<()> {
    let immutable = View::mount_at(
        DAX_IMMUTABLE_POINT,
        &format!("{},immutable,path={DAX_IMMUTABLE_PATH}", mount.options),
    )?;
    let path = Path::new(immutable.point).join(DAX_IMMUTABLE_FILE);
    let error = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map(drop)
        .expect_err("an open for writing on an immutable mount");
    assert_eq!(error.raw_os_error(), Some(libc::EROFS), "{error}");
    let file = File::open(&path)?;
    let len = 2 * DAX_PAGE;
    let mapping = Mapping::new(&file, len, libc::PROT_READ, libc::MAP_SHARED)?;
    let flags = vm_flags(&mapping)?;
    assert!(
        !flags.iter().any(|flag| flag == "pf"),
        "a read-only shared mapping of an immutable file maps the page cache: {flags:?}"
    );
    require_same(
        mapping.bytes(),
        &counting_bytes(len),
        "a read-only shared mapping of an immutable file",
    );
    drop(mapping);
    drop(file);
    drop(immutable);
    Ok(())
}

/// Bytes that differ at every offset within 251 bytes, so bytes read from
/// the wrong place do not compare equal.
fn counting_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| u8::try_from(index % 251).expect("a remainder below 251"))
        .collect()
}

fn byte_count(len: usize) -> u64 {
    u64::try_from(len).expect("a length")
}

/// The directory of the statistics of the module.
const STATISTICS: &str = "/sys/kernel/debug/voidport";

fn statistic(name: &str) -> io::Result<u64> {
    fs::read_to_string(Path::new(STATISTICS).join(name))?
        .trim_end()
        .parse()
        .map_err(io::Error::other)
}

/// The statistics of the module on its DAX windows, or how much each grew.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DaxCounts {
    maps: u64,
    mapped_bytes: u64,
    unmaps: u64,
    misses_rented: u64,
    misses_bought: u64,
    map_fallbacks: u64,
    rents_unrecorded: u64,
}

impl DaxCounts {
    fn read() -> io::Result<Self> {
        Ok(Self {
            maps: statistic("dax_maps")?,
            mapped_bytes: statistic("dax_mapped_bytes")?,
            unmaps: statistic("dax_unmaps")?,
            misses_rented: statistic("dax_misses_rented")?,
            misses_bought: statistic("dax_misses_bought")?,
            map_fallbacks: statistic("dax_map_fallbacks")?,
            rents_unrecorded: statistic("dax_rents_unrecorded")?,
        })
    }

    /// How much each count grew from `before` to `self`.
    fn since(self, before: Self) -> Self {
        let grown =
            |now: u64, then: u64| now.checked_sub(then).expect("a count that never shrinks");
        Self {
            maps: grown(self.maps, before.maps),
            mapped_bytes: grown(self.mapped_bytes, before.mapped_bytes),
            unmaps: grown(self.unmaps, before.unmaps),
            misses_rented: grown(self.misses_rented, before.misses_rented),
            misses_bought: grown(self.misses_bought, before.misses_bought),
            map_fallbacks: grown(self.map_fallbacks, before.map_fallbacks),
            rents_unrecorded: grown(self.rents_unrecorded, before.rents_unrecorded),
        }
    }

    /// The growth of one extent of `len` bytes mapped, and nothing else.
    fn one_map_of(len: usize) -> Self {
        Self {
            maps: 1,
            mapped_bytes: byte_count(len),
            ..Self::default()
        }
    }

    /// The growth of one extent taken back, and nothing else.
    fn one_unmap() -> Self {
        Self {
            unmaps: 1,
            ..Self::default()
        }
    }
}

/// How the DAX statistics of the module grew while `run` ran. Each case runs
/// alone in the guest, so only `run` moves them.
fn dax_counts_during(run: impl FnOnce() -> io::Result<()>) -> io::Result<DaxCounts> {
    let before = DaxCounts::read()?;
    run()?;
    Ok(DaxCounts::read()?.since(before))
}

/// The extents of the DAX window fit what maps them: a shared mapping of a
/// small file maps one extent of its whole pages, a file is read over the
/// wire before a read of it maps an extent, scattered reads of a large file
/// take no extent back, and a truncation takes back the extent it cuts.
pub fn dax_extents(mount: &Mount) -> io::Result<()> {
    dax_small_files(mount)?;
    dax_read_rents_then_buys(mount)?;
    dax_scattered_reads(mount)?;
    dax_truncation_takes_extent_back(mount)
}

/// A shared mapping of a small file maps it with one extent of its whole
/// pages: one page, three pages, whose tile of four pages is cut to the file,
/// and four pages.
fn dax_small_files(mount: &Mount) -> io::Result<()> {
    for pages in [1, 3, 4] {
        let name = format!("dax-small-{pages}.bin");
        let len = pages * page_size();
        let content = counting_bytes(len);
        fs::write(mount.file(&name), &content)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(mount.file(&name))?;
        let grown = dax_counts_during(|| {
            let mapping = Mapping::new(&file, len, libc::PROT_READ, libc::MAP_SHARED)?;
            require_same(mapping.bytes(), &content, "a shared mapping of a small file");
            Ok(())
        })?;
        assert_eq!(
            grown,
            DaxCounts::one_map_of(len),
            "a shared mapping of a file of {pages} pages"
        );
    }
    Ok(())
}

/// A file whose last page is partial, read whole three times through a
/// separate mount that read nothing before. The first read is served over
/// the wire, as the file paid no rent yet. Until the mount measured a map,
/// any rent reaches the price of a buy, so the second read maps the whole
/// pages of the file in one extent and reads the partial last page from the
/// server. The third finds that extent and misses nothing. Each read returns
/// every byte at once. A shared mapping of the file reads every byte through
/// the page cache, since no extent maps a partial page.
fn dax_read_rents_then_buys(mount: &Mount) -> io::Result<()> {
    let name = "dax-tail.bin";
    let len = (2 << 20) + 137;
    let whole_pages = len - len % page_size();
    let content = counting_bytes(len);
    fs::write(mount.file(name), &content)?;

    let view = mount.view()?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(view.file(name))?;
    let reads = [
        DaxCounts {
            misses_rented: 1,
            ..DaxCounts::default()
        },
        DaxCounts {
            misses_bought: 1,
            ..DaxCounts::one_map_of(whole_pages)
        },
        DaxCounts::default(),
    ];
    for (read, expected) in reads.into_iter().enumerate() {
        let grown = dax_counts_during(|| {
            let mut bytes = vec![0; len + 1];
            let returned = file.read_at(&mut bytes, 0)?;
            require_same(
                &bytes[..returned],
                &content,
                "one read of the whole pages and the partial last page",
            );
            Ok(())
        })?;
        assert_eq!(grown, expected, "read {read} of the separate mount");
    }
    drop(file);
    drop(view);

    let file = File::open(mount.file(name))?;
    let mapping = Mapping::new(&file, len, libc::PROT_READ, libc::MAP_SHARED)?;
    require_same(
        mapping.bytes(),
        &content,
        "a shared mapping of a file whose last page is partial",
    );
    Ok(())
}

/// The length of the file of [`dax_scattered_reads`], several times the
/// largest unit of a window on x86-64, so a buy maps a part of the file.
const SCATTERED_FILE_LEN: usize = 8 << 20;

/// How many pages [`dax_scattered_reads`] passes from one read to the next.
const SCATTERED_STRIDE_PAGES: usize = 16;

fn read_page_once(file: &File, content: &[u8], offset: usize) -> io::Result<()> {
    let mut read = vec![0; page_size()];
    file.read_exact_at(&mut read, byte_count(offset))?;
    require_same(&read, &content[offset..offset + read.len()], "a page read once");
    Ok(())
}

/// One-shot reads of single pages scattered over a large file, each measured
/// alone. The first is served over the wire and maps nothing, as the file
/// paid no rent yet. Each read misses at most once: it is served over the
/// wire, maps an extent, or finds one a read mapped. No map fails, so no read
/// falls back to the wire after a buy, and a read that misses nothing copies
/// from an extent a read mapped. Each read that maps an extent maps exactly
/// one, and follows a read served over the wire since the last read that
/// mapped one. No read takes an extent back, and the reads map no more bytes
/// than the file has: the window has room for the whole file, as the cases
/// before map far less than the window.
fn dax_scattered_reads(mount: &Mount) -> io::Result<()> {
    let name = "dax-scattered.bin";
    let content = counting_bytes(SCATTERED_FILE_LEN);
    fs::write(mount.file(name), &content)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(mount.file(name))?;
    let offsets: Vec<usize> = (0..SCATTERED_FILE_LEN)
        .step_by(SCATTERED_STRIDE_PAGES * page_size())
        .collect();
    let (first, rest) = offsets.split_first().expect("a read");

    let before = DaxCounts::read()?;
    let first_read = dax_counts_during(|| read_page_once(&file, &content, *first))?;
    assert_eq!(
        first_read,
        DaxCounts {
            misses_rented: 1,
            ..DaxCounts::default()
        },
        "the first read of the file"
    );
    let mut rented_since_last_buy = first_read.misses_rented;
    for &offset in rest {
        let read = dax_counts_during(|| read_page_once(&file, &content, offset))?;
        assert!(
            read.misses_rented + read.misses_bought <= 1,
            "the read at {offset} missed more than once: {read:?}"
        );
        assert_eq!(
            read.map_fallbacks, 0,
            "the read at {offset} fell back to the wire after a failed map: {read:?}"
        );
        rented_since_last_buy += read.misses_rented;
        if read.misses_bought == 1 {
            assert!(
                rented_since_last_buy >= 1,
                "the read at {offset} mapped an extent with no read served over the wire \
                 since the last read that mapped one: {read:?}"
            );
            rented_since_last_buy = 0;
        }
        assert_eq!(
            read.maps, read.misses_bought,
            "the read at {offset} mapped an extent it did not buy, or bought one it did not \
             map: {read:?}"
        );
    }
    let total = DaxCounts::read()?.since(before);
    assert_eq!(total.unmaps, 0, "the reads took an extent back: {total:?}");
    assert!(
        total.mapped_bytes <= byte_count(SCATTERED_FILE_LEN),
        "the reads mapped more bytes than the file has: {total:?}"
    );
    assert_eq!(
        total.map_fallbacks, 0,
        "a read fell back to the wire after a failed map: {total:?}"
    );
    assert_eq!(total.rents_unrecorded, 0, "a rent was not recorded: {total:?}");
    Ok(())
}

/// A truncation of a mapped file of four pages to two takes the one extent of
/// the file back, and the next fault maps an extent of the two pages left:
/// the bytes before the new end read as before, an access past it fails, and
/// a read finds the new extent and returns exactly the bytes kept.
fn dax_truncation_takes_extent_back(mount: &Mount) -> io::Result<()> {
    let name = "dax-truncated.bin";
    let (len, kept) = (4 * page_size(), 2 * page_size());
    let content = counting_bytes(len);
    fs::write(mount.file(name), &content)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(mount.file(name))?;
    let mapping = Mapping::new(&file, len, libc::PROT_READ, libc::MAP_SHARED)?;
    let mapped = dax_counts_during(|| {
        require_same(mapping.bytes(), &content, "the mapping before the truncation");
        Ok(())
    })?;
    assert_eq!(mapped, DaxCounts::one_map_of(len), "the mapping before the truncation");

    let truncated = dax_counts_during(|| file.set_len(byte_count(kept)))?;
    assert_eq!(truncated, DaxCounts::one_unmap(), "the truncation");
    let refaulted = dax_counts_during(|| {
        require_same(
            mapping.first_bytes(kept),
            &content[..kept],
            "the mapping after the truncation",
        );
        Ok(())
    })?;
    assert_eq!(refaulted, DaxCounts::one_map_of(kept), "the mapping after the truncation");
    let error = mapping
        .copy_byte_at(kept)
        .expect_err("a copy from the mapping past the end of the file");
    assert_eq!(error.raw_os_error(), Some(libc::EFAULT), "{error}");
    let read = dax_counts_during(|| {
        require_same(
            &fs::read(mount.file(name))?,
            &content[..kept],
            "a read after the truncation",
        );
        Ok(())
    })?;
    assert_eq!(read, DaxCounts::default(), "a read after the truncation");
    Ok(())
}

/// A shared mapping of a file of 5 MiB, more than two tiles of the largest
/// unit of a window on x86-64, reads every extent, and a
/// truncation of the file while it is mapped, to a size in the middle of an
/// extent, takes the extents past the new end back: the bytes before the end
/// read as before, a fault past the end fails, and the server keeps the size
/// the guest gave the file, since no extent maps a byte past the end of the
/// file.
pub fn dax_evict(mount: &Mount) -> io::Result<()> {
    let name = "dax-evict.bin";
    let len = 5 << 20;
    let content = counting_bytes(len);
    fs::write(mount.file(name), &content)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(mount.file(name))?;
    let mapping = Mapping::new(
        &file,
        len,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_SHARED,
    )?;
    require_same(mapping.bytes(), &content, "a shared mapping across extents");
    require_same(&fs::read(mount.file(name))?, &content, "a read across extents");

    let kept = (len / 2) & !(page_size() - 1);
    file.set_len(u64::try_from(kept).expect("a length"))?;
    require_same(
        mapping.first_bytes(kept),
        &content[..kept],
        "the mapping before the new end",
    );
    require_same(
        &fs::read(mount.file(name))?,
        &content[..kept],
        "a read after the truncation",
    );
    let error = mapping
        .copy_byte_at(kept)
        .expect_err("a copy from the mapping past the end of the file");
    assert_eq!(error.raw_os_error(), Some(libc::EFAULT), "{error}");
    drop(mapping);
    drop(file);

    let view = mount.view()?;
    require_same(
        &fs::read(view.file(name))?,
        &content[..kept],
        "the truncated file on the server",
    );
    dax_private_copy_kept(mount)?;
    dax_read_into_own_mapping(mount)
}

/// A truncation to a size inside the extent of the file keeps the copy that
/// a private mapping made of a page before the new end. Taking the extent
/// back for the truncation zaps the copies of the pages past the new end
/// only, as a truncation of the page cache does: zapping every copy of the
/// extent made the mapping show the file again. A shared mapping maps the
/// extent first, since a read of a file is served over the wire until its
/// rent reaches the price of a map.
fn dax_private_copy_kept(mount: &Mount) -> io::Result<()> {
    let name = "dax-private.bin";
    let page = page_size();
    let content = counting_bytes(2 * page);
    fs::write(mount.file(name), &content)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(mount.file(name))?;
    let mapped = dax_counts_during(|| {
        let shared = Mapping::new(&file, content.len(), libc::PROT_READ, libc::MAP_SHARED)?;
        require_same(
            shared.bytes(),
            &content,
            "a shared mapping that maps the extent of the file",
        );
        Ok(())
    })?;
    assert_eq!(mapped, DaxCounts::one_map_of(content.len()), "the shared mapping");
    let private = Mapping::new(
        &file,
        content.len(),
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_PRIVATE,
    )?;
    let changed = content[0] ^ 0xff;
    // SAFETY: the mapping is writable, and no slice of it is borrowed.
    unsafe { store(&private, &[changed]) };
    let truncated = dax_counts_during(|| file.set_len(byte_count(page)))?;
    assert_eq!(truncated, DaxCounts::one_unmap(), "the truncation");
    assert_eq!(
        private.first_bytes(1),
        [changed],
        "the private copy of the page the truncation kept"
    );
    Ok(())
}

/// How often [`dax_read_into_own_mapping`] lets a truncation run beside the
/// read, each a new chance for it to come between the pin of the extent and
/// the copy.
const OWN_MAPPING_ROUNDS: usize = 16;

/// A read into a shared mapping of the same file that is not faulted in yet
/// ends beside a truncation of the file. The truncation holds the invalidate
/// lock exclusively while it waits for the extent the read pins, and the
/// fault on the destination needs that lock shared: the read faults its
/// destination in with no extent pinned, so neither waits for the other.
/// Each round maps the extent of the file through another shared mapping
/// first, so the read finds and pins it instead of reading over the wire.
fn dax_read_into_own_mapping(mount: &Mount) -> io::Result<()> {
    let name = "dax-own-mapping.bin";
    let page = page_size();
    let len = 2 * page;
    fs::write(mount.file(name), counting_bytes(len))?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(mount.file(name))?;
    for round in 0..OWN_MAPPING_ROUNDS {
        file.set_len(byte_count(len))?;
        Mapping::new(&file, len, libc::PROT_READ, libc::MAP_SHARED)?.copy_byte_at(0)?;
        let mapping = Mapping::new(
            &file,
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
        )?;
        let destination = mapping.address.expose_provenance();
        let (read, truncated) = std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let destination = std::ptr::with_exposed_provenance_mut(destination);
                // SAFETY: the destination is the first page of the live
                // mapping, which outlives the thread, and nothing else
                // accesses it meanwhile.
                let read = unsafe { libc::pread(file.as_raw_fd(), destination, page, 0) };
                usize::try_from(read).map_err(|_| io::Error::last_os_error())
            });
            let truncated = file.set_len(u64::try_from(page).expect("a length"));
            (reader.join().expect("the reading thread"), truncated)
        });
        truncated?;
        assert_eq!(read?, page, "round {round}: the read into the own mapping");
        drop(mapping);
    }
    Ok(())
}
