use std::os::unix::net::UnixStream;
use std::sync::MutexGuard;

use rustix::fs::MemfdFlags;
use voidport_test_host::until;

use super::*;

fn listed(ranges: &MappedRanges) -> Vec<Range<u64>> {
    ranges
        .ranges
        .iter()
        .map(|(&start, range)| start..range.end)
        .collect()
}

/// A file of its own to map.
fn file_to_map() -> OwnedFd {
    rustix::fs::memfd_create(c"voidport-keeper-test", MemfdFlags::CLOEXEC).expect("a file to map")
}

fn id_of(file: &OwnedFd) -> FileId {
    FileId::of(file).expect("the file is inspected")
}

fn mapped_in_order(maps: &[Range<u64>]) -> MappedRanges {
    let file = id_of(&file_to_map());
    let mut ranges = MappedRanges::default();
    for map in maps {
        ranges.insert(map.clone(), file);
    }
    ranges
}

#[test]
fn a_file_counts_as_mapped_while_a_byte_of_a_range_of_it_is_left() {
    let (file, other) = (id_of(&file_to_map()), id_of(&file_to_map()));
    let mut ranges = MappedRanges::default();
    ranges.insert(0..8, file);
    ranges.insert(8..12, other);
    ranges.remove(&(2..4));
    assert!(ranges.maps(file), "the parts left on both sides");
    ranges.insert(0..2, other);
    assert!(
        ranges.maps(file),
        "the part past the map over the first one"
    );
    ranges.remove(&(4..8));
    assert!(!ranges.maps(file), "every byte of the file was taken back");
    assert!(ranges.maps(other));
    ranges.remove(&(0..12));
    assert!(!ranges.maps(other));
    assert!(ranges.files.is_empty());
}

#[test]
fn an_unmap_of_a_mapped_range_takes_back_exactly_that_range() {
    let mut ranges = mapped_in_order(&[0..4, 8..12]);
    ranges.remove(&(0..4));
    assert_eq!(listed(&ranges), std::slice::from_ref(&(8..12)));
}

#[test]
fn neighbouring_maps_keep_their_own_bounds() {
    let ranges = mapped_in_order(&[0..4, 4..8]);
    assert_eq!(listed(&ranges), [0..4, 4..8]);
}

#[test]
fn a_map_over_mapped_bytes_replaces_them() {
    let ranges = mapped_in_order(&[0..8, 4..12]);
    assert_eq!(listed(&ranges), [0..4, 4..12]);
}

#[test]
fn a_shorter_map_at_the_offset_of_a_range_leaves_the_rest_of_it_mapped() {
    let ranges = mapped_in_order(&[0..8, 0..4]);
    assert_eq!(listed(&ranges), [0..4, 4..8]);
}

#[test]
fn an_unmap_of_either_end_of_a_range_leaves_the_rest_of_it() {
    let mut ranges = mapped_in_order(std::slice::from_ref(&(0..8)));
    ranges.remove(&(0..4));
    assert_eq!(listed(&ranges), std::slice::from_ref(&(4..8)));
    ranges.remove(&(6..8));
    assert_eq!(listed(&ranges), std::slice::from_ref(&(4..6)));
}

#[test]
fn an_unmap_inside_a_range_splits_it() {
    let mut ranges = mapped_in_order(std::slice::from_ref(&(0..12)));
    ranges.remove(&(4..8));
    assert_eq!(listed(&ranges), [0..4, 8..12]);
}

#[test]
fn an_unmap_across_ranges_takes_back_every_byte_it_covers() {
    let mut ranges = mapped_in_order(&[0..4, 4..8, 12..16]);
    ranges.remove(&(2..14));
    assert_eq!(listed(&ranges), [0..2, 14..16]);
}

/// QEMU 11.1.2 hands over a writable range as a region of guest memory while
/// it maps it, so the window counts the file of a map from before QEMU sees it
/// until no range of the file is left, a range a retired relay left included.
#[test]
fn the_file_of_a_range_counts_as_mapped_from_its_map_until_its_last_byte_is_unmapped() {
    let mut fixture = Fixture::new();
    let voidportd = fixture.voidportd();
    let file = id_of(&voidportd.file);
    let other = file_to_map();
    assert!(!fixture.window.maps(file));

    voidportd.map(&pages(0..4)).expect("QEMU maps the range");
    assert_eq!(fixture.qemu.state().counted_while_mapping, [true]);
    assert!(fixture.window.maps(file));
    assert!(!fixture.window.maps(id_of(&other)));
    voidportd
        .unmap(&pages(0..2))
        .expect("QEMU unmaps a part of the range");
    assert!(fixture.window.maps(file));

    fixture.stop();
    fixture.lose_voidportd();
    assert!(
        fixture.window.maps(file),
        "a range a retired relay left stays"
    );
    fixture.start();
    fixture.window.qemu.unmap_stale();
    assert!(!fixture.window.maps(file));
}

#[test]
fn a_reset_forgets_the_files_of_the_ranges_qemu_emptied() {
    let mut fixture = Fixture::new();
    let voidportd = fixture.voidportd();
    voidportd.map(&pages(0..4)).expect("QEMU maps the range");
    fixture.window.reset();
    assert!(!fixture.window.maps(id_of(&voidportd.file)));
}

#[test]
fn ranges_left_while_the_device_is_stopped_are_unmapped_once_it_starts_again() {
    let mut fixture = Fixture::new();
    let voidportd = fixture.voidportd();
    let (first, second) = (pages(1..2), pages(3..5));
    voidportd.map(&first).expect("QEMU maps the first range");
    voidportd.map(&second).expect("QEMU maps the second range");

    fixture.stop();
    fixture.lose_voidportd();
    let maps = [
        QemuRequest::Map(first.clone()),
        QemuRequest::Map(second.clone()),
    ];
    assert_eq!(fixture.sent(), maps, "QEMU is sent nothing while stopped");

    fixture.start();
    fixture.clean_up();
    let unmaps = [QemuRequest::Unmap(first), QemuRequest::Unmap(second)];
    assert_eq!(fixture.sent(), [maps, unmaps].concat());
}

#[test]
fn an_unmap_qemu_fails_as_the_device_stops_is_sent_again_once_it_starts() {
    let mut fixture = Fixture::new();
    let voidportd = fixture.voidportd();
    let range = pages(2..4);
    voidportd.map(&range).expect("QEMU maps the range");

    fixture.qemu.state().next_unmap = NextUnmap::StopAndFail;
    fixture.lose_voidportd();
    fixture.clean_up();
    let failed = [
        QemuRequest::Map(range.clone()),
        QemuRequest::Unmap(range.clone()),
    ];
    assert_eq!(fixture.sent(), failed, "one unmap, which QEMU failed");

    fixture.start();
    fixture.clean_up();
    fixture.clean_up();
    assert_eq!(
        fixture.sent(),
        [failed.as_slice(), &[QemuRequest::Unmap(range)]].concat(),
        "the range is unmapped once more, and only once"
    );
}

/// QEMU fails an unmap that reaches it while the device is stopped, and the
/// device can start again before the failure is read. The range stays
/// mapped in QEMU, so it is unmapped once more.
#[test]
fn an_unmap_qemu_fails_as_the_device_stops_and_starts_again_is_sent_again() {
    let mut fixture = Fixture::new();
    let voidportd = fixture.voidportd();
    let range = pages(2..4);
    voidportd.map(&range).expect("QEMU maps the range");

    fixture.qemu.state().next_unmap = NextUnmap::RestartAndFail;
    fixture.lose_voidportd();
    let sent = [
        QemuRequest::Map(range.clone()),
        QemuRequest::Unmap(range.clone()),
        QemuRequest::Unmap(range),
    ];
    assert_eq!(fixture.sent(), sent, "the failed unmap is sent once more");

    fixture.clean_up();
    assert_eq!(fixture.sent(), sent, "QEMU unmapped the range");
}

/// The thread of its own unmaps the ranges left as the device starts, with
/// no turn of the link thread after the start.
#[test]
fn a_start_of_the_device_wakes_the_thread_that_unmaps_the_ranges_left() {
    let mut fixture = Fixture::new();
    let unmapping = StaleUnmapping::spawn(&fixture.window).expect("the thread starts");
    let voidportd = fixture.voidportd();
    let range = pages(1..2);
    voidportd.map(&range).expect("QEMU maps the range");
    fixture.stop();
    fixture.window.retire_relay();
    fixture.window.take_cleanup().run();
    let mapped = QemuRequest::Map(range.clone());
    assert_eq!(
        fixture.sent(),
        std::slice::from_ref(&mapped),
        "QEMU is sent nothing while stopped"
    );

    fixture.start();
    until(
        || {
            unmapping
                .thread
                .as_ref()
                .is_none_or(JoinHandle::is_finished)
        },
        || fixture.sent().len() == 2,
    );
    assert_eq!(fixture.sent(), [mapped, QemuRequest::Unmap(range)]);
    drop(unmapping);
}

#[test]
fn a_map_of_the_next_voidportd_is_sent_once_qemu_unmapped_the_ranges_left() {
    let mut fixture = Fixture::new();
    let lost = fixture.voidportd();
    let range = pages(0..1);
    lost.map(&range).expect("QEMU maps the range");
    fixture.stop();
    fixture.lose_voidportd();

    let next = fixture.voidportd();
    fixture.start();
    next.map(&range)
        .expect("QEMU maps the range for the next voidportd");
    assert_eq!(
        fixture.sent(),
        [
            QemuRequest::Map(range.clone()),
            QemuRequest::Unmap(range.clone()),
            QemuRequest::Map(range),
        ]
    );
}

#[test]
fn a_reset_forgets_the_ranges_left_as_qemu_emptied_its_window() {
    let mut fixture = Fixture::new();
    let voidportd = fixture.voidportd();
    let range = pages(5..6);
    voidportd.map(&range).expect("QEMU maps the range");
    fixture.stop();
    fixture.lose_voidportd();

    fixture.window.reset();
    fixture.start();
    fixture.clean_up();
    assert_eq!(fixture.sent(), [QemuRequest::Map(range)]);
}

#[test]
fn a_range_qemu_refuses_to_unmap_while_the_device_runs_is_forgotten() {
    let mut fixture = Fixture::new();
    let lost = fixture.voidportd();
    let range = pages(7..8);
    lost.map(&range).expect("QEMU maps the range");

    fixture.qemu.state().refusing_unmaps = true;
    fixture.lose_voidportd();
    fixture.clean_up();
    let next = fixture.voidportd();
    next.map(&range)
        .expect("QEMU maps the range for the next voidportd");
    assert_eq!(
        fixture.sent(),
        [
            QemuRequest::Map(range.clone()),
            QemuRequest::Unmap(range.clone()),
            QemuRequest::Map(range),
        ]
    );
}

fn page() -> u64 {
    u64::try_from(rustix::param::page_size()).expect("a page size fits 64 bits")
}

fn pages(numbers: Range<u64>) -> Range<u64> {
    numbers.start * page()..numbers.end * page()
}

/// A window of the keeper whose device runs, attached to a stand-in of QEMU.
struct Fixture {
    window: Window,
    qemu: Arc<Qemu>,
    qemu_channel: Option<BackendChannel>,
}

impl Fixture {
    fn new() -> Self {
        let window = Window::new(16 * page());
        let qemu = Arc::new(Qemu {
            keeper: Arc::clone(&window.qemu),
            sent: Mutex::default(),
            state: Mutex::default(),
        });
        let (qemu_channel, handed) = BackendChannel::serve(Arc::clone(&qemu), true, "test-qemu")
            .expect("the backend channel of QEMU is served");
        window.attach(
            Backend::from_stream(UnixStream::from(handed)),
            VhostUserProtocolFeatures::REPLY_ACK | VhostUserProtocolFeatures::SHMEM,
        );
        window.start();
        Self {
            window,
            qemu,
            qemu_channel: Some(qemu_channel),
        }
    }

    /// Hands a relay to a stand-in of voidportd, as a hand-over does.
    fn voidportd(&mut self) -> Voidportd {
        let handed = self.window.relay().expect("a relay");
        let relay = Backend::from_stream(UnixStream::from(handed));
        relay.set_reply_ack_flag(true);
        relay.set_shmem_flag(true);
        Voidportd {
            relay,
            file: file_to_map(),
        }
    }

    /// QEMU stops a queue, as with `GET_VRING_BASE`.
    fn stop(&self) {
        self.qemu.state().stopped = true;
        self.window.stop();
    }

    /// QEMU starts a queue, as with `SET_VRING_KICK`.
    fn start(&self) {
        self.qemu.state().stopped = false;
        self.window.start();
    }

    /// voidportd lets go of the device, and the link thread runs the cleanup
    /// that follows.
    fn lose_voidportd(&mut self) {
        self.window.retire_relay();
        self.clean_up();
    }

    /// A turn of the link thread, then one of [`StaleUnmapping`].
    fn clean_up(&mut self) {
        self.window.take_cleanup().run();
        self.window.qemu.unmap_stale();
    }

    fn sent(&self) -> Vec<QemuRequest> {
        self.qemu
            .sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.lose_voidportd();
        if let Some(channel) = self.qemu_channel.take() {
            channel.stop();
        }
    }
}

struct Voidportd {
    relay: Backend,
    file: OwnedFd,
}

impl Voidportd {
    fn map(&self, range: &Range<u64>) -> io::Result<()> {
        let request = VhostUserMMap {
            flags: VhostUserMMapFlags::WRITABLE.bits(),
            ..unmap_request(range)
        };
        self.relay
            .shmem_map(&request, &self.file)
            .map(|_acked_with_zero| ())
    }

    fn unmap(&self, range: &Range<u64>) -> io::Result<()> {
        self.relay
            .shmem_unmap(&unmap_request(range))
            .map(|_acked_with_zero| ())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum QemuRequest {
    Map(Range<u64>),
    Unmap(Range<u64>),
}

/// The window as QEMU 11.1.2 keeps it, which fails each request while the
/// device is stopped.
struct Qemu {
    /// The window of the keeper, which a stop QEMU sends stops.
    keeper: Arc<QemuWindow>,
    /// Every request, the failed ones too.
    sent: Mutex<Vec<QemuRequest>>,
    state: Mutex<QemuState>,
}

#[derive(Default)]
struct QemuState {
    stopped: bool,
    next_unmap: NextUnmap,
    /// QEMU fails each unmap while the device runs.
    refusing_unmaps: bool,
    /// Whether the keeper counted the file of each map as mapped while QEMU
    /// mapped it, when QEMU hands the range over as guest memory.
    counted_while_mapping: Vec<bool>,
}

/// What QEMU does as the next unmap reaches it.
#[derive(Default)]
enum NextUnmap {
    #[default]
    Answer,
    /// QEMU stops the device, and fails the unmap.
    StopAndFail,
    /// QEMU fails the unmap as the device is stopped, and starts the device
    /// again before the failure is read.
    RestartAndFail,
}

impl Qemu {
    fn state(&self) -> MutexGuard<'_, QemuState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record(&self, request: QemuRequest) {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request);
    }
}

fn requested(request: &VhostUserMMap) -> Range<u64> {
    let (offset, len) = (request.shm_offset, request.len);
    offset..offset + len
}

impl VhostUserFrontendReqHandler for Qemu {
    fn shmem_map(&self, request: &VhostUserMMap, file: &dyn AsRawFd) -> io::Result<u64> {
        self.record(QemuRequest::Map(requested(request)));
        let counted =
            file_of(file).is_ok_and(|file| self.keeper.with_shmem(|shmem| shmem.maps(file)));
        self.state().counted_while_mapping.push(counted);
        if self.state().stopped {
            return Err(Errno::NODEV.into());
        }
        Ok(0)
    }

    fn shmem_unmap(&self, request: &VhostUserMMap) -> io::Result<u64> {
        self.record(QemuRequest::Unmap(requested(request)));
        let mut state = self.state();
        match std::mem::take(&mut state.next_unmap) {
            NextUnmap::Answer => {}
            NextUnmap::StopAndFail => {
                state.stopped = true;
                self.keeper.stop();
            }
            NextUnmap::RestartAndFail => {
                self.keeper.stop();
                self.keeper.start();
                return Err(Errno::NODEV.into());
            }
        }
        if state.stopped || state.refusing_unmaps {
            return Err(Errno::NODEV.into());
        }
        Ok(0)
    }
}
