#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read as _;
use std::os::fd::AsFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use crate::frontend::{
    Device, EVENT_INDEX, FEATURES, INDIRECT, REPLY_LEN, Sent, Wait, body, frame, frame_chain,
    guest_memory, hello, lock, open, state_with_vhost_user,
};
use crate::leasing::{leased_open, leasing_session};
use crate::window::{
    FileId, HeldMaps, WINDOW_PROTOCOL, Window, WindowRequest, errno_status, page, status_of_reply,
    status_of_request,
};
use rustix::fs::OFlags;
use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process};
use support::TempDir;
use support::wire::ROOT;
use vhost::VhostBackend as _;
use vhost::vhost_user::message::{VhostUserConfigFlags, VhostUserHeaderFlag};
use vhost::vhost_user::{VhostUserFrontend as _, VhostUserProtocolFeatures};
use vm_memory::GuestMemoryMmap;
use voidport_keeper::Config;
use voidport_proto::frame::Frame;
use voidport_proto::limits::LIMITS;
use voidport_proto::ops::dax::{MapWindowRequest, WindowAccess};
use voidport_proto::ops::file::SetlkResponse;
use voidport_proto::ops::node::GetattrRequest;
use voidport_session::backoff::Pause;
use voidport_spawn::{Program, Stream};
use voidport_test_support::{KilledOnDrop, ReadinessSocket, Startup, until};
use voidport_vhost::device::FsConfig;
use zerocopy::byteorder::little_endian::{U32, U64};

struct Fixture {
    directory: TempDir,
    readiness: ReadinessSocket,
    voidportd: Option<KilledOnDrop>,
    keeper: Option<JoinHandle<Result<(), voidport_keeper::Error>>>,
}

impl Fixture {
    /// `pause` gives the pauses of the keeper.
    fn start(
        label: &str,
        pause: impl Fn(Pause) -> Duration + Send + 'static,
    ) -> (Self, UnixStream) {
        Self::start_configured(label, pause, Config::default())
    }

    fn start_configured(
        label: &str,
        pause: impl Fn(Pause) -> Duration + Send + 'static,
        config: Config,
    ) -> (Self, UnixStream) {
        let directory = TempDir::new(label);
        let tree = directory.directory("tree");
        let socket = directory.join("vhost-user.sock");
        let _state = directory.write("state.toml", &state_with_vhost_user(&socket, &tree));
        let readiness = ReadinessSocket::bind(directory.join("notify.sock"));
        let mut fixture = Self {
            directory,
            readiness,
            voidportd: None,
            keeper: None,
        };
        fixture.start_voidportd();
        let (qemu, keeper) = UnixStream::pair().expect("a socket pair");
        fixture.keeper = Some(std::thread::spawn(move || {
            voidport_keeper::serve_with_config(keeper, &socket, pause, config)
        }));
        (fixture, qemu)
    }

    fn start_voidportd(&mut self) {
        let log = File::options()
            .create(true)
            .append(true)
            .open(self.directory.join("voidportd.log"))
            .expect("a log file");
        let child = Program::new(env!("CARGO_BIN_EXE_voidportd"))
            .arg("--state")
            .arg(self.directory.join("state.toml"))
            .arg("--control-socket")
            .arg(self.directory.join("control.sock"))
            .env("NOTIFY_SOCKET", self.readiness.path())
            .stderr(Stream::Descriptor(log.as_fd()))
            .spawn()
            .expect("the daemon binary runs");
        let voidportd = KilledOnDrop::with_children(child, &self.directory);
        assert_eq!(
            self.readiness.wait_for(&voidportd.child),
            Startup::Ready,
            "{}",
            fs::read_to_string(self.directory.join("voidportd.log")).unwrap_or_default()
        );
        self.voidportd = Some(voidportd);
    }

    fn kill_voidportd(&mut self) {
        drop(self.voidportd.take());
    }

    /// Stops voidportd as a service manager stops it, and returns once it has
    /// exited.
    fn stop_voidportd(&mut self) {
        let mut voidportd = self.voidportd.take().expect("voidportd runs");
        kill_process(Pid::from_child(&voidportd.child), Signal::TERM)
            .expect("the signal is delivered");
        let status = voidportd.child.wait().expect("voidportd exits");
        assert!(
            status.success(),
            "{status}: {}",
            fs::read_to_string(self.directory.join("voidportd.log")).unwrap_or_default()
        );
    }

    /// Kills voidportd and listens in its place without replying, as a
    /// listener of voidportd does while no process runs behind it. Returns the
    /// keeper's connection once the keeper waits for its first reply.
    fn hold_the_next_dial(&mut self) -> UnixStream {
        self.kill_voidportd();
        let socket = self.directory.join("vhost-user.sock");
        fs::remove_file(&socket).expect("the socket file of the killed voidportd");
        let listener = UnixListener::bind(&socket).expect("a listener in place of voidportd");
        let (mut dialed, _) = listener.accept().expect("the keeper dials");
        dialed
            .read_exact(&mut [0])
            .expect("the keeper asks for the features of voidportd");
        dialed
    }

    fn host_file(&self, name: &str) -> PathBuf {
        self.directory.join("tree").join(name)
    }

    fn end_keeper(&mut self) {
        let keeper = self.keeper.take().expect("the keeper runs");
        keeper
            .join()
            .expect("the keeper does not panic")
            .expect("the keeper ends without an error");
    }
}

impl Wait for Fixture {
    fn until(&self, condition: &mut dyn FnMut() -> bool) {
        until(
            || self.keeper.as_ref().is_none_or(JoinHandle::is_finished),
            condition,
        );
    }
}

/// Until the keeper has handed voidportd the device, it puts every chain back
/// with nothing written, so the hello is sent again.
fn hello_once_served(device: &mut Device<'_>, fixture: &Fixture, channel: u64) {
    let buffers = device.next_buffer;
    loop {
        let reply = device.exchange(fixture, 0, channel, &hello(1), &[], &[REPLY_LEN]);
        if !reply.is_empty() {
            assert_eq!(
                Frame::parse(&reply, &LIMITS).expect("a reply").status(),
                Ok(0)
            );
            return;
        }
        device.next_buffer = buffers;
    }
}

fn getattr(request_id: u64) -> Vec<u8> {
    frame(
        request_id,
        ROOT,
        &GetattrRequest {
            handle: U64::ZERO,
            flags: U32::ZERO,
            reserved: U32::ZERO,
        },
        &[],
    )
}

#[test]
fn a_restart_of_voidportd_ends_the_sessions_of_the_device_and_new_ones_open_after() {
    let (mut fixture, qemu) = Fixture::start("keeper-restart", Pause::duration);
    let path = fixture.host_file("data.bin");
    fs::write(&path, b"held").expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = Device::set_up(qemu, &memory, &file, 1, FEATURES);

    hello_once_served(&mut device, &fixture, 1);
    let (holding, node) = open(&mut device, &fixture, 2, "data.bin");
    let reply = device.exchange(
        &fixture,
        0,
        2,
        &lock(5, node, holding, 1, false),
        &[],
        &[REPLY_LEN],
    );
    let _locked: SetlkResponse = body(&reply);
    let (waiting, node) = open(&mut device, &fixture, 3, "data.bin");
    let in_flight = device.send_frame(0, 3, &lock(5, node, waiting, 2, true), &[], &[REPLY_LEN]);
    device.fence(&fixture, 0);

    fixture.kill_voidportd();
    assert_eq!(
        device.finished(&fixture, 0),
        (in_flight.head, 0),
        "the request in flight ends with nothing written"
    );
    let reply = device.exchange(&fixture, 0, 2, &getattr(6), &[], &[REPLY_LEN]);
    assert!(reply.is_empty(), "a request while voidportd is away");
    let reply = device.exchange(&fixture, 0, 4, &hello(1), &[], &[REPLY_LEN]);
    assert!(reply.is_empty(), "a new session while voidportd is away");

    fixture.start_voidportd();
    hello_once_served(&mut device, &fixture, 5);
    let (handle, node) = open(&mut device, &fixture, 6, "data.bin");
    let reply = device.exchange(
        &fixture,
        0,
        6,
        &lock(5, node, handle, 3, false),
        &[],
        &[REPLY_LEN],
    );
    let _locked: SetlkResponse = body(&reply);
    let reply = device.exchange(&fixture, 0, 2, &getattr(7), &[], &[REPLY_LEN]);
    assert!(
        reply.is_empty(),
        "a channel of the old voidportd is not open"
    );

    let _features = device
        .frontend
        .get_features()
        .expect("the keeper still answers QEMU");
    drop(device);
    fixture.end_keeper();
}

fn wait_for_lock(
    device: &mut Device<'_>,
    fixture: &Fixture,
    name: &str,
    channels: &[(usize, u64)],
) -> Vec<u16> {
    let opened: Vec<(u64, u64)> = channels
        .iter()
        .map(|&(_, channel)| open(device, fixture, channel, name))
        .collect();
    let heads: Vec<u16> = channels
        .iter()
        .zip(opened)
        .map(|(&(queue, channel), (handle, node))| {
            let request = lock(5, node, handle, channel, true);
            device
                .send_frame(queue, channel, &request, &[], &[REPLY_LEN])
                .head
        })
        .collect();
    for queue in 0..device.queues.len() {
        device.fence(fixture, queue);
    }
    heads
}

fn hold_lock(device: &mut Device<'_>, fixture: &Fixture, channel: u64, name: &str) {
    let (handle, node) = open(device, fixture, channel, name);
    let reply = device.exchange(
        fixture,
        0,
        channel,
        &lock(5, node, handle, channel, false),
        &[],
        &[REPLY_LEN],
    );
    let _locked: SetlkResponse = body(&reply);
}

#[test]
fn a_kill_puts_back_the_chains_in_flight_on_every_queue_in_order() {
    let (mut fixture, qemu) = Fixture::start("keeper-in-flight", Pause::duration);
    fs::write(fixture.host_file("data.bin"), b"held").expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = Device::set_up(qemu, &memory, &file, 2, FEATURES | EVENT_INDEX);
    // A device writes the used ring before it signals, so the used ring can
    // show a finished chain before the signal for that chain arrives. With
    // signals suppressed, no signal is due before the kill.
    for queue in 0..device.queues.len() {
        device.suppress_signals(queue);
    }
    hello_once_served(&mut device, &fixture, 1);
    hold_lock(&mut device, &fixture, 2, "data.bin");
    let heads = wait_for_lock(&mut device, &fixture, "data.bin", &[(0, 3), (1, 4), (0, 5)]);

    device.signal_at_next_finish(0);

    fixture.kill_voidportd();
    assert_eq!(device.finished(&fixture, 0), (heads[0], 0));
    assert_eq!(device.finished(&fixture, 0), (heads[2], 0));
    assert_eq!(device.finished(&fixture, 1), (heads[1], 0));
    let call = &device.queues[0].call;
    fixture.until(&mut || {
        call.read()
            .map(|signals| assert_eq!(signals, 1, "one signal for both chains"))
            .is_ok()
    });
    for (queue, request_id) in [(0, 6), (0, 7), (1, 8)] {
        // `exchange` checks that the chain finished is the one just sent.
        let reply = device.exchange(&fixture, queue, 2, &getattr(request_id), &[], &[REPLY_LEN]);
        assert!(reply.is_empty(), "a request while voidportd is away");
    }
    for queue in &device.queues {
        assert!(
            queue.call.read().is_err(),
            "no signal the driver did not ask for"
        );
    }
    drop(device);
    fixture.end_keeper();
}

#[test]
fn a_graceful_stop_of_voidportd_puts_back_each_chain_in_flight_once() {
    let (mut fixture, qemu) = Fixture::start("keeper-graceful", Pause::duration);
    fs::write(fixture.host_file("data.bin"), b"held").expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = Device::set_up(qemu, &memory, &file, 2, FEATURES);
    hello_once_served(&mut device, &fixture, 1);
    hold_lock(&mut device, &fixture, 2, "data.bin");
    let heads = wait_for_lock(&mut device, &fixture, "data.bin", &[(0, 3), (1, 4), (0, 5)]);

    fixture.stop_voidportd();
    // voidportd puts back the chains of a queue in no fixed order, and may
    // answer a lock wait as it ends the session.
    let first: BTreeSet<u16> = (0..2).map(|_| device.finished(&fixture, 0).0).collect();
    assert_eq!(first, BTreeSet::from([heads[0], heads[2]]));
    assert_eq!(device.finished(&fixture, 1).0, heads[1]);
    for (queue, request_id) in [(0, 6), (1, 7)] {
        // `exchange` checks that the chain finished is the one just sent.
        let reply = device.exchange(&fixture, queue, 2, &getattr(request_id), &[], &[REPLY_LEN]);
        assert!(reply.is_empty(), "a request while voidportd is away");
    }
    drop(device);
    fixture.end_keeper();
}

#[test]
fn a_queue_stopped_while_voidportd_runs_it_goes_on_from_its_position() {
    let (mut fixture, qemu) = Fixture::start("keeper-stop", Pause::duration);
    fs::write(fixture.host_file("data.bin"), b"held").expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = Device::set_up(qemu, &memory, &file, 1, FEATURES | INDIRECT);
    hello_once_served(&mut device, &fixture, 1);
    hold_lock(&mut device, &fixture, 2, "data.bin");
    let heads = wait_for_lock(&mut device, &fixture, "data.bin", &[(0, 3)]);

    let position = device.restart_queue(0);
    assert_eq!(device.finished(&fixture, 0), (heads[0], 0));
    assert_eq!(position, device.queues[0].ring.avail().idx().load());
    let sent = device.send_indirect(0, &frame_chain(4, &hello(1), REPLY_LEN), &[], &[REPLY_LEN]);
    let (head, written) = device.finished(&fixture, 0);
    assert_eq!(head, sent.head);
    let reply = device.written(&sent.writable, written);
    assert_eq!(
        Frame::parse(&reply, &LIMITS).expect("a reply").status(),
        Ok(0)
    );

    fixture.kill_voidportd();
    let reply = device.exchange(&fixture, 0, 4, &getattr(2), &[], &[REPLY_LEN]);
    assert!(reply.is_empty(), "a request while voidportd is away");
    drop(device);
    fixture.end_keeper();
}

#[test]
fn qemu_is_answered_while_the_keeper_waits_for_the_first_reply_of_voidportd() {
    let (mut fixture, qemu) = Fixture::start("keeper-held-dial", Pause::duration);
    let (memory, file) = guest_memory();
    let mut device = Device::set_up(qemu, &memory, &file, 1, FEATURES);
    hello_once_served(&mut device, &fixture, 1);

    let dialed = fixture.hold_the_next_dial();
    let _features = device
        .frontend
        .get_features()
        .expect("the keeper answers QEMU while it waits");
    drop(dialed);
    fixture.start_voidportd();
    hello_once_served(&mut device, &fixture, 2);
    drop(device);
    fixture.end_keeper();
}

#[test]
fn qemu_going_away_ends_the_keeper_while_it_waits_for_the_first_reply_of_voidportd() {
    let (mut fixture, qemu) = Fixture::start("keeper-held-dial-end", Pause::duration);
    let _dialed = fixture.hold_the_next_dial();
    drop(qemu);
    fixture.end_keeper();
}

/// The pauses of the test never end, so only the socket file of the started
/// voidportd can start the dial that hands it the device.
#[test]
fn the_socket_file_of_voidportd_ends_the_pause_of_the_keeper() {
    let (sender, pauses) = mpsc::channel();
    let (mut fixture, qemu) = Fixture::start("keeper-appearing", move |pause| {
        sender.send(pause).expect("the test receives every pause");
        Duration::MAX
    });
    let (memory, file) = guest_memory();
    let mut device = Device::set_up(qemu, &memory, &file, 1, FEATURES);
    hello_once_served(&mut device, &fixture, 1);

    fixture.kill_voidportd();
    let _pause = pauses.recv().expect("the keeper pauses");
    fixture.start_voidportd();
    hello_once_served(&mut device, &fixture, 2);
    assert!(pauses.try_recv().is_err(), "the keeper paused only once");
    drop(device);
    fixture.end_keeper();
}

/// The contents of a file of one page, `text` repeated: voidportd maps no
/// range past the end of a file.
fn one_page_of(text: &[u8]) -> Vec<u8> {
    let page_len = usize::try_from(page()).expect("a page fits");
    text.iter().copied().cycle().take(page_len).collect()
}

/// A keeper with a window of sixteen pages.
fn windowed() -> Config {
    Config {
        fs_config: None,
        dax_window: Some(16 * page()),
    }
}

#[test]
fn the_keeper_gives_qemu_the_tag_the_queues_and_the_window_it_was_started_with() {
    let config = Config {
        fs_config: Some(FsConfig::new("voidport-dax", 2).expect("a tag and queues")),
        ..windowed()
    };
    let (mut fixture, qemu) = Fixture::start_configured("keeper-config", Pause::duration, config);
    let (memory, file) = guest_memory();
    let protocol = WINDOW_PROTOCOL
        .union(VhostUserProtocolFeatures::CONFIG)
        .union(VhostUserProtocolFeatures::MQ);
    let mut device = Device::set_up_taking(qemu, &memory, &file, 1, FEATURES, protocol);

    // `struct virtio_fs_config` of include/uapi/linux/virtio_fs.h: a tag of
    // 36 bytes padded with zero bytes, then the request queues, little-endian.
    let (_, space) = device
        .frontend
        .get_config(0, 40, VhostUserConfigFlags::empty(), &[0; 40])
        .expect("the configuration space");
    let mut tag = b"voidport-dax".to_vec();
    tag.resize(36, 0);
    assert_eq!(space[..36], tag[..]);
    assert_eq!(space[36..], 2u32.to_le_bytes());
    assert_eq!(
        device.frontend.get_queue_num().expect("a queue count"),
        3,
        "the queue of urgent requests and the two request queues"
    );
    let window = device.frontend.get_shmem_config().expect("the regions");
    assert_eq!(window.nregions, 1);
    assert_eq!(window.memory_sizes[0], 16 * page());
    drop(device);
    fixture.end_keeper();
}

#[test]
fn a_map_of_voidportd_reaches_qemu_and_is_taken_back_when_voidportd_dies() {
    let config = windowed();
    let (mut fixture, qemu) = Fixture::start_configured("keeper-window", Pause::duration, config);
    let page = page();
    let path = fixture.host_file("data.bin");
    fs::write(&path, one_page_of(b"mapped through the keeper")).expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = Device::set_up_taking(qemu, &memory, &file, 2, FEATURES, WINDOW_PROTOCOL);
    let window = Window::handed_to(&mut device);
    hello_once_served(&mut device, &fixture, 1);
    leasing_session(&mut device, &fixture, 2, LISTENING);
    let (handle, node) = leased_open(&mut device, &fixture, 2, "data.bin", OFlags::RDWR);
    let map = MapWindowRequest::new(handle, 0, page, page, WindowAccess::ReadWrite);
    assert_eq!(
        status_of_request(&mut device, &fixture, 2, 5, node, &map),
        0
    );
    let mapped = WindowRequest::Map {
        offset: page,
        len: page,
        file_offset: 0,
        writable: true,
        file: FileId::of(&path).expect("the host file"),
    };
    assert_eq!(window.requests(), std::slice::from_ref(&mapped));

    fixture.kill_voidportd();
    let taken_back = WindowRequest::Unmap {
        offset: page,
        len: page,
    };
    fixture.until(&mut || window.requests().len() == 2);
    assert_eq!(window.requests(), [mapped.clone(), taken_back.clone()]);

    fixture.start_voidportd();
    hello_once_served(&mut device, &fixture, 3);
    leasing_session(&mut device, &fixture, 4, LISTENING);
    let (handle, node) = leased_open(&mut device, &fixture, 4, "data.bin", OFlags::RDWR);
    let map = MapWindowRequest::new(handle, 0, page, page, WindowAccess::ReadWrite);
    assert_eq!(
        status_of_request(&mut device, &fixture, 4, 5, node, &map),
        0,
        "the range is free for the voidportd that runs the device now"
    );
    assert_eq!(window.requests(), [mapped.clone(), taken_back, mapped]);
    drop(device);
    fixture.end_keeper();
}

/// QEMU 11.1.2 dereferences the device it dropped when a map reaches it after
/// it began to stop the device, so the keeper refuses the map itself.
#[test]
fn a_map_of_voidportd_is_refused_once_qemu_begins_to_stop_the_device() {
    let config = windowed();
    let (mut fixture, qemu) = Fixture::start_configured("keeper-stopped", Pause::duration, config);
    fs::write(fixture.host_file("data.bin"), one_page_of(b"stopped")).expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = Device::set_up_taking(qemu, &memory, &file, 3, FEATURES, WINDOW_PROTOCOL);
    let window = Window::handed_to(&mut device);
    hello_once_served(&mut device, &fixture, 1);
    leasing_session(&mut device, &fixture, 2, STOPPED + 1);
    let (handle, node) = leased_open(&mut device, &fixture, 2, "data.bin", OFlags::RDWR);

    let _position = device
        .frontend
        .get_vring_base(STOPPED)
        .expect("the queue stops");
    let map = MapWindowRequest::new(handle, 0, 0, page(), WindowAccess::Read);
    assert_eq!(
        status_of_request(&mut device, &fixture, 2, 5, node, &map),
        errno_status(Errno::IO),
        "the keeper refused the map, and voidportd learns no errno from it"
    );
    assert_eq!(window.requests(), [], "QEMU was sent nothing");
    drop(device);
    fixture.end_keeper();
}

/// The queue of a windowed device on which its sessions listen.
const LISTENING: usize = 1;

/// The queue QEMU stops while voidportd runs the device, with the requests on
/// the queue before it and the notifications on the one after it.
const STOPPED: usize = 1;

/// A keeper whose frontend leaves the map of voidportd unserved until the
/// test lets it go.
struct MapWaitingForQemu<'m> {
    fixture: Fixture,
    device: Device<'m>,
    window: Window,
    held: HeldMaps,
    /// The chain of the map, sent through queue 0.
    sent: Sent,
    /// The range QEMU maps once the map is let go.
    mapped: WindowRequest,
}

/// Sets up the device on `queues` queues, with the notifications of the
/// session on queue `listening`, and sends a map of a leased file.
fn map_waiting_for_qemu<'m>(
    label: &str,
    memory: &'m GuestMemoryMmap,
    file: &File,
    queues: u16,
    listening: usize,
) -> MapWaitingForQemu<'m> {
    let (fixture, qemu) = Fixture::start_configured(label, Pause::duration, windowed());
    let path = fixture.host_file("data.bin");
    fs::write(&path, one_page_of(b"held in the frontend")).expect("a host file");
    let mut device = Device::set_up_taking(qemu, memory, file, queues, FEATURES, WINDOW_PROTOCOL);
    let (window, held) = Window::holding_maps_of(&mut device);
    hello_once_served(&mut device, &fixture, 1);
    leasing_session(&mut device, &fixture, 2, listening);
    let (handle, node) = leased_open(&mut device, &fixture, 2, "data.bin", OFlags::RDWR);

    let map = MapWindowRequest::new(handle, 0, 0, page(), WindowAccess::ReadWrite);
    let sent = device.send_frame(0, 2, &frame(5, node, &map, &[]), &[], &[REPLY_LEN]);
    held.wait_for_map();
    let mapped = WindowRequest::Map {
        offset: 0,
        len: page(),
        file_offset: 0,
        writable: true,
        file: FileId::of(&path).expect("the host file"),
    };
    MapWaitingForQemu {
        fixture,
        device,
        window,
        held,
        sent,
        mapped,
    }
}

/// QEMU 11.1.2 serves no request on the backend channel while it waits for
/// the reply to a message of its own, so the keeper answers the stop of a
/// queue without waiting for the map QEMU leaves unserved.
#[test]
fn qemu_stops_a_queue_while_a_map_of_voidportd_waits_for_qemu() {
    let (memory, file) = guest_memory();
    let MapWaitingForQemu {
        mut fixture,
        mut device,
        window,
        held,
        sent,
        mapped,
    } = map_waiting_for_qemu("keeper-held-stop", &memory, &file, 3, STOPPED + 1);

    let _position = device
        .frontend
        .get_vring_base(STOPPED)
        .expect("the keeper answers the stop while the map waits for QEMU");
    held.release_map();
    let (head, written) = device.finished(&fixture, 0);
    assert_eq!(head, sent.head, "the chain of the map finished");
    assert_eq!(
        status_of_reply(&device.written(&sent.writable, written)),
        0,
        "QEMU mapped the range it was sent before the stop"
    );
    assert_eq!(window.requests(), [mapped]);
    drop(device);
    fixture.end_keeper();
}

/// QEMU 11.1.2 serves no request on the backend channel while it waits for
/// the reply to a message of its own, so the keeper answers QEMU once
/// voidportd has gone without waiting for the map QEMU leaves unserved, and
/// takes the range back once QEMU has mapped it.
#[test]
fn qemu_is_answered_while_voidportd_goes_away_with_a_map_waiting_for_qemu() {
    let (memory, file) = guest_memory();
    let MapWaitingForQemu {
        mut fixture,
        mut device,
        window,
        held,
        sent,
        mapped,
    } = map_waiting_for_qemu("keeper-held-loss", &memory, &file, 2, LISTENING);

    fixture.kill_voidportd();
    device
        .frontend
        .set_hdr_flags(VhostUserHeaderFlag::NEED_REPLY);
    device
        .frontend
        .set_features(FEATURES)
        .expect("the keeper answers QEMU while the map waits for QEMU");
    device.frontend.set_hdr_flags(VhostUserHeaderFlag::empty());
    held.release_map();
    let taken_back = WindowRequest::Unmap {
        offset: 0,
        len: page(),
    };
    fixture.until(&mut || window.requests().len() == 2);
    assert_eq!(window.requests(), [mapped, taken_back]);
    assert_eq!(
        device.finished(&fixture, 0),
        (sent.head, 0),
        "the map in flight ends with nothing written"
    );
    drop(device);
    fixture.end_keeper();
}
