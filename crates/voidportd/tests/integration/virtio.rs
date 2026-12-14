#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use crate::frontend::{
    Device, EVENT_INDEX, FEATURES, ForeignRegions, INDIRECT, MEMORY_SLOTS_PROTOCOL, QUEUE_SIZE,
    REPLY_LEN, Sent, Wait, body, frame, frame_chain, guest_memory, hello, lock, open,
    open_in_session, open_with, state_with_vhost_user,
};
use crate::leasing::{leased_open, leasing_session};
use crate::window::{
    FileId, WINDOW_PROTOCOL, Window, WindowRequest, errno_status, page, status_of_request,
};
use rustix::fs::OFlags;
use rustix::io::Errno;
use support::fixture::Fixture;
use support::wire::{ROOT, WireClient, setattr_request, status};
use support::{RunningServer, TempDir, daemon_config};
use vhost::vhost_user::VhostUserFrontend as _;
use vhost::vhost_user::message::VhostUserHeaderFlag;
use vm_memory::GuestMemoryMmap;
use voidport_control::SessionSummary;
use voidport_linux_limits::LIMITS;
use voidport_proto::chain::{ChainHead, ChainKind, ChannelNumber};
use voidport_proto::frame::{Frame, Parsed};
use voidport_proto::length::wire_len;
use voidport_proto::opcode::NotificationOpcode;
use voidport_proto::ops::dax::{MapWindowRequest, UnmapWindowRequest, WindowAccess};
use voidport_proto::ops::file::{
    ReadRequest, SetlkResponse, WriteRequest, WriteResponse, write_flags,
};
use voidport_proto::ops::node::{
    GetattrRequest, GetattrResponse, SetattrRequest, SetattrResponse, setattr_valid,
};
use voidport_proto::ops::share::{SHARE_MODE_RW, ShareEntryHeader, ShareSnapshotBegin};
use voidport_proto::ops::subscribe::{SubscribeRequest, SubscribeResponse};
use voidport_proto::piece::{self, ClosingBody};
use zerocopy::FromBytes as _;
use zerocopy::IntoBytes as _;
use zerocopy::byteorder::little_endian::{U32, U64};

const LISTENING: usize = 1;

struct Server {
    directory: TempDir,
    running: RunningServer,
    socket: PathBuf,
}

impl Server {
    fn start(label: &str) -> Self {
        let directory = TempDir::new(label);
        let tree = directory.directory("tree");
        let socket = directory.join("vhost-user.sock");
        let state = directory.write("state.toml", &state_with_vhost_user(&socket, &tree));
        let running =
            RunningServer::start(&daemon_config(&state), &directory).expect("the server starts");
        Self {
            directory,
            running,
            socket,
        }
    }

    fn device<'m>(
        &self,
        memory: &'m GuestMemoryMmap,
        file: &fs::File,
        queues: u16,
        features: u64,
    ) -> Device<'m> {
        let stream = UnixStream::connect(&self.socket).expect("the listener accepts");
        Device::set_up(stream, memory, file, queues, features)
    }

    fn windowed_device<'m>(&self, memory: &'m GuestMemoryMmap, file: &fs::File) -> Device<'m> {
        let stream = UnixStream::connect(&self.socket).expect("the listener accepts");
        Device::set_up_taking(stream, memory, file, 2, FEATURES, WINDOW_PROTOCOL)
    }

    fn sessions(&self) -> Vec<SessionSummary> {
        let service = self.running.service();
        tokio::runtime::Runtime::new()
            .expect("a runtime")
            .block_on(service.sessions().list())
    }

    fn host_file(&self, name: &str) -> PathBuf {
        self.directory.join("tree").join(name)
    }
}

impl Wait for Server {
    fn until(&self, condition: &mut dyn FnMut() -> bool) {
        self.running.until(condition);
    }
}

impl Device<'_> {
    fn disconnect(self) {
        drop(self.frontend);
    }

    fn listen(&mut self, queue: usize, channel: u64) -> Sent {
        let reply_len = u32::try_from(REPLY_LEN).expect("a short reply area");
        let readable = ChainHead::new(ChannelNumber(channel), ChainKind::Listen, reply_len)
            .as_bytes()
            .to_vec();
        self.send(queue, &readable, &[], &[REPLY_LEN])
    }

    fn notification(&mut self, server: &Server, queue: usize, listening: &[Sent]) -> Vec<u8> {
        let (head, written) = self.finished(server, queue);
        let sent = listening
            .iter()
            .find(|sent| sent.head == head)
            .expect("a listen chain finished");
        self.written(&sent.writable, written)
    }

    fn end(&mut self, server: &Server, queue: usize, channel: u64, kind: ChainKind) -> usize {
        let readable = ChainHead::new(ChannelNumber(channel), kind, 0)
            .as_bytes()
            .to_vec();
        let sent = self.send(queue, &readable, &[], &[]);
        let (head, written) = self.finished(server, queue);
        assert_eq!(head, sent.head);
        written
    }
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..251).cycle().take(len).map(|at| at ^ seed).collect()
}

fn status_of(reply: &[u8]) -> i32 {
    let Ok(Parsed::Frame(head)) = Frame::parse_prefix(reply, &LIMITS) else {
        panic!("a reply head");
    };
    head.status().expect("a response")
}

#[test]
fn a_session_on_a_channel_moves_file_data_in_guest_memory() {
    session_moves_file_data_in_guest_memory("virtio-data", FEATURES);
}

#[test]
fn a_session_on_a_channel_moves_file_data_with_event_indices() {
    session_moves_file_data_in_guest_memory("virtio-data-event-index", FEATURES | EVENT_INDEX);
}

fn session_moves_file_data_in_guest_memory(label: &str, features: u64) {
    let server = Server::start(label);
    let contents = pattern(3 * 4096 + 100, 0);
    fs::write(server.host_file("data.bin"), &contents).expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = server.device(&memory, &file, 1, features);

    let (handle, node) = open(&mut device, &server, 1, "data.bin");
    let sessions = server.sessions();
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    assert_eq!(sessions[0].transport, "vhost-user");
    server
        .running
        .until(|| device.queues[0].call.read().is_ok());

    let read = ReadRequest {
        handle: U64::new(handle),
        offset: U64::ZERO,
        size: wire_len(contents.len()).expect("a short file"),
        flags: U32::ZERO,
    };
    let readable = frame_chain(1, &frame(5, node, &read, &[]), REPLY_LEN);
    let sent = device.send(0, &readable, &[], &[REPLY_LEN, 5000, 10_000]);
    let (head, written) = device.finished(&server, 0);
    assert_eq!(head, sent.head);
    let reply = device.written(&sent.writable[..1], REPLY_LEN);
    let Ok(Parsed::Frame(reply_head)) = Frame::parse_prefix(&reply, &LIMITS) else {
        panic!("a reply head");
    };
    assert_eq!(reply_head.status(), Ok(0));
    let rest = &reply[reply_head.len()..];
    let piece_len = piece::read_length(rest[..4].try_into().expect("a length")) as usize;
    assert_eq!(piece_len, contents.len(), "one piece, as long as the file");
    assert_eq!(
        piece::read_length(rest[4..8].try_into().expect("a length")),
        0
    );
    let closing = ClosingBody::parse(rest[8..16].try_into().expect("a closing")).expect("legal");
    assert_eq!(closing.status, 0);
    let reply_bytes = reply_head.len() + 16;
    assert_eq!(
        written,
        reply_bytes + contents.len(),
        "the reply and the data"
    );
    assert_eq!(
        device.written(&sent.writable[1..], contents.len()),
        contents,
        "the file, in the data area"
    );

    let replacement = pattern(6000, 0x5a);
    let write = WriteRequest {
        handle: U64::new(handle),
        offset: U64::ZERO,
        data_len: U32::new(6000),
        flags: U32::ZERO,
        write_flags: U32::ZERO,
        reserved: U32::ZERO,
    };
    let request = frame(6, node, &write, &replacement);
    let reply = device.exchange(&server, 0, 1, &request, &[40, 2000, 5000], &[REPLY_LEN]);
    assert_eq!(body::<WriteResponse>(&reply).written.get(), 6000);
    let host = fs::read(server.host_file("data.bin")).expect("the host file");
    assert_eq!(&host[..6000], &replacement[..]);
    assert_eq!(&host[6000..], &contents[6000..]);
}

#[test]
fn a_chain_that_does_not_belong_to_an_open_session_gets_nothing_written() {
    let server = Server::start("virtio-refused");
    let (memory, file) = guest_memory();
    let mut device = server.device(&memory, &file, 1, FEATURES);
    let getattr = GetattrRequest {
        handle: U64::ZERO,
        flags: U32::ZERO,
        reserved: U32::ZERO,
    };

    let reply = device.exchange(
        &server,
        0,
        7,
        &frame(1, ROOT, &getattr, &[]),
        &[],
        &[REPLY_LEN],
    );
    assert!(reply.is_empty(), "a frame on a channel that is not open");
    assert_eq!(
        server.sessions(),
        [] as [voidport_control::SessionSummary; 0]
    );

    let reply = device.exchange(&server, 0, 1, &hello(1), &[], &[REPLY_LEN]);
    assert_eq!(
        Frame::parse(&reply, &LIMITS).expect("a reply").status(),
        Ok(0)
    );
    assert_eq!(server.sessions().len(), 1);
    let mut trailing = frame(2, ROOT, &getattr, &[]);
    trailing.push(0);
    let reply = device.exchange(&server, 0, 1, &trailing, &[], &[REPLY_LEN]);
    assert!(reply.is_empty(), "a frame with a byte after it");
    server.running.until(|| server.sessions().is_empty());
}

#[test]
fn a_close_ends_its_channel_and_a_reset_ends_every_channel() {
    let server = Server::start("virtio-close");
    let (memory, file) = guest_memory();
    let mut device = server.device(&memory, &file, 2, FEATURES);

    for (queue, channel) in [(0, 1), (1, 2), (0, 3)] {
        let reply = device.exchange(&server, queue, channel, &hello(1), &[], &[REPLY_LEN]);
        assert_eq!(
            Frame::parse(&reply, &LIMITS).expect("a reply").status(),
            Ok(0)
        );
    }
    assert_eq!(server.sessions().len(), 3);

    assert_eq!(device.end(&server, 1, 2, ChainKind::Close), 0);
    assert_eq!(
        server.sessions().len(),
        2,
        "the close finished once its session ended"
    );
    assert_eq!(device.end(&server, 0, 0, ChainKind::Reset), 0);
    assert!(
        server.sessions().is_empty(),
        "the reset finished once every session ended"
    );
}

fn notification_opcode(notification: &[u8]) -> NotificationOpcode {
    let Ok(Parsed::Frame(head)) = Frame::parse_prefix(notification, &LIMITS) else {
        panic!("a notification head");
    };
    head.notification_opcode().expect("a known notification")
}

#[test]
fn a_subscribed_channel_receives_its_notifications_in_listen_chains() {
    let server = Server::start("virtio-listen");
    let (memory, file) = guest_memory();
    let mut device = server.device(&memory, &file, 2, FEATURES);
    let reply = device.exchange(&server, 1, 1, &hello(1), &[], &[REPLY_LEN]);
    assert_eq!(status_of(&reply), 0);

    let listening: Vec<Sent> = (0..3).map(|_| device.listen(0, 1)).collect();
    let subscribe = SubscribeRequest {
        reserved: U32::ZERO,
    };
    let reply = device.exchange(
        &server,
        1,
        1,
        &frame(2, ROOT, &subscribe, &[]),
        &[],
        &[REPLY_LEN],
    );
    let _subscribed: SubscribeResponse = body(&reply);

    let begin = device.notification(&server, 0, &listening);
    let begin = Frame::parse(&begin, &LIMITS).expect("a whole begin");
    let begin = begin
        .notification::<ShareSnapshotBegin>()
        .expect("the snapshot starts");
    assert_eq!(
        begin.body().entries.get(),
        1,
        "the one rule of the namespace"
    );

    let part = device.notification(&server, 0, &listening);
    assert_eq!(
        notification_opcode(&part),
        NotificationOpcode::ShareSnapshotPart
    );
    let Ok(Parsed::Frame(head)) = Frame::parse_prefix(&part, &LIMITS) else {
        panic!("a part head");
    };
    let pieces = &part[head.len()..];
    let piece_len = piece::read_length(pieces[..4].try_into().expect("a length")) as usize;
    let (entry, path) =
        ShareEntryHeader::read_from_prefix(&pieces[4..4 + piece_len]).expect("an entry header");
    assert_eq!(entry.mode.get(), SHARE_MODE_RW);
    assert_eq!(path, b"/tree");
    let closing = &pieces[4 + piece_len..];
    assert_eq!(
        piece::read_length(closing[..4].try_into().expect("a length")),
        0
    );
    let closing = ClosingBody::parse(closing[4..].try_into().expect("a closing")).expect("legal");
    assert_eq!(closing.status, 0, "the part ends with its closing piece");

    let end = device.notification(&server, 0, &listening);
    assert_eq!(
        notification_opcode(&end),
        NotificationOpcode::ShareSnapshotEnd
    );

    let kept = device.listen(0, 1);
    assert_eq!(device.end(&server, 1, 1, ChainKind::Close), 0);
    assert_eq!(
        device.finished(&server, 0),
        (kept.head, 0),
        "the listen chain kept when its channel ends finishes with nothing written"
    );
    assert_eq!(
        server.sessions(),
        [] as [voidport_control::SessionSummary; 0]
    );
}

#[test]
fn a_frontend_that_goes_away_ends_the_sessions_of_its_device() {
    let server = Server::start("virtio-gone");
    let (memory, file) = guest_memory();
    let mut device = server.device(&memory, &file, 1, FEATURES);
    let reply = device.exchange(&server, 0, 1, &hello(1), &[], &[REPLY_LEN]);
    assert_eq!(
        Frame::parse(&reply, &LIMITS).expect("a reply").status(),
        Ok(0)
    );
    assert_eq!(server.sessions().len(), 1);

    device.disconnect();
    server.running.until(|| server.sessions().is_empty());
}

#[test]
fn regions_of_another_device_that_cannot_be_mapped_leave_the_device_serving() {
    let server = Server::start("virtio-foreign-regions");
    let (memory, file) = guest_memory();
    let stream = UnixStream::connect(&server.socket).expect("the listener accepts");
    let mut device =
        Device::set_up_taking(stream, &memory, &file, 1, FEATURES, MEMORY_SLOTS_PROTOCOL);
    device
        .frontend
        .set_hdr_flags(VhostUserHeaderFlag::NEED_REPLY);
    let foreign = ForeignRegions::new();

    for region in &foreign.regions() {
        device
            .frontend
            .add_mem_region(region)
            .expect("the device takes the region");
    }
    let reply = device.exchange(&server, 0, 1, &hello(1), &[], &[REPLY_LEN]);
    assert_eq!(status_of(&reply), 0);
    for region in &foreign.regions() {
        device
            .frontend
            .remove_mem_region(region)
            .expect("the device takes the removal");
    }
    let reply = device.exchange(&server, 0, 2, &hello(2), &[], &[REPLY_LEN]);
    assert_eq!(status_of(&reply), 0);
    assert_eq!(server.sessions().len(), 2);
}

#[test]
fn a_queue_whose_driver_makes_more_chains_available_than_it_holds_breaks_alone() {
    let server = Server::start("virtio-broken");
    let (memory, file) = guest_memory();
    let mut device = server.device(&memory, &file, 2, FEATURES);

    let broken = &device.queues[0];
    broken.ring.avail().idx().store(QUEUE_SIZE + 1);
    broken.kick.write(1).expect("kicked");

    let reply = device.exchange(&server, 1, 1, &hello(1), &[], &[REPLY_LEN]);
    assert_eq!(
        Frame::parse(&reply, &LIMITS).expect("a reply").status(),
        Ok(0)
    );
}

#[test]
fn the_device_signals_the_driver_at_the_position_it_asked_for() {
    let server = Server::start("virtio-event-index");
    let (memory, file) = guest_memory();
    let mut device = server.device(&memory, &file, 1, FEATURES | EVENT_INDEX);

    device.signal_after(0, 10);
    for request_id in [1, 2] {
        let sent = device.send_frame(0, request_id, &hello(request_id), &[], &[REPLY_LEN]);
        let (head, written) = device.finished(&server, 0);
        assert_eq!(head, sent.head);
        assert_ne!(written, 0, "the hello is answered");
    }
    device.signal_after(0, 2);
    let sent = device.send_frame(0, 3, &hello(3), &[], &[REPLY_LEN]);
    assert_eq!(device.finished(&server, 0).0, sent.head);
    let call = &device.queues[0].call;
    server.running.until(|| {
        call.read()
            .map(|signals| assert_eq!(signals, 1, "only the third chain signals"))
            .is_ok()
    });
}

#[test]
fn a_chain_listed_through_a_table_of_its_own_is_served() {
    let server = Server::start("virtio-indirect");
    let (memory, file) = guest_memory();
    let mut device = server.device(&memory, &file, 1, FEATURES | INDIRECT);

    let readable = frame_chain(1, &hello(1), REPLY_LEN);
    let sent = device.send_indirect(0, &readable, &[8, 20], &[REPLY_LEN]);
    let (head, written) = device.finished(&server, 0);
    assert_eq!(head, sent.head);
    let reply = device.written(&sent.writable, written);
    assert_eq!(
        Frame::parse(&reply, &LIMITS).expect("a reply").status(),
        Ok(0)
    );
    assert_eq!(server.sessions().len(), 1);
}

#[test]
fn a_stopped_queue_puts_back_the_chains_in_flight() {
    let server = Server::start("virtio-stop");
    let path = server.host_file("data.bin");
    fs::write(&path, b"held").expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = server.device(&memory, &file, 1, FEATURES);

    let (holding, node) = open(&mut device, &server, 1, "data.bin");
    let reply = device.exchange(
        &server,
        0,
        1,
        &lock(5, node, holding, 1, false),
        &[],
        &[REPLY_LEN],
    );
    let _locked: SetlkResponse = body(&reply);
    let (waiting, node) = open(&mut device, &server, 2, "data.bin");
    let in_flight = device.send_frame(0, 2, &lock(5, node, waiting, 2, true), &[], &[REPLY_LEN]);
    device.fence(&server, 0);

    let position = device.restart_queue(0);
    assert_eq!(
        device.finished(&server, 0),
        (in_flight.head, 0),
        "the request in flight ends with nothing written"
    );
    assert_eq!(
        device.queues[0].ring.avail().idx().load(),
        position,
        "the position follows every chain made available"
    );
    let reply = device.exchange(&server, 0, 3, &hello(1), &[], &[REPLY_LEN]);
    assert_eq!(
        Frame::parse(&reply, &LIMITS).expect("a reply").status(),
        Ok(0)
    );
}

#[test]
fn a_channel_refuses_an_offset_past_the_last_file_offset_and_clears_nothing() {
    let server = Server::start("virtio-offset-range");
    let path = server.host_file("data.bin");
    fs::write(&path, b"0123456789").expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = server.device(&memory, &file, 1, FEATURES);
    let (handle, node) = open(&mut device, &server, 1, "data.bin");
    let chmod = SetattrRequest {
        mode: U32::new(0o4755),
        ..setattr_request(setattr_valid::MODE)
    };
    let reply = device.exchange(
        &server,
        0,
        1,
        &frame(5, node, &chmod, &[]),
        &[],
        &[REPLY_LEN],
    );
    let _changed: SetattrResponse = body(&reply);

    for (request_id, size) in [(6, 4), (7, 0)] {
        let read = ReadRequest {
            handle: U64::new(handle),
            offset: U64::new(u64::MAX),
            size: U32::new(size),
            flags: U32::ZERO,
        };
        let reply = device.exchange(
            &server,
            0,
            1,
            &frame(request_id, node, &read, &[]),
            &[],
            &[REPLY_LEN, 4096],
        );
        assert_eq!(status_of(&reply), status::INVAL, "a read of {size} bytes");
    }
    let write = WriteRequest {
        handle: U64::new(handle),
        offset: U64::new(u64::MAX),
        data_len: U32::new(1),
        flags: U32::ZERO,
        write_flags: U32::new(write_flags::PRIVILEGED_STRIP),
        reserved: U32::ZERO,
    };
    let reply = device.exchange(
        &server,
        0,
        1,
        &frame(8, node, &write, b"x"),
        &[],
        &[REPLY_LEN],
    );
    assert_eq!(status_of(&reply), status::INVAL);

    let getattr = GetattrRequest {
        handle: U64::ZERO,
        flags: U32::ZERO,
        reserved: U32::ZERO,
    };
    let reply = device.exchange(
        &server,
        0,
        1,
        &frame(9, node, &getattr, &[]),
        &[],
        &[REPLY_LEN],
    );
    assert_eq!(
        body::<GetattrResponse>(&reply).attr.mode.get() & 0o7777,
        0o4755,
        "the refused write left the recorded setuid bit as it was"
    );
    assert_eq!(
        fs::read(&path).expect("the host file"),
        b"0123456789",
        "and no byte was written to the file"
    );
}

#[test]
fn a_channel_maps_ranges_of_an_open_file_into_the_window_and_takes_them_back() {
    let server = Server::start("virtio-window");
    let page = page();
    let contents = pattern(3 * usize::try_from(page).expect("a page fits"), 0x33);
    fs::write(server.host_file("data.bin"), &contents).expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = server.windowed_device(&memory, &file);
    let window = Window::handed_to(&mut device);
    leasing_session(&mut device, &server, 1, LISTENING);
    let (handle, node) = leased_open(&mut device, &server, 1, "data.bin", OFlags::RDWR);
    let mapped = FileId::of(&server.host_file("data.bin")).expect("the host file");

    let writable = MapWindowRequest::new(handle, page, 4 * page, 2 * page, WindowAccess::ReadWrite);
    let read_only = MapWindowRequest::new(handle, 0, 8 * page, page, WindowAccess::Read);
    let taken_back = UnmapWindowRequest::new(4 * page, 2 * page);
    assert_eq!(
        status_of_request(&mut device, &server, 1, 5, node, &writable),
        0
    );
    assert_eq!(
        status_of_request(&mut device, &server, 1, 6, node, &read_only),
        0
    );
    assert_eq!(
        status_of_request(&mut device, &server, 1, 7, node, &taken_back),
        0
    );
    assert_eq!(
        window.requests(),
        [
            WindowRequest::Map {
                offset: 4 * page,
                len: 2 * page,
                file_offset: page,
                writable: true,
                file: mapped,
            },
            WindowRequest::Map {
                offset: 8 * page,
                len: page,
                file_offset: 0,
                writable: false,
                file: mapped,
            },
            WindowRequest::Unmap {
                offset: 4 * page,
                len: 2 * page,
            },
        ]
    );
}

#[test]
fn a_mapping_needs_a_handle_that_reads_and_a_writable_one_a_handle_that_writes_too() {
    let server = Server::start("virtio-window-access");
    let page = page();
    let page_len = usize::try_from(page).expect("a page fits");
    fs::write(server.host_file("data.bin"), pattern(page_len, 1)).expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = server.windowed_device(&memory, &file);
    let window = Window::handed_to(&mut device);
    let (writing, node) = open_with(&mut device, &server, 2, "data.bin", OFlags::WRONLY);
    leasing_session(&mut device, &server, 1, LISTENING);
    let reading = open_in_session(&mut device, &server, 1, "data.bin", OFlags::RDONLY).handle;
    let map = |handle, access| MapWindowRequest::new(handle, 0, 0, page, access);

    let refused = [
        (1, 5, map(reading, WindowAccess::ReadWrite)),
        (2, 5, map(writing, WindowAccess::Read)),
        (2, 6, map(writing, WindowAccess::ReadWrite)),
    ];
    for (channel, request_id, request) in refused {
        assert_eq!(
            status_of_request(&mut device, &server, channel, request_id, node, &request),
            errno_status(Errno::ACCESS),
            "{:?} through the handle of channel {channel}",
            request.access()
        );
    }
    assert_eq!(window.requests(), [], "the frontend was asked for nothing");

    assert_eq!(
        device.end(&server, 0, 2, ChainKind::Close),
        0,
        "the session whose writer holds back a lease of the file closes"
    );
    let (leased, _) = leased_open(&mut device, &server, 1, "data.bin", OFlags::RDONLY);
    let read_only = map(leased, WindowAccess::Read);
    assert_eq!(
        status_of_request(&mut device, &server, 1, 6, node, &read_only),
        0
    );
    assert_eq!(window.requests().len(), 1);
}

#[test]
fn a_handle_without_a_lease_maps_nothing_into_the_window() {
    let server = Server::start("virtio-window-unleased");
    let page_len = usize::try_from(page()).expect("a page fits");
    fs::write(server.host_file("data.bin"), pattern(page_len, 4)).expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = server.windowed_device(&memory, &file);
    let window = Window::handed_to(&mut device);
    let (handle, node) = open(&mut device, &server, 1, "data.bin");

    let map = MapWindowRequest::new(handle, 0, 0, page(), WindowAccess::ReadWrite);
    assert_eq!(
        status_of_request(&mut device, &server, 1, 5, node, &map),
        errno_status(Errno::NODEV),
        "a session that never subscribed leases nothing"
    );
    assert_eq!(window.requests(), [], "the frontend was asked for nothing");
}

#[test]
fn a_range_past_the_end_of_the_file_is_refused_and_leaves_the_file_as_it_was() {
    let server = Server::start("virtio-window-past-end");
    let page = page();
    let two_pages = 2 * usize::try_from(page).expect("a page fits");
    let contents = pattern(two_pages + 137, 3);
    let path = server.host_file("data.bin");
    fs::write(&path, &contents).expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = server.windowed_device(&memory, &file);
    let window = Window::handed_to(&mut device);
    leasing_session(&mut device, &server, 1, LISTENING);
    let (handle, node) = leased_open(&mut device, &server, 1, "data.bin", OFlags::RDWR);

    let past_end = [
        MapWindowRequest::new(handle, 0, 0, 3 * page, WindowAccess::ReadWrite),
        MapWindowRequest::new(handle, 2 * page, 0, page, WindowAccess::Read),
        MapWindowRequest::new(handle, !(page - 1) - page, 0, page, WindowAccess::Read),
    ];
    for (request_id, request) in (5..).zip(&past_end) {
        assert_eq!(
            status_of_request(&mut device, &server, 1, request_id, node, request),
            errno_status(Errno::INVAL),
            "{} bytes from byte {}",
            request.len.get(),
            request.file_offset.get()
        );
    }
    assert_eq!(window.requests(), [], "the frontend was asked for nothing");
    assert_eq!(
        fs::metadata(&path).expect("the host file").len(),
        u64::try_from(contents.len()).expect("a short file"),
        "the file was not extended, as its size shows without an open that would break the lease"
    );

    let whole_pages = MapWindowRequest::new(handle, 0, 0, 2 * page, WindowAccess::ReadWrite);
    assert_eq!(
        status_of_request(&mut device, &server, 1, 8, node, &whole_pages),
        0,
        "a range that ends at the last whole page of the file maps"
    );
    assert_eq!(window.requests().len(), 1);
}

#[test]
fn a_range_belongs_to_the_channel_that_mapped_it_until_that_channel_closes() {
    let server = Server::start("virtio-window-owner");
    let page = page();
    let three_pages = 3 * usize::try_from(page).expect("a page fits");
    fs::write(server.host_file("data.bin"), pattern(three_pages, 2)).expect("a host file");
    let (memory, file) = guest_memory();
    let mut device = server.windowed_device(&memory, &file);
    let window = Window::handed_to(&mut device);
    leasing_session(&mut device, &server, 1, LISTENING);
    let (first, node) = leased_open(&mut device, &server, 1, "data.bin", OFlags::RDONLY);
    leasing_session(&mut device, &server, 2, LISTENING);
    let (second, _) = leased_open(&mut device, &server, 2, "data.bin", OFlags::RDONLY);
    let owned = MapWindowRequest::new(first, 0, 0, 2 * page, WindowAccess::Read);
    let overlapping = MapWindowRequest::new(second, 0, page, 2 * page, WindowAccess::Read);
    let unmap = UnmapWindowRequest::new(0, 2 * page);

    assert_eq!(
        status_of_request(&mut device, &server, 1, 5, node, &owned),
        0
    );
    assert_eq!(
        status_of_request(&mut device, &server, 2, 5, node, &overlapping),
        errno_status(Errno::BUSY)
    );
    assert_eq!(
        status_of_request(&mut device, &server, 2, 6, node, &unmap),
        errno_status(Errno::PERM)
    );

    assert_eq!(device.end(&server, 0, 1, ChainKind::Close), 0);
    assert_eq!(
        window.requests().last(),
        Some(&WindowRequest::Unmap {
            offset: 0,
            len: 2 * page
        }),
        "the close finished once the range of its channel was taken back"
    );
    assert_eq!(
        status_of_request(&mut device, &server, 2, 7, node, &overlapping),
        0
    );
}

#[test]
fn a_stream_has_no_window_to_map_into() {
    let fixture = Fixture::start("stream-window");
    let page = page();
    for connected in [
        WireClient::tcp(fixture.server.data_tcp()),
        WireClient::unix(&fixture.join("data.sock")),
    ] {
        let mut client = connected.expect("the listener accepts");
        let _hello = client.hello("plain", "/tree").expect("the mount resolves");
        let file = client.lookup(ROOT, "data.bin").expect("the file").node_id;
        let handle = client.open(file, OFlags::RDWR).expect("the file opens");
        let map = MapWindowRequest::new(handle, 0, 0, page, WindowAccess::Read);
        assert_eq!(
            client.exchange(file, &map, &[]).map(drop),
            Err(errno_status(Errno::NODEV))
        );
        let unmap = UnmapWindowRequest::new(0, page);
        assert_eq!(
            client.exchange(file, &unmap, &[]).map(drop),
            Err(errno_status(Errno::NODEV))
        );
    }
}

fn virtio_set_mode(
    device: &mut Device<'_>,
    server: &Server,
    request_id: u64,
    node: u64,
    mode: u32,
) -> u32 {
    let req = SetattrRequest {
        mode: U32::new(mode),
        ..setattr_request(setattr_valid::MODE)
    };
    let reply: SetattrResponse = body(&device.exchange(
        server,
        0,
        1,
        &frame(request_id, node, &req, &[]),
        &[],
        &[REPLY_LEN],
    ));
    reply.attr.mode.get() & 0o7777
}

fn virtio_get_mode(device: &mut Device<'_>, server: &Server, request_id: u64, node: u64) -> u32 {
    let reply: GetattrResponse = body(&device.exchange(
        server,
        0,
        1,
        &frame(request_id, node, &GetattrRequest::default(), &[]),
        &[],
        &[REPLY_LEN],
    ));
    reply.attr.mode.get() & 0o7777
}

#[test]
fn dax_rw_map_strips_privileged_bits_and_unmap_preserves_virtual_mode() {
    let directory = TempDir::new("virtio-dax-metadata");
    let tree = directory.directory("tree");
    let socket = directory.join("vhost-user.sock");
    let page = page();
    let page_len = usize::try_from(page).expect("a page fits");
    let suid_path = tree.join("suid.bin");
    let ro_path = tree.join("ro.bin");
    fs::write(&suid_path, pattern(page_len, 0x11)).expect("write suid.bin");
    fs::write(&ro_path, pattern(page_len, 0x22)).expect("write ro.bin");

    let state = directory.write(
        "state.toml",
        &format!(
            "[[server.listeners]]\n\
             transport = \"vhost-user\"\n\
             path = \"{}\"\n\n\
             [[namespaces]]\n\
             name = \"plain\"\n\
             privileged_bits = true\n\n\
             [[namespaces.rules]]\n\
             path = \"/tree\"\n\
             mode = \"rw\"\n\
             target = \"{}\"\n",
            socket.display(),
            tree.display(),
        ),
    );
    let running =
        RunningServer::start(&daemon_config(&state), &directory).expect("the server starts");
    let server = Server {
        directory,
        running,
        socket,
    };

    let (memory, file) = guest_memory();
    let mut device = server.windowed_device(&memory, &file);
    let _window = Window::handed_to(&mut device);
    leasing_session(&mut device, &server, 1, LISTENING);

    let suid_node = crate::frontend::lookup_in_session(&mut device, &server, 1, "suid.bin");
    let ro_node = crate::frontend::lookup_in_session(&mut device, &server, 1, "ro.bin");
    assert_eq!(
        virtio_set_mode(&mut device, &server, 10, suid_node, 0o4755),
        0o4755
    );
    assert_eq!(
        virtio_set_mode(&mut device, &server, 11, ro_node, 0o0444),
        0o0444
    );

    let (suid_handle, suid_node) = leased_open(&mut device, &server, 1, "suid.bin", OFlags::RDWR);
    let map_suid = MapWindowRequest::new(suid_handle, 0, 0, page, WindowAccess::ReadWrite);
    assert_eq!(
        status_of_request(&mut device, &server, 1, 12, suid_node, &map_suid),
        0
    );
    assert_eq!(
        virtio_get_mode(&mut device, &server, 13, suid_node),
        0o0755,
        "RW DAX map setup must strip privileged bits immediately"
    );

    let ro_opened = crate::frontend::open_node(&mut device, &server, 1, ro_node, OFlags::RDWR);
    let map_ro = MapWindowRequest::new(ro_opened.handle, 0, page, page, WindowAccess::ReadWrite);
    assert_eq!(
        status_of_request(&mut device, &server, 1, 14, ro_node, &map_ro),
        0
    );

    let dirty_time = rustix::fs::Timespec {
        tv_sec: 1_900_000_000,
        tv_nsec: 0,
    };
    rustix::fs::utimensat(
        rustix::fs::CWD,
        &ro_path,
        &rustix::fs::Timestamps {
            last_access: dirty_time,
            last_modification: dirty_time,
        },
        rustix::fs::AtFlags::empty(),
    )
    .expect("simulate dirty DAX page writeback updating mtime");

    let unmap_ro = UnmapWindowRequest::new(page, page);
    assert_eq!(
        status_of_request(&mut device, &server, 1, 15, ro_node, &unmap_ro),
        0
    );
    assert_eq!(
        virtio_get_mode(&mut device, &server, 16, ro_node),
        0o0444,
        "RW DAX unmap must refresh fingerprint so virtual_mode survives DAX writeback"
    );
}
