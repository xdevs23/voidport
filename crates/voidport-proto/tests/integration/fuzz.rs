use voidport_proto::error::FramingError;
use voidport_proto::frame::{FLAG_RESPONSE, Frame, FrameHeader, FrameKind, FrameWriter, Parsed};
use voidport_proto::length::wire_len;
use voidport_proto::limits::Limits;
use voidport_proto::message::{Follows, RequestHead, ResponseOutcome};
use voidport_proto::opcode::{NotificationOpcode, Opcode};
use voidport_proto::ops::connection::{
    CancelRequest, OutcomeRequest, OutcomeResponse, PingRequest, PingResponse, RetireRequest,
    RetireResponse,
};
use voidport_proto::ops::dax::{
    MapWindowRequest, MapWindowResponse, UnmapWindowRequest, UnmapWindowResponse,
};
use voidport_proto::ops::dir::DirEntryHeader;
use voidport_proto::ops::dir::{
    LinkRequest, LinkResponse, MkdirRequest, MkdirResponse, MknodRequest, MknodResponse,
    ReaddirplusRequest, ReaddirplusResponse, RenameRequest, RenameResponse, RmdirRequest,
    RmdirResponse, SymlinkRequest, SymlinkResponse, UnlinkRequest, UnlinkResponse,
};
use voidport_proto::ops::file::{
    CreateRequest, CreateResponse, FlushRequest, FlushResponse, FsyncRequest, FsyncResponse,
    GetlkRequest, GetlkResponse, OpenRequest, OpenResponse, ReadRequest, ReadResponse,
    ReleaseRequest, ReleaseResponse, SetlkRequest, SetlkResponse, WriteRequest, WriteResponse,
};
use voidport_proto::ops::handshake::{HelloReply, HelloRequest};
use voidport_proto::ops::node::{
    ForgetRequest, GetattrRequest, GetattrResponse, LookupRequest, LookupResponse, ReadlinkRequest,
    ReadlinkResponse, SetattrRequest, SetattrResponse, StatfsRequest, StatfsResponse,
};
use voidport_proto::ops::recall::{
    NameRemoved, Recall, RecalledRequest, RecalledResponse, RelinquishRequest, RelinquishResponse,
    RenewRequest, RenewResponse, WindowRecall,
};
use voidport_proto::ops::share::ShareEntryHeader;
use voidport_proto::ops::share::{
    ShareAdded, ShareChanged, ShareEnded, ShareRemoved, ShareSnapshotBegin, ShareSnapshotEnd,
    ShareSnapshotPart,
};
use voidport_proto::ops::subscribe::{
    SubscribeRequest, SubscribeResponse, UnsubscribeRequest, UnsubscribeResponse,
};
use voidport_proto::ops::xattr::{
    GetxattrRequest, GetxattrResponse, ListxattrRequest, ListxattrResponse, RemovexattrRequest,
    RemovexattrResponse, SetxattrRequest, SetxattrResponse, XattrNameIter,
};
use voidport_proto::piece::{self, ClosingBody, PIECE_LEN_LEN, Stream};
use zerocopy::IntoBytes;

const LIMITS: Limits = Limits {
    name_max: linux_raw_sys::general::NAME_MAX,
    path_max: linux_raw_sys::general::PATH_MAX,
    xattr_name_max: linux_raw_sys::general::XATTR_NAME_MAX,
    xattr_size_max: linux_raw_sys::general::XATTR_SIZE_MAX,
    xattr_list_max: linux_raw_sys::general::XATTR_LIST_MAX,
};

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64().to_le_bytes()[0]
    }

    fn next_u16(&mut self) -> u16 {
        let [low, high, ..] = self.next_u64().to_le_bytes();
        u16::from_le_bytes([low, high])
    }

    fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound).expect("a bound fits 64 bits");
        usize::try_from(self.next_u64() % bound).expect("a number below a usize bound")
    }
}

/// Parses the request and the response of one opcode, and reads the named
/// regions of a request that parses. Each parse runs for its panics alone, so
/// what it returns is not checked, here and below.
macro_rules! exercise_bodies {
    ($frame:expr, $request:ty { $($region:ident),+ }, $response:ty) => {{
        let _regions = $frame.request::<$request>().map(|request| ($(request.$region(),)+));
        let _response = $frame.response::<$response>();
    }};
    ($frame:expr, $request:ty, $response:ty) => {{
        let _request = $frame.request::<$request>();
        let _response = $frame.response::<$response>();
    }};
}

fn exercise(buf: &[u8]) {
    let _header = FrameHeader::parse(buf);
    let _frame = Frame::parse(buf, &LIMITS);
    let Ok(Parsed::Frame(frame)) = Frame::parse_prefix(buf, &LIMITS) else {
        return;
    };
    let _fields = (frame.request_id(), frame.body(), frame.status());
    if let Follows::Pieces(stream) = frame.follows() {
        exercise_pieces(&buf[frame.len()..], stream);
    }
    if frame.kind() == FrameKind::Notification {
        exercise_notification(&frame);
    } else if let Ok(opcode) = frame.opcode() {
        exercise_operation(&frame, opcode);
    }
}

fn exercise_operation(frame: &Frame<'_>, opcode: Opcode) {
    match opcode {
        Opcode::Hello => exercise_hello(frame),
        Opcode::Lookup => exercise_bodies!(frame, LookupRequest { name }, LookupResponse),
        Opcode::Forget => {
            let _request = frame.request::<ForgetRequest>();
        }
        Opcode::Getattr => exercise_bodies!(frame, GetattrRequest, GetattrResponse),
        Opcode::Setattr => exercise_bodies!(frame, SetattrRequest, SetattrResponse),
        Opcode::Readlink => {
            let _request = frame.request::<ReadlinkRequest>();
            if let Ok(ResponseOutcome::Success(response)) = frame.response::<ReadlinkResponse>() {
                let _target = response.payload();
            }
        }
        Opcode::Symlink => {
            exercise_bodies!(frame, SymlinkRequest { name, target }, SymlinkResponse);
        }
        Opcode::Mkdir => exercise_bodies!(frame, MkdirRequest { name }, MkdirResponse),
        Opcode::Mknod => exercise_bodies!(frame, MknodRequest { name }, MknodResponse),
        Opcode::Unlink => exercise_bodies!(frame, UnlinkRequest { name }, UnlinkResponse),
        Opcode::Rmdir => exercise_bodies!(frame, RmdirRequest { name }, RmdirResponse),
        Opcode::Rename => {
            exercise_bodies!(frame, RenameRequest { old_name, new_name }, RenameResponse);
        }
        Opcode::Link => exercise_bodies!(frame, LinkRequest { name }, LinkResponse),
        Opcode::Open => exercise_bodies!(frame, OpenRequest, OpenResponse),
        Opcode::Read => exercise_bodies!(frame, ReadRequest, ReadResponse),
        Opcode::Write => exercise_bodies!(frame, WriteRequest, WriteResponse),
        Opcode::Statfs => exercise_bodies!(frame, StatfsRequest, StatfsResponse),
        Opcode::Release => exercise_bodies!(frame, ReleaseRequest, ReleaseResponse),
        Opcode::Fsync => exercise_bodies!(frame, FsyncRequest, FsyncResponse),
        Opcode::Setxattr => {
            exercise_bodies!(frame, SetxattrRequest { name, value }, SetxattrResponse);
        }
        Opcode::Getxattr => {
            let _name = frame
                .request::<GetxattrRequest>()
                .map(|request| request.name());
            if let Ok(ResponseOutcome::Success(response)) = frame.response::<GetxattrResponse>() {
                let _value = response.payload();
            }
        }
        Opcode::Listxattr => exercise_listxattr(frame),
        Opcode::Removexattr => {
            exercise_bodies!(frame, RemovexattrRequest { name }, RemovexattrResponse);
        }
        Opcode::Flush => exercise_bodies!(frame, FlushRequest, FlushResponse),
        Opcode::Readdirplus => exercise_bodies!(frame, ReaddirplusRequest, ReaddirplusResponse),
        Opcode::Create => exercise_bodies!(frame, CreateRequest { name }, CreateResponse),
        Opcode::Getlk => exercise_bodies!(frame, GetlkRequest, GetlkResponse),
        Opcode::Setlk => exercise_bodies!(frame, SetlkRequest, SetlkResponse),
        Opcode::Subscribe => exercise_bodies!(frame, SubscribeRequest, SubscribeResponse),
        Opcode::Unsubscribe => exercise_bodies!(frame, UnsubscribeRequest, UnsubscribeResponse),
        Opcode::Outcome => exercise_bodies!(frame, OutcomeRequest, OutcomeResponse),
        Opcode::Retire => exercise_bodies!(frame, RetireRequest, RetireResponse),
        Opcode::Recalled => exercise_bodies!(frame, RecalledRequest, RecalledResponse),
        Opcode::Renew => exercise_bodies!(frame, RenewRequest, RenewResponse),
        Opcode::Cancel => {
            let _request = frame.request::<CancelRequest>();
        }
        Opcode::Relinquish => exercise_bodies!(frame, RelinquishRequest, RelinquishResponse),
        Opcode::Ping => exercise_bodies!(frame, PingRequest, PingResponse),
        Opcode::MapWindow => exercise_bodies!(frame, MapWindowRequest, MapWindowResponse),
        Opcode::UnmapWindow => exercise_bodies!(frame, UnmapWindowRequest, UnmapWindowResponse),
    }
}

fn exercise_hello(frame: &Frame<'_>) {
    let _regions = frame.request::<HelloRequest>().map(|request| {
        (
            request.namespace(),
            request.subpath(),
            request.auth(),
            request.token(),
        )
    });
    if let Ok(ResponseOutcome::Success(reply)) = frame.response::<HelloReply>() {
        let _token = reply.token();
    }
}

fn exercise_listxattr(frame: &Frame<'_>) {
    let _request = frame.request::<ListxattrRequest>();
    if let Ok(ResponseOutcome::Success(response)) = frame.response::<ListxattrResponse>() {
        for _name in XattrNameIter::new(response.payload()) {}
    }
}

fn exercise_pieces(mut rest: &[u8], stream: Stream) {
    let bound = stream.piece_bound(&LIMITS).map_or(u64::MAX, u64::from);
    while let Some((length, tail)) = rest.split_first_chunk::<PIECE_LEN_LEN>() {
        let len = piece::read_length(length);
        if len == 0 {
            if let Some((closing, _)) = tail.split_first_chunk::<8>() {
                let _closing = ClosingBody::parse(closing);
            }
            return;
        }
        if piece::check(len, bound).is_err() {
            return;
        }
        let Some(bytes) = tail.get(..len as usize) else {
            return;
        };
        match stream {
            Stream::Data => {}
            Stream::DirEntries => {
                let _entry = piece::entry::<DirEntryHeader>(bytes, LIMITS.name_max);
            }
            Stream::ShareEntries => {
                let _entry = piece::entry::<ShareEntryHeader>(bytes, LIMITS.path_max - 1);
            }
        }
        rest = &tail[len as usize..];
    }
}

fn exercise_notification(frame: &Frame<'_>) {
    let Ok(opcode) = frame.notification_opcode() else {
        return;
    };
    match opcode {
        NotificationOpcode::ShareSnapshotBegin => {
            let _notification = frame.notification::<ShareSnapshotBegin>();
        }
        NotificationOpcode::ShareSnapshotPart => {
            let _notification = frame.notification::<ShareSnapshotPart>();
        }
        NotificationOpcode::ShareSnapshotEnd => {
            let _notification = frame.notification::<ShareSnapshotEnd>();
        }
        NotificationOpcode::ShareAdded => {
            let _path = frame.notification::<ShareAdded>().map(|event| event.path());
        }
        NotificationOpcode::ShareRemoved => {
            let _path = frame
                .notification::<ShareRemoved>()
                .map(|event| event.path());
        }
        NotificationOpcode::ShareChanged => {
            let _path = frame
                .notification::<ShareChanged>()
                .map(|event| event.path());
        }
        NotificationOpcode::ShareEnded => {
            let _notification = frame.notification::<ShareEnded>();
        }
        NotificationOpcode::Recall => {
            let _notification = frame.notification::<Recall>();
        }
        NotificationOpcode::NameRemoved => {
            let _name = frame
                .notification::<NameRemoved>()
                .map(|notice| notice.name());
        }
        NotificationOpcode::WindowRecall => {
            let _notification = frame.notification::<WindowRecall>();
        }
    }
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut rng = Rng(0x5EED_1234_ABCD_0001);
    for _ in 0..20_000 {
        let len = rng.below(160);
        let buf: Vec<u8> = (0..len).map(|_| rng.next_u8()).collect();
        exercise(&buf);
    }
}

#[test]
fn plausible_headers_never_panic() {
    let mut rng = Rng(0x5EED_1234_ABCD_0002);
    for _ in 0..20_000 {
        let body_len = rng.below(256);
        let opcode = match rng.below(4) {
            0 => u16::try_from(rng.below(32)).unwrap(),
            1 => 0x8000 + u16::try_from(rng.below(12)).unwrap(),
            2 => 0x8000 | (rng.next_u16() & 0x7FFF),
            _ => rng.next_u16(),
        };
        let flags = rng.next_u16() & 0b11;
        let request_id = if rng.below(4) == 0 { 0 } else { rng.next_u64() };

        let mut buf = FrameHeader::new(opcode, flags, request_id)
            .as_bytes()
            .to_vec();
        buf.extend((0..body_len).map(|_| rng.next_u8()));
        exercise(&buf);
    }
}

#[test]
fn mutations_and_truncations_of_valid_frames_never_panic() {
    let name = b"a-name";
    let body = LookupRequest {
        name_len: wire_len(name.len()).unwrap(),
    };
    let mut scratch = [0u8; 128];
    let mut writer = FrameWriter::request(
        &mut scratch,
        &LIMITS,
        3,
        &RequestHead::new(1, 7, 7, 7),
        &body,
    )
    .unwrap();
    writer.payload(name).unwrap();
    let valid = writer.finish().unwrap().to_vec();

    for cut in 0..=valid.len() {
        exercise(&valid[..cut]);
    }

    let mut rng = Rng(0x5EED_1234_ABCD_0003);
    for _ in 0..20_000 {
        let mut mutated = valid.clone();
        for _ in 0..=rng.below(3) {
            let at = rng.below(mutated.len());
            mutated[at] = rng.next_u8();
        }
        exercise(&mutated);
    }
}

#[test]
fn a_response_flagged_frame_at_the_server_is_detectable() {
    // The server-side rule "a RESPONSE-flagged frame arriving at the server is
    // a framing error" needs no body parsing: the class is in the header.
    let bytes = {
        let mut out = FrameHeader::new(Opcode::Lookup.as_u16(), FLAG_RESPONSE, 1)
            .as_bytes()
            .to_vec();
        out.extend_from_slice(&(-2i32).to_le_bytes());
        out
    };
    let frame = Frame::parse(&bytes, &LIMITS).unwrap();
    assert!(matches!(
        frame.request::<LookupRequest>(),
        Err(FramingError::UnexpectedFrameKind { .. })
    ));
}
