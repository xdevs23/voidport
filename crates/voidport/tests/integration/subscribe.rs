mod event_line;
mod silent_peer;

use voidport_test_client as support;

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::Child;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use event_line::{EndReason, EventKind, EventLine, EventMode, EventShare};
use support::daemon::Restartable;
use support::{Lines, temp_dir_for_mounts};
use voidport_control::{NamespaceName, Reply, Request, Rule, ShareMode};
use voidport_proto::PROTOCOL_VERSION;
use voidport_proto::frame::{FRAME_HEADER_LEN, Frame, FrameHeader, FrameWriter, Parsed};
use voidport_proto::length::wire_len;
use voidport_proto::limits::LIMITS;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::handshake::HelloReply;
use voidport_proto::ops::share::{
    SHARE_KIND_DIRECTORY, SHARE_MODE_RO, ShareEntryHeader, ShareSnapshotBegin, ShareSnapshotEnd,
    ShareSnapshotPart,
};
use voidport_proto::ops::subscribe::SubscribeResponse;
use voidport_proto::piece::{self, Closing};
use voidport_spawn::Program;
use zerocopy::byteorder::little_endian::{U32, U64};
use zerocopy::{FromBytes as _, IntoBytes as _};

const PATIENCE: Duration = Duration::from_secs(30);

fn state_file(tree: &Path, socket: &Path) -> String {
    format!(
        r#"
[server]

[[server.listeners]]
transport = "unix"
path = "{socket}"

[[namespaces]]
name = "work"

[[namespaces.rules]]
path = "/tree"
mode = "rw"
target = "{tree}"
"#,
        socket = socket.display(),
        tree = tree.display(),
    )
}

/// The lines are read with a deadline, so a test that waits for an event the
/// command never emits fails instead of hanging.
struct Stream {
    child: Child,
    lines: Lines,
}

impl Stream {
    fn open(url: &str) -> Self {
        let mut child = Program::new(env!("CARGO_BIN_EXE_voidport"))
            .args(["subscribe", url])
            .stdout(voidport_spawn::Stream::Piped)
            .spawn()
            .expect("the voidport binary runs");
        let lines = Lines::read(child.stdout.take().expect("stdout is piped"));
        Self { child, lines }
    }

    fn next(&mut self) -> EventLine {
        let line = match self.lines.next_within(PATIENCE) {
            Ok(line) => line,
            Err(error) => panic!(
                "no event in time ({error:?}); child alive={:?}",
                self.child.try_wait()
            ),
        };
        // Every line is parsed, which also checks the other stream: a diagnostic
        // on stdout instead of stderr fails here instead of quietly breaking the
        // pipeline of a consumer.
        serde_json::from_str(&line)
            .unwrap_or_else(|error| panic!("every line is one event object: {error} in {line:?}"))
    }

    fn next_snapshot(&mut self) -> Vec<EventShare> {
        loop {
            if let EventLine::Snapshot { v, entries } = self.next() {
                assert_eq!(v, 1);
                return entries;
            }
        }
    }

    fn next_added(&mut self) -> (String, EventMode, EventKind) {
        loop {
            if let EventLine::Added {
                v,
                path,
                mode,
                kind,
            } = self.next()
            {
                assert_eq!(v, 1);
                return (path, mode, kind);
            }
        }
    }

    fn next_removed(&mut self) -> String {
        loop {
            if let EventLine::Removed { v, path } = self.next() {
                assert_eq!(v, 1);
                return path;
            }
        }
    }

    fn next_resumed(&mut self) {
        loop {
            if let EventLine::Resumed { v } = self.next() {
                assert_eq!(v, 1);
                return;
            }
        }
    }

    fn wait(mut self) -> std::process::ExitStatus {
        self.child.wait().expect("the command is waitable")
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let ended = self.child.kill().and_then(|()| self.child.wait());
        if let Err(error) = ended {
            eprintln!("the subscription is not ended: {error}");
        }
    }
}

fn paths(snapshot: &[EventShare]) -> Vec<String> {
    snapshot.iter().map(|entry| entry.path.clone()).collect()
}

fn namespace(name: &str) -> NamespaceName {
    NamespaceName::new(name).expect("a valid namespace name")
}

async fn mount_and_subscribe(
    endpoint: &voidport::url::Endpoint,
) -> (
    Arc<voidport::client::Client>,
    voidport::subscribe::Subscription,
) {
    let client =
        voidport::client::Client::mount(endpoint, "work", b"", voidport::client::Memory::host())
            .await
            .expect("the handshake succeeds");
    let shares = voidport::subscribe::Subscription::open(Arc::clone(&client))
        .await
        .expect("the subscription opens");
    (client, shares)
}

#[test]
fn the_command_emits_the_documented_json_lines() {
    let directory = temp_dir_for_mounts("cli-subscribe-schema");
    let tree = directory.directory("tree");
    let socket = directory.join("data.sock");
    let server = Restartable::start(&directory, &state_file(&tree, &socket));

    let mut stream = Stream::open(&server.url("work", ""));

    let snapshot = stream.next_snapshot();
    assert_eq!(paths(&snapshot), vec!["/tree".to_owned()]);
    let entry = &snapshot[0];
    assert_eq!(entry.path, "/tree");
    assert_eq!(entry.mode, EventMode::Rw);
    assert_eq!(entry.kind, EventKind::Directory);

    server.connect().apply(&Request::RuleAdd {
        namespace: namespace("work"),
        rule: Rule::new("/tree/docs", ShareMode::Ro),
    });
    let (path, mode, kind) = stream.next_added();
    assert_eq!(path, "/tree/docs");
    assert_eq!(mode, EventMode::Ro);
    assert_eq!(kind, EventKind::Unknown);

    server.connect().apply(&Request::RuleRemove {
        namespace: namespace("work"),
        path: "/tree/docs".to_owned(),
        r#match: None,
        names_file: None,
    });
    assert_eq!(stream.next_removed(), "/tree/docs");

    server.connect().apply(&Request::NamespaceDelete {
        name: namespace("work"),
    });
    assert_eq!(
        stream.next(),
        EventLine::Ended {
            v: 1,
            reason: EndReason::NamespaceRemoved,
        }
    );
    assert!(
        stream.wait().success(),
        "the command exits cleanly once the stream has ended"
    );
}

/// The configuration is changed across the gap, so a consumer that merely
/// replayed its deltas would end up with the wrong set: only the snapshot of
/// the resubscription gets it right.
#[test]
fn a_restart_brackets_the_outage_and_resumes_with_the_correct_set() {
    let directory = temp_dir_for_mounts("cli-subscribe-restart");
    let tree = directory.directory("tree");
    let other = directory.directory("other");
    let socket = directory.join("data.sock");
    let mut server = Restartable::start(&directory, &state_file(&tree, &socket));

    let mut stream = Stream::open(&server.url("work", ""));
    assert_eq!(paths(&stream.next_snapshot()), vec!["/tree"]);

    // The configuration the server comes back with is a different one: a second
    // graft, and the first one downgraded to read-only.
    server.kill();
    server.rewrite_state(&format!(
        r#"
[server]

[[server.listeners]]
transport = "unix"
path = "{socket}"

[[namespaces]]
name = "work"

[[namespaces.rules]]
path = "/tree"
mode = "ro"
target = "{tree}"

[[namespaces.rules]]
path = "/other"
mode = "rw"
target = "{other}"
"#,
        socket = socket.display(),
        tree = tree.display(),
        other = other.display(),
    ));

    assert_eq!(stream.next(), EventLine::Stalled { v: 1 });
    assert_eq!(stream.next(), EventLine::Disconnected { v: 1 });

    server.start_again();

    stream.next_resumed();

    let snapshot = stream.next_snapshot();
    assert_eq!(
        paths(&snapshot),
        vec!["/other".to_owned(), "/tree".to_owned()]
    );
    let modes: Vec<EventMode> = snapshot.iter().map(|entry| entry.mode).collect();
    assert_eq!(
        modes,
        vec![EventMode::Rw, EventMode::Ro],
        "the re-moded graft comes back with the mode the new configuration gives it"
    );

    // A further edit reaches the stream as an ordinary delta, which proves the
    // resubscription was re-established and not merely reported.
    server.connect().apply(&Request::RuleAdd {
        namespace: namespace("work"),
        rule: Rule::new("/other/inner", ShareMode::Rw),
    });
    let (path, _, _) = stream.next_added();
    assert_eq!(path, "/other/inner");
}

/// `Unsubscribe` against the fresh session a reconnect built has nothing to
/// unsubscribe and answers plain success; `Subscribe` against an
/// already-subscribed session answers a fresh snapshot.
#[test]
fn subscribe_and_unsubscribe_replay_idempotently() {
    use voidport::client::{Caller, Client, Memory};
    use voidport::url::MountUrl;

    let directory = temp_dir_for_mounts("cli-subscribe-replay");
    let tree = directory.directory("tree");
    let socket = directory.join("data.sock");
    let mut server = Restartable::start(&directory, &state_file(&tree, &socket));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let url = MountUrl::parse(&server.url("work", "")).expect("a valid url");
    let client = runtime
        .block_on(Client::mount(
            &url.endpoint,
            url.namespace.as_str(),
            &url.subpath,
            Memory::host(),
        ))
        .expect("the mount is established");

    runtime.block_on(async {
        client
            .unsubscribe(Caller::default())
            .await
            .expect("a no-op");
        client
            .subscribe(Caller::default())
            .await
            .expect("subscribed");
        client.subscribe(Caller::default()).await.expect("resynced");
        client
            .unsubscribe(Caller::default())
            .await
            .expect("stopped");
        client
            .unsubscribe(Caller::default())
            .await
            .expect("a no-op");
    });

    server.restart();
    assert!(support::eventually(PATIENCE, || client.state()
        == voidport::client::MountState::Connected));
    runtime.block_on(async {
        client
            .unsubscribe(Caller::default())
            .await
            .expect("a replayed unsubscribe is a no-op on a fresh session");
        client
            .subscribe(Caller::default())
            .await
            .expect("a replayed subscribe is the resync");
    });

    let Reply::SessionList { sessions } = server.connect().expect_ok(&Request::SessionList {})
    else {
        panic!("a session list answers a session list");
    };
    assert!(
        sessions.iter().any(|session| session.subscribed),
        "the operator sees the replayed subscription"
    );
}

/// A mount carries a single notification stream, and no frame says which of two
/// consumers it is for, so a second `Subscription::open` on the same client is
/// refused with `EBUSY` instead of replacing the sink the first one is reading.
#[test]
fn one_subscription_per_mount_and_the_second_is_refused() {
    use std::sync::Arc;

    use rustix::io::Errno;
    use voidport::client::{Client, Memory};
    use voidport::subscribe::{ShareEvent, Subscription};
    use voidport::url::MountUrl;

    let directory = temp_dir_for_mounts("cli-subscribe-single");
    let tree = directory.directory("tree");
    let socket = directory.join("data.sock");
    let server = Restartable::start(&directory, &state_file(&tree, &socket));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let url = MountUrl::parse(&server.url("work", "")).expect("a valid url");
    let client = runtime
        .block_on(Client::mount(
            &url.endpoint,
            url.namespace.as_str(),
            &url.subpath,
            Memory::host(),
        ))
        .expect("the mount is established");

    let mut first = runtime
        .block_on(Subscription::open(Arc::clone(&client)))
        .expect("the first subscription opens");
    assert!(matches!(
        runtime.block_on(first.next()),
        Some(ShareEvent::Snapshot { .. })
    ));

    assert_eq!(
        runtime
            .block_on(Subscription::open(Arc::clone(&client)))
            .err(),
        Some(Errno::BUSY),
        "a second subscription on one mount is refused, not silently served"
    );

    server.connect().apply(&Request::RuleAdd {
        namespace: namespace("work"),
        rule: Rule::new("/tree/inner", ShareMode::Ro),
    });
    assert!(matches!(
        runtime.block_on(first.next()),
        Some(ShareEvent::Added(_))
    ));

    runtime.block_on(first.close()).expect("closed");
    let mut second = runtime
        .block_on(Subscription::open(Arc::clone(&client)))
        .expect("a closed subscription frees the mount");
    assert!(matches!(
        runtime.block_on(second.next()),
        Some(ShareEvent::Snapshot { .. })
    ));

    drop(second);
    let third = runtime
        .block_on(Subscription::open(Arc::clone(&client)))
        .expect("a dropped subscription frees the mount");
    drop(third);
}

/// A `Subscribe` that was written and never answered is replayed onto the
/// connection that replaces the dead one, and the session behind that
/// connection is then subscribed. A bracket keyed on the connection the request
/// was first written to would re-subscribe on top of it and charge the consumer
/// a second snapshot, or a `lapsed` line for a lapse that never happened. The
/// stream records the connection that answered instead.
#[test]
fn a_subscribe_replayed_across_a_reconnect_subscribes_once() {
    use voidport::subscribe::ShareEvent;
    use voidport::url::Endpoint;

    let (address, observed, replaying) = replaying_server();
    let endpoint = Endpoint::Tcp {
        host: address.ip().to_string(),
        port: address.port(),
    };
    let runtime = support::daemon::runtime();

    runtime.block_on(async move {
        let (_client, mut shares) = mount_and_subscribe(&endpoint).await;
        assert!(
            matches!(shares.next().await, Some(ShareEvent::Snapshot { entries }) if entries.is_empty()),
            "the stream opens with the snapshot the surviving connection sent"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(500), shares.next())
                .await
                .is_err(),
            "one subscribe, one snapshot"
        );
    });

    assert_eq!(
        observed.recv_timeout(PATIENCE).expect("the server reports"),
        1,
        "the replacement connection was asked to subscribe exactly once"
    );
    replaying.join().expect("the replaying server returns");
}

fn answer_next_subscribe(stream: &mut TcpStream, frames: &[Vec<u8>]) {
    let request_id = read_subscribe(stream);
    answer_subscribe(stream, request_id, frames);
}

fn read_subscribe(stream: &mut TcpStream) -> u64 {
    let subscribe = read_frame(stream).expect("a subscribe");
    let (header, _) = FrameHeader::ref_from_prefix(&subscribe).expect("a header");
    assert_eq!(header.opcode.get(), Opcode::Subscribe.as_u16());
    header.request_id.get()
}

/// The count in the start of a snapshot comes from the server and nothing
/// checks it, so the client builds the snapshot from the entries that arrive. A
/// list reserved from this count asks for about 128 GiB, and a refused
/// allocation aborts the process.
#[test]
fn a_snapshot_is_built_from_its_entries_not_from_the_count_it_announces() {
    use voidport::subscribe::ShareEvent;
    use voidport::url::Endpoint;

    let (address, serving) = snapshot_server(snapshot(u32::MAX, &[b"/first", b"/second"]));
    let endpoint = Endpoint::Tcp {
        host: address.ip().to_string(),
        port: address.port(),
    };
    let runtime = support::daemon::runtime();

    let paths = runtime.block_on(async move {
        let (_client, mut shares) = mount_and_subscribe(&endpoint).await;
        match shares.next().await {
            Some(ShareEvent::Snapshot { entries }) => entries
                .into_iter()
                .map(|entry| entry.path)
                .collect::<Vec<_>>(),
            other => panic!("the stream opens with the snapshot, not {other:?}"),
        }
    });

    assert_eq!(paths, [b"/first".to_vec(), b"/second".to_vec()]);
    serving.join().expect("the snapshot server returns");
}

#[test]
fn closing_a_client_ends_its_subscription_without_stalling() {
    use voidport::subscribe::{EndReason, ShareEvent};
    use voidport::url::Endpoint;

    let (address, serving) = snapshot_server(snapshot(0, &[]));
    let endpoint = Endpoint::Tcp {
        host: address.ip().to_string(),
        port: address.port(),
    };
    let runtime = support::daemon::runtime();
    let (client, mut shares) = runtime.block_on(async {
        let (client, mut shares) = mount_and_subscribe(&endpoint).await;
        assert!(matches!(
            shares.next().await,
            Some(ShareEvent::Snapshot { .. })
        ));
        (client, shares)
    });

    client.close();
    assert_eq!(
        runtime.block_on(shares.next()),
        Some(ShareEvent::Ended {
            reason: EndReason::MountClosed,
        })
    );
    drop(shares);
    drop(client);
    serving.join().expect("the snapshot server returns");
}

/// The client has room for one notice of a subscription, so the reader of the
/// connection waits with the snapshots behind it while nothing reads the
/// stream. The close lets them go, so the confirm of the unsubscribe behind
/// them arrives.
#[test]
fn closing_a_subscription_with_unread_notifications_ends_it() {
    use voidport::url::Endpoint;
    use voidport_proto::ops::subscribe::UnsubscribeResponse;

    let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
    let address = listener.local_addr().expect("a bound address");
    let serving = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("the client connects");
        handshake(&mut stream);
        let unread: Vec<Vec<u8>> = (0..3).flat_map(|_| snapshot(0, &[])).collect();
        answer_next_subscribe(&mut stream, &unread);
        let unsubscribe = read_frame(&mut stream).expect("an unsubscribe");
        let (header, _) = FrameHeader::ref_from_prefix(&unsubscribe).expect("a header");
        assert_eq!(header.opcode.get(), Opcode::Unsubscribe.as_u16());
        let unsubscribed = UnsubscribeResponse {
            reserved: U32::ZERO,
        };
        confirm(&mut stream, header.request_id.get(), &unsubscribed);
        while read_frame(&mut stream).is_some() {}
    });
    let endpoint = Endpoint::Tcp {
        host: address.ip().to_string(),
        port: address.port(),
    };
    let runtime = support::daemon::runtime();

    runtime.block_on(async move {
        let (client, mut shares) = mount_and_subscribe(&endpoint).await;
        let closed = shares.close().await;
        assert_eq!(closed, Ok(()), "the server confirms the unsubscribe");
        client.close();
    });
    serving.join().expect("the server returns");
}

const QUIET: Duration = Duration::from_secs(2);

fn read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut bytes = vec![0u8; FRAME_HEADER_LEN];
    stream.read_exact(&mut bytes).ok()?;
    loop {
        match Frame::parse_prefix(&bytes, &LIMITS).expect("a well-framed message") {
            Parsed::Frame(_) => return Some(bytes),
            Parsed::Need(needed) => {
                let have = bytes.len();
                bytes.resize(needed, 0);
                stream.read_exact(&mut bytes[have..]).ok()?;
            }
        }
    }
}

fn handshake(stream: &mut TcpStream) {
    let hello = read_frame(stream).expect("a hello");
    let request_id = Frame::parse(&hello, &LIMITS)
        .expect("a well-framed hello")
        .request_id();
    // A session token, so the client can hold the session; this peer
    // serves one connection and never checks a join.
    let token = b"token";
    let mut buffer = [0u8; 64];
    let mut writer = FrameWriter::response(
        &mut buffer,
        &LIMITS,
        request_id,
        &HelloReply {
            root_node_id: U64::new(1),
            protocol_version: U32::new(PROTOCOL_VERSION),
            flags: U32::ZERO,
            connection_id: U64::new(1),
            token_len: wire_len(token.len()).expect("a token the frame carries"),
            reserved: U32::ZERO,
        },
    )
    .expect("encodable");
    writer.payload(token).expect("fits");
    let reply = writer.finish().expect("whole").to_vec();
    stream.write_all(&reply).expect("the client is listening");
}

fn notification<M: voidport_proto::message::NotificationBody>(body: &M) -> Vec<u8> {
    let mut buffer = vec![0u8; FRAME_HEADER_LEN + size_of::<M>()];
    FrameWriter::notification(&mut buffer, &LIMITS, body)
        .and_then(FrameWriter::finish)
        .expect("encodable")
        .to_vec()
}

/// The confirm of a subscribe, followed by `frames`.
fn answer_subscribe(stream: &mut TcpStream, request_id: u64, frames: &[Vec<u8>]) {
    let subscribed = SubscribeResponse {
        reserved: U32::ZERO,
    };
    confirm(stream, request_id, &subscribed);
    for frame in frames {
        stream.write_all(frame).expect("the client is listening");
    }
}

fn confirm<R: voidport_proto::message::ResponseBody>(
    stream: &mut TcpStream,
    request_id: u64,
    body: &R,
) {
    let mut buffer = [0u8; 64];
    let confirm = FrameWriter::response(&mut buffer, &LIMITS, request_id, body)
        .and_then(FrameWriter::finish)
        .expect("encodable")
        .to_vec();
    stream.write_all(&confirm).expect("the client is listening");
}

/// A snapshot as the server sends it: the part with the entries only when there
/// are entries, each in a piece of its own.
fn snapshot(announced: u32, paths: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut frames = vec![notification(&ShareSnapshotBegin {
        entries: U32::new(announced),
        reserved: U32::ZERO,
    })];
    if !paths.is_empty() {
        let mut part = notification(&ShareSnapshotPart);
        for path in paths {
            let header = ShareEntryHeader::new(
                SHARE_MODE_RO,
                SHARE_KIND_DIRECTORY,
                wire_len(path.len()).expect("a path the wire carries"),
            );
            let entry = [header.as_bytes(), path].concat();
            part.extend(piece::length(entry.len()).expect("a piece length"));
            part.extend(entry);
        }
        part.extend(Closing::done(false).encode());
        frames.push(part);
    }
    frames.push(notification(&ShareSnapshotEnd {
        reserved: U32::ZERO,
    }));
    frames
}

/// Answers the one subscribe of one connection with `frames`, then serves
/// nothing until the client goes away.
fn snapshot_server(frames: Vec<Vec<u8>>) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
    let address = listener.local_addr().expect("a bound address");
    let serving = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("the client connects");
        stream
            .set_read_timeout(Some(PATIENCE))
            .expect("a settable timeout");
        handshake(&mut stream);
        answer_next_subscribe(&mut stream, &frames);
        while read_frame(&mut stream).is_some() {}
    });
    (address, serving)
}

fn replaying_server() -> (SocketAddr, mpsc::Receiver<usize>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
    let address = listener.local_addr().expect("a bound address");
    let (report, observed) = mpsc::channel();

    let replaying = std::thread::spawn(move || {
        // The first connection takes the `Subscribe` and dies holding it: the
        // written-but-unanswered state.
        let (mut first, _) = listener.accept().expect("the client connects");
        first
            .set_read_timeout(Some(PATIENCE))
            .expect("a settable timeout");
        handshake(&mut first);
        let taken = read_frame(&mut first).expect("a subscribe");
        let (header, _) = FrameHeader::ref_from_prefix(&taken).expect("a header");
        assert_eq!(header.opcode.get(), Opcode::Subscribe.as_u16());
        drop(first);

        let (mut second, _) = listener.accept().expect("the client reconnects");
        second
            .set_read_timeout(Some(PATIENCE))
            .expect("a settable timeout");
        handshake(&mut second);
        let mut subscribes = 0;
        while let Some(request) = read_frame(&mut second) {
            let (header, _) = FrameHeader::ref_from_prefix(&request).expect("a header");
            assert_eq!(
                header.opcode.get(),
                Opcode::Subscribe.as_u16(),
                "this server is asked nothing else"
            );
            subscribes += 1;
            answer_subscribe(&mut second, header.request_id.get(), &snapshot(0, &[]));
            // From here the client owes this server nothing, so a quiet
            // stretch ends the loop and reports.
            second
                .set_read_timeout(Some(QUIET))
                .expect("a settable timeout");
        }
        report
            .send(subscribes)
            .expect("the test waits for the report");
    });

    (address, observed, replaying)
}

/// The example mount manager makes and removes real mounts from the stream, end
/// to end.
///
/// It is the documented consumer, run as documented: `voidport-mount-manager`,
/// against a real server, with real FUSE mounts appearing and disappearing
/// under a mount root. A mode change and an `ended` teardown
/// are both in the sequence, because both are places a consumer that merely
/// replayed deltas would get the mount set wrong.
#[test]
fn the_example_mount_manager_drives_real_mounts() {
    support::preflight();
    let directory = temp_dir_for_mounts("cli-subscribe-manager");
    let tree = directory.directory("tree");
    let docs = directory.directory("docs");
    std::fs::write(tree.join("data.bin"), b"tree").expect("a writable tree");
    std::fs::write(docs.join("note.txt"), b"docs").expect("a writable tree");
    let socket = directory.join("data.sock");
    let server = Restartable::start(&directory, &state_file(&tree, &socket));
    let root = directory.directory("mounts");

    // The manager needs the binaries it runs on PATH, and the tools the
    // script uses.
    let binaries = Path::new(env!("CARGO_BIN_EXE_voidport"))
        .parent()
        .expect("the binary lives somewhere")
        .to_path_buf();
    let path = format!(
        "{}:{}",
        binaries.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/voidport-mount-manager")
        .canonicalize()
        .expect("the documented example exists");

    let mut manager = Program::new("bash")
        .arg(&script)
        .arg(server.url("work", ""))
        .arg(&root)
        .env("PATH", path)
        .spawn()
        .expect("the example script runs");
    let cleanup = |root: &Path| {
        for point in std::fs::read_dir(root).into_iter().flatten().flatten() {
            if let Err(error) = voidport::mount::unmount(&point.path()) {
                eprintln!("{} is not unmounted: {error}", point.path().display());
            }
        }
    };

    let mounted = |name: &str| root.join(name).join("data.bin").exists();
    let assertion = support::eventually(PATIENCE, || mounted("tree"));
    if !assertion {
        if let Err(error) = manager.kill() {
            eprintln!("the mount manager is not killed: {error}");
        }
        cleanup(&root);
        panic!("the snapshot's share was never mounted");
    }

    server.connect().apply(&Request::RuleAdd {
        namespace: namespace("work"),
        rule: Rule::new("/docs", ShareMode::Rw).with_target(docs.display().to_string()),
    });
    let appeared = support::eventually(PATIENCE, || root.join("docs").join("note.txt").exists());

    // The control plane has no modify operation, so a re-mode is a remove
    // followed by an add, and the manager unmounts and remounts accordingly.
    server.connect().apply(&Request::RuleRemove {
        namespace: namespace("work"),
        path: "/docs".to_owned(),
        r#match: None,
        names_file: None,
    });
    let unmounted = support::eventually(PATIENCE, || !root.join("docs").join("note.txt").exists());
    server.connect().apply(&Request::RuleAdd {
        namespace: namespace("work"),
        rule: Rule::new("/docs", ShareMode::Ro).with_target(docs.display().to_string()),
    });
    let read_only = support::eventually(PATIENCE, || {
        let note = root.join("docs").join("note.txt");
        note.exists() && std::fs::write(&note, b"nope").is_err()
    });

    server.connect().apply(&Request::NamespaceDelete {
        name: namespace("work"),
    });
    let ended = support::eventually(PATIENCE, || manager.try_wait().ok().flatten().is_some());
    let torn_down = support::eventually(PATIENCE, || !mounted("tree"));

    manager.kill().expect("the mount manager is killed");
    manager
        .wait()
        .map(drop)
        .expect("the killed mount manager exits");
    cleanup(&root);

    assert!(appeared, "a share that appeared was never mounted");
    assert!(unmounted, "a share that went away was never unmounted");
    assert!(
        read_only,
        "a re-moded share was never remounted with the mode it now has"
    );
    assert!(ended, "the manager exits when the stream ends");
    assert!(torn_down, "the manager unmounts everything on the way out");
}
