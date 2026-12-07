mod event_line;
mod silent_peer;

use voidport_test_client as support;

use std::convert::Infallible;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::{Child, ExitStatus};
use std::sync::Arc;
use std::sync::mpsc;
use std::thread::JoinHandle;

use event_line::{EndReason, EventKind, EventLine, EventMode, EventShare};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::retry_on_intr;
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use support::daemon::{Restartable, reconnected_after};
use support::{Lines, temp_dir_for_mounts};
use tokio::sync::oneshot;
use voidport_control::{NamespaceName, Reply, Request, Rule, ShareMode};
use voidport_linux_limits::LIMITS;
use voidport_proto::PROTOCOL_VERSION;
use voidport_proto::frame::{FRAME_HEADER_LEN, Frame, FrameHeader, FrameWriter, Parsed};
use voidport_proto::length::wire_len;
use voidport_proto::message::RESPONSE_HEAD_LEN;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::connection::RetireResponse;
use voidport_proto::ops::handshake::HelloReply;
use voidport_proto::ops::node::StatfsResponse;
use voidport_proto::ops::share::{
    SHARE_KIND_DIRECTORY, SHARE_MODE_RO, ShareAdded, ShareEntryHeader, ShareSnapshotBegin,
    ShareSnapshotEnd, ShareSnapshotPart,
};
use voidport_proto::ops::subscribe::{SubscribeResponse, UnsubscribeResponse};
use voidport_proto::piece::{self, Closing};
use voidport_spawn::Program;
use voidport_test_support::readable;
use zerocopy::byteorder::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes as _, IntoBytes as _};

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

/// The lines are read until the command ends its output, so a test that waits
/// for an event the command never emits fails once the command has exited.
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

    /// The next event while `server` serves. A command whose server has exited
    /// only tries to reconnect and emits nothing the test waits for, so the
    /// wait fails then.
    fn next(&mut self, server: &Restartable) -> EventLine {
        let line = self.lines.next_unless(|| server.has_exited());
        self.parse(line)
    }

    /// The next event while the server is away on purpose, which the command
    /// itself reports.
    fn next_while_the_server_is_away(&mut self) -> EventLine {
        let line = self.lines.next();
        self.parse(line)
    }

    fn parse(&mut self, line: Option<String>) -> EventLine {
        let Some(line) = line else {
            panic!(
                "the command ended its output before the event: {:?}",
                self.child.wait()
            );
        };
        // Every line is parsed, which also checks the other stream: a diagnostic
        // on stdout instead of stderr fails here instead of quietly breaking the
        // pipeline of a consumer.
        serde_json::from_str(&line)
            .unwrap_or_else(|error| panic!("every line is one event object: {error} in {line:?}"))
    }

    fn next_snapshot(&mut self, server: &Restartable) -> Vec<EventShare> {
        loop {
            if let EventLine::Snapshot { v, entries } = self.next(server) {
                assert_eq!(v, 1);
                return entries;
            }
        }
    }

    fn next_added(&mut self, server: &Restartable) -> (String, EventMode, EventKind) {
        loop {
            if let EventLine::Added {
                v,
                path,
                mode,
                kind,
            } = self.next(server)
            {
                assert_eq!(v, 1);
                return (path, mode, kind);
            }
        }
    }

    fn next_removed(&mut self, server: &Restartable) -> String {
        loop {
            if let EventLine::Removed { v, path } = self.next(server) {
                assert_eq!(v, 1);
                return path;
            }
        }
    }

    fn next_resumed(&mut self, server: &Restartable) {
        loop {
            if let EventLine::Resumed { v } = self.next(server) {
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

    let snapshot = stream.next_snapshot(&server);
    assert_eq!(paths(&snapshot), vec!["/tree".to_owned()]);
    let entry = &snapshot[0];
    assert_eq!(entry.path, "/tree");
    assert_eq!(entry.mode, EventMode::Rw);
    assert_eq!(entry.kind, EventKind::Directory);

    server.connect().apply(&Request::RuleAdd {
        namespace: namespace("work"),
        rule: Rule::new("/tree/docs", ShareMode::Ro),
    });
    let (path, mode, kind) = stream.next_added(&server);
    assert_eq!(path, "/tree/docs");
    assert_eq!(mode, EventMode::Ro);
    assert_eq!(kind, EventKind::Unknown);

    server.connect().apply(&Request::RuleRemove {
        namespace: namespace("work"),
        path: "/tree/docs".to_owned(),
        r#match: None,
        names_file: None,
    });
    assert_eq!(stream.next_removed(&server), "/tree/docs");

    server.connect().apply(&Request::NamespaceDelete {
        name: namespace("work"),
    });
    assert_eq!(
        stream.next(&server),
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
    assert_eq!(paths(&stream.next_snapshot(&server)), vec!["/tree"]);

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

    assert_eq!(
        stream.next_while_the_server_is_away(),
        EventLine::Stalled { v: 1 }
    );
    assert_eq!(
        stream.next_while_the_server_is_away(),
        EventLine::Disconnected { v: 1 }
    );

    server.start_again();

    stream.next_resumed(&server);

    let snapshot = stream.next_snapshot(&server);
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
    let (path, _, _) = stream.next_added(&server);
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

    reconnected_after(&client, || server.restart());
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
///
/// The server answers a statfs, the fence, with a share added under `/fence`
/// on the subscribed connection, so every event the reconnect produced comes
/// before that one.
#[test]
fn a_subscribe_replayed_across_a_reconnect_subscribes_once() {
    use voidport::client::{Origin, ROOT_NODE_ID};
    use voidport::subscribe::{ShareEntry, ShareEvent};
    use voidport::url::Endpoint;

    let ReplayingServer {
        address,
        observed,
        mut ended,
        thread: replaying,
    } = replaying_server();
    let endpoint = Endpoint::Tcp {
        host: address.ip().to_string(),
        port: address.port(),
    };
    let runtime = support::daemon::runtime();

    runtime.block_on(async move {
        let (client, mut shares) =
            await_while_serving(&mut ended, mount_and_subscribe(&endpoint)).await;
        let opened = await_while_serving(&mut ended, shares.next()).await;
        assert!(
            matches!(opened, Some(ShareEvent::Snapshot { entries }) if entries.is_empty()),
            "the stream opens with the snapshot the surviving connection sent"
        );
        let (fenced, next) = await_while_serving(&mut ended, async {
            tokio::join!(
                client.statfs(Origin::default(), ROOT_NODE_ID),
                shares.next()
            )
        })
        .await;
        fenced.map(drop).expect("the server answers the fence");
        assert!(
            matches!(&next, Some(ShareEvent::Added(ShareEntry { path, .. })) if path == FENCE),
            "one subscribe, one snapshot, and the fence next, not {next:?}"
        );
        assert_eq!(
            shares.close().await,
            Ok(()),
            "the server confirms the unsubscribe"
        );
    });

    assert_eq!(
        observed.recv().expect("the server reports"),
        1,
        "the replacement connection was asked to subscribe exactly once"
    );
    replaying.join().expect("the replaying server returns");
}

/// The path of the share the server adds once it has answered the fence.
const FENCE: &[u8] = b"/fence";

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

    let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
    let address = listener.local_addr().expect("a bound address");
    let serving = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("the client connects");
        handshake(&mut stream, 1);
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

fn handshake(stream: &mut TcpStream, connection_id: u64) {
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
            connection_id: U64::new(connection_id),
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

fn added(path: &[u8]) -> Vec<u8> {
    let body = ShareAdded {
        mode: U16::new(SHARE_MODE_RO),
        kind: U16::new(SHARE_KIND_DIRECTORY),
        path_len: wire_len(path.len()).expect("a path the wire carries"),
    };
    let mut buffer = vec![0u8; FRAME_HEADER_LEN + size_of::<ShareAdded>() + path.len()];
    let mut writer = FrameWriter::notification(&mut buffer, &LIMITS, &body).expect("encodable");
    writer.payload(path).expect("fits");
    writer.finish().expect("whole").to_vec()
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
    let mut buffer = vec![0u8; FRAME_HEADER_LEN + RESPONSE_HEAD_LEN + size_of::<R>()];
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
        handshake(&mut stream, 1);
        answer_next_subscribe(&mut stream, &frames);
        while read_frame(&mut stream).is_some() {}
    });
    (address, serving)
}

struct ReplayingServer {
    address: SocketAddr,
    /// How many subscribes the replacement connection was asked for, sent
    /// once the server has served its last request.
    observed: mpsc::Receiver<usize>,
    /// Closed once the thread of the server has ended, however it ended.
    ended: oneshot::Receiver<Infallible>,
    thread: JoinHandle<()>,
}

/// `work` waits for answers that only the thread of the replaying server
/// gives, so it fails once that thread has ended instead of waiting for good
/// while the client dials a server that is gone.
async fn await_while_serving<T>(
    ended: &mut oneshot::Receiver<Infallible>,
    work: impl Future<Output = T>,
) -> T {
    tokio::select! {
        done = work => done,
        Err(error) = ended => panic!("the replaying server ended before it answered: {error}"),
    }
}

fn replaying_server() -> ReplayingServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
    let address = listener.local_addr().expect("a bound address");
    let (report, observed) = mpsc::channel();
    let (serving, ended) = oneshot::channel::<Infallible>();

    let thread = std::thread::spawn(move || {
        // The first connection takes the `Subscribe` and dies holding it: the
        // written-but-unanswered state.
        let (mut first, _) = listener.accept().expect("the client connects");
        handshake(&mut first, 1);
        let taken = read_frame(&mut first).expect("a subscribe");
        let (header, _) = FrameHeader::ref_from_prefix(&taken).expect("a header");
        assert_eq!(header.opcode.get(), Opcode::Subscribe.as_u16());
        drop(first);

        let reconnected = Reconnected {
            listener,
            connections: Vec::new(),
            subscribed: None,
            subscribes: 0,
        };
        report
            .send(reconnected.serve())
            .expect("the test waits for the report");
        drop(serving);
    });

    ReplayingServer {
        address,
        observed,
        ended,
        thread,
    }
}

/// The session the client reconnects to, served on every connection the client
/// dials: the one the `Subscribe` is replayed on, and those of its pool, which
/// carry the retire of the dead connection and the fence.
struct Reconnected {
    listener: TcpListener,
    /// `None` once the client has closed it. The first connection was id 1,
    /// so the one at index `i` is id `i + 2`.
    connections: Vec<Option<TcpStream>>,
    subscribed: Option<usize>,
    subscribes: usize,
}

enum Ready {
    Dialled,
    Request(usize),
}

#[derive(PartialEq, Eq)]
enum Served {
    Continues,
    Ended,
}

impl Reconnected {
    /// Serves until the subscribed connection is unsubscribed or closed, and
    /// returns how many subscribes arrived.
    fn serve(mut self) -> usize {
        loop {
            let served = match self.next_ready() {
                Ready::Dialled => {
                    self.accept();
                    Served::Continues
                }
                Ready::Request(index) => self.answer(index),
            };
            if served == Served::Ended {
                return self.subscribes;
            }
        }
    }

    fn next_ready(&self) -> Ready {
        let (indexes, open): (Vec<usize>, Vec<&TcpStream>) = self
            .connections
            .iter()
            .enumerate()
            .filter_map(|(index, connection)| Some((index, connection.as_ref()?)))
            .unzip();
        let mut descriptors = vec![PollFd::new(&self.listener, PollFlags::IN)];
        descriptors.extend(
            open.iter()
                .map(|connection| PollFd::new(*connection, PollFlags::IN)),
        );
        retry_on_intr(|| poll(&mut descriptors, None))
            .map(drop)
            .expect("the connections are polled");
        let ready = descriptors
            .iter()
            .position(|descriptor| !descriptor.revents().is_empty())
            .expect("a poll without a timeout returns once a descriptor is ready");
        match ready.checked_sub(1) {
            None => Ready::Dialled,
            Some(connection) => Ready::Request(indexes[connection]),
        }
    }

    fn accept(&mut self) {
        let mut dialled = self.listener.accept().expect("the client dials").0;
        let connection_id = u64::try_from(self.connections.len() + 2).expect("a connection id");
        handshake(&mut dialled, connection_id);
        self.connections.push(Some(dialled));
    }

    fn answer(&mut self, index: usize) -> Served {
        let connection = self.connections[index]
            .as_mut()
            .expect("an open connection");
        let Some(request) = read_frame(connection) else {
            self.connections[index] = None;
            return if self.subscribed == Some(index) {
                Served::Ended
            } else {
                Served::Continues
            };
        };
        let frame = Frame::parse(&request, &LIMITS).expect("a well-framed request");
        let request_id = frame.request_id();
        match frame.opcode().expect("a known opcode") {
            Opcode::Subscribe => {
                self.subscribes += 1;
                self.subscribed = Some(index);
                answer_subscribe(connection, request_id, &snapshot(0, &[]));
            }
            Opcode::Unsubscribe => {
                let unsubscribed = UnsubscribeResponse {
                    reserved: U32::ZERO,
                };
                confirm(connection, request_id, &unsubscribed);
                return Served::Ended;
            }
            Opcode::Retire => confirm(connection, request_id, &RetireResponse::default()),
            Opcode::Statfs => {
                confirm(connection, request_id, &StatfsResponse::default());
                self.subscribed
                    .and_then(|subscribed| self.connections[subscribed].as_mut())
                    .expect("the fence follows the subscribe")
                    .write_all(&added(FENCE))
                    .expect("the client is listening");
            }
            unexpected => panic!("the client sent a {unexpected} request"),
        }
        Served::Continues
    }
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

    let mut manager = MountManager::adopt(
        Program::new("bash")
            .arg(&script)
            .arg(server.url("work", ""))
            .arg(&root)
            .env("PATH", path)
            .spawn()
            .expect("the example script runs"),
        &root,
    );

    let mounted = |name: &str| root.join(name).join("data.bin").exists();
    let note = root.join("docs").join("note.txt");
    manager.until(&server, "the snapshot is mounted", || mounted("tree"));

    server.connect().apply(&Request::RuleAdd {
        namespace: namespace("work"),
        rule: Rule::new("/docs", ShareMode::Rw).with_target(docs.display().to_string()),
    });
    manager.until(&server, "an added share is mounted", || note.exists());

    // The control plane has no modify operation, so a re-mode is a remove
    // followed by an add, and the manager unmounts and remounts accordingly.
    server.connect().apply(&Request::RuleRemove {
        namespace: namespace("work"),
        path: "/docs".to_owned(),
        r#match: None,
        names_file: None,
    });
    manager.until(&server, "a removed share is unmounted", || !note.exists());
    server.connect().apply(&Request::RuleAdd {
        namespace: namespace("work"),
        rule: Rule::new("/docs", ShareMode::Ro).with_target(docs.display().to_string()),
    });
    let remounted_read_only = || note.exists() && std::fs::write(&note, b"nope").is_err();
    manager.until(
        &server,
        "the share is remounted read-only",
        remounted_read_only,
    );

    // The manager exits when the stream ends.
    server.connect().apply(&Request::NamespaceDelete {
        name: namespace("work"),
    });
    let exited = manager.wait();
    assert!(
        !mounted("tree"),
        "the manager unmounts everything on the way out, and it exited with {exited}"
    );
}

/// The example mount manager, killed on drop together with the mounts it made
/// under its mount root, so a failing test leaves neither behind.
struct MountManager<'root> {
    process: Option<Child>,
    exited: OwnedFd,
    root: &'root Path,
}

impl<'root> MountManager<'root> {
    fn adopt(process: Child, root: &'root Path) -> Self {
        let exited = pidfd_open(Pid::from_child(&process), PidfdFlags::empty())
            .expect("a pidfd of the mount manager");
        Self {
            process: Some(process),
            exited,
            root,
        }
    }

    /// Fails once the server or the manager has exited, because nothing is
    /// left then that could bring `awaited` about.
    fn until(&self, server: &Restartable, awaited: &str, mut condition: impl FnMut() -> bool) {
        server.until(|| {
            assert!(
                !readable(&self.exited),
                "the mount manager exited before {awaited}"
            );
            condition()
        });
    }

    fn wait(&mut self) -> ExitStatus {
        self.process
            .take()
            .expect("the mount manager runs")
            .wait()
            .expect("the mount manager exits")
    }
}

impl Drop for MountManager<'_> {
    fn drop(&mut self) {
        if let Some(mut process) = self.process.take() {
            support::kill_and_reap(&mut process);
        }
        for point in std::fs::read_dir(self.root).into_iter().flatten().flatten() {
            if let Err(error) = voidport::mount::unmount(&point.path()) {
                eprintln!("{} is not unmounted: {error}", point.path().display());
            }
        }
    }
}
