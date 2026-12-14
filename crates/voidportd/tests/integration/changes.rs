// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;

use rustix::fs::OFlags;
use support::Dial as _;
use support::fixture::Fixture;
use support::wire::ROOT;
use voidport_control::{
    Client, ClientError, ErrorCode, Listener, NamespaceName, NamespaceSpec, Notice, Reply, Request,
    Response,
};

fn scratch_namespace() -> Request {
    Request::NamespaceCreate {
        namespace: NamespaceSpec::new(NamespaceName::new("scratch").expect("valid name")),
    }
}

#[test]
fn control_view_mutations_and_session_events_signal_changes() {
    let fixture = Fixture::start("changes-sources");
    let subscribe = || {
        Client::connect(fixture.server.socket())
            .expect("connects")
            .subscribe()
            .expect("confirms subscription")
    };

    let mut changes = subscribe();
    let mut client = fixture.server.mount("plain", "/tree");
    changes.changed().expect("session connect");

    let mut changes = subscribe();
    let file = client.lookup(ROOT, "data.bin").expect("lookup succeeds");
    changes.changed().expect("new node");

    let attr = client.getattr(file.node_id).expect("getattr succeeds");
    assert_eq!(attr.ino, file.attr.ino);

    let mut changes = subscribe();
    let handle = client.open(file.node_id, OFlags::RDONLY).expect("open");
    changes.changed().expect("open handle");

    let mut changes = subscribe();
    client.release(handle).expect("release");
    changes.changed().expect("closed handle");

    let mut changes = subscribe();
    client.subscribe().expect("subscribe");
    changes.changed().expect("session subscribed");

    let mut changes = subscribe();
    fixture.server.connect().apply(&scratch_namespace());
    changes.changed().expect("namespace created");

    let mut changes = subscribe();
    let path = fixture.join("added.sock");
    let added = fixture.server.connect().expect_ok(&Request::ListenerAdd {
        listener: Listener::Unix { path: path.clone() },
    });
    assert!(
        matches!(
            added,
            Reply::Listener { listener } if listener.endpoint == path.display().to_string()
        ),
        "unexpected listener-add reply"
    );
    changes.changed().expect("listener added");
    assert!(
        fixture
            .server
            .service()
            .listeners()
            .iter()
            .any(|listener| listener.endpoint == path.display().to_string())
    );

    let mut changes = subscribe();
    client.disconnect(&fixture.server);
    changes.changed().expect("session disconnected");
}

#[test]
fn change_subscription_streams_notices_and_closes_on_server_stop() {
    let mut fixture = Fixture::start("changes-stream");
    let mut subscription = Client::connect(fixture.server.socket())
        .expect("connects")
        .subscribe()
        .expect("confirms subscription");

    fixture.server.connect().apply(&scratch_namespace());
    subscription.changed().expect("change notice");

    fixture.server.stop();
    let ended = subscription.changed().expect_err("server stopped");
    assert!(matches!(ended, ClientError::Closed), "{ended}");
}

#[test]
fn request_on_subscribed_connection_returns_error_and_closes() {
    let fixture = Fixture::start("changes-request");
    let mut stream = UnixStream::connect(fixture.server.socket()).expect("connects");
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut read = || {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line).expect("read line");
        assert_eq!(bytes, line.len());
        line
    };

    stream
        .write_all(b"{\"op\":\"subscribe\"}\n")
        .expect("send subscribe");
    let confirmation: Response<Notice> = serde_json::from_str(&read()).expect("notice envelope");
    assert_eq!(confirmation, Response::ok(Notice::Subscribed {}));

    stream
        .write_all(b"{\"op\":\"server-info\"}\n")
        .expect("send request");
    let refusal: Response<Notice> = serde_json::from_str(&read()).expect("error envelope");
    let Response::Error { error } = refusal else {
        panic!("expected error refusal, got {refusal:?}");
    };
    assert_eq!(error.code, ErrorCode::InvalidRequest);
    assert_eq!(read(), "");
}
