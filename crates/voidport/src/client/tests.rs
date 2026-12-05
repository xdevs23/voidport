use super::*;
use std::path::PathBuf;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use voidport_session::handshake::Refusal;

#[test]
fn refusal_errnos_are_mapped_without_changing_the_shared_disposition() {
    let retryable = [
        (Errno::INTR, Refusal::Interrupted),
        (Errno::AGAIN, Refusal::Unavailable),
        (Errno::BUSY, Refusal::Busy),
        (Errno::NOMEM, Refusal::Memory),
        (Errno::MFILE, Refusal::ProcessFiles),
        (Errno::NFILE, Refusal::SystemFiles),
    ];
    for value in 1..=4095 {
        let errno = Errno::from_raw_os_error(value);
        let expected = retryable
            .iter()
            .find_map(|&(retried, class)| (retried == errno).then_some(class))
            .unwrap_or(Refusal::Other);
        assert_eq!(
            failure(&ConnectError::Refused { status: -value }),
            Failure::Refused(expected),
            "{errno}"
        );
        assert_eq!(
            failure(&ConnectError::Transport {
                endpoint: "test".to_owned(),
                source: io::Error::from_raw_os_error(value),
            }),
            Failure::Transport
        );
    }
}

#[test]
fn a_connect_finds_nothing_listening_only_when_refused_reset_or_missing() {
    let nothing_listens = [Errno::CONNREFUSED, Errno::CONNRESET, Errno::NOENT];
    for value in 1..=4095 {
        let errno = Errno::from_raw_os_error(value);
        assert_eq!(
            failure(&ConnectError::Connect {
                endpoint: "test".to_owned(),
                source: io::Error::from_raw_os_error(value),
            }),
            if nothing_listens.contains(&errno) {
                Failure::NothingListens
            } else {
                Failure::Transport
            },
            "{errno}"
        );
    }
}

#[test]
fn a_reachable_server_that_says_no_refuses_and_an_unreachable_one_does_not() {
    assert!(matches!(
        connect_failure(&ConnectError::Refused { status: -2 }),
        (Failure::Refused(Refusal::Other), Death::Refused(_))
    ));
    assert!(matches!(
        connect_failure(&ConnectError::RootNodeId {
            announced: 7,
            expected: 1
        }),
        (Failure::InvalidHandshake, Death::Refused(_))
    ));
    assert!(matches!(
        connect_failure(&ConnectError::Protocol {
            reason: "nonsense".to_owned()
        }),
        (Failure::InvalidHandshake, Death::Protocol(_))
    ));
    let connect = |errno: Errno| ConnectError::Connect {
        endpoint: "127.0.0.1:1".to_owned(),
        source: io::Error::from_raw_os_error(errno.raw_os_error()),
    };
    for errno in [Errno::CONNREFUSED, Errno::CONNRESET, Errno::NOENT] {
        assert!(
            matches!(
                connect_failure(&connect(errno)),
                (Failure::NothingListens, Death::Transport(_))
            ),
            "a server that is not there yet is exactly what the probe waits for: {errno}"
        );
    }
    assert!(matches!(
        connect_failure(&connect(Errno::HOSTUNREACH)),
        (Failure::Transport, Death::Transport(_))
    ));
}

#[test]
fn a_transient_refusal_keeps_the_mount_retrying() {
    use voidport_session::handshake::Disposition;
    // A handshake `EMFILE` is the host of the server out of descriptors. They
    // may come back, so this is not the configuration refusal that fails
    // the requests waiting for a session.
    assert_eq!(
        failure(&ConnectError::Refused {
            status: -Errno::MFILE.raw_os_error(),
        })
        .disposition(),
        Disposition::Retry,
        "a host out of descriptors is a resource, not a configuration"
    );
    assert_eq!(
        failure(&ConnectError::Refused {
            status: -Errno::NOENT.raw_os_error(),
        })
        .disposition(),
        Disposition::Unservable,
        "an unknown namespace only comes back through the configuration"
    );
}

/// The waiter of the test ends each pause when the test lets it, so the
/// lines are counted by attempt and no timer runs.
#[tokio::test]
async fn nothing_listening_is_reported_while_the_pause_grows_and_then_as_a_wait() {
    let (output, _logging) = capture_log();
    let path = endpoint_path("nothing-listens");
    let endpoint = Endpoint::Unix { path: path.clone() };
    let listener = tokio::net::UnixListener::bind(&path).expect("a listener");
    let (sender, mut probe_waits) = tokio::sync::mpsc::unbounded_channel();
    let waiter = Waiter::new(move |_pause| {
        let (resume, resumed) = tokio::sync::oneshot::channel::<()>();
        sender.send(resume).expect("the test receives every pause");
        async move {
            let _resumed_or_ended = resumed.await;
        }
    });
    let (client, mut accepted) = mounted(&endpoint, waiter, accept(&listener)).await;
    // A session that replied ends the outage before it, so the pauses of the
    // next one start over.
    refuse_a_statfs(&client, &mut accepted).await;
    drop(listener);
    std::fs::remove_file(&path).expect("the socket file goes");
    drop(accepted);

    let widest = u16::BITS;
    for _ in 1..widest + 2 {
        let resume = probe_waits.recv().await.expect("the probe pauses");
        resume.send(()).expect("the probe waits for its pause");
    }
    let _last = probe_waits.recv().await.expect("the probe pauses");

    let output = output.text();
    for attempt in 1..=widest {
        let refused = format!(
            "WARN Reconnect attempt {attempt} was refused because voidportd is not running at {endpoint}. File operations under /mnt/project are waiting. No operation has failed and no data has been lost. The client will try again after a longer pause. Start voidportd on the host to restore the share."
        );
        let with_fields =
            format!("{refused} attempts={attempt} error=cannot connect to {endpoint}");
        assert_eq!(
            output.count(&with_fields),
            1,
            "attempt {attempt}:\n{output}"
        );
    }
    let still_waiting = format!(
        "INFO The client is still waiting for voidportd at {endpoint} and retries automatically. File operations under /mnt/project continue to wait without data loss. Start voidportd on the host to end the wait."
    );
    assert_eq!(output.count(&still_waiting), 2, "{output}");
    for attempt in [widest + 1, widest + 2] {
        let with_fields =
            format!("{still_waiting} attempts={attempt} error=cannot connect to {endpoint}");
        assert_eq!(
            output.count(&with_fields),
            1,
            "attempt {attempt}:\n{output}"
        );
    }
    client.close();
}

/// The stand-in server completes each handshake and ends the session at the
/// first request, which every next session is sent again. The waiter ends
/// each pause at once, so the test counts turns and no timer runs.
#[tokio::test]
async fn a_session_that_replied_to_nothing_widens_the_pause_on_each_turn() {
    let path = endpoint_path("replied-to-nothing");
    let endpoint = Endpoint::Unix { path: path.clone() };
    let listener = tokio::net::UnixListener::bind(&path).expect("a listener");
    let serving = tokio::spawn(async move {
        loop {
            let mut accepted = accept(&listener).await;
            accepted.write_all(&hello_reply()).await.expect("the reply");
            let _request_arrived_or_the_mount_ended = accepted.read(&mut [0; 1]).await;
        }
    });
    let (sender, mut pauses) = tokio::sync::mpsc::unbounded_channel();
    let waiter = Waiter::new(move |pause| {
        let _test_done_counting = sender.send(pause);
        std::future::ready(())
    });
    let client = mount(&endpoint, waiter).await;
    let asking = tokio::spawn({
        let client = Arc::clone(&client);
        async move {
            client
                .statfs(Origin::detached(Caller::default()), ROOT_NODE_ID)
                .await
        }
    });

    for width in 1..=u16::BITS + 2 {
        let pause = pauses.recv().await.expect("the probe pauses");
        let low = 1u128 << (width.min(u16::BITS) - 1);
        assert!(
            (low..low * 2).contains(&pause.duration().as_millis()),
            "turn {width}: {pause:?}"
        );
    }
    client.close();
    assert_eq!(
        asking.await.expect("joined").map(|_| ()),
        Err(Errno::IO),
        "the request waited until the mount closed"
    );
    serving.abort();
    std::fs::remove_file(&path).expect("the socket file goes");
}

/// The stand-in server replies to the hello of the first session and ends
/// it. It delays the reply to the hello of the next session until the test
/// has seen the mount wait for it, as a held listener does while voidportd
/// restarts.
#[tokio::test]
async fn a_dial_waits_for_its_reply_and_the_lines_name_the_endpoint_and_the_mountpoint() {
    let (output, _logging) = capture_log();
    let path = endpoint_path("interrupted");
    let endpoint = Endpoint::Unix { path: path.clone() };
    let listener = tokio::net::UnixListener::bind(&path).expect("a listener");
    let waiter = Waiter::new(|_pause| std::future::ready(()));
    let (client, first) = mounted(&endpoint, waiter, accept(&listener)).await;
    drop(first);

    let mut next = accept(&listener).await;
    let mut hello = vec![0u8; voidport_session::handshake::request_len(b"", b"")];
    let _hello_len = next.read_exact(&mut hello).await.expect("the hello");
    assert_eq!(client.state(), MountState::Reconnecting);
    next.write_all(&hello_reply()).await.expect("the reply");
    wait_until_connected(&client).await;

    let output = output.text();
    let interrupted = format!(
        "WARN Connection to voidportd at {endpoint} was interrupted. File operations under /mnt/project will wait while the client reconnects automatically."
    );
    assert_eq!(output.count(&interrupted), 1, "{output}");
    assert!(
        output
            .to_string()
            .contains(&format!("{interrupted} reason=")),
        "the line names the reason:\n{output}"
    );
    let reconnected = format!(
        "INFO Reconnected to voidportd at {endpoint}. Paused file operations under /mnt/project have resumed."
    );
    assert_eq!(output.count(&reconnected), 1, "{output}");
    assert!(
        !output.to_string().contains("attempt"),
        "no attempt failed:\n{output}"
    );
    client.close();
    drop(listener);
    std::fs::remove_file(&path).expect("the socket file goes");
}

/// The waiter of the test never ends a pause, so only the socket file
/// appearing at its path can start the attempt that connects.
#[tokio::test]
async fn the_socket_file_appearing_ends_the_pause() {
    let directory = voidport_test_support::TempDir::new("appears");
    let path = directory.join("data.sock");
    let endpoint = Endpoint::Unix { path: path.clone() };
    let listener = tokio::net::UnixListener::bind(&path).expect("a listener");
    let (waiter, mut paused) = waiter_that_never_ends();
    let (client, mut accepted) = mounted(&endpoint, waiter, accept(&listener)).await;
    // Only a session that replied lets the next probe dial at once.
    refuse_a_statfs(&client, &mut accepted).await;
    drop(listener);
    std::fs::remove_file(&path).expect("the socket file goes");
    drop(accepted);

    let _pause = paused.recv().await.expect("the probe pauses");
    let published = voidportd::socket::UnixSocket::bind(&path).expect("the socket binds");
    let listener = std::os::unix::net::UnixListener::from(
        std::os::fd::AsFd::as_fd(&published)
            .try_clone_to_owned()
            .expect("a copy of the listener"),
    );
    let listener = tokio::net::UnixListener::from_std(listener).expect("a listener of the runtime");
    let mut next = accept(&listener).await;
    next.write_all(&hello_reply()).await.expect("the reply");
    wait_until_connected(&client).await;
    assert!(paused.try_recv().is_err(), "the probe paused only once");
    client.close();
}

/// Runs in a network namespace of its own, so the test can take away the
/// address and the route of the server and add them again. The waiter of
/// the test never ends a pause, so only a network change can start the
/// attempt that connects.
#[test]
fn a_network_change_ends_the_pause_of_a_tcp_endpoint() {
    voidport_test_client::run_in_own_network_namespace(
        &voidport_test_support::test_name!(a_network_change_ends_the_pause_of_a_tcp_endpoint),
        || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime")
                .block_on(connect_once_the_route_comes_back());
        },
    );
}

async fn connect_once_the_route_comes_back() {
    use std::net::Ipv4Addr;
    use voidport_test_support::run;

    run("ip", &["link", "set", "lo", "up"]);
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a listener");
    let port = listener.local_addr().expect("a bound port").port();
    let endpoint = Endpoint::Tcp {
        host: Ipv4Addr::LOCALHOST.to_string(),
        port,
    };
    let accepting = async { listener.accept().await.expect("the mount dials").0 };
    let (waiter, mut paused) = waiter_that_never_ends();
    let (client, mut accepted) = mounted(&endpoint, waiter, accepting).await;
    // Only a session that replied lets the next probe dial at once.
    refuse_a_statfs(&client, &mut accepted).await;
    drop(accepted);
    // A connection ended before its reply is a failure the network can
    // end. A refused one is left to the pause.
    let (dropped, _) = listener.accept().await.expect("the probe dials");
    drop(dropped);
    drop(listener);
    let _dropped = paused.recv().await.expect("the probe pauses");

    // Nothing else runs on this thread until `ip` has ended, so the probe
    // dials once after the whole change.
    run("ip", &["address", "del", "127.0.0.1/8", "dev", "lo"]);
    let _unreachable = paused.recv().await.expect("the probe pauses");
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
        .await
        .expect("a listener on the port of the mount");
    run("ip", &["address", "add", "127.0.0.1/8", "dev", "lo"]);
    let (mut next, _) = listener.accept().await.expect("the probe dials");
    next.write_all(&hello_reply()).await.expect("the reply");
    wait_until_connected(&client).await;
    assert!(paused.try_recv().is_err(), "the probe paused only twice");
    client.close();
}

#[test]
fn only_the_first_watch_failure_of_a_probe_is_logged() {
    let (output, _logging) = capture_log();
    let endpoint = Endpoint::Unix {
        path: PathBuf::from("/run/voidportd/data.sock"),
    };
    let mut failures = WatchFailures::default();
    for _ in 0..2 {
        failures.report(
            &endpoint,
            &transport::WatchError::Runtime(io::Error::from_raw_os_error(
                Errno::MFILE.raw_os_error(),
            )),
        );
    }
    let output = output.text();
    assert_eq!(
        output
            .to_string()
            .matches("The client cannot detect when voidportd becomes available.")
            .count(),
        1,
        "{output}"
    );
}

const MOUNTPOINT: &str = "/mnt/project";

/// Mounts `endpoint` as the mount at [`MOUNTPOINT`].
async fn mount(endpoint: &Endpoint, waiter: Waiter) -> Arc<Client> {
    Client::mount_with(
        endpoint,
        "",
        b"",
        RemovedNames::Ignored,
        Memory::host(),
        ConnectionLog::Mount(PathBuf::from(MOUNTPOINT)),
        waiter,
    )
    .await
    .expect("the mount")
}

/// Mounts `endpoint`, and replies to the hello of its first session on the
/// stream that `accepting` returns.
async fn mounted<S: AsyncWrite + Unpin>(
    endpoint: &Endpoint,
    waiter: Waiter,
    accepting: impl Future<Output = S>,
) -> (Arc<Client>, S) {
    let replying = async {
        let mut accepted = accepting.await;
        accepted.write_all(&hello_reply()).await.expect("the reply");
        accepted
    };
    tokio::join!(mount(endpoint, waiter), replying)
}

async fn accept(listener: &tokio::net::UnixListener) -> tokio::net::UnixStream {
    listener.accept().await.expect("the mount dials").0
}

fn hello_reply() -> Vec<u8> {
    join_reply(voidport_session::handshake::HELLO_REQUEST_ID, 1, b"t")
}

async fn wait_until_connected(client: &Client) {
    let mut changes = client.changes();
    while client.state() != MountState::Connected {
        changes
            .changed()
            .await
            .expect("the mount announces its state");
    }
}

/// Hands every pause to the test and never ends it.
fn waiter_that_never_ends() -> (Waiter, tokio::sync::mpsc::UnboundedReceiver<Pause>) {
    let (sender, paused) = tokio::sync::mpsc::unbounded_channel();
    let waiter = Waiter::new(move |pause| {
        let _test_done_counting = sender.send(pause);
        std::future::pending()
    });
    (waiter, paused)
}

/// Sends a refusal for the first request of the session on `accepted`, after
/// its hello, so the session counts as one that replied.
async fn refuse_a_statfs(client: &Client, accepted: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    use voidport_proto::frame::{FRAME_HEADER_LEN, FrameHeader, FrameWriter};

    let asking = client.statfs(Origin::detached(Caller::default()), ROOT_NODE_ID);
    let answering = async {
        let mut hello = vec![0u8; voidport_session::handshake::request_len(b"", b"")];
        let _hello_len = accepted.read_exact(&mut hello).await.expect("the hello");
        let mut header = [0u8; FRAME_HEADER_LEN];
        let _header_len = accepted.read_exact(&mut header).await.expect("the request");
        let request_id = FrameHeader::parse(&header)
            .expect("a request")
            .request_id
            .get();
        let mut reply = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
        let refused = FrameWriter::error_response(
            &mut reply,
            request_id,
            voidport_proto::opcode::Opcode::Statfs,
            -Errno::NOENT.raw_os_error(),
        )
        .expect("encodable");
        accepted.write_all(refused).await.expect("the reply");
    };
    let (answered, ()) = tokio::join!(asking, answering);
    assert_eq!(answered.map(|_| ()), Err(Errno::NOENT));
}

/// Records every line logged on this thread until the returned handle is
/// dropped.
fn capture_log() -> (Output, tracing::subscriber::DefaultGuard) {
    let output = Output(Arc::new(Mutex::new(Vec::new())));
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer({
                let output = output.clone();
                move || output.clone()
            })
            .with_ansi(false)
            .with_target(false)
            .without_time()
            .finish(),
    );
    (output, guard)
}

#[derive(Clone)]
struct Output(Arc<Mutex<Vec<u8>>>);

impl Output {
    fn text(&self) -> Logged {
        let bytes = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Logged(String::from_utf8(bytes).expect("text"))
    }
}

struct Logged(String);

impl Logged {
    /// Counts the lines whose text is `line`, with or without fields.
    fn count(&self, line: &str) -> usize {
        self.0
            .lines()
            .filter_map(|logged| logged.trim_start().strip_prefix(line))
            .filter(|fields| fields.is_empty() || fields.starts_with(' '))
            .count()
    }
}

impl fmt::Display for Logged {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl io::Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_part_longer_than_the_interface_takes_answers_the_kernels_errno() {
    let too_long = |part| FramingError::RegionTooLong {
        part,
        declared: 1,
        bound: 0,
    };
    assert_eq!(unencodable(too_long(Part::Name)), Errno::NAMETOOLONG);
    assert_eq!(unencodable(too_long(Part::Path)), Errno::NAMETOOLONG);
    assert_eq!(unencodable(too_long(Part::XattrName)), Errno::RANGE);
    assert_eq!(unencodable(too_long(Part::XattrValue)), Errno::TOOBIG);
    assert_eq!(unencodable(FramingError::LengthOverflow), Errno::IO);
}
