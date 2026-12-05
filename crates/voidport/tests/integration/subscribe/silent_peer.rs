// SPDX-License-Identifier: GPL-3.0-only

use std::io::Write as _;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread::JoinHandle;

use rustix::io::Errno;
use voidport::subscribe::{ShareEvent, Subscription};
use voidport::url::Endpoint;
use voidport_linux_limits::LIMITS;
use voidport_proto::frame::{Frame, FrameWriter};
use voidport_proto::opcode::Opcode;
use voidport_test_support::run;

use super::support;
use super::{
    answer_next_subscribe, handshake, mount_and_subscribe, read_frame, read_subscribe, snapshot,
};

const FAILED_RECONNECTS: usize = 2;

/// The kernel owns keepalive in production, so only the network namespace
/// created for this test shortens it. Taking loopback down leaves the accepted
/// peer socket open but unable to acknowledge probes, which is a real silent TCP
/// peer.
#[test]
fn a_silent_tcp_peer_stalls_for_each_session_and_recovers_through_keepalive() {
    support::run_in_own_network_namespace(
        &voidport_test_support::test_name!(
            a_silent_tcp_peer_stalls_for_each_session_and_recovers_through_keepalive
        ),
        exercise_silent_tcp_peer,
    );
}

fn exercise_silent_tcp_peer() {
    run("ip", &["link", "set", "lo", "up"]);
    for setting in [
        "/proc/sys/net/ipv4/tcp_keepalive_time",
        "/proc/sys/net/ipv4/tcp_keepalive_intvl",
        "/proc/sys/net/ipv4/tcp_keepalive_probes",
    ] {
        std::fs::write(setting, b"1\n").expect("the test namespace accepts its keepalive setting");
    }

    let server = SilentPeerServer::start(FAILED_RECONNECTS);
    let endpoint = Endpoint::Tcp {
        host: server.address.ip().to_string(),
        port: server.address.port(),
    };
    let runtime = support::daemon::runtime();
    let (client, mut shares) = runtime.block_on(async {
        let (client, mut shares) = mount_and_subscribe(&endpoint).await;
        expect_snapshot(&mut shares, b"/before").await;
        (client, shares)
    });

    silence_loopback(&runtime, &mut shares);
    run("ip", &["link", "set", "lo", "up"]);
    for _ in 0..FAILED_RECONNECTS {
        assert_eq!(
            server
                .progress
                .recv()
                .expect("a refused reconnect is reported"),
            Progress::ReconnectRefused
        );
    }

    assert_eq!(
        runtime.block_on(next_share_event(&mut shares)),
        ShareEvent::Stalled,
        "a replacement session lost during re-subscription stalls"
    );
    assert_eq!(
        runtime.block_on(next_share_event(&mut shares)),
        ShareEvent::Resumed,
        "failed reconnects do not repeat stalled, and a second disconnect is not owed"
    );
    runtime.block_on(expect_snapshot(&mut shares, b"/after"));

    silence_loopback(&runtime, &mut shares);
    run("ip", &["link", "set", "lo", "up"]);
    assert_eq!(
        runtime.block_on(next_share_event(&mut shares)),
        ShareEvent::Resumed
    );
    runtime.block_on(expect_snapshot(&mut shares, b"/recovered"));

    drop(shares);
    drop(client);
    server
        .finish
        .send(())
        .expect("the server is waiting to finish");
    server.serving.join().expect("the server returns");
}

fn silence_loopback(runtime: &tokio::runtime::Runtime, shares: &mut Subscription) {
    run("ip", &["link", "set", "lo", "down"]);
    assert_eq!(
        runtime.block_on(next_share_event(shares)),
        ShareEvent::Stalled
    );
    assert_eq!(
        runtime.block_on(next_share_event(shares)),
        ShareEvent::Disconnected
    );
}

async fn next_share_event(shares: &mut Subscription) -> ShareEvent {
    shares.next().await.expect("the share stream remains open")
}

async fn expect_snapshot(shares: &mut Subscription, path: &[u8]) {
    match next_share_event(shares).await {
        ShareEvent::Snapshot { entries } => {
            let paths: Vec<Vec<u8>> = entries.into_iter().map(|entry| entry.path).collect();
            assert_eq!(paths, [path.to_vec()]);
        }
        other => panic!("recovery ends with a replacement snapshot, not {other:?}"),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Progress {
    ReconnectRefused,
}

struct SilentPeerServer {
    address: SocketAddr,
    progress: mpsc::Receiver<Progress>,
    finish: mpsc::Sender<()>,
    serving: JoinHandle<()>,
}

impl SilentPeerServer {
    fn start(failed_reconnects: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
        let address = listener.local_addr().expect("a bound address");
        let (progressed, progress) = mpsc::channel();
        let (finish, finished) = mpsc::channel();
        let serving = std::thread::spawn(move || {
            let mut peers = Vec::new();
            let (mut first, _) = listener.accept().expect("the client connects");
            handshake(&mut first, 1);
            answer_next_subscribe(&mut first, &snapshot(1, &[b"/before"]));
            peers.push(first);

            for _ in 0..failed_reconnects {
                let (mut refused, _) = listener.accept().expect("a reconnect attempt connects");
                refuse_handshake(&mut refused);
                progressed
                    .send(Progress::ReconnectRefused)
                    .expect("the test observes the refusal");
            }

            // This session connects and takes the subscribe, then dies before
            // answering it. No earlier disconnect is owed again for this loss.
            let (mut replacement, _) = listener.accept().expect("a replacement session connects");
            handshake(&mut replacement, 1);
            let _request_id_is_not_answered = read_subscribe(&mut replacement);
            drop(replacement);

            let (mut recovered, _) = listener.accept().expect("the subscription recovers");
            handshake(&mut recovered, 1);
            answer_next_subscribe(&mut recovered, &snapshot(1, &[b"/after"]));
            peers.push(recovered);

            let (mut recovered_again, _) = listener
                .accept()
                .expect("the second silent outage recovers");
            handshake(&mut recovered_again, 1);
            answer_next_subscribe(&mut recovered_again, &snapshot(1, &[b"/recovered"]));
            peers.push(recovered_again);

            finished.recv().expect("the test finishes the server");
            drop(peers);
        });
        Self {
            address,
            progress,
            finish,
            serving,
        }
    }
}

fn refuse_handshake(stream: &mut TcpStream) {
    let hello = read_frame(stream).expect("a hello");
    let request_id = Frame::parse(&hello, &LIMITS)
        .expect("a well-framed hello")
        .request_id();
    let mut reply = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
    let refused = FrameWriter::error_response(
        &mut reply,
        request_id,
        Opcode::Hello,
        -Errno::NOENT.raw_os_error(),
    )
    .expect("a refusal fits");
    stream
        .write_all(refused)
        .expect("the reconnect attempt is listening");
}
