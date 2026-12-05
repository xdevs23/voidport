//! The stop of the server recalls every lease and delegation while the guests
//! can still answer, and only then drains the connections.

use std::fs::OpenOptions;
use std::os::fd::AsFd;

use tokio::sync::oneshot;
use tokio::task::spawn_blocking;
use voidport_proto::frame::FrameKind;
use voidport_proto::length::wire_len;
use voidport_proto::ops::connection::{OutcomeRequest, PingRequest};
use voidport_proto::ops::dir::{RenameRequest, UnlinkRequest};
use voidport_proto::ops::file::open_flags;
use voidport_proto::ops::recall::RecalledRequest;
use voidport_test_server::grants_leases;
use voidport_test_server::wire::{
    ROOT, ShareNotification, WireClient, decode_notification, host_writer, read_reply, recall_of,
};
use zerocopy::byteorder::little_endian::{U32, U64};

use super::tests::harness::{Plane, socket_transports};
use crate::data::tests::pending;

const MOVED: &str = "moved";
const RENAMED: &str = "renamed";
const VICTIM: &str = "victim";

fn answer_recall(guest: &mut WireClient, node: u64, recall: u64) -> u64 {
    guest.send(
        node,
        &RecalledRequest {
            recall: U64::new(recall),
        },
        &[],
    )
}

fn rename_moved() -> RenameRequest {
    RenameRequest {
        new_parent_node_id: U64::new(ROOT),
        flags: U32::ZERO,
        old_name_len: wire_len(MOVED.len()).expect("a short name"),
        new_name_len: wire_len(RENAMED.len()).expect("a short name"),
        reserved: U32::ZERO,
    }
}

/// Answers the recall of the break, renames [`MOVED`], and answers every
/// recall that follows as it arrives, until the drain closes the connection.
/// Hands the status of the rename to `renamed` as it arrives, and returns the
/// nodes recalled.
fn rename_answering_recalls(
    mut guest: WireClient,
    (broken_node, broken): (u64, u64),
    renamed: oneshot::Sender<i32>,
) -> Vec<u64> {
    let mut unanswered = vec![answer_recall(&mut guest, broken_node, broken)];
    let mut recalled = vec![broken_node];
    let names = [MOVED, RENAMED].concat();
    let rename = guest.send(ROOT, &rename_moved(), names.as_bytes());
    let mut renamed = Some(renamed);
    while let Some(received) = guest.receive_message() {
        let frame = received.parsed();
        if frame.kind() == FrameKind::Notification {
            let ShareNotification::Recall {
                node_id, recall, ..
            } = decode_notification(&received)
            else {
                panic!("the server sends nothing but recalls while it stops");
            };
            unanswered.push(answer_recall(&mut guest, node_id, recall));
            recalled.push(node_id);
            continue;
        }
        let status = frame.status().expect("a reply");
        let request_id = frame.request_id();
        if request_id == rename {
            renamed
                .take()
                .expect("the rename is answered once")
                .send(status)
                .expect("the test waits for the rename");
            continue;
        }
        assert_eq!(status, 0, "the server takes the reply to a recall");
        unanswered.retain(|answer| *answer != request_id);
    }
    assert!(
        unanswered.is_empty(),
        "the reply to every recall is answered before the connection closes"
    );
    recalled
}

/// The guest of `held` and `idle` sends a rename and the replies to the
/// recalls while the stop waits for them, as the guest of a lease that blocks
/// a writer did before the drain stopped reading them. The host writer waits
/// in the kernel for the lease of `held`, and the stop recalls the lease of
/// `idle`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stop_recalls_every_lease_while_the_guest_can_answer_and_places_no_new_one() {
    let plane = Plane::start("conn-stop-recall");
    let held = plane.file("held", b"broken by a host writer");
    let idle = plane.file("idle", b"recalled by the stop");
    let moved = plane.file(MOVED, b"renamed while the server stops");
    let fresh = plane.file("fresh", b"opened once the server stops");
    assert!(grants_leases(fresh.parent().expect("the tree")));
    let transport = socket_transports().next().expect("a transport");
    let (mut guest, socket_writes, serving) = plane.serve_counted(transport);
    drop(socket_writes);
    let (guest, held_node, idle_node) = spawn_blocking(move || {
        assert!(guest.hello("plain", "/tree").is_ok(), "the session opens");
        let held_node = guest.lookup(ROOT, "held").expect("the file").node_id;
        let idle_node = guest.lookup(ROOT, "idle").expect("the file").node_id;
        guest.lease_files();
        for node in [held_node, idle_node] {
            let flags = read_reply(&mut guest, node);
            assert_eq!(flags & open_flags::UNCACHED, 0, "the file is leased");
        }
        (guest, held_node, idle_node)
    })
    .await
    .expect("the files are leased");
    let writing = spawn_blocking(move || OpenOptions::new().write(true).open(held));
    let (guest, broken) = spawn_blocking(move || {
        let mut guest = guest;
        let broken = recall_of(&mut guest, held_node);
        (guest, broken)
    })
    .await
    .expect("the open of the host writer recalls the lease");
    assert!(
        !writing.is_finished(),
        "the host writer waits for the lease"
    );

    let mut stopping = Box::pin(plane.plane.leases().recall_all());
    assert!(
        pending(&mut stopping).await,
        "the stop waits for the guest to answer the recalls"
    );
    let (renamed, rename_answered) = oneshot::channel();
    let answering =
        spawn_blocking(move || rename_answering_recalls(guest, (held_node, broken), renamed));
    stopping.await;
    let opened = writing.await.expect("the host writer returns");
    assert!(
        opened.is_ok(),
        "the host writer opens the file once the guest answered"
    );
    assert!(
        host_writer(&idle).is_ok(),
        "the stop gave the lease of the idle file up"
    );
    assert_eq!(
        rename_answered.await,
        Ok(0),
        "the rename sent during the stop succeeds"
    );
    assert!(!moved.exists(), "the rename ran once");

    let (mut late, late_writes, late_serving) = plane.serve_counted(transport);
    drop(late_writes);
    let fresh_flags = spawn_blocking(move || {
        assert!(late.hello("plain", "/tree").is_ok(), "the session opens");
        late.lease_files();
        let node = late.lookup(ROOT, "fresh").expect("the file").node_id;
        read_reply(&mut late, node)
    })
    .await
    .expect("the file opened once the server stops");
    assert_ne!(
        fresh_flags & open_flags::UNCACHED,
        0,
        "no lease is placed once the server stops"
    );
    late_serving.await.expect("the late connection ended");

    plane.plane.drain();
    let recalled = answering.await.expect("the guest answered until the drain");
    assert!(recalled.contains(&held_node), "the break recalls the lease");
    assert!(
        recalled.contains(&idle_node),
        "the stop recalls the idle lease"
    );
    serving.await.expect("the connection ended");
    plane.plane.drained();
}

/// A delegation that the test holds, as another host process would, keeps the
/// unlink of the busy connection in the kernel, so that connection ends only
/// once the delegation is given up. The outcome that the asking connection
/// asks of the unlink waits for that end until the drain starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_drain_leaves_an_outcome_unanswered_that_waits_for_a_busy_connection() {
    let plane = Plane::start("conn-stop-outcome");
    let victim = plane.file(VICTIM, b"unlinked under a delegation");
    assert!(
        plane.plane.leases().delegates(),
        "the host kernel delegates files"
    );
    let delegated = std::fs::File::open(&victim).expect("the file opens");
    assert_eq!(
        plane.plane.leases().delegate(delegated.as_fd()),
        Ok(()),
        "the file is delegated"
    );
    let transport = socket_transports().next().expect("a transport");
    let (mut busy, busy_writes, busy_serving) = plane.serve_counted(transport);
    drop(busy_writes);
    let (mut asking, asking_writes, asking_serving) = plane.serve_counted(transport);
    drop(asking_writes);
    let (busy, asking, outcome) = spawn_blocking(move || {
        assert!(busy.hello("plain", "/tree").is_ok(), "the session opens");
        let unlink = busy.send(
            ROOT,
            &UnlinkRequest {
                name_len: wire_len(VICTIM.len()).expect("a short name"),
            },
            VICTIM.as_bytes(),
        );
        drop(
            busy.exchange(0, &PingRequest::new(), &[])
                .expect("the busy connection reads on while the unlink runs"),
        );
        assert!(
            asking.join(busy.token()).is_ok(),
            "the asking connection joins the session"
        );
        let outcome = asking.send(
            0,
            &OutcomeRequest {
                connection_id: U64::new(busy.connection_id()),
                request_id: U64::new(unlink),
            },
            &[],
        );
        drop(
            asking
                .exchange(0, &PingRequest::new(), &[])
                .expect("the asking connection reads on while the outcome waits"),
        );
        (busy, asking, outcome)
    })
    .await
    .expect("the outcome request was read");

    plane.plane.drain();
    asking_serving
        .await
        .expect("the asking connection ends in the drain");
    let answered = spawn_blocking(move || {
        let mut asking = asking;
        std::iter::from_fn(|| asking.receive_message())
            .any(|received| received.parsed().request_id() == outcome)
    })
    .await
    .expect("the asking connection closed");
    assert!(
        !answered,
        "the drain leaves the outcome unanswered, for the client to ask again after the restart"
    );
    assert!(
        !busy_serving.is_finished(),
        "the unlink still waits in the kernel"
    );
    assert!(victim.exists(), "the unlink waits for the delegation");

    drop(delegated);
    busy_serving.await.expect("the busy connection ended");
    assert!(!victim.exists(), "the unlink ran to its end");
    drop(busy);
    plane.plane.drained();
}
