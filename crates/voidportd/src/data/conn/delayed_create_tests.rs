//! A create of `log` without `O_EXCL` finds the file leased and in a recall,
//! so the cache of the file delays the open of its handle after the create
//! counted its node.

use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, spawn_blocking};
use voidport_memory::Promise;
use voidport_proto::message::ResponseOutcome;
use voidport_proto::ops::connection::PingRequest;
use voidport_proto::ops::file::{CreateRequest, CreateResponse, open_flags};
use voidport_proto::ops::recall::RecalledRequest;
use voidport_test_alloc::{LARGE, TableGrowth};
use voidport_test_server::grants_leases;
use voidport_test_server::wire::{ROOT, Received, WireClient, host_writer, read_reply, recall_of};
use voidport_test_support::until_parked;
use zerocopy::byteorder::little_endian::{U32, U64};

use super::tests::harness::{Plane, alone_refusing, lookups_of, socket_transports};
use crate::data::node::NodeKey;
use crate::data::node::tests::{capacities, promise_room_for};
use crate::data::session::Session;

/// `log` looked up and leased by the guest of a session that a recall can
/// contact, and a host writer whose open started the recall of the lease.
struct RecallingLog {
    guest: WireClient,
    node: u64,
    recall: u64,
    /// `None` where the open failed with `EWOULDBLOCK` as it started the break.
    writer: Option<std::fs::File>,
    session: Arc<Session>,
    serving: JoinHandle<()>,
}

impl RecallingLog {
    async fn start(plane: &Plane) -> Self {
        let log = plane.file("log", b"leased");
        assert!(grants_leases(log.parent().expect("the tree")));
        let transport = socket_transports().next().expect("a transport");
        let (mut guest, socket_writes, serving) = plane.serve_counted(transport);
        drop(socket_writes);
        let (guest, node, recall, writer) = spawn_blocking(move || {
            let _hello = guest.hello("plain", "/tree").expect("the session opens");
            let node = guest.lookup(ROOT, "log").expect("the file").node_id;
            guest.lease_files();
            let flags = read_reply(&mut guest, node);
            assert_eq!(flags & open_flags::UNCACHED, 0, "the file is leased");
            let writer = match host_writer(&log) {
                Ok(writer) => Some(writer),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => None,
                Err(error) => panic!("the host writer starts the recall: {error}"),
            };
            let recall = recall_of(&mut guest, node);
            (guest, node, recall, writer)
        })
        .await
        .expect("the leased file opened");
        let session = plane
            .plane
            .sessions()
            .get(1)
            .expect("one session is registered");
        Self {
            guest,
            node,
            recall,
            writer,
            session,
            serving,
        }
    }
}

fn create_log() -> CreateRequest {
    CreateRequest {
        flags: U32::new(OFlags::RDWR.bits()),
        mode: U32::new(0o600),
        umask: U32::ZERO,
        name_len: U32::new(3),
    }
}

/// The reply to a ping sent after the create shows that the first run of the
/// create acquired a thread from the pool.
fn send_create(guest: &mut WireClient) -> u64 {
    let request_id = guest.send(ROOT, &create_log(), b"log");
    drop(
        guest
            .exchange(0, &PingRequest::new(), &[])
            .expect("the ping is answered"),
    );
    request_id
}

/// Sends the create from a thread of its own, which answers the recall once
/// the test releases it and returns the reply to the create. The create may be
/// answered before the recall is, so each reply is told by its request id.
fn create_answering_later(
    mut guest: WireClient,
    node: u64,
    recall: u64,
    dispatched: oneshot::Sender<u64>,
    released: oneshot::Receiver<()>,
) -> JoinHandle<(WireClient, Received)> {
    spawn_blocking(move || {
        let create = send_create(&mut guest);
        dispatched
            .send(create)
            .expect("the test waits for the first run");
        released
            .blocking_recv()
            .expect("the test releases the recall");
        let pages_dropped = RecalledRequest {
            recall: U64::new(recall),
        };
        let recalled = guest.send(node, &pages_dropped, &[]);
        let first = guest.receive_message().expect("a reply");
        let second = guest.receive_message().expect("a reply");
        let (created, answered) = if first.parsed().request_id() == create {
            (first, second)
        } else {
            (second, first)
        };
        assert_eq!(answered.parsed().request_id(), recalled);
        assert_eq!(answered.parsed().status().expect("a reply"), 0);
        (guest, created)
    })
}

fn created_node(reply: &Received) -> u64 {
    match reply
        .parsed()
        .response::<CreateResponse>()
        .expect("a create reply")
    {
        ResponseOutcome::Success(created) => created.body().entry.node_id.get(),
        ResponseOutcome::Error(status) => panic!("the create failed with {status}"),
    }
}

/// With every place of the index of the nodes held, a new place grows the
/// index into its first table of [`LARGE`] bytes, which the host refuses on
/// every thread: on the threads of the request pool too.
#[test]
fn a_delayed_create_finishes_without_another_node_place() {
    alone_refusing(async |refusal| {
        let index_growth =
            TableGrowth::first_reaching::<(NodeKey, u64)>(LARGE).expect("a table that size");
        let plane = Plane::start("conn-delayed-create");
        let memory = Arc::clone(plane.plane.memory());
        let RecallingLog {
            guest,
            node,
            recall,
            writer,
            session,
            serving,
        } = RecallingLog::start(&plane).await;
        let places = session.nodes().places();
        let (dispatched, create_dispatched) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let mut finishing = create_answering_later(guest, node, recall, dispatched, released);
        let request_id = create_dispatched
            .await
            .expect("the create request was dispatched");
        plane.plane.pool().idle().reached().await;
        let held_room = promise_room_for(&mut session.nodes(), index_growth.entries_before)
            .expect("the index of the nodes holds fewer keys than the table below the large one");
        let every_free_node_place: Vec<Promise> = std::iter::from_fn(|| places.take(1)).collect();
        assert_eq!(
            capacities(&session.nodes()).1,
            index_growth.entries_before,
            "a new place grows the index into the large table"
        );
        drop(writer);

        refusal.refuse(&[index_growth.table]);
        let sent = release.send(());
        let finished = tokio::select! {
            biased;
            finished = &mut finishing => Ok(finished),
            parked = until_parked(&memory) => Err(parked),
        };
        refusal.lift();
        sent.expect("the create request is waiting");
        let (guest, reply) = finished
            .expect("the delayed create never parks for a node place")
            .expect("the create request ran");

        assert_eq!(
            refusal.refused(),
            0,
            "the delayed create took no new node place"
        );
        assert_eq!(memory.parked(), 0);
        assert_eq!(reply.parsed().request_id(), request_id);
        assert_eq!(created_node(&reply), node);
        assert_eq!(
            lookups_of(&session, node),
            2,
            "the lookup of the guest and the one the create replied with"
        );
        drop((held_room, every_free_node_place, guest, session));
        serving.await.expect("the connection ended");
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delayed_create_that_is_cancelled_forgets_the_lookup_it_counted() {
    let plane = Plane::start("conn-delayed-create-cancelled");
    let RecallingLog {
        guest,
        node,
        writer,
        session,
        serving,
        ..
    } = RecallingLog::start(&plane).await;
    let (guest, request_id) = spawn_blocking(move || {
        let mut guest = guest;
        let request_id = send_create(&mut guest);
        (guest, request_id)
    })
    .await
    .expect("the create request was dispatched");
    plane.plane.pool().idle().reached().await;

    let (guest, reply) = spawn_blocking(move || {
        let mut guest = guest;
        guest.cancel(request_id);
        let reply = guest
            .receive_message()
            .expect("the create request is answered");
        (guest, reply)
    })
    .await
    .expect("the cancel was sent");

    assert_eq!(reply.parsed().request_id(), request_id);
    assert_eq!(
        reply.parsed().status().expect("a reply"),
        -Errno::INTR.raw_os_error()
    );
    assert_eq!(
        lookups_of(&session, node),
        1,
        "only the lookup of the guest"
    );
    drop((writer, guest, session));
    serving.await.expect("the connection ended");
}
