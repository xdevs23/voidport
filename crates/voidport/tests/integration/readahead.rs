//! A file is read in parts of [`PIECES`] pieces, the unit in which the server
//! sends the bytes of the file. The second of two sequential reads of a handle
//! starts a stream, and a read at the position of the stream gets its bytes
//! from there.

use voidport_test_client as support;

use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;

use rustix::fs::OFlags;
use support::Fixture;
use support::relay::{Carried, Cut, Latch, Relay};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::JoinHandle;
use voidport::client::{
    Caller, Client, Data, Interrupt, Interrupted, Memory, Origin, Pages, Placement, ROOT_NODE_ID,
};
use voidport::subscribe::Recall;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::connection::CancelRequest;
use voidport_proto::ops::file::{ReadInto, ReadRequest, read_flags};

use crate::direct_io::direct_io;
use crate::leases::kill_the_guardian_of;
use crate::page_cache::require_leases;

const NAME: &str = "ahead.bin";

const PIECES: usize = 4;

struct Host {
    path: PathBuf,
    contents: Vec<u8>,
    part: usize,
}

impl Host {
    /// A piece is the block size of the host file.
    fn write(fixture: &Fixture, parts: usize) -> Self {
        let path = fixture.host(&format!("tree/{NAME}"));
        fs::write(&path, b"").expect("the host file is created");
        let piece = fs::metadata(&path).expect("the host file").blksize();
        let part = PIECES * usize::try_from(piece).expect("a block size fits");
        let contents: Vec<u8> = (0..=250).cycle().take(parts * part).collect();
        fs::write(&path, &contents).expect("the host file is written");
        Self {
            path,
            contents,
            part,
        }
    }

    fn offset(&self, index: usize) -> u64 {
        u64::try_from(index * self.part).expect("an offset fits")
    }

    fn part(&self, index: usize) -> &[u8] {
        &self.contents[index * self.part..][..self.part]
    }

    fn read(&self, file: &File, index: usize) -> Vec<u8> {
        let mut part = vec![0; self.part];
        file.read_exact_at(&mut part, self.offset(index))
            .expect("the part reads");
        part
    }

    fn fresh(&self) -> Vec<u8> {
        vec![b'f'; self.part]
    }
}

#[test]
fn a_sequential_read_of_a_leased_file_returns_the_host_bytes_sent_once() {
    support::preflight();
    let fixture = Fixture::start("readahead-sequential");
    let host = Host::write(&fixture, 64);
    require_leases(&fixture);
    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_url("sequential", &relay.url("plain", "/tree"));

    assert_eq!(fs::read(guest.path(NAME)).expect("readable"), host.contents);
    assert!(
        relay.read_bytes() <= host.contents.len(),
        "the server sent {} bytes of a file of {}",
        relay.read_bytes(),
        host.contents.len()
    );
}

#[test]
fn a_read_at_the_position_of_the_stream_sends_no_request() {
    support::preflight();
    let fixture = Fixture::start("readahead-taken");
    let host = Host::write(&fixture, 8);
    require_leases(&fixture);
    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_with("taken", &relay.url("plain", "/tree"), &direct_io());
    let file = File::open(guest.path(NAME)).expect("readable");
    for index in 0..2 {
        assert_eq!(host.read(&file, index), host.part(index));
    }

    let reads = relay.carried(Opcode::Read);
    assert_eq!(host.read(&file, 2), host.part(2));
    assert_eq!(
        relay.carried(Opcode::Read),
        reads,
        "the part came from the stream"
    );
}

#[test]
fn a_file_without_a_lease_is_read_as_asked() {
    support::preflight();
    let fixture = Fixture::start("readahead-unleased");
    let host = Host::write(&fixture, 8);
    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_url("unleased", &relay.url("plain", "/tree"));
    let host_writer = OpenOptions::new()
        .write(true)
        .open(&host.path)
        .expect("the host opens the file for writing");
    let file = File::open(guest.path(NAME)).expect("readable");

    for index in 0..2 {
        assert_eq!(host.read(&file, index), host.part(index));
    }
    assert_eq!(
        relay.read_bytes(),
        2 * host.part,
        "the server sent the bytes that were asked for"
    );
    drop(host_writer);
}

#[test]
fn a_host_write_between_two_parts_of_a_sequential_read_shows_in_the_second() {
    support::preflight();
    let fixture = Fixture::start("readahead-recalled");
    let host = Host::write(&fixture, 8);
    require_leases(&fixture);
    let guest = fixture.mount_with(
        "recalled",
        &fixture.unix_url("plain", "/tree"),
        &direct_io(),
    );
    let file = File::open(guest.path(NAME)).expect("readable");
    for index in 0..2 {
        assert_eq!(host.read(&file, index), host.part(index));
    }

    let writer = OpenOptions::new()
        .write(true)
        .open(&host.path)
        .expect("the host writer goes ahead once the guest replied to the recall");
    writer
        .write_all_at(&host.fresh(), host.offset(2))
        .expect("the host writes");
    drop(writer);
    assert_eq!(host.read(&file, 2), host.fresh());
}

/// The guardian is killed as in the tests of the leases, which gives the
/// leases of the session up through a lapse of the pages of the mount.
#[test]
fn a_lapse_ends_the_stream_before_a_host_writer_goes_ahead() {
    support::preflight();
    let fixture = Fixture::start("readahead-lapsed");
    let host = Host::write(&fixture, 8);
    require_leases(&fixture);
    let relay = Relay::start(fixture.server.data_unix());
    let guest = fixture.mount_with("lapsed", &relay.url("plain", "/tree"), &direct_io());
    let file = File::open(guest.path(NAME)).expect("readable");
    for index in 0..2 {
        assert_eq!(host.read(&file, index), host.part(index));
    }

    let relinquished = relay.arm(Opcode::Relinquish, Cut::HoldReply(Latch::released()));
    kill_the_guardian_of(&guest);
    relinquished
        .recv()
        .map(drop)
        .expect("the server has given the leases of the session up");
    OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&host.path)
        .expect("no lease of the mount holds a host writer back")
        .write_all_at(&host.fresh(), host.offset(2))
        .expect("the host writes");

    let failed = file
        .read_exact_at(&mut vec![0; host.part], host.offset(2))
        .expect_err("a handle that cached under the given-up lease fails");
    assert_eq!(
        failed.raw_os_error(),
        Some(libc::EIO),
        "the read went to the server, and not to the stream"
    );
    drop(file);
    fixture.server.until(|| {
        fixture
            .sessions()
            .iter()
            .all(|session| session.handles == 0)
    });
    let mut written = host.contents.clone();
    written[2 * host.part..][..host.part].copy_from_slice(&host.fresh());
    assert_eq!(
        fs::read(guest.path(NAME)).expect("readable"),
        written,
        "a new open"
    );
}

/// A client of the server through the relay, subscribed and with a window, so
/// that the server leases it the file and delegates it what a lookup grants,
/// and answers the recalls of the server on its runtime as a mount does. The
/// runtime ends before the client, and both end before the relay and the
/// server.
struct Rig {
    runtime: tokio::runtime::Runtime,
    answering: JoinHandle<()>,
    client: Arc<Client>,
    memory: Arc<Memory>,
    node: u64,
    host: Host,
    relay: Relay,
    _fixture: Fixture,
}

impl Rig {
    fn start(label: &str) -> Self {
        let fixture = Fixture::start(label);
        let host = Host::write(&fixture, 8);
        require_leases(&fixture);
        let relay = Relay::start(fixture.server.data_unix());
        let recalls = relay.recalls();
        let runtime = support::daemon::runtime();
        let memory = Memory::host();
        let (client, node) = runtime.block_on(async {
            let client = Client::mount(&relay.endpoint(), "plain", b"/tree", Arc::clone(&memory))
                .await
                .expect("the mount is accepted");
            client
                .subscribe(Caller::default())
                .await
                .expect("the session subscribes");
            client
                .renew(Caller::default())
                .await
                .map(drop)
                .expect("the window renews");
            let file = client
                .lookup(Origin::default(), ROOT_NODE_ID, NAME.as_bytes())
                .await
                .expect("the file is found")
                .value;
            (client, file.node_id)
        });
        let answering = runtime.spawn(answer_recalls(Arc::clone(&client), recalls));
        Self {
            runtime,
            answering,
            client,
            memory,
            node,
            host,
            relay,
            _fixture: fixture,
        }
    }

    fn open(&self, flags: OFlags) -> u64 {
        let (handle, pages) = self
            .runtime
            .block_on(
                self.client
                    .open_file(Origin::default(), self.node, flags.bits()),
            )
            .expect("the file opens");
        assert_ne!(pages, Pages::Uncached, "the server leases the file");
        handle
    }

    fn read(&self, handle: u64, index: usize) -> Vec<u8> {
        let size = u32::try_from(self.host.part).expect("a part fits a read");
        let offset = self.host.offset(index);
        self.runtime
            .block_on(support::read(
                &self.client,
                Caller::default(),
                self.node,
                handle,
                offset,
                size,
            ))
            .expect("the part reads")
    }

    fn at(&self, handle: u64, index: usize) -> Placement {
        Placement {
            node_id: self.node,
            handle,
            offset: self.host.offset(index),
        }
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.answering.abort();
    }
}

/// The client of a rig caches nothing that a recall covers, so it replies at
/// once, as a mount does once its kernel has dropped what the recall covers.
async fn answer_recalls(client: Arc<Client>, mut recalls: UnboundedReceiver<Recall>) {
    while let Some(recall) = recalls.recv().await {
        client
            .recalled(Caller::default(), recall.node_id, recall.recall)
            .await
            .expect("the server receives the reply to the recall");
    }
}

#[test]
fn a_write_of_the_client_ends_the_stream_before_it_is_sent() {
    let rig = Rig::start("readahead-written");
    let handle = rig.open(OFlags::RDWR);
    for index in 0..2 {
        assert_eq!(rig.read(handle, index), rig.host.part(index));
    }

    let fresh = rig.host.fresh();
    let written = rig
        .runtime
        .block_on(
            rig.client
                .write(Origin::default(), rig.at(handle, 2), &fresh, false),
        )
        .expect("the write is applied");
    assert_eq!(usize::try_from(written), Ok(fresh.len()));
    assert_eq!(rig.read(handle, 2), fresh);
}

/// Once the stream has started, the relay rejects new connections, so a
/// request can go out only on a connection given back.
#[test]
fn a_read_elsewhere_and_a_release_give_the_connection_of_the_stream_back() {
    let rig = Rig::start("readahead-given-back");
    let handle = rig.open(OFlags::RDONLY);
    assert_eq!(rig.read(handle, 0), rig.host.part(0));
    let starting = rig
        .relay
        .arm(Opcode::Read, Cut::HoldRequest(Latch::released()));
    assert_eq!(rig.read(handle, 1), rig.host.part(1));
    let stream = starting.recv().expect("the read that starts the stream");
    rig.relay.refuse_new(true);

    let elsewhere = rig
        .relay
        .arm(Opcode::Read, Cut::HoldRequest(Latch::released()));
    assert_eq!(rig.read(handle, 0), rig.host.part(0));
    assert_eq!(
        elsewhere.recv(),
        Ok(stream),
        "the read elsewhere went out on the connection of the stream"
    );

    assert_eq!(rig.read(handle, 1), rig.host.part(1));
    let reads = rig.relay.carried(Opcode::Read);
    assert_eq!(rig.read(handle, 2), rig.host.part(2));
    assert_eq!(
        rig.relay.carried(Opcode::Read),
        reads,
        "a stream started again"
    );
    let released = rig
        .relay
        .arm(Opcode::Release, Cut::HoldRequest(Latch::released()));
    rig.runtime
        .block_on(
            rig.client
                .release(Caller::default(), rig.node, handle, 0, None, false),
        )
        .expect("the handle is released");
    assert_eq!(
        released.recv(),
        Ok(stream),
        "the release went out on the connection of the stream"
    );
}

/// Once the stream has started, the relay rejects new connections, so the read
/// after the pressure can go out only on the connection that the stream gave
/// back.
#[test]
fn pressure_ends_the_stream_and_gives_its_connection_back() {
    let rig = Rig::start("readahead-pressed");
    let handle = rig.open(OFlags::RDONLY);
    assert_eq!(rig.read(handle, 0), rig.host.part(0));
    let starting = rig
        .relay
        .arm(Opcode::Read, Cut::HoldRequest(Latch::released()));
    assert_eq!(rig.read(handle, 1), rig.host.part(1));
    let stream = starting.recv().expect("the read that starts the stream");
    rig.relay.refuse_new(true);

    let cancelled = rig
        .relay
        .arm(Opcode::Cancel, Cut::HoldRequest(Latch::released()));
    rig.memory.press();
    assert_eq!(
        cancelled.recv(),
        Ok(stream),
        "the stream is cancelled on its connection"
    );
    assert_eq!(rig.read(handle, 2), rig.host.part(2));

    let reads = rig.relay.carried_requests::<ReadRequest>();
    let [_, ahead, after] = reads.as_slice() else {
        panic!("three reads went out, not {reads:?}");
    };
    assert!(asks_ahead(ahead), "the second read started the stream");
    let cancels = rig.relay.carried_requests::<CancelRequest>();
    let [cancel] = cancels.as_slice() else {
        panic!("one cancel went out, not {cancels:?}");
    };
    assert_eq!(cancel.body.request_id.get(), ahead.request_id);
    assert!(!asks_ahead(after), "the read after the pressure is plain");
    assert_eq!(
        after.connection, stream,
        "the connection of the stream is idle"
    );
}

/// Parking raises pressure, so the test can see that the allocation parked.
#[test]
fn a_sequential_read_does_not_start_a_stream_while_an_allocation_is_parked() {
    let rig = Rig::start("readahead-parked");
    let handle = rig.open(OFlags::RDONLY);
    let parking = rig.memory.pressure();
    let client = Arc::clone(&rig.client);
    let parked = rig
        .runtime
        .spawn(async move { drop(client.buffer(usize::MAX).await) });
    rig.runtime.block_on(parking);

    for index in 0..3 {
        assert_eq!(rig.read(handle, index), rig.host.part(index));
    }
    let reads = rig.relay.carried_requests::<ReadRequest>();
    assert_eq!(reads.len(), 3, "every read went out as a request");
    assert!(
        !reads.iter().any(asks_ahead),
        "no read asked to read ahead: {reads:?}"
    );
    parked.abort();
}

fn asks_ahead(read: &Carried<ReadRequest>) -> bool {
    read.body.flags.get() & read_flags::AHEAD != 0
}

/// The relay delays the reply of the request that starts the stream after one
/// piece more than that request asked for, so the read after it waits for
/// pieces when the interrupt is raised.
#[test]
fn a_read_interrupted_while_it_reads_from_the_stream_is_followed_by_the_right_bytes() {
    let rig = Rig::start("readahead-interrupted");
    let handle = rig.open(OFlags::RDONLY);
    assert_eq!(rig.read(handle, 0), rig.host.part(0));
    let latch = Latch::default();
    let held = rig.relay.arm(
        Opcode::Read,
        Cut::HoldPieces {
            after: PIECES + 1,
            latch: latch.clone(),
        },
    );
    assert_eq!(rig.read(handle, 1), rig.host.part(1));
    held.recv()
        .map(drop)
        .expect("the rest of the stream is held");

    let (raise, interrupt) = Interrupt::new();
    let interrupted = rig.runtime.block_on(async {
        let data = Data::new(rig.client.buffer(rig.host.part).await);
        let origin = Origin {
            caller: Caller::default(),
            interrupt: &interrupt,
        };
        let offset = rig.host.offset(2);
        let mut reading =
            pin!(
                rig.client
                    .read(origin, rig.node, handle, offset, data, ReadInto::Caller)
            );
        assert!(
            pending_after_one_poll(reading.as_mut()).await,
            "the read waits for the held pieces"
        );
        raise.raise();
        reading.await
    });
    assert!(
        matches!(interrupted, Err(Interrupted)),
        "the interrupt ends the read"
    );
    latch.release();
    assert_eq!(rig.read(handle, 2), rig.host.part(2));
}

/// The relay closes the reply of the request that starts the stream where the
/// buffer of that request ends, without the exhausted bit, as a server that
/// stops reading ahead closes it.
#[test]
fn a_stream_that_closes_before_any_byte_arrives_is_read_with_a_request_of_its_own() {
    let rig = Rig::start("readahead-closed");
    let handle = rig.open(OFlags::RDONLY);
    assert_eq!(rig.read(handle, 0), rig.host.part(0));
    let closed = rig
        .relay
        .arm(Opcode::Read, Cut::ClosePieces { after: PIECES });
    assert_eq!(rig.read(handle, 1), rig.host.part(1));
    closed
        .recv()
        .map(drop)
        .expect("the reply of the stream is closed");

    let reads = rig.relay.carried(Opcode::Read);
    assert_eq!(rig.read(handle, 2), rig.host.part(2));
    assert_eq!(
        rig.relay.carried(Opcode::Read),
        reads + 1,
        "the part went out as a request"
    );
}

/// The relay passes one piece more than the request that starts the stream
/// asked for and then ends the connection, so the read after it gets that
/// piece and then loses the connection.
#[test]
fn a_read_that_loses_the_stream_partway_is_sent_again_from_its_start() {
    let rig = Rig::start("readahead-lost");
    let handle = rig.open(OFlags::RDONLY);
    assert_eq!(rig.read(handle, 0), rig.host.part(0));
    let ended = rig
        .relay
        .arm(Opcode::Read, Cut::Reply { pieces: PIECES + 1 });
    assert_eq!(rig.read(handle, 1), rig.host.part(1));
    ended
        .recv()
        .map(drop)
        .expect("the connection of the stream ends");

    let reads = rig.relay.carried(Opcode::Read);
    assert_eq!(rig.read(handle, 2), rig.host.part(2));
    assert_eq!(
        rig.relay.carried(Opcode::Read),
        reads + 1,
        "the part went out as a request"
    );
}

async fn pending_after_one_poll<F: Future>(mut future: Pin<&mut F>) -> bool {
    std::future::poll_fn(|context| Poll::Ready(future.as_mut().poll(context).is_pending())).await
}
